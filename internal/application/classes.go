package application

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// classValues are what every external route of one traffic class carries (section 05): its
// timeouts toward the upstream, the largest request body, and the count of its shared limit, per
// caller on a route that needs an authenticated caller and per client address on an anonymous one.
// A body size of 0 renders no limit of the body, and a count of 0 belongs to a combination that the
// fragment schema refuses.
type classValues struct {
	timeouts     *Timeouts
	bodyMaxBytes Bytes
	perCaller    int
	perAddress   int
	shared       SharedLimit
	// connections is the class's own limit of connections per client address on one route, 0 for
	// a class without one, and uploadConnections its limit for the uploads of a transfer route.
	connections, uploadConnections int
}

// of gives the values of one class.
func (c TrafficClasses) of(class TrafficClass) classValues {
	switch class {
	case TrafficAuthentication:
		a := c.Authentication
		return classValues{timeouts: a.UpstreamTimeoutsMS.rendered(), bodyMaxBytes: a.BodyMaxBytes,
			perAddress: a.PerAddressRequestsPerWindow, shared: a.SharedLimit}
	case TrafficWebSocket:
		w := c.WebSocket
		// nginx applies the send and read timeouts to the upgraded connection, so they are the idle
		// timeout.
		idle := w.IdleTimeoutS.Duration()
		return classValues{timeouts: timeouts(w.UpstreamTimeoutsMS.Connect.Duration(), idle, idle),
			perCaller: w.PerCallerHandshakesPerWindow, connections: w.ConnectionsPerAddress, shared: w.SharedLimit}
	case TrafficTransfer:
		t := c.Transfer
		return classValues{timeouts: t.UpstreamTimeoutsMS.rendered(), bodyMaxBytes: t.UploadMaxBytes,
			perCaller: t.PerCallerRequestsPerWindow, connections: t.ConcurrentDownloadsPerAddress,
			uploadConnections: t.ConcurrentUploadsPerAddress, shared: t.SharedLimit}
	default:
		a := c.API
		return classValues{timeouts: a.UpstreamTimeoutsMS.rendered(), bodyMaxBytes: a.BodyMaxBytes,
			perCaller: a.PerCallerRequestsPerWindow, perAddress: a.PerAddressRequestsPerWindow, shared: a.SharedLimit}
	}
}

// withClass gives an external route the values of its traffic class: its timeouts, which take the
// place of the upstream's, the limit of its body, the class's own limit of connections and its
// shared limit. The uploads of a transfer route, which renders them apart from its downloads,
// count by their own limit of connections.
func withClass(in Inputs, rendered Route, class TrafficClass, auth Auth) Route {
	values := in.Defaults.TrafficClasses.of(class)
	rendered.Timeout = values.timeouts
	if values.bodyMaxBytes > 0 {
		rendered.Plugins["client-control"] = ClientControl{MaxBodySize: values.bodyMaxBytes}
	}
	// methodGroups gives each route of a transfer route's methods uploads alone or downloads alone,
	// so a method that carries a body marks a route of uploads.
	if values.uploadConnections > 0 && slices.ContainsFunc(rendered.Methods, carriesABody) {
		values.connections = values.uploadConnections
	}
	if values.connections > 0 {
		rendered.Plugins["limit-conn"] = classConnections(values.connections)
	}
	rendered.Plugins["limit-count"] = sharedLimit(in, class, values, auth)
	return rendered
}

// classConnections renders a class's own limit of connections per client address on one route
// (section 05), refused with 429. It runs in the access phase before forward-auth, because its
// priority lies above forward-auth's, so that a refused request costs Identity no call.
func classConnections(connections int) LimitConn {
	// forward-auth's priority on the test baseline, APISIX 3.21.0.
	const forwardAuthPriority = 2002
	return connectionsPerAddress(connections, PluginMeta{Priority: forwardAuthPriority + 1})
}

// connectionsPerAddress renders limit-conn with the given open connections of each client address,
// a request over them refused with 429.
func connectionsPerAddress(connections int, meta PluginMeta) LimitConn {
	return LimitConn{Conn: connections, DefaultConnDelay: 1, Key: clientAddress,
		RejectedCode: http.StatusTooManyRequests, Meta: meta}
}

// FloodRuleID is the id of the global rule that carries the local flood limits.
const FloodRuleID = "local-flood-limits"

// floodRule renders the local flood limits (section 05): the requests and the open connections of
// each client address, which each Edge instance counts in its own memory once across every route of
// the external listener and every request there that matches no route, each refused with 429. A
// global rule runs before the plugins of a route, forward-auth's among them, so that a flood is
// refused before it costs Identity a call. Each limit's filter keeps it to the external listener:
// the internal and loopback listeners carry the calls of deployables and forward-auth's own calls,
// which a flood limit by the client address must not count.
//
// Behind a load balancer the rule also carries real-ip, which takes the client address from the
// connection's PROXY protocol header when the connection comes from one of the balancer's
// addresses (section 06). It runs in the rewrite phase, before the limits of the access phase, and
// APISIX runs both phases of one global rule before the next rule, so every limit by the client
// address, the forwarded headers and the access log see the client and not the balancer.
func floodRule(in Inputs) GlobalRule {
	flood := in.Defaults.LocalFlood
	external := PluginMeta{Filter: onListener(in.Defaults.Listeners.ExternalPort)}
	plugins := map[string]any{
		"limit-req": LimitReq{Rate: flood.RequestsPerSecond, Burst: flood.Burst, Key: clientAddress,
			RejectedCode: http.StatusTooManyRequests, Meta: external},
		"limit-conn": connectionsPerAddress(flood.Connections, external),
	}
	if balancers := in.Installation.LoadBalancerAddresses; len(balancers) > 0 {
		plugins["real-ip"] = RealIP{Source: proxyProtocolAddress, TrustedAddresses: balancers, Meta: external}
	}
	return GlobalRule{ID: FloodRuleID, Plugins: plugins}
}

// proxyProtocolAddress is the nginx variable that holds the client address of a connection's PROXY
// protocol header.
const proxyProtocolAddress = "proxy_protocol_addr"

// clientAddress is the variable that holds the client address, which an anonymous route's shared
// limit counts by.
const clientAddress = "remote_addr"

// sharedLimit renders the shared limit of an external route of the class, whose counters every Edge
// instance shares in Valkey (section 05). A route that needs an authenticated caller counts by the
// limit key that forward-auth set from Identity's answer, and an anonymous route by the client
// address. The limit reaches Valkey over TLS at the one address of the instances file, verifies
// Valkey's certificate against the trust store of config.yaml and the one name that every Valkey
// certificate carries, and presents Edge's user and password. While Valkey cannot be reached the
// limit lets requests pass, and a request over it is answered 429.
//
// The routes of the class that count by the same value share the limit's counters (Q84 of Edge's
// plan): the group's name is the class, what the limit counts by, and a digest of the limit's
// settings. APISIX keeps the settings that each worker read first for a group and refuses a route
// whose settings differ, also after a new rendering, so a change of them names a new group, whose
// counters start anew.
func sharedLimit(in Inputs, class TrafficClass, values classValues, auth Auth) LimitCount {
	valkey := in.Instances[ValkeySlug][0]
	count, key, basis := values.perAddress, clientAddress, "address"
	if auth == AuthRequired {
		count, key, basis = values.perCaller, headerVariable(in.Defaults.Identity.LimitKeyHeader), "caller"
	}
	limit := LimitCount{
		Count:            count,
		TimeWindow:       values.shared.WindowS,
		Key:              key,
		KeyType:          "var",
		RejectedCode:     http.StatusTooManyRequests,
		Policy:           "redis",
		AllowDegradation: true,
		RedisHost:        valkey.Address,
		RedisPort:        valkey.Port,
		RedisUsername:    string(EdgeSlug),
		RedisPassword:    in.Secrets.ValkeyPassword,
		RedisTimeout:     values.shared.ValkeyTimeoutMS,
		RedisSSL:         true,
		RedisSSLVerify:   true,
		RedisServerName:  string(ValkeySlug),
	}
	limit.Group = string(class) + "." + basis + "." + digest(fmt.Appendf(nil, "%+v", limit))
	return limit
}

// headerVariable is the nginx variable that holds a request header, such as
// http_x_contelys_limit_key for X-Contelys-Limit-Key.
func headerVariable(name string) string {
	return "http_" + strings.ToLower(strings.ReplaceAll(name, "-", "_"))
}

// methodGroups are the methods of each route that the route renders on the external listener
// (section 05): its own, except for a transfer route whose methods include an upload and a
// download, which renders a route for its uploads and one for its downloads, so that each counts
// its concurrent requests apart. Each group keeps the fragment's order.
func (r FragmentRoute) methodGroups() [][]string {
	if r.traffic() != TrafficTransfer {
		return [][]string{r.Methods}
	}
	var uploads, downloads []string
	for _, method := range r.Methods {
		if carriesABody(method) {
			uploads = append(uploads, method)
		} else {
			downloads = append(downloads, method)
		}
	}
	if len(uploads) == 0 || len(downloads) == 0 {
		return [][]string{r.Methods}
	}
	return [][]string{uploads, downloads}
}

// carriesABody reports whether a request of the method carries a body, which makes it an upload
// on a transfer route.
func carriesABody(method string) bool {
	return method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch
}
