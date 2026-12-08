package application_test

import (
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
)

// Section 05: every external route carries the values of its traffic class, and a shared limit
// that counts by the limit key on a route that needs an authenticated caller, and by the client
// address on an anonymous one. Every count below is the class's own, so a test that finds it knows
// which class and which limit gave it.

// limitKeyHeader is the name of the limit-key header that these inputs give Identity.
const limitKeyHeader = "X-Contelys-Limit-Key"

// classInputs hold one route for each combination of auth and traffic that the fragment schema
// allows, a transfer route with an upload and a download method, and the routes to Keycloak.
func classInputs() application.Inputs {
	in := validInputs()
	withIdentity(&in)
	in.Instances[application.KeycloakSlug] = []application.Instance{{Address: "10.0.4.1", Port: 8443, Weight: 1}}
	in.Defaults.Identity.LimitKeyHeader = limitKeyHeader
	in.Defaults.Keycloak.ApplicationRealm = "contelys"
	in.Defaults.LocalFlood = application.LocalFloodLimits{RequestsPerSecond: 300, Burst: 1200, Connections: 1500}
	shared := application.SharedLimit{WindowS: 60, ValkeyTimeoutMS: 100}
	in.Defaults.TrafficClasses = application.TrafficClasses{
		Authentication: application.AuthenticationClass{
			UpstreamTimeoutsMS: application.TimeoutsMS{Connect: 2000, Send: 10000, Read: 10000},
			BodyMaxBytes:       65536, PerAddressRequestsPerWindow: 1500, SharedLimit: shared,
		},
		API: application.APIClass{
			UpstreamTimeoutsMS: application.TimeoutsMS{Connect: 2000, Send: 30000, Read: 30000},
			BodyMaxBytes:       8388608, PerCallerRequestsPerWindow: 600, PerAddressRequestsPerWindow: 6000, SharedLimit: shared,
		},
		WebSocket: application.WebSocketClass{
			UpstreamTimeoutsMS: application.TimeoutsMS{Connect: 2000}, IdleTimeoutS: 300,
			PerCallerHandshakesPerWindow: 30, ConnectionsPerAddress: 500, SharedLimit: shared,
		},
		Transfer: application.TransferClass{
			UpstreamTimeoutsMS: application.TimeoutsMS{Connect: 2000, Send: 120000, Read: 120000},
			UploadMaxBytes:     536870912, ConcurrentUploadsPerAddress: 50, ConcurrentDownloadsPerAddress: 100,
			PerCallerRequestsPerWindow: 120, SharedLimit: shared,
		},
	}
	in.Fragments = []application.Fragment{{Slug: "projects", Routes: []application.FragmentRoute{
		{Paths: []string{"/api/v1/projects"}, Methods: []string{"GET"}},
		anonymous([]string{"/api/v1/projects"}, "HEAD"),
		{Paths: []string{"/api/v1/projects/*"}, Methods: []string{"GET", "PUT"}, Traffic: application.TrafficTransfer},
	}}}
	withFragment(&in, "collaboration", []string{"/api/v1/collaboration/documents/{document}"},
		webSocket("/api/v1/collaboration/documents/*"))
	withFragment(&in, application.IdentitySlug, []string{"/api/identity/v1/registrations"}, application.FragmentRoute{
		Paths: []string{"/api/identity/v1/registrations"}, Methods: []string{"POST"},
		Auth: application.AuthAnonymous, Traffic: application.TrafficAuthentication,
	})
	return in
}

// renderedRoutes renders the inputs and returns the routes of the file that the trial load got, by
// name.
func renderedRoutes(t *testing.T, in application.Inputs) map[string]application.Route {
	t.Helper()
	loads := &trial{}
	if err, written := renderWith(in, loads); err != nil || !written {
		t.Fatalf("got %v, written %v; want the files written", err, written)
	}
	routes := map[string]application.Route{}
	for _, route := range loads.candidates[0].File.Routes {
		routes[route.Name] = route
	}
	return routes
}

func TestEachCombinationOfAuthAndTrafficRendersThePluginsAndValuesOfItsClass(t *testing.T) {
	routes := renderedRoutes(t, classInputs())

	everyRoute := []string{"response-rewrite"}
	cases := []struct {
		route    string
		plugins  []string
		count    int
		key      string
		timeouts application.Timeouts
		body     application.Bytes
	}{
		{"projects GET /api/v1/projects", []string{"client-control", "forward-auth", "limit-count"},
			600, "http_x_contelys_limit_key", application.Timeouts{Connect: 2, Send: 30, Read: 30}, 8388608},
		{"projects HEAD /api/v1/projects", []string{"client-control", "limit-count", "traffic-label"},
			6000, "remote_addr", application.Timeouts{Connect: 2, Send: 30, Read: 30}, 8388608},
		{"projects PUT /api/v1/projects/*", []string{"client-control", "forward-auth", "limit-conn", "limit-count"},
			120, "http_x_contelys_limit_key", application.Timeouts{Connect: 2, Send: 120, Read: 120}, 536870912},
		{"projects GET /api/v1/projects/*", []string{"client-control", "forward-auth", "limit-conn", "limit-count"},
			120, "http_x_contelys_limit_key", application.Timeouts{Connect: 2, Send: 120, Read: 120}, 536870912},
		{"collaboration GET /api/v1/collaboration/documents/*", []string{"forward-auth", "limit-conn", "limit-count"},
			30, "http_x_contelys_limit_key", application.Timeouts{Connect: 2, Send: 300, Read: 300}, 0},
		// Identity's anonymous routes keep the session cookie, which Identity alone receives.
		{"identity POST /api/identity/v1/registrations", []string{"client-control", "limit-count"},
			1500, "remote_addr", application.Timeouts{Connect: 2, Send: 10, Read: 10}, 65536},
		{"keycloak GET /realms/contelys/protocol/openid-connect/auth", []string{"client-control", "limit-count"},
			1500, "remote_addr", application.Timeouts{Connect: 2, Send: 10, Read: 10}, 65536},
	}
	for _, c := range cases {
		t.Run(c.route, func(t *testing.T) {
			route, found := routes[c.route]
			if !found {
				t.Fatalf("no route %q among %v", c.route, slices.Sorted(maps.Keys(routes)))
			}
			if got, want := slices.Sorted(maps.Keys(route.Plugins)), slices.Sorted(slices.Values(append(c.plugins, everyRoute...))); !slices.Equal(got, want) {
				t.Errorf("plugins %v, want %v", got, want)
			}
			limit := route.Plugins["limit-count"].(application.LimitCount)
			if limit.Count != c.count || limit.Key != c.key || limit.TimeWindow != 60 || !limit.AllowDegradation {
				t.Errorf("limit-count counts %d by %s over %d s, degrading %v; want %d by %s over 60 s, degrading",
					limit.Count, limit.Key, limit.TimeWindow, limit.AllowDegradation, c.count, c.key)
			}
			if route.Timeout == nil || *route.Timeout != c.timeouts {
				t.Errorf("timeouts %v, want %v", route.Timeout, c.timeouts)
			}
			body, limited := route.Plugins["client-control"].(application.ClientControl)
			if limited != (c.body > 0) || body.MaxBodySize != c.body {
				t.Errorf("body limit %v, want %d", route.Plugins["client-control"], c.body)
			}
		})
	}
}

// Section 05 (Q84 of Edge's plan): the routes of one traffic class share each of its shared limits,
// one counter for the routes that need an authenticated caller and one for the anonymous ones, as
// limit-count's group makes them. A group's name begins with the class and what the limit counts
// by, and ends with a digest of the limit's settings, because APISIX refuses a route whose settings
// differ from those that its worker first read for the group: a change of them renders a new group,
// whose counters start anew.
func TestTheRoutesOfOneClassShareEachOfItsSharedLimits(t *testing.T) {
	in := classInputs()
	// A second route of the api class that needs an authenticated caller.
	projects := slices.IndexFunc(in.Fragments, func(f application.Fragment) bool { return f.Slug == "projects" })
	in.Fragments[projects].Routes = append(slices.Clone(in.Fragments[projects].Routes),
		application.FragmentRoute{Paths: []string{"/api/v1/projects"}, Methods: []string{"POST"}})
	groups := map[string]string{}
	for name, route := range renderedRoutes(t, in) {
		limit, limited := route.Plugins["limit-count"].(application.LimitCount)
		if !limited {
			continue
		}
		groups[name] = limit.Group
	}
	same := func(group string, names ...string) {
		t.Helper()
		for _, name := range names {
			if groups[name] != groups[names[0]] || !strings.HasPrefix(groups[name], group+".") {
				t.Errorf("%s counts in the group %q, want the one group %s.* of %s", name, groups[name], group, names[0])
			}
		}
	}
	same("api.caller", "projects GET /api/v1/projects", "projects POST /api/v1/projects")
	same("api.address", "projects HEAD /api/v1/projects")
	same("transfer.caller", "projects PUT /api/v1/projects/*", "projects GET /api/v1/projects/*")
	same("websocket.caller", "collaboration GET /api/v1/collaboration/documents/*")
	same("authentication.address", "identity POST /api/identity/v1/registrations",
		"keycloak GET /realms/contelys/protocol/openid-connect/auth")
	if distinct := len(slices.Compact(slices.Sorted(maps.Values(groups)))); distinct != 5 {
		t.Errorf("the routes count in %d groups, want 5: %v", distinct, groups)
	}

	changed := in
	changed.Defaults.TrafficClasses.API.PerCallerRequestsPerWindow++
	after := renderedRoutes(t, changed)["projects GET /api/v1/projects"].Plugins["limit-count"].(application.LimitCount)
	if after.Group == groups["projects GET /api/v1/projects"] || !strings.HasPrefix(after.Group, "api.caller.") {
		t.Errorf("after a change of the count the group is %q, want a new group api.caller.*", after.Group)
	}
}

// The routes of the internal and loopback listeners and the fixed-response route carry no limit
// (section 05).
func TestNoRouteButAnExternalOneHasASharedLimit(t *testing.T) {
	in := classInputs()
	routes := renderedRoutes(t, in)
	for _, name := range slices.Sorted(maps.Keys(routes)) {
		route := routes[name]
		_, limited := route.Plugins["limit-count"]
		if external := route.Vars[0][2] == in.Defaults.Listeners.ExternalPort; limited != external {
			t.Errorf("%s: shared limit %v, on the external listener %v", name, limited, external)
		}
	}
}

// forwardAuthPriority is forward-auth's priority on the test baseline, APISIX 3.21.0: a plugin of
// the route with a higher one runs before it in the access phase.
const forwardAuthPriority = 2002

// Section 05: one global rule carries the local flood limits, by the client address, with 429, so
// that each instance counts one budget for each address across every route and every request that
// matches none. A global rule runs before every plugin of a route, forward-auth's among them, so it
// needs no priority, and each limit's filter keeps it to the external listener. No route carries
// limit-req. Behind a load balancer the rule also carries real-ip, so that the limits count by the
// client of the balancer's PROXY protocol header (section 06).
func TestTheLocalFloodLimitsAreOneGlobalRuleOfTheExternalListener(t *testing.T) {
	in := classInputs()
	loads := &trial{}
	if err, written := renderWith(in, loads); err != nil || !written {
		t.Fatalf("got %v, written %v; want the files written", err, written)
	}
	file := loads.candidates[0].File

	rule := slices.IndexFunc(file.GlobalRules, func(r application.GlobalRule) bool { return r.ID == application.FloodRuleID })
	if rule < 0 {
		t.Fatalf("global rules %+v, want one with the id %s", file.GlobalRules, application.FloodRuleID)
	}
	external := application.PluginMeta{Filter: [][]any{{"server_port", "==", in.Defaults.Listeners.ExternalPort}}}
	plugins := file.GlobalRules[rule].Plugins
	wantRequests := application.LimitReq{Rate: 300, Burst: 1200, Key: "remote_addr", RejectedCode: 429, Meta: external}
	if requests, ok := plugins["limit-req"].(application.LimitReq); !ok || !reflect.DeepEqual(requests, wantRequests) {
		t.Errorf("limit-req %+v, want %+v", plugins["limit-req"], wantRequests)
	}
	wantConnections := application.LimitConn{Conn: 1500, DefaultConnDelay: 1, Key: "remote_addr", RejectedCode: 429, Meta: external}
	if connections, ok := plugins["limit-conn"].(application.LimitConn); !ok || !reflect.DeepEqual(connections, wantConnections) {
		t.Errorf("limit-conn %+v, want %+v", plugins["limit-conn"], wantConnections)
	}
	// Behind a load balancer the rule also takes the client address from the balancer's PROXY
	// protocol header (section 06), in its rewrite phase, before the limits count by it.
	wantRealIP := application.RealIP{Source: "proxy_protocol_addr", TrustedAddresses: in.Installation.LoadBalancerAddresses, Meta: external}
	if realIP, ok := plugins["real-ip"].(application.RealIP); len(wantRealIP.TrustedAddresses) == 0 || !ok || !reflect.DeepEqual(realIP, wantRealIP) {
		t.Errorf("real-ip %+v, want %+v", plugins["real-ip"], wantRealIP)
	}
	if len(plugins) != 3 {
		t.Errorf("the rule carries %v, want limit-req, limit-conn and real-ip alone", slices.Sorted(maps.Keys(plugins)))
	}
	for _, route := range file.Routes {
		if _, limited := route.Plugins["limit-req"]; limited {
			t.Errorf("%s carries limit-req of its own", route.Name)
		}
	}

	// Without a load balancer, as in the single-VM evaluation profile, the peer is the client.
	in.Installation.LoadBalancerAddresses = nil
	direct := &trial{}
	if err, written := renderWith(in, direct); err != nil || !written {
		t.Fatalf("without a load balancer: got %v, written %v; want the files written", err, written)
	}
	rules := direct.candidates[0].File.GlobalRules
	rule = slices.IndexFunc(rules, func(r application.GlobalRule) bool { return r.ID == application.FloodRuleID })
	if rule < 0 {
		t.Fatalf("without a load balancer: global rules %+v, want one with the id %s", rules, application.FloodRuleID)
	}
	if got := slices.Sorted(maps.Keys(rules[rule].Plugins)); !slices.Equal(got, []string{"limit-conn", "limit-req"}) {
		t.Errorf("without a load balancer the rule carries %v, want limit-conn and limit-req alone", got)
	}
	for _, r := range rules {
		if _, taken := r.Plugins["real-ip"]; taken {
			t.Errorf("without a load balancer the global rule %s carries real-ip", r.ID)
		}
	}
}

// Section 05: a WebSocket route counts the connections per address of its class on the route, and
// a transfer route its concurrent uploads or its concurrent downloads, by the client address, with
// 429 and a priority above forward-auth's, so that a refused request costs Identity no call. The
// shared limit keeps its own priority, below forward-auth's, because it reads the limit key that
// forward-auth sets. No other route has a limit of connections.
func TestOnlyAClassWithItsOwnLimitOfConnectionsCountsThemOnItsRoutesBeforeForwardAuth(t *testing.T) {
	routes := renderedRoutes(t, classInputs())
	want := map[string]int{
		"collaboration GET /api/v1/collaboration/documents/*": 500,
		"projects PUT /api/v1/projects/*":                     50,
		"projects GET /api/v1/projects/*":                     100,
	}
	for _, name := range slices.Sorted(maps.Keys(routes)) {
		connections, limited := routes[name].Plugins["limit-conn"].(application.LimitConn)
		if limited != (want[name] > 0) {
			t.Errorf("%s: a limit of connections %v, want %v", name, limited, want[name] > 0)
			continue
		}
		if !limited {
			continue
		}
		if connections.Conn != want[name] || connections.Burst != 0 || connections.Key != "remote_addr" || connections.RejectedCode != 429 {
			t.Errorf("%s: limit-conn %+v, want %d by remote_addr without a burst, refused with 429", name, connections, want[name])
		}
		if connections.Meta.Priority <= forwardAuthPriority {
			t.Errorf("%s: limit-conn's priority %d, want one above forward-auth's %d", name, connections.Meta.Priority, forwardAuthPriority)
		}
	}
}

// Section 05: a transfer route counts its concurrent uploads and its concurrent downloads apart,
// and one route has one limit of connections. So a route of a fragment whose methods include one
// that carries a body, an upload, and one that does not renders one route for each kind, each with
// an id of its own. A route of the trial load that the instance does not load still refuses its
// fragment.
func TestATransferRouteRendersItsUploadsAndItsDownloadsAsTwoRoutes(t *testing.T) {
	routes := renderedRoutes(t, classInputs())
	uploads, downloads := routes["projects PUT /api/v1/projects/*"], routes["projects GET /api/v1/projects/*"]
	if !slices.Equal(uploads.Methods, []string{"PUT"}) || !slices.Equal(downloads.Methods, []string{"GET"}) || uploads.ID == downloads.ID {
		t.Fatalf("uploads %s %v and downloads %s %v, want PUT and GET with two ids", uploads.ID, uploads.Methods, downloads.ID, downloads.Methods)
	}

	err, written := renderWith(classInputs(), &trial{drop: []string{downloads.ID}})

	var refusal *application.Refusal
	if !errors.As(err, &refusal) || refusal.Fragment != "projects" || written {
		t.Errorf("got %v, written %v; want a refusal of the fragment projects and nothing written", err, written)
	}
}
