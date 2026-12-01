package application

import (
	"net"
	"net/http"
	"strconv"
	"time"
)

// loopbackBody is the fixed short body that the loopback route puts in the place of the body of
// every answer of Identity. forward-auth reads a whole answer into memory and relays the body of a
// refusal to the caller, so no body of Identity reaches either (section 04).
const loopbackBody = "authentication\n"

// forwardAuth renders the plugin that calls Identity for every request of a route with auth:
// required, through Edge's own loopback listener, with the settings of section 04.
func forwardAuth(defaults Defaults) ForwardAuth {
	loopback := net.JoinHostPort(loopbackAddress, strconv.Itoa(defaults.Listeners.LoopbackPort))
	return ForwardAuth{
		URI: "http://" + loopback + defaults.Identity.AuthenticationPath,
		// The credential, the origin for Identity's cross-site rule, and the trace context and the
		// request ID, so that the call belongs to the request's trace.
		RequestHeaders: []string{"Cookie", "Origin", "traceparent", "tracestate", "X-Request-Id"},
		// Identity's answer sets the internal token and the limit key. It carries no Cookie, so the
		// request that Edge forwards loses the session cookie.
		UpstreamHeaders: []string{"Authorization", defaults.Identity.LimitKeyHeader, "Cookie"},
		// The caller sees Identity's challenge on a 401.
		ClientHeaders: []string{"WWW-Authenticate"},
		// The plugin's own default, 403, would tell a signed-in caller that access is forbidden.
		StatusOnError: http.StatusServiceUnavailable,
		// An unreachable Identity never admits a request.
		AllowDegradation: false,
		Timeout:          defaults.TrafficClasses.Authentication.IdentityCallTimeoutMS,
	}
}

// forward-auth calls the loopback route with GET, its default.
var loopbackMethods = []string{http.MethodGet}

// loopbackUpstreamID is the id of the loopback route's upstream. The upstream of Identity's own
// routes carries Identity's slug, like every deployable's.
const loopbackUpstreamID = "loopback." + string(IdentitySlug)

// loopbackRoute renders the route of the loopback listener, which carries Edge's call to Identity's
// authentication endpoint and nothing else. It answers under any host, because forward-auth calls
// it at the loopback address.
func loopbackRoute(in Inputs) Route {
	paths := []string{in.Defaults.Identity.AuthenticationPath}
	return Route{
		ID:         routeID("loopback", IdentitySlug, paths, loopbackMethods),
		Name:       routeName(IdentitySlug, paths, loopbackMethods),
		URIs:       paths,
		Methods:    loopbackMethods,
		Vars:       onListener(in.Defaults.Listeners.LoopbackPort),
		UpstreamID: loopbackUpstreamID,
		Plugins:    map[string]any{"response-rewrite": ResponseRewrite{Body: loopbackBody, Vars: withABody}},
	}
}

// withABody leaves out the two statuses whose answer carries no body, so has none to replace. The
// plugin would write the fixed body after such an answer, and forward-auth refuses those bytes as a
// second answer and fails the call (section 04).
var withABody = [][]any{
	{"status", "~=", http.StatusNoContent},
	{"status", "~=", http.StatusNotModified},
}

// loopbackUpstream renders the upstream of the loopback route: Identity's instances, to which Edge
// presents its own certificate, the workload identity that Identity accepts the call from. Its
// timeouts come from the authentication traffic class and lie above forward-auth's, so that
// forward-auth gives up first and a slow Identity gives 503 and never 504.
func loopbackUpstream(in Inputs, instances []Instance) Upstream {
	timeouts := in.Defaults.TrafficClasses.Authentication.LoopbackTimeoutsMS
	rendered := upstream(IdentitySlug, instances)
	rendered.ID = loopbackUpstreamID
	rendered.Name = loopbackUpstreamID
	rendered.TLS.ClientCert = in.Secrets.EdgeCertificate
	rendered.TLS.ClientKey = in.Secrets.EdgeKey
	rendered.Timeout = &Timeouts{
		Connect: seconds(timeouts.Connect),
		Send:    seconds(timeouts.Send),
		Read:    seconds(timeouts.Read),
	}
	return rendered
}

// seconds converts a timeout of the defaults file, in milliseconds, into APISIX's seconds.
func seconds(milliseconds int) float64 {
	return (time.Duration(milliseconds) * time.Millisecond).Seconds()
}
