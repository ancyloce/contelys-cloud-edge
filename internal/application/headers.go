package application

import (
	"fmt"
	"strings"
)

// clearedHeaders are the headers that Edge clears on every request of the external listener, before
// any plugin runs (section 06). The reserved identity headers come first: a caller could otherwise
// state an identity, a client address, a path or a method of its own. Authorization and the limit
// key return on a route that needs an authenticated caller, from Identity's answer alone. The last
// is the request ID, so that the one that the request-id plugin then sets is Edge's own. APISIX
// itself clears Forwarded and writes the X-Forwarded-* headers for every caller whose address is
// not trusted. The list is part of Edge's template: a new header that Edge or Identity sets takes
// the X-Contelys- prefix and joins it in the same change.
func clearedHeaders(identity IdentityDefaults) []string {
	return []string{
		"Authorization", identity.LimitKeyHeader,
		"X-Real-IP", "X-Client-IP", "True-Client-IP", "X-Original-Forwarded-For",
		"X-Original-URL", "X-Rewrite-URL",
		"X-HTTP-Method-Override", "X-Method-Override",
		"X-Request-Id",
	}
}

// snippets are what Edge writes into the two configuration snippets of config.yaml to change a
// request's headers without a plugin: maps for the http block, which compute a value for each
// request, and directives for the location, which set a header to it.
type snippets struct{ maps, directives string }

// headerClearing renders the nginx directives that clear those headers: one map for each header,
// which is nothing on the external listener's port and the header's own value on every other
// listener, and one directive that sets the header to that value. A header that is set to nothing
// is cleared. The built-in plugin that removes a header, proxy-rewrite, is not used for this,
// because it forwards the path decoded, also where it only changes headers (Edge ADR 0007).
func headerClearing(defaults Defaults) snippets {
	var m, d strings.Builder
	for _, header := range clearedHeaders(defaults.Identity) {
		variable := strings.ReplaceAll(strings.ToLower(header), "-", "_")
		fmt.Fprintf(&m, "map $server_port $edge_%s { default $http_%s; %d \"\"; }\n", variable, variable, defaults.Listeners.ExternalPort)
		fmt.Fprintf(&d, "more_set_input_headers \"%s: $edge_%s\";\n", header, variable)
	}
	return snippets{maps: m.String(), directives: d.String()}
}

// forwardedPort renders the nginx directives that give X-Forwarded-Port the public port on the
// external listener (Edge ADR 0008). APISIX writes the port of the Host header and, where Host
// names none, the port of its own listener, which a caller never used when a load balancer or a
// published port stands before Edge. A browser leaves the port out of Host only when it is the port
// of HTTPS, and the external listener speaks nothing else, so Edge writes that port then. For every
// other request it writes what APISIX computes for a caller whose address is not trusted, from the
// variable that holds it: the header's own variable still holds what the caller sent. The one
// trusted caller, forward-auth on the loopback listener, sends no X-Forwarded-Port of its own.
// Keycloak builds the address of a redirect from this header (section 04).
func forwardedPort(defaults Defaults) snippets {
	return snippets{
		maps: fmt.Sprintf("map \"$server_port:$http_host\" $edge_forwarded_port { default $var_x_forwarded_port; \"~^%d:[^:]+$\" %d; }\n",
			defaults.Listeners.ExternalPort, defaults.HTTPSPort),
		directives: "proxy_set_header X-Forwarded-Port $edge_forwarded_port;\n",
	}
}

// cookieClearing renders the plugin that clears the Cookie header on an anonymous route of every
// deployable but Identity, so that no other deployable receives the session cookie (ADR 0051). On a
// route that needs an authenticated caller forward-auth removes the cookie, after Identity has read
// it. traffic-label sets a header of the request without touching the path, and a header that is
// set to nothing is cleared.
func cookieClearing() TrafficLabel {
	return TrafficLabel{Rules: []TrafficLabelRule{{
		Actions: []TrafficLabelAction{{SetHeaders: map[string]string{"Cookie": ""}}},
	}}}
}
