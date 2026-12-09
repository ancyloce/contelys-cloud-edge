package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
	"github.com/ancyloce/contelys-cloud-edge/internal/infrastructure"
	"github.com/ancyloce/contelys-cloud-edge/test/fixture"
)

// These tests drive the edge render command through its files, end to end, and read the output as
// APISIX reads it. The rules of each layer have their own failing fixtures beside the code.

const (
	edgeAddress          = "10.0.0.5"
	externalListenerPort = 9443
	internalListenerPort = 9444
)

// newInputs is a complete set of inputs with the instances of two deployables and the contract of
// projects. Authoring has no contract.
func newInputs(t *testing.T) *fixture.Inputs {
	t.Helper()
	return newInputsFrom(t, fixture.NewAuthority(t))
}

// newInputsFrom is newInputs with its certificates and trust store from ca.
func newInputsFrom(t *testing.T, ca *fixture.Authority) *fixture.Inputs {
	t.Helper()
	in := fixture.NewInputs(t, ca, edgeAddress)
	in.Write(t, "instances.yaml", `
edge:
  - {address: 10.0.0.5, port: 9443, weight: 1}
projects:
  - {address: 10.0.1.1, port: 8443, weight: 1}
  - {address: 10.0.1.2, port: 8443, weight: 0}
authoring:
  - {address: 10.0.2.1, port: 8443, weight: 1}
valkey:
  - {address: 127.0.0.1, port: 6380, weight: 1}
`)
	in.Write(t, filepath.Join("secrets", infrastructure.ValkeyPasswordFile), "the password of edge\n")
	in.Contract(t, "projects", "/api/v1/projects", "/api/v1/projects/{projectId}")
	return in
}

func TestAnAnonymousRouteIsServedOnTheApplicationHostnameByItsDeployable(t *testing.T) {
	in := newInputs(t)
	in.Fragment(t, "projects", `
routes:
  - paths: [/api/v1/projects, /api/v1/projects/*]
    methods: [GET, HEAD]
    auth: anonymous
`)

	file := renderOK(t, in).apisix(t, edgeAddress)

	route := file.routeWithURIs(t, "/api/v1/projects", "/api/v1/projects/*")
	equal(t, "id", route["id"], "external.projects.ff92e7c5e18a")
	equal(t, "name", route["name"], "projects GET,HEAD /api/v1/projects /api/v1/projects/*")
	equal(t, "host", route["host"], fixture.ApplicationHostname)
	equal(t, "methods", route["methods"], []any{"GET", "HEAD"})
	equal(t, "listener condition", route["vars"], []any{[]any{"server_port", "==", externalListenerPort}})

	upstream := file.upstream(t, route["upstream_id"])
	equal(t, "upstream id", upstream["id"], "projects")
	equal(t, "scheme", upstream["scheme"], "https")
	equal(t, "nodes", upstream["nodes"], []any{
		map[string]any{"host": "10.0.1.1", "port": 8443, "weight": 1},
		map[string]any{"host": "10.0.1.2", "port": 8443, "weight": 0},
	})
	equal(t, "pass_host", upstream["pass_host"], "rewrite")
	equal(t, "upstream_host", upstream["upstream_host"], "projects")
	equal(t, "tls", upstream["tls"], map[string]any{"verify": true})
	equal(t, "retries", upstream["retries"], 0)
}

// withInstances lists more instances in the instances file, beside the others, as YAML.
func withInstances(t *testing.T, in *fixture.Inputs, instances string) {
	t.Helper()
	in.Write(t, "instances.yaml", string(in.Read(t, "instances.yaml"))+instances)
}

// withIdentity lists two instances of Identity in the instances file, beside the others.
func withIdentity(t *testing.T, in *fixture.Inputs) {
	t.Helper()
	withInstances(t, in, `
identity:
  - {address: 10.0.3.1, port: 8443, weight: 1}
  - {address: 10.0.3.2, port: 8443, weight: 1}
`)
}

// Design section 04: every external route with auth: required carries forward-auth with these
// settings. The call to Identity always has a request ID, because the telemetry rule's request-id
// runs before forward-auth (TestTheFileCarriesTheTelemetryRuleTheTraceCollectorAndTheMetricsRoute).
func TestARouteThatRequiresAuthenticationCallsIdentityThroughTheLoopbackListener(t *testing.T) {
	in := newInputs(t)
	withIdentity(t, in)
	in.Fragment(t, "projects", `
routes:
  - {paths: [/api/v1/projects], methods: [GET, POST]}
  - {paths: [/api/v1/projects/*], methods: [GET], auth: anonymous}
`)

	file := renderOK(t, in).apisix(t, edgeAddress)

	authenticated := file.routeWithURIs(t, "/api/v1/projects")["plugins"].(map[string]any)
	equal(t, "forward-auth", authenticated["forward-auth"], map[string]any{
		"uri":               "http://127.0.0.1:9080/internal/v1/authentication",
		"request_headers":   []any{"Cookie", "Origin", "traceparent", "tracestate", "X-Request-Id"},
		"upstream_headers":  []any{"Authorization", "X-Contelys-Limit-Key", "Cookie"},
		"client_headers":    []any{"WWW-Authenticate"},
		"status_on_error":   503,
		"allow_degradation": false,
		"timeout":           2000,
	})

	anonymous := file.routeWithURIs(t, "/api/v1/projects/*")["plugins"].(map[string]any)
	if _, found := anonymous["forward-auth"]; found {
		t.Errorf("an anonymous route calls Identity: %v", anonymous)
	}
}

// Design section 04: the loopback route forwards to Identity's authentication endpoint over mutual
// TLS, replaces the body of every answer with a fixed short body, and waits longer for Identity
// than forward-auth waits for the route. Its upstream is the only one that presents Edge's
// certificate.
func TestTheLoopbackRouteForwardsToIdentitysAuthenticationEndpointWithEdgesCertificate(t *testing.T) {
	in := newInputs(t)
	withIdentity(t, in)
	in.Contract(t, "identity", "/api/v1/sign-in")
	in.Fragment(t, "identity", `
routes:
  - {paths: [/api/v1/sign-in], methods: [GET], auth: anonymous, traffic: authentication}
`)

	file := renderOK(t, in).apisix(t, edgeAddress)

	route := file.routeWithURIs(t, "/internal/v1/authentication")
	equal(t, "id", route["id"], "loopback.identity.502c179f3a1c")
	equal(t, "name", route["name"], "identity GET /internal/v1/authentication")
	equal(t, "host", route["host"], nil)
	equal(t, "methods", route["methods"], []any{"GET"})
	equal(t, "listener condition", route["vars"], []any{[]any{"server_port", "==", 9080}})
	// The fixed body takes the place of every body of Identity. An answer with 204 or 304 has none.
	equal(t, "plugins", route["plugins"], map[string]any{"response-rewrite": map[string]any{
		"body": "authentication\n",
		"vars": []any{[]any{"status", "~=", 204}, []any{"status", "~=", 304}},
	}})

	upstream := file.upstream(t, route["upstream_id"])
	equal(t, "upstream id", upstream["id"], "loopback.identity")
	equal(t, "scheme", upstream["scheme"], "https")
	equal(t, "nodes", upstream["nodes"], []any{
		map[string]any{"host": "10.0.3.1", "port": 8443, "weight": 1},
		map[string]any{"host": "10.0.3.2", "port": 8443, "weight": 1},
	})
	equal(t, "pass_host", upstream["pass_host"], "rewrite")
	equal(t, "upstream_host", upstream["upstream_host"], "identity")
	equal(t, "tls", upstream["tls"], map[string]any{
		"verify":      true,
		"client_cert": string(in.Read(t, "secrets/edge.crt")),
		"client_key":  string(in.Read(t, "secrets/edge.key")),
	})
	equal(t, "retries", upstream["retries"], 0)
	equal(t, "timeout", upstream["timeout"], map[string]any{"connect": 3, "send": 3, "read": 3})

	// The upstream of Identity's own routes presents no certificate.
	equal(t, "tls of Identity's own routes", file.upstream(t, "identity")["tls"], map[string]any{"verify": true})
}

// Design section 06: Edge clears the reserved identity headers and a caller's X-Request-Id on every
// request of the external listener, before any plugin runs and without a plugin that would rewrite
// the path (Edge ADR 0007). config.yaml holds one map and one directive for each header: on the
// external listener's port the header is set to nothing, which clears it, and on every other
// listener to its own value.
func TestConfigYamlClearsTheReservedHeadersOnTheExternalListener(t *testing.T) {
	nginx := renderOK(t, newInputs(t)).config(t)["nginx_config"].(map[string]any)

	var maps, directives string
	for _, header := range [][2]string{
		{"Authorization", "authorization"},
		{"X-Contelys-Limit-Key", "x_contelys_limit_key"},
		{"X-Real-IP", "x_real_ip"},
		{"X-Client-IP", "x_client_ip"},
		{"True-Client-IP", "true_client_ip"},
		{"X-Original-Forwarded-For", "x_original_forwarded_for"},
		{"X-Original-URL", "x_original_url"},
		{"X-Rewrite-URL", "x_rewrite_url"},
		{"X-HTTP-Method-Override", "x_http_method_override"},
		{"X-Method-Override", "x_method_override"},
		{"X-Request-Id", "x_request_id"},
	} {
		maps += "map $server_port $edge_" + header[1] + " { default $http_" + header[1] + "; 9443 \"\"; }\n"
		directives += "more_set_input_headers \"" + header[0] + ": $edge_" + header[1] + "\";\n"
	}
	// Design section 06: X-Forwarded-Port carries the public port. APISIX writes the port of the Host
	// header and, where Host has none, the port of its own listener. A browser leaves the port out
	// only when it is that of HTTPS, so on the external listener Edge writes 443 then.
	maps += "map \"$server_port:$http_host\" $edge_forwarded_port { default $var_x_forwarded_port; \"~^9443:[^:]+$\" 443; }\n"
	directives += "proxy_set_header X-Forwarded-Port $edge_forwarded_port;\n"

	equal(t, "the maps and the header sizes", nginx["http_configuration_snippet"],
		"client_header_buffer_size 4k;\nlarge_client_header_buffers 4 16k;\nproxy_buffer_size 16k;\nproxy_busy_buffers_size 16k;\n"+maps)
	equal(t, "the directives", nginx["http_server_location_configuration_snippet"], directives)
}

// ADR 0051: no deployable but Identity receives the session cookie. forward-auth removes it on a
// route that needs an authenticated caller, after Identity has read it. On an anonymous route of
// another deployable than Identity the built-in traffic-label plugin sets it to nothing, which
// clears it and leaves the path alone. Identity's own anonymous routes keep it.
func TestAnAnonymousRouteOfAnotherDeployableThanIdentityClearsTheCookie(t *testing.T) {
	in := newInputs(t)
	withIdentity(t, in)
	in.Contract(t, "identity", "/api/v1/sign-in")
	in.Fragment(t, "identity", `
routes:
  - {paths: [/api/v1/sign-in], methods: [GET], auth: anonymous, traffic: authentication}
`)
	in.Fragment(t, "projects", `
routes:
  - {paths: [/api/v1/projects], methods: [GET, POST]}
  - {paths: [/api/v1/projects/*], methods: [GET], auth: anonymous}
`)

	file := renderOK(t, in).apisix(t, edgeAddress)

	clearsTheCookie := map[string]any{"rules": []any{map[string]any{
		"actions": []any{map[string]any{"set_headers": map[string]any{"Cookie": ""}}},
	}}}
	for uri, want := range map[string]any{
		"/api/v1/projects":   nil,
		"/api/v1/projects/*": clearsTheCookie,
		"/api/v1/sign-in":    nil,
	} {
		plugins := file.routeWithURIs(t, uri)["plugins"].(map[string]any)
		equal(t, "traffic-label on "+uri, plugins["traffic-label"], want)
		// No external route rewrites: proxy-rewrite forwards the path decoded, also where it only
		// changes headers.
		if _, found := plugins["proxy-rewrite"]; found {
			t.Errorf("%s carries proxy-rewrite", uri)
		}
	}
}

// Design section 04: a route with traffic: websocket matches only when the Origin header is the
// application origin, so a handshake from another origin finds no route. It keeps the ordinary
// https upstream and asks nginx to relay the upgraded connection, and it takes the wait for the
// upstream's connection and the idle timeout from its traffic class. Its handshake is authenticated
// like every other request.
func TestAWebSocketRouteMatchesOnlyTheApplicationOriginAndTakesItsIdleTimeoutFromItsClass(t *testing.T) {
	in := newInputs(t)
	withIdentity(t, in)
	withInstances(t, in, `
collaboration:
  - {address: 10.0.5.1, port: 8443, weight: 1}
`)
	in.Contract(t, "collaboration", "/api/v1/collaboration/documents/{documentId}")
	in.Fragment(t, "collaboration", `
routes:
  - {paths: [/api/v1/collaboration/documents/*], methods: [GET], traffic: websocket}
`)

	file := renderOK(t, in).apisix(t, edgeAddress)

	route := file.routeWithURIs(t, "/api/v1/collaboration/documents/*")
	equal(t, "conditions", route["vars"], []any{
		[]any{"server_port", "==", externalListenerPort},
		[]any{"http_origin", "==", "https://" + fixture.ApplicationHostname},
	})
	equal(t, "enable_websocket", route["enable_websocket"], true)
	equal(t, "timeout", route["timeout"], map[string]any{"connect": 2, "send": 300, "read": 300})
	if _, found := route["plugins"].(map[string]any)["forward-auth"]; !found {
		t.Error("the handshake of a WebSocket route is not authenticated")
	}
	// Never the wss scheme, whose relay in Lua limits a frame to 65,535 bytes.
	equal(t, "scheme", file.upstream(t, route["upstream_id"])["scheme"], "https")

	// No other route of the external listener asks for the upgrade or carries a timeout of its own.
	for _, other := range file.items(t, "routes") {
		if other["id"] == route["id"] || !strings.HasPrefix(other["id"].(string), "external.") {
			continue
		}
		if other["enable_websocket"] != nil || other["timeout"] != nil {
			t.Errorf("route %v relays WebSocket connections or carries a timeout", other["id"])
		}
	}
}

// Design section 07, with the values of the defaults file: the upstream of every deployable, the
// loopback route's to Identity among them, is checked actively on the readiness endpoint of the
// shared service library and passively on the status 502 alone. Keycloak's upstream is not checked.
// Every deployable is reached on the internal listener under its slug, within the api class's
// timeouts.
func TestDeployablesAreReachedInternallyThroughHealthCheckedUpstreams(t *testing.T) {
	in := newInputs(t)
	withIdentity(t, in)
	withKeycloak(t, in)

	file := renderOK(t, in).apisix(t, edgeAddress)

	checks := map[string]any{
		"active": map[string]any{
			"type": "https", "http_path": "/readyz", "timeout": 2, "https_verify_certificate": true,
			"healthy":   map[string]any{"interval": 2, "http_statuses": []any{200}, "successes": 2},
			"unhealthy": map[string]any{"interval": 2, "http_failures": 2, "tcp_failures": 2, "timeouts": 2},
		},
		"passive": map[string]any{
			"healthy":   map[string]any{"successes": 0},
			"unhealthy": map[string]any{"http_statuses": []any{502}, "http_failures": 1, "tcp_failures": 0, "timeouts": 0},
		},
	}
	for _, id := range []string{"authoring", "identity", "loopback.identity", "projects"} {
		equal(t, "checks of "+id, file.upstream(t, id)["checks"], checks)
	}
	equal(t, "checks of keycloak", file.upstream(t, "keycloak")["checks"], nil)

	route := file.routeWithURIs(t, "/projects/*")
	equal(t, "conditions", route["vars"], []any{[]any{"server_port", "==", internalListenerPort}})
	equal(t, "methods", route["methods"], nil)
	equal(t, "timeout", route["timeout"], map[string]any{"connect": 2, "send": 30, "read": 30})
}

// withKeycloak lists an instance of Keycloak in the instances file, beside the others.
func withKeycloak(t *testing.T, in *fixture.Inputs) {
	t.Helper()
	withInstances(t, in, `
keycloak:
  - {address: 10.0.4.1, port: 8443, weight: 1}
`)
}

// ADR 0064: Edge's own template publishes three path families of Keycloak's application realm on
// the authentication hostname, with HEAD on the link of an action email, and nothing else of
// Keycloak. The routes are anonymous and carry what every external route carries: the request ID
// and Strict-Transport-Security, with the body limit and the timeouts of the authentication class
// (section 05), and the class's shared limit, which another test checks. The reserved headers,
// Authorization among them, are cleared on the whole external listener, and no route clears the
// cookie, which Keycloak's pages depend on.
func TestTheAuthenticationHostnamePublishesKeycloaksThreePathFamilies(t *testing.T) {
	in := newInputs(t)
	withKeycloak(t, in)

	file := renderOK(t, in).apisix(t, edgeAddress)

	var published []any
	for _, route := range file.items(t, "routes") {
		if route["host"] != fixture.AuthenticationHostname {
			continue
		}
		name := route["name"].(string)
		published = append(published, []any{route["id"], name, route["uris"], route["methods"]})
		equal(t, "listener condition of "+name, route["vars"], []any{[]any{"server_port", "==", externalListenerPort}})
		equal(t, "upstream of "+name, route["upstream_id"], "keycloak")
		// The shared limit is TestEveryExternalRouteCountsItsSharedLimitInValkeyOverVerifiedTLS's.
		plugins := route["plugins"].(map[string]any)
		delete(plugins, "limit-count")
		equal(t, "plugins of "+name, plugins, map[string]any{
			"response-rewrite": map[string]any{"headers": map[string]any{"set": map[string]any{
				"Strict-Transport-Security": "max-age=31536000",
			}}},
			"client-control": map[string]any{"max_body_size": 65536},
		})
		equal(t, "timeouts of "+name, route["timeout"], map[string]any{"connect": 2, "send": 10, "read": 10})
	}
	equal(t, "the published routes", published, []any{
		[]any{"external.keycloak.c0c52b5aeff7", "keycloak GET /realms/contelys/protocol/openid-connect/auth",
			[]any{"/realms/contelys/protocol/openid-connect/auth"}, []any{"GET"}},
		[]any{"external.keycloak.d757f574be73", "keycloak GET,POST /realms/contelys/login-actions/*",
			[]any{"/realms/contelys/login-actions/*"}, []any{"GET", "POST"}},
		[]any{"external.keycloak.40cb8c234762", "keycloak HEAD /realms/contelys/login-actions/action-token",
			[]any{"/realms/contelys/login-actions/action-token"}, []any{"HEAD"}},
		[]any{"external.keycloak.269296628cee", "keycloak GET /resources/*",
			[]any{"/resources/*"}, []any{"GET"}},
	})

	upstream := file.upstream(t, "keycloak")
	equal(t, "scheme", upstream["scheme"], "https")
	equal(t, "nodes", upstream["nodes"], []any{map[string]any{"host": "10.0.4.1", "port": 8443, "weight": 1}})
	equal(t, "pass_host", upstream["pass_host"], "rewrite")
	equal(t, "upstream_host", upstream["upstream_host"], "keycloak")
	equal(t, "tls", upstream["tls"], map[string]any{"verify": true})
	equal(t, "retries", upstream["retries"], 0)
}

// Design section 05, with the values of the defaults file: every external route counts its
// shared limit in Valkey with limit-count's redis policy, per caller by the limit key that
// forward-auth sets and per client address on an anonymous route, the routes to Keycloak among
// them. The limit reaches Valkey over TLS, verifies its certificate against the one name that
// every Valkey certificate carries, presents Edge's user and password, waits 100 ms for Valkey,
// lets requests pass while it cannot be reached and answers 429 over the limit. Each counts in the
// group of its class and of what it counts by (Q84 of Edge's plan).
// TestNoRouteButAnExternalOneHasASharedLimit shows that no other route has one.
func TestEveryExternalRouteCountsItsSharedLimitInValkeyOverVerifiedTLS(t *testing.T) {
	in := newInputs(t)
	withIdentity(t, in)
	withKeycloak(t, in)
	in.Fragment(t, "projects", `
routes:
  - {paths: [/api/v1/projects], methods: [GET, POST]}
  - {paths: [/api/v1/projects/*], methods: [GET], auth: anonymous}
`)

	file := renderOK(t, in).apisix(t, edgeAddress)

	limit := func(count int, key string, plugins map[string]any) map[string]any {
		group, _ := plugins["limit-count"].(map[string]any)["group"].(string)
		return map[string]any{
			"group": group,
			"count": count, "time_window": 60, "key": key, "key_type": "var", "rejected_code": 429,
			"policy": "redis", "allow_degradation": true,
			"redis_host": "127.0.0.1", "redis_port": 6380, "redis_username": "edge", "redis_password": "the password of edge",
			"redis_timeout": 100, "redis_ssl": true, "redis_ssl_verify": true, "redis_server_name": "valkey",
		}
	}
	authenticated := file.routeWithURIs(t, "/api/v1/projects")
	plugins := authenticated["plugins"].(map[string]any)
	equal(t, "per-caller limit", plugins["limit-count"], limit(600, "http_x_contelys_limit_key", plugins))
	equal(t, "body limit", plugins["client-control"], map[string]any{"max_body_size": 8388608})
	equal(t, "timeouts", authenticated["timeout"], map[string]any{"connect": 2, "send": 30, "read": 30})
	anonymous := file.routeWithURIs(t, "/api/v1/projects/*")["plugins"].(map[string]any)
	equal(t, "per-address limit", anonymous["limit-count"], limit(6000, "remote_addr", anonymous))
	keycloak := file.routeWithURIs(t, "/resources/*")["plugins"].(map[string]any)
	equal(t, "Keycloak's per-address limit", keycloak["limit-count"], limit(1500, "remote_addr", keycloak))
	for name, group := range map[string]any{
		"api.caller.": plugins["limit-count"].(map[string]any)["group"], "api.address.": anonymous["limit-count"].(map[string]any)["group"],
		"authentication.address.": keycloak["limit-count"].(map[string]any)["group"],
	} {
		if text, _ := group.(string); !strings.HasPrefix(text, name) || len(text) != len(name)+12 {
			t.Errorf("the group %v, want %s and a digest of 12 hexadecimal digits", group, name)
		}
	}
}

// Design section 05, with the values of the defaults file: one global rule carries the local flood
// limits, 300 requests a second with a burst of 1,200 and 1,500 connections of each client address,
// refused with 429, and their filter keeps them to the external listener.
func TestTheFileCarriesTheLocalFloodLimitsInOneGlobalRuleOfTheExternalListener(t *testing.T) {
	file := renderOK(t, newInputs(t)).apisix(t, edgeAddress)

	var flood map[string]any
	for _, rule := range file.items(t, "global_rules") {
		if rule["id"] == "local-flood-limits" {
			flood = rule
		}
	}
	external := map[string]any{"filter": []any{[]any{"server_port", "==", externalListenerPort}}}
	equal(t, "the global rule local-flood-limits", flood, map[string]any{
		"id": "local-flood-limits",
		"plugins": map[string]any{
			"limit-req": map[string]any{"rate": 300, "burst": 1200, "key": "remote_addr", "rejected_code": 429,
				"_meta": external},
			"limit-conn": map[string]any{"conn": 1500, "burst": 0, "default_conn_delay": 1, "key": "remote_addr",
				"rejected_code": 429, "_meta": external},
		},
	})
}

// Design section 09, with the value of the defaults file: one global rule traces every request with
// the always_on sampler, counts it under its route's name and gives it a request ID. The plugin
// metadata sends the spans to the collector on the instance's own VM and makes the plugin write the
// trace variables. The metrics route publishes the export of prometheus on the internal listener to
// the collectors of the installation file alone.
func TestTheFileCarriesTheTelemetryRuleTheTraceCollectorAndTheMetricsRoute(t *testing.T) {
	in := newInputs(t)
	in.InstallationOf(t, application.Installation{
		ApplicationHostname:    fixture.ApplicationHostname,
		AuthenticationHostname: fixture.AuthenticationHostname,
		LoadBalancerAddresses:  []string{},
		CollectorAddresses:     []string{"10.0.8.0/24"},
	})
	file := renderOK(t, in).apisix(t, edgeAddress)

	var telemetry map[string]any
	for _, rule := range file.items(t, "global_rules") {
		if rule["id"] == "telemetry" {
			telemetry = rule
		}
	}
	equal(t, "the global rule telemetry", telemetry, map[string]any{
		"id": "telemetry",
		"plugins": map[string]any{
			"opentelemetry": map[string]any{"sampler": map[string]any{"name": "always_on"}},
			"prometheus":    map[string]any{"prefer_name": true},
			"request-id":    map[string]any{},
		},
	})
	equal(t, "plugin metadata", file.items(t, "plugin_metadata"), []map[string]any{{
		"id":          "opentelemetry",
		"set_ngx_var": true,
		"collector":   map[string]any{"address": "host.docker.internal:4318"},
		"resource":    map[string]any{"service.name": "edge"},
	}})
	metrics := file.routeWithURIs(t, "/edge/metrics")
	equal(t, "the metrics route", metrics, map[string]any{
		"id":      "internal.edge.670ddb0fa756",
		"name":    "edge GET /edge/metrics",
		"uris":    []any{"/edge/metrics"},
		"methods": []any{"GET"},
		"vars":    []any{[]any{"server_port", "==", internalListenerPort}},
		"plugins": map[string]any{
			"public-api":     map[string]any{"uri": "/apisix/prometheus/metrics"},
			"ip-restriction": map[string]any{"whitelist": []any{"10.0.8.0/24"}},
		},
	})
}

// Keycloak is an infrastructure product of the installation. An instances file without it, as the
// evaluation profile has today, renders no route of the authentication hostname.
func TestWithoutKeycloakNoRouteOfTheAuthenticationHostnameIsRendered(t *testing.T) {
	file := renderOK(t, newInputs(t)).apisix(t, edgeAddress)

	for _, route := range file.items(t, "routes") {
		if route["host"] == fixture.AuthenticationHostname {
			t.Errorf("a route of the authentication hostname without an instance of Keycloak: %v", route)
		}
	}
}

// Without Identity the installation has no loopback route, and a route that requires authentication
// could admit nobody, so the instances file is at fault.
func TestARouteThatRequiresAuthenticationWithoutIdentityExitsWithTwoAndWritesNothing(t *testing.T) {
	in := newInputs(t)
	in.Fragment(t, "projects", `
routes:
  - {paths: [/api/v1/projects], methods: [GET]}
`)

	code, stderr, out := render(t, in)

	if code != 2 || !strings.Contains(stderr, "the instances file lists no instance of identity") {
		t.Errorf("got exit code %d and %q", code, stderr)
	}
	if _, err := os.Stat(out.dir); !os.IsNotExist(err) {
		t.Errorf("the output directory exists: %v", err)
	}
}

// Every installation has Valkey (ADR 0011), in which every external route counts its shared limit,
// so an instances file without it is at fault.
func TestAnInstancesFileWithoutValkeyExitsWithTwoAndWritesNothing(t *testing.T) {
	in := newInputs(t)
	in.Write(t, "instances.yaml", `
edge:
  - {address: 10.0.0.5, port: 9443, weight: 1}
projects:
  - {address: 10.0.1.1, port: 8443, weight: 1}
`)
	in.Fragment(t, "projects", `
routes:
  - {paths: [/api/v1/projects], methods: [GET], auth: anonymous}
`)

	code, stderr, out := render(t, in)

	if code != 2 || !strings.Contains(stderr, "the instances file lists no instance of valkey") {
		t.Errorf("got exit code %d and %q", code, stderr)
	}
	if _, err := os.Stat(out.dir); !os.IsNotExist(err) {
		t.Errorf("the output directory exists: %v", err)
	}
}

func TestWithoutIdentityNoLoopbackRouteIsRendered(t *testing.T) {
	file := renderOK(t, newInputs(t)).apisix(t, edgeAddress)

	for _, route := range file.items(t, "routes") {
		if strings.HasPrefix(route["id"].(string), "loopback.") {
			t.Errorf("a loopback route without an instance of Identity: %v", route)
		}
	}
	for _, upstream := range file.items(t, "upstreams") {
		if strings.HasPrefix(upstream["id"].(string), "loopback.") {
			t.Errorf("a loopback upstream without an instance of Identity: %v", upstream["id"])
		}
	}
}

func TestRoutesOnTheSamePathsWithOtherMethodsGetTheirOwnIds(t *testing.T) {
	in := newInputs(t)
	in.Fragment(t, "projects", `
routes:
  - {paths: [/api/v1/projects], methods: [GET], auth: anonymous}
  - {paths: [/api/v1/projects], methods: [POST, DELETE], auth: anonymous}
`)

	var ids, names []any
	for _, route := range renderOK(t, in).apisix(t, edgeAddress).items(t, "routes") {
		if strings.HasPrefix(route["id"].(string), "internal.") {
			continue // the internal listener's: the fixed-response route and every deployable's
		}
		ids = append(ids, route["id"])
		names = append(names, route["name"])
	}

	// The first 12 hexadecimal digits of the SHA-256 of the sorted paths and then the sorted methods,
	// one per line.
	equal(t, "ids", ids, []any{"external.projects.cec1c806d8c4", "external.projects.0d8dcad58eaf"})
	// Metrics are labelled by route name, so the names differ too.
	equal(t, "names", names, []any{"projects GET /api/v1/projects", "projects POST,DELETE /api/v1/projects"})
}

func TestTheSameInputsGiveByteIdenticalFiles(t *testing.T) {
	in := newInputs(t)
	withIdentity(t, in)
	in.Fragment(t, "projects", `
routes:
  - {paths: [/api/v1/projects/*], methods: [GET], auth: anonymous}
  - {paths: [/api/v1/projects], methods: [POST, GET], traffic: transfer}
`)
	in.Fragment(t, "authoring", `
routes:
  - {paths: [/*], methods: [GET, HEAD], auth: anonymous}
`)

	first, second := renderOK(t, in), renderOK(t, in)

	for _, name := range []string{"config.yaml", filepath.Join(edgeAddress, "apisix.yaml")} {
		if !bytes.Equal(first.read(t, name), second.read(t, name)) {
			t.Errorf("%s differs between two renderings of the same inputs", name)
		}
	}
}

// Design section 03: the rendered file holds one fixed-response route on the internal listener,
// under Edge's own slug, which a built-in plugin answers with the configuration revision and the
// digest of the file. The digest cannot cover its own text, so it is the SHA-256 of the file as it
// reads with 64 zeros in the digest's place.
func TestTheFixedResponseRouteAnswersTheRevisionAndTheDigestOfTheFileOnTheInternalListener(t *testing.T) {
	out := renderOK(t, newInputs(t))

	route := out.apisix(t, edgeAddress).routeWithURIs(t, "/edge/revision")
	equal(t, "id", route["id"], "internal.edge.937ee30909fc")
	equal(t, "name", route["name"], "edge GET /edge/revision")
	equal(t, "methods", route["methods"], []any{"GET"})
	equal(t, "listener condition", route["vars"], []any{[]any{"server_port", "==", 9444}})
	equal(t, "host", route["host"], nil)
	equal(t, "upstream", route["upstream_id"], nil)
	plugins := route["plugins"].(map[string]any)
	mocking, _ := plugins["mocking"].(map[string]any)
	equal(t, "plugins", len(plugins), 1)
	equal(t, "content type", mocking["content_type"], "application/json")
	equal(t, "mock header", mocking["with_mock_header"], false)

	body, _ := mocking["response_example"].(string)
	var answer struct {
		Revision string `json:"revision"`
		Digest   string `json:"digest"`
	}
	if err := json.Unmarshal([]byte(body), &answer); err != nil {
		t.Fatalf("the body %q: %v", body, err)
	}
	if want := `{"revision":"` + fixture.Revision + `","digest":"` + answer.Digest + `"}`; body != want {
		t.Errorf("body %q, want %q", body, want)
	}
	content := out.read(t, filepath.Join(edgeAddress, "apisix.yaml"))
	hexDigest, found := strings.CutPrefix(answer.Digest, "sha256:")
	if !found || len(hexDigest) != 64 || bytes.Count(content, []byte(hexDigest)) != 1 {
		t.Fatalf("digest %q: want sha256: and 64 hexadecimal digits that the file holds once", answer.Digest)
	}
	sum := sha256.Sum256(bytes.Replace(content, []byte(hexDigest), []byte(strings.Repeat("0", 64)), 1))
	equal(t, "digest", hexDigest, hex.EncodeToString(sum[:]))
	if strings.Contains(body, "$") {
		t.Errorf("the body %q holds $, which the plugin reads as a variable", body)
	}
}

// The plugin would read a $ in the body as a variable, and the revision is a Git commit.
func TestARevisionThatIsNotACommitExitsWithTwoAndWritesNothing(t *testing.T) {
	for _, revision := range []string{"abc$remote_addr", "abc def", `abc"`} {
		in := newInputs(t)
		args := in.Args(filepath.Join(t.TempDir(), "out"))
		args[slices.Index(args, "--revision")+1] = revision
		var stdout, stderr bytes.Buffer

		code := run(args, &stdout, &stderr, loadsEverything{}, quickly)

		if code != 2 || !strings.Contains(stderr.String(), "the configuration revision") {
			t.Errorf("revision %q: exit code %d, stderr %q; want 2 and the revision named", revision, code, stderr.String())
		}
	}
}

func TestApisixYamlCarriesACertificateForEachPublicHostnameAndEndsWithTheMarker(t *testing.T) {
	in := newInputs(t)
	in.Fragment(t, "projects", `
routes:
  - {paths: [/api/v1/projects], methods: [GET], auth: anonymous}
`)

	out := renderOK(t, in)

	content := out.read(t, filepath.Join(edgeAddress, "apisix.yaml"))
	if !bytes.HasSuffix(content, []byte("\n#END\n")) {
		t.Errorf("apisix.yaml does not end with the #END marker: %q", content[max(0, len(content)-40):])
	}
	ssls := out.apisix(t, edgeAddress).items(t, "ssls")
	if len(ssls) != 3 {
		t.Fatalf("got %d certificates, want 3", len(ssls))
	}
	// Each public hostname is served by its own certificate (section 03).
	equal(t, "snis", ssls[0]["snis"], []any{fixture.ApplicationHostname})
	equal(t, "cert", ssls[0]["cert"], string(in.Read(t, "secrets/application.crt")))
	equal(t, "key", ssls[0]["key"], string(in.Read(t, "secrets/application.key")))
	equal(t, "snis", ssls[1]["snis"], []any{fixture.AuthenticationHostname})
	equal(t, "cert", ssls[1]["cert"], string(in.Read(t, "secrets/authentication.crt")))
	equal(t, "key", ssls[1]["key"], string(in.Read(t, "secrets/authentication.key")))
	// Edge's own certificate, which carries the name edge, serves the internal listener (section 07).
	equal(t, "snis", ssls[2]["snis"], []any{"edge"})
	equal(t, "cert", ssls[2]["cert"], string(in.Read(t, "secrets/edge.crt")))
	equal(t, "key", ssls[2]["key"], string(in.Read(t, "secrets/edge.key")))
}

func TestConfigYamlRunsFileDrivenModeWithTheListenersOfTheDesign(t *testing.T) {
	config := renderOK(t, newInputs(t)).config(t)

	equal(t, "deployment", config["deployment"], map[string]any{
		"role":            "data_plane",
		"role_data_plane": map[string]any{"config_provider": "yaml"},
	})
	apisix := config["apisix"].(map[string]any)
	equal(t, "loopback listener", apisix["node_listen"], []any{map[string]any{"ip": "127.0.0.1", "port": 9080}})
	equal(t, "TLS listeners", apisix["ssl"], map[string]any{
		"enable":                  true,
		"listen":                  []any{map[string]any{"port": externalListenerPort}, map[string]any{"port": 9444}},
		"ssl_protocols":           "TLSv1.2 TLSv1.3",
		"ssl_trusted_certificate": "/etc/edge/ca.crt",
	})
	equal(t, "PROXY protocol", apisix["proxy_protocol"], nil)
	equal(t, "control listener", apisix["control"], map[string]any{"ip": "0.0.0.0", "port": 9090})
	equal(t, "trusted addresses", apisix["trusted_addresses"], []any{"127.0.0.1"})

	nginx := config["nginx_config"].(map[string]any)
	equal(t, "worker processes", nginx["worker_processes"], "auto")
	equal(t, "worker connections", nginx["event"], map[string]any{"worker_connections": 10620})
	equal(t, "open files", nginx["worker_rlimit_nofile"], 20480)
	equal(t, "drain", nginx["worker_shutdown_timeout"], "120s")
	if got, want := nginx["http_configuration_snippet"].(string), "client_header_buffer_size 4k;\nlarge_client_header_buffers 4 16k;\nproxy_buffer_size 16k;\nproxy_busy_buffers_size 16k;\n"; !strings.HasPrefix(got, want) {
		t.Errorf("header sizes: got %q, want it to start with %q", got, want)
	}
	// Design sections 06 and 09: the access log is one JSON line with the trace and span
	// identifiers, and carries no query string and no header of the request but the request ID.
	equal(t, "access log", nginx["http"], map[string]any{
		"access_log_format": `{"time":"$time_iso8601","trace_id":"$opentelemetry_trace_id",` +
			`"span_id":"$opentelemetry_span_id","http.request.header.x-request-id":"$apisix_request_id",` +
			`"client.address":"$remote_addr","server.port":"$server_port","http.request.method":"$request_method",` +
			`"url.path":"$uri","http.response.status_code":"$status","http.response.body.size":"$body_bytes_sent",` +
			`"http.server.request.duration":"$request_time","apisix.upstream.address":"$upstream_addr",` +
			`"apisix.upstream.status_code":"$upstream_status","apisix.upstream.duration":"$upstream_response_time"}`,
		"access_log_format_escape": "json",
	})

	equal(t, "plugins", config["plugins"], []any{
		"client-control", "forward-auth", "ip-restriction", "limit-conn", "limit-count", "limit-req", "mocking",
		"opentelemetry", "prometheus", "proxy-rewrite", "public-api", "real-ip", "request-id", "response-rewrite",
		"traffic-label",
	})
	equal(t, "plugin_attr", config["plugin_attr"], map[string]any{
		"forward-auth": map[string]any{"http_client": "ngx_http_ffi_client"},
		"prometheus":   map[string]any{"enable_export_server": false},
	})
}

func TestBehindALoadBalancerTheExternalListenerAcceptsOnlyThePROXYProtocol(t *testing.T) {
	in := newInputs(t)
	in.Installation(t, "10.0.9.1", "10.0.9.2")

	apisix := renderOK(t, in).config(t)["apisix"].(map[string]any)

	equal(t, "TLS listeners", apisix["ssl"].(map[string]any)["listen"], []any{map[string]any{"port": 9444}})
	equal(t, "PROXY protocol", apisix["proxy_protocol"], map[string]any{"listen_https_port": externalListenerPort})
}

func TestARefusedRenderingExitsWithOneAndWritesNothing(t *testing.T) {
	in := newInputs(t)
	in.Fragment(t, "projects", `
routes:
  - {paths: [/api/v1/projects], methods: [GET], auth: anonymous, upstream: 10.9.9.9}
`)

	code, stderr, out := render(t, in)

	if code != 1 || !strings.Contains(stderr, "refused: fragment projects: ") {
		t.Errorf("exit code %d, stderr %q; want 1 and the fragment named", code, stderr)
	}
	if _, err := os.Stat(out.dir); !os.IsNotExist(err) {
		t.Errorf("a refused rendering wrote %s", out.dir)
	}
}

func TestARouteThatTheTrialLoadDropsExitsWithOneAndWritesNothing(t *testing.T) {
	in := newInputs(t)
	in.Fragment(t, "projects", `
routes:
  - {paths: [/api/v1/projects], methods: [GET], auth: anonymous}
`)

	code, stderr, out := renderWith(t, in, dropsEveryRoute{})

	const want = "edge render: refused: fragment projects: the trial load: APISIX did not load route external.projects.cec1c806d8c4"
	if code != 1 || !strings.Contains(stderr, want) {
		t.Errorf("exit code %d, stderr %q; want 1 and %q", code, stderr, want)
	}
	if _, err := os.Stat(out.dir); !os.IsNotExist(err) {
		t.Errorf("a refused rendering wrote %s", out.dir)
	}
}

func TestATrialLoadThatCannotRunExitsWithTwoAndWritesNothing(t *testing.T) {
	in := newInputs(t)

	code, stderr, out := renderWith(t, in, cannotRun{})

	if code != 2 || !strings.Contains(stderr, "edge render: the trial load: cannot reach Docker") {
		t.Errorf("exit code %d, stderr %q; want 2 and the trial load named", code, stderr)
	}
	if _, err := os.Stat(out.dir); !os.IsNotExist(err) {
		t.Errorf("a failed rendering wrote %s", out.dir)
	}
}

// The installation file reaches the rendered apisix.yaml through the application hostname. Its
// certificate names that hostname, so that the rendering gets as far as the rendered file.
func TestAReferenceToAnEnvironmentVariableInARenderedFileExitsWithTwoAndWritesNothing(t *testing.T) {
	const hostname = "app${{HOST}}.example.test"
	ca := fixture.NewAuthority(t)
	in := newInputsFrom(t, ca)
	in.Write(t, "installation.yaml", `
application_hostname: `+hostname+`
authentication_hostname: auth.example.test
load_balancer_addresses: []
collector_addresses: []
`)
	certificate, key, _ := ca.Issue(t, hostname)
	in.Write(t, "secrets/application.crt", string(certificate))
	in.Write(t, "secrets/application.key", string(key))

	code, stderr, out := render(t, in)

	const want = "edge render: the apisix.yaml of 10.0.0.5 contains ${{, which APISIX reads as a reference to an environment variable"
	if code != 2 || !strings.Contains(stderr, want) {
		t.Errorf("exit code %d, stderr %q; want 2 and %q", code, stderr, want)
	}
	if _, err := os.Stat(out.dir); !os.IsNotExist(err) {
		t.Errorf("a failed rendering wrote %s", out.dir)
	}
}

func TestAMissingInputIsAUsageError(t *testing.T) {
	args := newInputs(t).Args(t.TempDir())
	var stdout, stderr bytes.Buffer

	code := run(args[:len(args)-2], &stdout, &stderr, loadsEverything{}, quickly) // without --out

	if code != 2 || !strings.Contains(stderr.String(), "--out is required") {
		t.Errorf("exit code %d, stderr %q; want 2 and the missing flag named", code, stderr.String())
	}
}

// The container's stop timeout that edge stop-timeout prints is that of Edge's defaults file, and
// outlasts nginx's worker_shutdown_timeout, which the same file renders into config.yaml, so that
// Docker never cuts the drain of a restart short (section 08).
func TestTheStopTimeoutOfTheDefaultsOutlastsTheDrainOfNginx(t *testing.T) {
	var stdout, stderr bytes.Buffer

	code := run([]string{"stop-timeout"}, &stdout, &stderr, loadsEverything{}, quickly)

	defaults, err := infrastructure.Defaults()
	if err != nil {
		t.Fatal(err)
	}
	drain := defaults.Instance.Drain
	if code != 0 || stdout.String() != fmt.Sprintf("%d\n", drain.ContainerStopTimeoutS) {
		t.Fatalf("exit code %d, stdout %q, stderr %q; want 0 and %d", code, stdout.String(), stderr.String(),
			drain.ContainerStopTimeoutS)
	}
	if drain.ContainerStopTimeoutS <= drain.WorkerShutdownTimeoutS {
		t.Errorf("the container's stop timeout %d s does not outlast worker_shutdown_timeout %d s",
			drain.ContainerStopTimeoutS, drain.WorkerShutdownTimeoutS)
	}
}

// A rendering into a candidate directory that edge apply then puts into place leaves the same files
// as a rendering into place (ticket 33).
func TestARenderingThatEdgeApplyPutsIntoPlaceEqualsARenderingIntoPlace(t *testing.T) {
	in := newInputs(t)
	in.Fragment(t, "projects", `
routes:
  - {paths: [/api/v1/projects], methods: [GET], auth: anonymous}
`)
	direct := renderOK(t, in)
	candidate, applied := t.TempDir(), t.TempDir()
	var stdout, stderr bytes.Buffer
	if code := run(in.Args(candidate), &stdout, &stderr, loadsEverything{}, quickly); code != 0 {
		t.Fatalf("render exited with %d: %s", code, stderr.String())
	}

	code := run([]string{"apply", "--from", candidate, "--out", applied}, &stdout, &stderr, loadsEverything{}, quickly)

	if code != 0 {
		t.Fatalf("apply exited with %d: %s", code, stderr.String())
	}
	for _, name := range []string{"config.yaml", filepath.Join(edgeAddress, "apisix.yaml")} {
		if !bytes.Equal(output{applied}.read(t, name), direct.read(t, name)) {
			t.Errorf("%s differs from a rendering into place", name)
		}
	}
}

// The trial load starts a container, which the scenarios exercise. These tests hand the command a
// trial load whose instance loads everything, drops every route, or cannot run.

type loadsEverything struct{}

func (loadsEverything) Load(c application.Candidate) (application.Loaded, error) {
	var loaded application.Loaded
	for _, route := range c.File.Routes {
		loaded.Routes = append(loaded.Routes, route.ID)
	}
	for _, upstream := range c.File.Upstreams {
		loaded.Upstreams = append(loaded.Upstreams, upstream.ID)
	}
	return loaded, nil
}

type dropsEveryRoute struct{}

func (dropsEveryRoute) Load(c application.Candidate) (application.Loaded, error) {
	loaded, err := loadsEverything{}.Load(c)
	loaded.Routes = nil
	return loaded, err
}

type cannotRun struct{}

func (cannotRun) Load(application.Candidate) (application.Loaded, error) {
	return application.Loaded{}, errors.New("the trial load: cannot reach Docker")
}

// render runs the command and returns its exit code, its standard error and the output directory.
func render(t *testing.T, in *fixture.Inputs) (int, string, output) {
	t.Helper()
	return renderWith(t, in, loadsEverything{})
}

func renderWith(t *testing.T, in *fixture.Inputs, trial application.Trial) (int, string, output) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out")
	var stdout, stderr bytes.Buffer
	code := run(in.Args(out), &stdout, &stderr, trial, quickly)
	return code, stderr.String(), output{dir: out}
}

func renderOK(t *testing.T, in *fixture.Inputs) output {
	t.Helper()
	code, stderr, out := render(t, in)
	if code != 0 {
		t.Fatalf("render exited with %d: %s", code, stderr)
	}
	return out
}

type output struct {
	dir string
}

func (o output) read(t *testing.T, name string) []byte {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(o.dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return content
}

func (o output) apisix(t *testing.T, address string) apisixFile {
	t.Helper()
	var file map[string]any
	if err := yaml.Unmarshal(o.read(t, filepath.Join(address, "apisix.yaml")), &file); err != nil {
		t.Fatal(err)
	}
	return apisixFile(file)
}

func (o output) config(t *testing.T) map[string]any {
	t.Helper()
	var file map[string]any
	if err := yaml.Unmarshal(o.read(t, "config.yaml"), &file); err != nil {
		t.Fatal(err)
	}
	return file
}

type apisixFile map[string]any

func (f apisixFile) items(t *testing.T, kind string) []map[string]any {
	t.Helper()
	list, _ := f[kind].([]any)
	items := make([]map[string]any, 0, len(list))
	for _, item := range list {
		items = append(items, item.(map[string]any))
	}
	return items
}

func (f apisixFile) routeWithURIs(t *testing.T, uris ...string) map[string]any {
	t.Helper()
	want := make([]any, len(uris))
	for i, uri := range uris {
		want[i] = uri
	}
	for _, route := range f.items(t, "routes") {
		if reflect.DeepEqual(route["uris"], want) {
			return route
		}
	}
	t.Fatalf("no route with the uris %v in %v", uris, f["routes"])
	return nil
}

func (f apisixFile) upstream(t *testing.T, id any) map[string]any {
	t.Helper()
	for _, upstream := range f.items(t, "upstreams") {
		if upstream["id"] == id {
			return upstream
		}
	}
	t.Fatalf("no upstream with the id %v in %v", id, f["upstreams"])
	return nil
}

func equal(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s: got %#v, want %#v", what, got, want)
	}
}
