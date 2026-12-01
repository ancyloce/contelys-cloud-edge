//go:build scenario

package scenario

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// These scenarios confirm on the test baseline the points that the authentication of design section
// 04 rests on. Each shows what APISIX does without one of Edge's settings, or with one that the
// renderer never writes.

// editLoopback changes the loopback route and its upstream in the rendered file by hand.
func editLoopback(t *testing.T, edit func(route, upstream map[string]any)) func(out string) {
	return func(out string) {
		editRendered(t, out, func(file map[string]any) {
			for _, item := range file["routes"].([]any) {
				route := item.(map[string]any)
				if !strings.HasPrefix(route["id"].(string), "loopback.") {
					continue
				}
				for _, item := range file["upstreams"].([]any) {
					if upstream := item.(map[string]any); upstream["id"] == route["upstream_id"] {
						edit(route, upstream)
						return
					}
				}
			}
			t.Fatal("the rendered file holds no loopback route with its upstream")
		})
	}
}

// forward-auth relays the body of a refusal to the caller, and it reads the whole answer into
// memory, with no size limit: without the loopback route's fixed body Edge's memory grows by at
// least the size of Identity's answer.
func TestWithoutTheFixedBodyForwardAuthRelaysIdentitysBodyAndReadsAllOfItIntoMemory(t *testing.T) {
	t.Parallel()
	env := startAuthenticatedWith(t, editLoopback(t, func(route, _ map[string]any) { delete(route, "plugins") }))
	env.settle(t)

	response := env.edge.get(t, externalListener, "/api/v1/projects", nil)
	if body := bodyOf(t, response); response.StatusCode != http.StatusUnauthorized || body != identityBody {
		t.Errorf("a refusal: got %d with the body %q, want 401 with Identity's own body", response.StatusCode, body)
	}

	const bodyBytes = 64 << 20
	before := env.edge.peakMemory(t)
	env.identity.answers(identityAnswer{status: http.StatusOK, bodyBytes: bodyBytes})
	if got := env.signedInRequest(t).StatusCode; got != stubStatus {
		t.Errorf("an answer of %d MiB: got %d, want the answer of projects", bodyBytes>>20, got)
	}
	grown := env.edge.peakMemory(t) - before
	t.Logf("Edge's peak memory grew by %d MiB for a body of %d MiB", grown>>20, bodyBytes>>20)
	if grown < bodyBytes {
		t.Errorf("Edge's peak memory grew by %d MiB, want at least the %d MiB of Identity's answer", grown>>20, bodyBytes>>20)
	}
}

// response-rewrite with a fixed body ends the answer at its first chunk and does not hold it: the
// caller is answered while Identity still owes the rest of its body.
func TestTheFixedBodyEndsIdentitysAnswerAtItsFirstChunk(t *testing.T) {
	t.Parallel()
	timeout := time.Duration(defaults(t).TrafficClasses.Authentication.IdentityCallTimeoutMS) * time.Millisecond
	env := startAuthenticated(t)
	env.identity.answers(identityAnswer{status: http.StatusOK, bodyBytes: oversizedBody, stalls: true})

	started := time.Now()
	response := env.signedInRequest(t)
	took := time.Since(started)

	if response.StatusCode != stubStatus {
		t.Errorf("got %d, want the answer of projects", response.StatusCode)
	}
	// A route that held the answer would wait until forward-auth gave up.
	if took >= timeout/2 {
		t.Errorf("the answer took %v, although the loopback route does not wait for the rest of Identity's body", took)
	}
}

// response-rewrite writes its fixed body also after an answer that has none, a 204 or a 304.
// forward-auth's client refuses those bytes as a second answer, and the caller receives
// status_on_error. So the loopback route leaves those two statuses out, with a condition that this
// scenario takes away (Edge ADR 0006).
func TestWithoutItsConditionTheFixedBodyFollowsAnAnswerWithoutABodyAndTheCallFails(t *testing.T) {
	t.Parallel()
	env := startAuthenticatedWith(t, editLoopback(t, func(route, _ map[string]any) {
		delete(route["plugins"].(map[string]any)["response-rewrite"].(map[string]any), "vars")
	}))

	for _, status := range []int{http.StatusNoContent, http.StatusNotModified} {
		env.identity.answers(identityAnswer{status: status})
		if got := env.signedInRequest(t).StatusCode; got != http.StatusServiceUnavailable {
			t.Errorf("Identity's %d: got %d, want 503", status, got)
		}
	}
	if recorded := len(env.projects.recorded()); recorded != 0 {
		t.Errorf("projects received %d requests", recorded)
	}
}

// nginx applies an upstream's connect timeout to the TLS handshake too. With a connect timeout
// below forward-auth's timeout, the loopback route gives up first on an Identity that accepts the
// connection and does not answer, and the caller receives the route's 504. So all three timeouts of
// the loopback route lie above forward-auth's (V03, Edge ADR 0006).
func TestALoopbackConnectTimeoutBelowForwardAuthsGivesTheCaller504(t *testing.T) {
	t.Parallel()
	timeout := time.Duration(defaults(t).TrafficClasses.Authentication.IdentityCallTimeoutMS) * time.Millisecond
	env := startAuthenticatedWith(t, editLoopback(t, func(_, upstream map[string]any) {
		upstream["timeout"].(map[string]any)["connect"] = (timeout / 2).Seconds()
	}))
	env.identityProxy.inject(answersNothing, 0)

	started := time.Now()
	response := env.signedInRequest(t)
	took := time.Since(started)

	if response.StatusCode != http.StatusGatewayTimeout {
		t.Errorf("got %d, want the loopback route's 504", response.StatusCode)
	}
	if took >= timeout {
		t.Errorf("the answer took %v, want less than forward-auth's %v", took, timeout)
	}
}

// Identity's contract requires a request ID on every call and answers a call without one with 503,
// which the stub does too. An external route without request-id sends none unless the caller did,
// so every external route carries the plugin.
func TestWithoutRequestIDOnTheRouteTheCallToIdentityBreaksItsContract(t *testing.T) {
	t.Parallel()
	env := startAuthenticatedWith(t, func(out string) {
		editRendered(t, out, func(file map[string]any) {
			for _, item := range file["routes"].([]any) {
				if plugins, hasPlugins := item.(map[string]any)["plugins"].(map[string]any); hasPlugins {
					delete(plugins, "request-id")
				}
			}
		})
	})

	if got := env.signedInRequest(t).StatusCode; got != http.StatusServiceUnavailable {
		t.Errorf("got %d, want Identity's 503", got)
	}
	calls := env.identity.recorded()
	if len(calls) != 1 || calls[0].parsed(t).Header.Get("X-Request-Id") != "" {
		t.Errorf("Identity received %d calls, want 1 without a request ID", len(calls))
	}
	if recorded := len(env.projects.recorded()); recorded != 0 {
		t.Errorf("projects received %d requests", recorded)
	}
}

// forward-auth checks the name of its HTTP client, plugin_attr.forward-auth.http_client, only when a
// request reaches it. An instance with a name that the plugin does not know starts and serves, and
// answers every request of a route that needs an authenticated caller with status_on_error.
func TestAnUnknownHTTPClientOfForwardAuthRefusesEveryAuthenticatedRequest(t *testing.T) {
	t.Parallel()
	env := startAuthenticatedWith(t, func(out string) {
		path := filepath.Join(out, "config.yaml")
		var config map[string]any
		decodeFile(t, path, &config)
		config["plugin_attr"].(map[string]any)["forward-auth"] = map[string]any{"http_client": "no-such-client"}
		if err := os.WriteFile(path, marshal(t, config), 0o644); err != nil {
			t.Fatal(err)
		}
	})

	for range 2 {
		if got := env.signedInRequest(t).StatusCode; got != http.StatusServiceUnavailable {
			t.Errorf("got %d, want 503", got)
		}
	}
	if calls := len(env.identity.recorded()); calls != 0 {
		t.Errorf("Identity received %d calls", calls)
	}
	if recorded := len(env.projects.recorded()); recorded != 0 {
		t.Errorf("projects received %d requests", recorded)
	}
}
