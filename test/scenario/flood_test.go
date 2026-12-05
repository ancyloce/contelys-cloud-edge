//go:build scenario

package scenario

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ancyloce/contelys-cloud-edge/test/fixture"
)

// These scenarios verify the local flood limits of design section 05, which each Edge instance
// counts in its own memory by the client address, before the call to Identity: V06 and V07, and the
// points of section 05 that ticket 17 confirms on the test baseline.

// The rate and the burst of the local request limit on a route that a scenario floods. The test
// host cannot send a flood above the defaults file's rate through forward-auth, so the scenario
// lowers them in the rendered file. The plugin's priority and everything else stay as rendered.
const (
	floodRate  = 10
	floodBurst = 20
)

// floodConnections is how many connections a flood opens at once: more than the lowered burst,
// because the request limit delays a request above the rate while fewer wait and refuses it once
// more do, and fewer than the local connection limit, so that the request limit is the one that
// refuses.
const floodConnections = 3 * floodBurst

// lowerFloodLimit lowers the rate and the burst of the local request limit on the routes whose id
// begins with prefix to floodRate and floodBurst.
func lowerFloodLimit(t *testing.T, out, prefix string) {
	t.Helper()
	editRendered(t, out, func(file map[string]any) {
		for _, item := range file["routes"].([]any) {
			if route := item.(map[string]any); strings.HasPrefix(route["id"].(string), prefix) {
				limit := pluginOf(t, route, "limit-req")
				limit["rate"], limit["burst"] = floodRate, floodBurst
			}
		}
	})
}

// target is what a scenario's requests reach on the external listener: their hostname, how one of
// them is sent, and the status that its route answers when it admits one.
type target struct {
	hostname string
	send     func(client *http.Client) (int, error)
	admitted int
}

// getting is the target of GET requests with the header to path on the hostname, which the
// upstream's stub admits.
func getting(hostname, path string, header http.Header) target {
	return target{hostname: hostname, admitted: stubStatus, send: func(client *http.Client) (int, error) {
		got, err := statusesOf(client, "https://"+hostname+path, header, 1)
		if err != nil {
			return 0, err
		}
		return got[0], nil
	}}
}

// handshaking is the target of WebSocket handshakes with the header to path on the application
// hostname, each of which closes the connection once it is open.
func handshaking(t *testing.T, path string, header http.Header) target {
	return target{hostname: fixture.ApplicationHostname, admitted: http.StatusSwitchingProtocols, send: func(client *http.Client) (int, error) {
		conn, response, err := dialWith(t, client, path, header)
		switch {
		case conn != nil:
			conn.CloseNow()
			return http.StatusSwitchingProtocols, nil
		case response != nil:
			return response.StatusCode, nil
		}
		return 0, err
	}}
}

// flood sends requests to the target from floodConnections connections at once, each sending each
// of them one after another, and returns every status. It closes refused at the first answer of
// 429. It reports instead of failing, so that it can run beside the scenario's own requests.
func flood(t *testing.T, e *edge, to target, each int, refused chan struct{}) ([]int, error) {
	t.Helper()
	connections := floodConnections
	clients := make([]*http.Client, connections)
	for i := range clients {
		clients[i] = e.clientFor(t, externalListener, to.hostname)
	}
	results, failures := make([][]int, connections), make([]error, connections)
	var first sync.Once
	var all sync.WaitGroup
	for i, client := range clients {
		all.Go(func() {
			for range each {
				got, err := to.send(client)
				if err != nil {
					failures[i] = err
					return
				}
				results[i] = append(results[i], got)
				if got == http.StatusTooManyRequests {
					first.Do(func() { close(refused) })
				}
			}
		})
	}
	all.Wait()
	for i, err := range failures {
		if err != nil {
			return nil, fmt.Errorf("connection %d of the flood: %w", i, err)
		}
	}
	return slices.Concat(results...), nil
}

// floodWith is flood for a scenario that waits for it.
func floodWith(t *testing.T, e *edge, to target, each int) []int {
	t.Helper()
	got, err := flood(t, e, to, each, make(chan struct{}))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// V06 (design section 11): a flood of unauthenticated requests on an authenticated route is refused
// by the local flood limits before the call to Identity. Edge calls Identity once for each request
// that the limits admit, which Identity then refuses, and never for one that they refuse with 429.
func TestAFloodOnAnAuthenticatedRouteIsRefusedBeforeTheCallToIdentity(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{edit: func(out string) { lowerFloodLimit(t, out, projectsRoutes) }})
	before := len(env.identity.recorded())

	got := floodWith(t, env.edge, getting(fixture.ApplicationHostname, "/api/v1/projects", nil), 3)

	refused, admitted := countOf(got, http.StatusTooManyRequests), countOf(got, http.StatusUnauthorized)
	t.Logf("%d requests: %d refused by the flood limits, %d refused by Identity", len(got), refused, admitted)
	if refused == 0 {
		t.Errorf("the flood limits refused none of %d requests", len(got))
	}
	if refused+admitted != len(got) {
		t.Errorf("%d of %d requests were answered neither 401 nor 429", len(got)-refused-admitted, len(got))
	}
	if calls := len(env.identity.recorded()) - before; calls != admitted {
		t.Errorf("Identity was called %d times for %d requests that the flood limits admitted", calls, admitted)
	}
}

// Design section 05, a point confirmed on the test baseline: the local flood limits run before
// forward-auth only because Edge raises their priority. With APISIX's own priorities forward-auth
// runs first, so every request of a flood costs Identity a call, and Identity's refusal ends the
// request before a flood limit counts it.
func TestWithAPISIXsOwnPrioritiesEveryRequestOfAFloodCostsIdentityACall(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{edit: func(out string) {
		lowerFloodLimit(t, out, projectsRoutes)
		editRendered(t, out, func(file map[string]any) {
			route := renderedRoute(t, file, projectsRoutes)
			for _, limit := range []string{"limit-req", "limit-conn"} {
				delete(pluginOf(t, route, limit), "_meta")
			}
		})
	}})
	before := len(env.identity.recorded())

	got := floodWith(t, env.edge, getting(fixture.ApplicationHostname, "/api/v1/projects", nil), 3)

	if refused := countOf(got, http.StatusUnauthorized); refused != len(got) {
		t.Errorf("Identity refused %d of %d requests, want every one", refused, len(got))
	}
	if calls := len(env.identity.recorded()) - before; calls != len(got) {
		t.Errorf("Identity was called %d times for %d requests, want once for each", calls, len(got))
	}
}

// heldConnections is how many requests a scenario holds in flight on a route to show the order of
// the local connection limit, which it lowers to as many on that route.
const heldConnections = 2

// Design section 05, a point confirmed on the test baseline: the local connection limit, like the
// request limit, runs before forward-auth only because Edge raises its priority. While one client
// address holds as many requests in flight on a route as the limit admits, its next request is
// refused with 429 before the call to Identity. With APISIX's own priority forward-auth calls
// Identity first, whose refusal of an unauthenticated request ends it before the limit counts it.
func TestARequestOverTheLocalConnectionLimitIsRefusedBeforeTheCallToIdentity(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		// apisixPriority removes the priority that Edge renders.
		apisixPriority bool
		want, calls    int
	}{
		{"with Edge's priority", false, http.StatusTooManyRequests, 0},
		{"with APISIX's own priority", true, http.StatusUnauthorized, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			env := startEnvironment(t, options{edit: func(out string) {
				editRendered(t, out, func(file map[string]any) {
					limit := pluginOf(t, renderedRoute(t, file, projectsRoutes), "limit-conn")
					limit["conn"] = heldConnections
					if c.apisixPriority {
						delete(limit, "_meta")
					}
				})
			}})
			// The stub of projects holds each request until the scenario has ended.
			env.projects.delay.Store(time.Minute)
			clients := make([]*http.Client, heldConnections)
			for i := range clients {
				clients[i] = env.edge.client(t, externalListener)
			}
			for _, client := range clients {
				go statusesOf(client, "https://"+fixture.ApplicationHostname+"/api/v1/projects", http.Header{"Cookie": {signedIn}}, 1)
			}
			within(t, 10*time.Second, fmt.Sprintf("projects holding %d requests", heldConnections), func() bool {
				return len(env.projects.recorded()) >= heldConnections
			})
			before := len(env.identity.recorded())

			got := env.edge.get(t, externalListener, "/api/v1/projects", nil).StatusCode

			if got != c.want {
				t.Errorf("a request beside %d in flight: got %d, want %d", heldConnections, got, c.want)
			}
			if calls := len(env.identity.recorded()) - before; calls != c.calls {
				t.Errorf("Identity was called %d times for the request, want %d", calls, c.calls)
			}
		})
	}
}

// Design section 05, a point confirmed on the test baseline: each Edge instance counts the local
// flood limits of each route apart. While a flood from one client address is refused on one route,
// a request of that address on another route is admitted.
func TestTheLocalFloodLimitsCountEachRouteApart(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{edit: func(out string) {
		lowerFloodLimit(t, out, projectsRoutes)
		lowerFloodLimit(t, out, authoringRoutes)
	}})
	refused := make(chan struct{})
	type result struct {
		statuses []int
		err      error
	}
	done := make(chan result, 1)
	go func() {
		got, err := flood(t, env.edge, getting(fixture.ApplicationHostname, "/api/v1/projects", nil), 5, refused)
		done <- result{got, err}
	}()

	select {
	case <-refused:
	case finished := <-done:
		t.Fatalf("the flood ended without a refusal: %v, %d requests", finished.err, len(finished.statuses))
	}
	same := env.edge.get(t, externalListener, "/api/v1/projects", nil).StatusCode
	other := env.edge.get(t, externalListener, "/a-page-of-the-app", nil).StatusCode
	if finished := <-done; finished.err != nil {
		t.Fatal(finished.err)
	}

	if same != http.StatusTooManyRequests {
		t.Errorf("the flooded route answered %d during the flood, want 429", same)
	}
	if other != stubStatus {
		t.Errorf("another route answered %d during the flood, want the answer of Authoring", other)
	}
}

// V07 (design section 11): while Valkey cannot be reached, because it hangs or because it refuses
// connections, every route continues. An authenticated route, an anonymous one, Identity's
// anonymous route, a route to Keycloak and the WebSocket route each answer as before, none refuses
// a request because of the outage, and a request waits at most for the limiter's Valkey timeout on
// each of its round trips. Edge's error log names each failed limit, and the local flood limits
// keep refusing a flood on every one of them. The alert part of V07 is ticket 20's.
func TestWhileValkeyCannotBeReachedEveryRouteContinuesOnTheLocalFloodLimits(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{keycloak: true, edit: func(out string) {
		lowerFloodLimit(t, out, "external.")
	}})
	values := defaults(t)
	routes := []struct {
		name string
		to   target
	}{
		{"an authenticated route", getting(fixture.ApplicationHostname, "/api/v1/projects", http.Header{"Cookie": {signedIn}})},
		{"an anonymous route", getting(fixture.ApplicationHostname, "/a-page-of-the-app", nil)},
		{"Identity's anonymous route", getting(fixture.ApplicationHostname, "/api/v1/sign-in", nil)},
		{"a route to Keycloak", getting(fixture.AuthenticationHostname,
			"/realms/"+values.Keycloak.ApplicationRealm+"/protocol/openid-connect/auth", nil)},
		{"the WebSocket route", handshaking(t, liveEditing, http.Header{"Cookie": {signedIn}, "Origin": {applicationOrigin}})},
	}
	// Each request makes at most two round trips to Valkey, the authentication of a new connection
	// and the limit's script, and each waits for at most the timeout. The bound lies below
	// APISIX's own default timeout, 1000 ms, so that it holds only with the class's timeout.
	bound := 2*values.TrafficClasses.API.ValkeyTimeoutMS.Duration() + 500*time.Millisecond
	// everyRoute sends one request on each route, and returns the longest wait for an answer.
	everyRoute := func(t *testing.T, when string) time.Duration {
		t.Helper()
		longest := time.Duration(0)
		for _, route := range routes {
			client := env.edge.clientFor(t, externalListener, route.to.hostname)
			started := time.Now()
			got, err := route.to.send(client)
			took := time.Since(started)
			if err != nil {
				t.Fatalf("%s, %s: %v", when, route.name, err)
			}
			t.Logf("%s, %s: %d after %v", when, route.name, got, took.Round(time.Millisecond))
			if got != route.to.admitted {
				t.Errorf("%s, %s answered %d, want %d", when, route.name, got, route.to.admitted)
			}
			longest = max(longest, took)
		}
		return longest
	}

	// The first requests open Edge's connections, so the bound applies once Valkey is gone.
	everyRoute(t, "with Valkey")
	if counted := env.valkey.counters(t); len(counted) != len(routes) {
		t.Fatalf("with Valkey the routes counted in %v, want one counter for each of the %d routes", counted, len(routes))
	}

	// A paused Valkey takes connections and answers no command, and the pause outlasts the
	// container, which stops next.
	env.valkey.cli(t, "CLIENT", "PAUSE", fmt.Sprint(time.Minute.Milliseconds()), "ALL")
	if took := everyRoute(t, "while Valkey hangs"); took > bound {
		t.Errorf("while Valkey hangs, a route answered after %v, more than %v", took, bound)
	}

	stop := time.Duration(0)
	if err := env.valkey.container.Stop(context.Background(), &stop); err != nil {
		t.Fatal(err)
	}
	if took := everyRoute(t, "while Valkey is stopped"); took > bound {
		t.Errorf("while Valkey is stopped, a route answered after %v, more than %v", took, bound)
	}
	if failed := strings.Count(env.edge.logs(t), "failed to limit count"); failed < 2*len(routes) {
		t.Errorf("the error log names %d failed limits, want one for each of the %d requests without Valkey", failed, 2*len(routes))
	}

	for _, route := range routes {
		got := floodWith(t, env.edge, route.to, 3)
		refused, admitted := countOf(got, http.StatusTooManyRequests), countOf(got, route.to.admitted)
		t.Logf("a flood on %s while Valkey is stopped: %d requests, %d refused, %d admitted", route.name, len(got), refused, admitted)
		if refused == 0 || refused+admitted != len(got) {
			t.Errorf("a flood of %d requests on %s while Valkey is stopped: %d refused and %d admitted, want some refused and the rest admitted",
				len(got), route.name, refused, admitted)
		}
	}
}
