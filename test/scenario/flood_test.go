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

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
	"github.com/ancyloce/contelys-cloud-edge/test/fixture"
)

// These scenarios verify the local flood limits of design section 05, which each Edge instance
// counts in its own memory by the client address, once across every route of the external listener
// and before the call to Identity: V06 and V07, and the points of section 05 that tickets 17 and 31
// confirm on the test baseline.

// The rate and the burst of the local request limit in a scenario that floods. The test host
// cannot send a flood above the defaults file's rate through forward-auth, so the scenario lowers
// them in the rendered file. Everything else stays as rendered.
const (
	floodRate  = 10
	floodBurst = 20
)

// floodConnections is how many connections a flood opens at once: more than the lowered burst,
// because the request limit delays a request above the rate while fewer wait and refuses it once
// more do, and fewer than the local connection limit, so that the request limit is the one that
// refuses.
const floodConnections = 3 * floodBurst

// firstRefusalBound is how long a flood that goes on until the scenario ends it may run before its
// first answer of 429. Its connections pass the lowered burst within the first second.
const firstRefusalBound = 10 * time.Second

// floodRule is the global rule of a rendered file that carries the local flood limits.
func floodRule(t *testing.T, file map[string]any) map[string]any {
	t.Helper()
	return globalRule(t, file, application.FloodRuleID)
}

// globalRule is the global rule with the id in a decoded apisix.yaml.
func globalRule(t *testing.T, file map[string]any, id string) map[string]any {
	t.Helper()
	for _, item := range file["global_rules"].([]any) {
		if rule := item.(map[string]any); rule["id"] == id {
			return rule
		}
	}
	t.Fatalf("the rendered file holds no global rule %s", id)
	return nil
}

// lowerFloodLimit lowers the rate and the burst of the local request limit to floodRate and
// floodBurst.
func lowerFloodLimit(t *testing.T, out string) {
	t.Helper()
	editRendered(t, out, func(file map[string]any) {
		limit := pluginOf(t, floodRule(t, file), "limit-req")
		limit["rate"], limit["burst"] = floodRate, floodBurst
	})
}

// target is what a scenario's requests reach: a client of the listener, how one request is sent
// with it, and the status that answers a request that no limit refuses. A target looks up its
// listener's address when it is made, on the test's goroutine, so that a flood can use it on
// another.
type target struct {
	client   func() *http.Client
	send     func(client *http.Client) (int, error)
	admitted int
}

// getOf sends one GET request with the header to the URL.
func getOf(url string, header http.Header) func(client *http.Client) (int, error) {
	return func(client *http.Client) (int, error) {
		got, err := statusesOf(client, url, header, 1)
		if err != nil {
			return 0, err
		}
		return got[0], nil
	}
}

// getting is the target of GET requests with the header to path on the hostname of the external
// listener, which the upstream's stub answers.
func getting(t *testing.T, e *edge, hostname, path string, header http.Header) target {
	t.Helper()
	address := e.address(t, externalListener)
	return target{
		client:   func() *http.Client { return e.clientAt(address, hostname) },
		send:     getOf("https://"+hostname+path, header),
		admitted: stubStatus,
	}
}

// handshaking is the target of WebSocket handshakes with the header to path on the application
// hostname, each of which closes the connection once it is open.
func handshaking(t *testing.T, e *edge, path string, header http.Header) target {
	t.Helper()
	address := e.address(t, externalListener)
	return target{
		client: func() *http.Client { return e.clientAt(address, fixture.ApplicationHostname) },
		send: func(client *http.Client) (int, error) {
			conn, response, err := dialWith(t, client, path, header)
			switch {
			case conn != nil:
				conn.CloseNow()
				return http.StatusSwitchingProtocols, nil
			case response != nil:
				return response.StatusCode, nil
			}
			return 0, err
		},
		admitted: http.StatusSwitchingProtocols,
	}
}

// internally is the target of GET requests to path on the internal listener, under the name edge,
// as a deployable sends them.
func internally(t *testing.T, e *edge, path string) target {
	return target{
		client:   func() *http.Client { return e.internalClient(keptConnections) },
		send:     getOf("https://"+e.address(t, internalListener)+path, nil),
		admitted: http.StatusOK,
	}
}

// onControl is the target of GET requests to path on the control listener, as the VM's probe
// sends them.
func onControl(t *testing.T, e *edge, path string) target {
	return target{
		client:   func() *http.Client { return &http.Client{Timeout: 10 * time.Second} },
		send:     getOf("http://"+e.address(t, controlListener)+path, nil),
		admitted: http.StatusOK,
	}
}

// noRoute is a path that matches no route: it lies under /api/, which Authoring's remainder leaves
// out, and no fragment claims it, so Edge answers 404 (section 03).
const noRoute = "/api/v1/a-path-that-no-fragment-claims"

// flood sends requests to the target from floodConnections connections at once, each sending its
// requests one after another for as long as more allows, and returns every status. It closes
// refused at the first answer of 429. It reports instead of failing, so that it can run beside the
// scenario's own requests.
func flood(to target, more func(sent int) bool, refused chan struct{}) ([]int, error) {
	connections := floodConnections
	clients := make([]*http.Client, connections)
	for i := range clients {
		clients[i] = to.client()
	}
	results, failures := make([][]int, connections), make([]error, connections)
	var first sync.Once
	var all sync.WaitGroup
	for i, client := range clients {
		all.Go(func() {
			for sent := 0; more(sent); sent++ {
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

// upTo lets each connection of a flood send each requests.
func upTo(each int) func(sent int) bool {
	return func(sent int) bool { return sent < each }
}

// until lets each connection of a flood send requests until done is closed.
func until(done <-chan struct{}) func(sent int) bool {
	return func(int) bool {
		select {
		case <-done:
			return false
		default:
			return true
		}
	}
}

// floodWith is flood for a scenario that waits for it, with each requests on each connection.
func floodWith(t *testing.T, to target, each int) []int {
	t.Helper()
	got, err := flood(to, upTo(each), make(chan struct{}))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// V06 (design section 11): a flood of unauthenticated requests on an authenticated route is refused
// by the local flood limits before the call to Identity, because the global rule that carries them
// runs before every plugin of the route, forward-auth's among them. Edge calls Identity once for
// each request that the limits admit, which Identity then refuses, and never for one that they
// refuse with 429.
func TestAFloodOnAnAuthenticatedRouteIsRefusedBeforeTheCallToIdentity(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{edit: func(out string) { lowerFloodLimit(t, out) }})
	before := len(env.identity.recorded())

	got := floodWith(t, getting(t, env.edge, fixture.ApplicationHostname, "/api/v1/projects", nil), 3)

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

// splitProjectsFragment holds the routes of projects as two authenticated routes, one for each of
// its paths.
const splitProjectsFragment = `
routes:
  - paths: [/api/v1/projects]
    methods: [GET, POST]
  - paths: [/api/v1/projects/*]
    methods: [GET, POST]
`

// V06 (design section 11), across routes: a flood of unauthenticated requests that one client
// address spreads over several authenticated routes, two routes of projects and the WebSocket
// route, meets one budget of the local flood limits. The limits admit about the burst and the rate
// over the flood's time for all of them together, where a budget on each route would admit that
// much on each, and Edge calls Identity once for each request that they admit. The request limit
// reads and writes its counter apart, so worker processes that admit requests at the same time
// can pass a few beyond the budget, and the scenario bounds the admitted requests below two
// budgets, which no budget on each of three routes could keep.
func TestAFloodSpreadOverSeveralAuthenticatedRoutesMeetsOneBudget(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{projectsFragment: splitProjectsFragment, edit: func(out string) { lowerFloodLimit(t, out) }})
	targets := []target{
		getting(t, env.edge, fixture.ApplicationHostname, "/api/v1/projects", nil),
		getting(t, env.edge, fixture.ApplicationHostname, "/api/v1/projects/42", nil),
		handshaking(t, env.edge, liveEditing, http.Header{"Origin": {applicationOrigin}}),
	}
	before := len(env.identity.recorded())

	started := time.Now()
	results, failures := make([][]int, len(targets)), make([]error, len(targets))
	var floods sync.WaitGroup
	for i, to := range targets {
		floods.Go(func() { results[i], failures[i] = flood(to, upTo(3), make(chan struct{})) })
	}
	floods.Wait()
	took := time.Since(started)

	for _, err := range failures {
		if err != nil {
			t.Fatal(err)
		}
	}
	got := slices.Concat(results...)
	refused, admitted := countOf(got, http.StatusTooManyRequests), countOf(got, http.StatusUnauthorized)
	// The limit admits the burst at once and the rate after it, and the first request beside them.
	budget := floodBurst + 1 + int(floodRate*took.Seconds())
	t.Logf("%d requests on %d routes in %v: %d refused by the flood limits, %d refused by Identity, one budget %d",
		len(got), len(targets), took.Round(time.Millisecond), refused, admitted, budget)
	if refused+admitted != len(got) {
		t.Errorf("%d of %d requests were answered neither 401 nor 429", len(got)-refused-admitted, len(got))
	}
	if admitted >= 2*budget {
		t.Errorf("the flood limits admitted %d requests over %d routes, two budgets of %d or more", admitted, len(targets), budget)
	}
	if calls := len(env.identity.recorded()) - before; calls != admitted {
		t.Errorf("Identity was called %d times for %d requests that the flood limits admitted", calls, admitted)
	}
}

// heldConnections is how many requests a scenario holds in flight to show the order of a limit of
// connections, which it lowers to as many.
const heldConnections = 2

// Design section 05, a point confirmed on the test baseline: the global rule's limit of
// connections, like its request limit, runs before forward-auth. While one client address holds as
// many requests in flight as the limit admits, its next request is refused with 429 before the call
// to Identity.
func TestARequestOverTheLocalConnectionLimitIsRefusedBeforeTheCallToIdentity(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{edit: func(out string) {
		editRendered(t, out, func(file map[string]any) {
			pluginOf(t, floodRule(t, file), "limit-conn")["conn"] = heldConnections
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

	if got != http.StatusTooManyRequests {
		t.Errorf("a request beside %d in flight: got %d, want 429", heldConnections, got)
	}
	if calls := len(env.identity.recorded()) - before; calls != 0 {
		t.Errorf("Identity was called %d times for the request, want none", calls)
	}
}

// Design section 05, a point confirmed on the test baseline: a class's own limit of connections on
// its route runs before forward-auth only because Edge raises its priority. While one client
// address holds as many WebSocket connections on the route as the limit admits, its next handshake
// is refused with 429 before the call to Identity. With APISIX's own priority forward-auth calls
// Identity first, whose refusal of a handshake without a session ends it before the limit counts
// it.
func TestAHandshakeOverTheClassLimitOfConnectionsIsRefusedBeforeTheCallToIdentity(t *testing.T) {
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
					limit := pluginOf(t, renderedRoute(t, file, collaborationRoutes), "limit-conn")
					limit["conn"] = heldConnections
					if c.apisixPriority {
						delete(limit, "_meta")
					}
				})
			}})
			for i := range heldConnections {
				if _, response, err := env.edge.dial(t, liveEditing, http.Header{"Cookie": {signedIn}, "Origin": {applicationOrigin}}); err != nil {
					t.Fatalf("held connection %d: %s", i+1, statusOf(response, err))
				}
			}
			before := len(env.identity.recorded())
			anonymous := handshaking(t, env.edge, liveEditing, http.Header{"Origin": {applicationOrigin}})

			got, err := anonymous.send(anonymous.client())

			if err != nil {
				t.Fatal(err)
			}
			if got != c.want {
				t.Errorf("a handshake beside %d connections: got %d, want %d", heldConnections, got, c.want)
			}
			if calls := len(env.identity.recorded()) - before; calls != c.calls {
				t.Errorf("Identity was called %d times for the handshake, want %d", calls, c.calls)
			}
		})
	}
}

// Design section 05, a point confirmed on the test baseline: each Edge instance counts the local
// flood limits once for each client address across every route, and a request that matches no
// route counts too. While a flood from one address is refused on one route, the same address is
// refused on another route and off every route, where a budget of their own would admit a few
// requests. The flood goes on until those requests are answered, because the limit admits again
// within a tenth of a second of its end.
func TestWhileAFloodIsRefusedOnOneRouteTheSameAddressIsRefusedOnEveryOther(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{edit: func(out string) { lowerFloodLimit(t, out) }})
	refused := make(chan struct{})
	type result struct {
		statuses []int
		err      error
	}
	done := make(chan result, 1)
	probed, endFlood := context.WithCancel(t.Context())
	defer endFlood()
	projects := getting(t, env.edge, fixture.ApplicationHostname, "/api/v1/projects", nil)
	go func() {
		got, err := flood(projects, until(probed.Done()), refused)
		done <- result{got, err}
	}()

	select {
	case <-refused:
	case finished := <-done:
		t.Fatalf("the flood ended without a refusal: %v, %d requests", finished.err, len(finished.statuses))
	case <-time.After(firstRefusalBound):
		t.Fatalf("the flood met no refusal within %s", firstRefusalBound)
	}
	// A few requests, fewer than the burst, so that a budget of their own would admit each.
	const few = 5
	other, err := statusesOf(env.edge.client(t, externalListener), "https://"+fixture.ApplicationHostname+"/a-page-of-the-app", nil, few)
	if err != nil {
		t.Fatal(err)
	}
	nowhere, err := statusesOf(env.edge.client(t, externalListener), "https://"+fixture.ApplicationHostname+noRoute, nil, few)
	if err != nil {
		t.Fatal(err)
	}
	endFlood()
	if finished := <-done; finished.err != nil {
		t.Fatal(finished.err)
	}

	t.Logf("during the flood: another route answered %v, a path without a route %v", other, nowhere)
	if countOf(other, http.StatusTooManyRequests) == 0 || countOf(other, http.StatusTooManyRequests)+countOf(other, stubStatus) != few {
		t.Errorf("another route answered %v during the flood, want some 429 and otherwise the answer of Authoring", other)
	}
	if countOf(nowhere, http.StatusTooManyRequests) == 0 || countOf(nowhere, http.StatusTooManyRequests)+countOf(nowhere, http.StatusNotFound) != few {
		t.Errorf("a path without a route answered %v during the flood, want some 429 and otherwise 404", nowhere)
	}
}

// Design section 05, a point confirmed on the test baseline: a request that matches no route
// counts in the local flood limits, so a flood of such requests is refused over the limit, and Edge
// answers the requests that the limits admit with 404.
func TestAFloodOfRequestsThatMatchNoRouteIsRefusedOverTheLimit(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{edit: func(out string) { lowerFloodLimit(t, out) }})
	got := floodWith(t, getting(t, env.edge, fixture.ApplicationHostname, noRoute, nil), 3)

	refused, unmatched := countOf(got, http.StatusTooManyRequests), countOf(got, http.StatusNotFound)
	t.Logf("%d requests: %d refused by the flood limits, %d answered 404", len(got), refused, unmatched)
	if refused == 0 || refused+unmatched != len(got) {
		t.Errorf("a flood of %d requests without a route: %d refused and %d answered 404, want some refused and the rest 404",
			len(got), refused, unmatched)
	}
}

// Design section 05, a point confirmed on the test baseline: the filter of the local flood limits
// keeps them to the external listener, so a flood of a deployable's calls on the internal listener
// is answered in full, however low the limits are. A flood of a probe's requests on the control
// listener is answered in full too, but not by the filter's doing: APISIX serves its control API
// from a server of its own, which runs no global rule.
func TestTheLocalFloodLimitsCountNothingOnTheInternalAndControlListeners(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{edit: func(out string) { lowerFloodLimit(t, out) }})
	for _, c := range []struct {
		name string
		to   target
	}{
		{"the internal listener", internally(t, env.edge, "/edge/revision")},
		{"the control listener", onControl(t, env.edge, "/v1/routes")},
	} {
		got := floodWith(t, c.to, 3)
		if answered := countOf(got, c.to.admitted); answered != len(got) {
			t.Errorf("a flood of %d requests on %s: %d answered %d, want every one; %d refused with 429",
				len(got), c.name, answered, c.to.admitted, countOf(got, http.StatusTooManyRequests))
		}
	}
}

// Design section 05, a point confirmed on the test baseline: the filter of the local flood limits
// keeps out the loopback listener, on which forward-auth calls Identity for each authenticated
// request. The scenario counts each request by its method in the place of its address, so the GET
// of the scenario and forward-auth's GET share one key, and lowers the limit of connections to
// one. An authenticated request is then in flight on the external listener while forward-auth's
// call is in flight on the loopback listener. With Edge's filter that call counts nothing and the
// request is answered. Without the filter APISIX counts the call as a second connection and refuses
// it with 429, which forward-auth passes on, so Identity is not called. The scenario sends its
// request three times, one after another, so that each answer also shows that the limit freed the
// connections of the request before.
func TestTheLocalFloodLimitsCountNothingOnTheLoopbackListener(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name     string
		filtered bool
		want     int
		calls    int
	}{
		{"with Edge's filter", true, stubStatus, 1},
		{"without a filter", false, http.StatusTooManyRequests, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			env := startEnvironment(t, options{edit: func(out string) {
				editRendered(t, out, func(file map[string]any) {
					limit := pluginOf(t, floodRule(t, file), "limit-conn")
					// limit-conn has no constant key: a combination without a variable falls back to the
					// client address.
					limit["key"], limit["conn"] = "request_method", 1
					if !c.filtered {
						delete(limit, "_meta")
					}
				})
			}})
			const requests = 3
			before := len(env.identity.recorded())

			got := make([]int, requests)
			for i := range got {
				got[i] = env.signedInRequest(t).StatusCode
			}

			if countOf(got, c.want) != requests {
				t.Errorf("%d authenticated requests in sequence: got %v, want %d each", requests, got, c.want)
			}
			if calls := len(env.identity.recorded()) - before; calls != requests*c.calls {
				t.Errorf("Identity was called %d times for %d requests, want %d", calls, requests, requests*c.calls)
			}
		})
	}
}

// limiterAlert is Edge's alert on the shared limiter (design section 09).
const limiterAlert = "EdgeSharedLimiterUnavailable"

// V07 (design section 11): while Valkey cannot be reached, because it hangs or because it refuses
// connections, every route continues. An authenticated route, an anonymous one, Identity's
// anonymous route, a route to Keycloak and the WebSocket route each answer as before, none refuses
// a request because of the outage, and a request waits at most for the limiter's Valkey timeout on
// each of its round trips. Edge's error log names each failed limit, and the local flood limits
// keep refusing a flood on every one of them. The limiter alert is silent while Valkey is reached
// and fires once Valkey's availability has read 0 for the rule's duration (ticket 20).
func TestWhileValkeyCannotBeReachedEveryRouteContinuesOnTheLocalFloodLimits(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{keycloak: true, telemetry: true, edit: func(out string) { lowerFloodLimit(t, out) }})
	values := defaults(t)
	routes := []struct {
		name string
		to   target
	}{
		{"an authenticated route", getting(t, env.edge, fixture.ApplicationHostname, "/api/v1/projects", http.Header{"Cookie": {signedIn}})},
		{"an anonymous route", getting(t, env.edge, fixture.ApplicationHostname, "/a-page-of-the-app", nil)},
		{"Identity's anonymous route", getting(t, env.edge, fixture.ApplicationHostname, "/api/v1/sign-in", nil)},
		{"a route to Keycloak", getting(t, env.edge, fixture.AuthenticationHostname,
			"/realms/"+values.Keycloak.ApplicationRealm+"/protocol/openid-connect/auth", nil)},
		{"the WebSocket route", handshaking(t, env.edge, liveEditing, http.Header{"Cookie": {signedIn}, "Origin": {applicationOrigin}})},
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
			client := route.to.client()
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
	// Routes of one class share their class's counter (design section 05), so the counters hold
	// one request of each route between them.
	counted := env.valkey.counters(t)
	if total := sumOf(counted); total != len(routes) {
		t.Fatalf("with Valkey the counters %v hold %d requests, want one of each of the %d routes", counted, total, len(routes))
	}
	env.telemetry.eventually(t, "redis_up", func(series map[string]string) bool { return series["value"] == "1" })
	env.telemetry.silent(t, limiterAlert, time.Now())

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
		got := floodWith(t, route.to, 3)
		refused, admitted := countOf(got, http.StatusTooManyRequests), countOf(got, route.to.admitted)
		t.Logf("a flood on %s while Valkey is stopped: %d requests, %d refused, %d admitted", route.name, len(got), refused, admitted)
		if refused == 0 || refused+admitted != len(got) {
			t.Errorf("a flood of %d requests on %s while Valkey is stopped: %d refused and %d admitted, want some refused and the rest admitted",
				len(got), route.name, refused, admitted)
		}
	}
	env.telemetry.firing(t, limiterAlert)
}
