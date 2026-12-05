//go:build scenario

package scenario

import (
	"encoding/json"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
	"github.com/ancyloce/contelys-cloud-edge/test/fixture"
)

// These scenarios verify the shared limits of design section 05, whose counters every Edge instance
// keeps in Valkey: V22, the part of V05 on the limits and the half of V23 on Valkey. They read the
// counters in Valkey itself, whose key ends with the value that a limit counts by, and confirm the
// points of section 05 that the stack review read only in APISIX's source.

// projectsRoutes, authoringRoutes and collaborationRoutes begin the ids of the routes of projects,
// of Authoring and of Collaboration's stand-in, whose counters a scenario reads.
const (
	projectsRoutes      = "external.projects."
	authoringRoutes     = "external.authoring."
	collaborationRoutes = "external.collaboration."
)

// apiCallers, apiAddresses and webSocketCallers begin the groups of the shared limits that a
// scenario reads: the api class's per caller and per client address, and the websocket class's per
// caller (Q84 of Edge's plan).
const (
	apiCallers       = "api.caller."
	apiAddresses     = "api.address."
	webSocketCallers = "websocket.caller."
)

// limitKeyHeader is the name of the limit-key header, as the defaults file gives it.
func limitKeyHeader(t *testing.T) string {
	t.Helper()
	return defaults(t).Identity.LimitKeyHeader
}

// statuses sends n requests of the session cookie to path on the application hostname, one after
// another on the client's connections, and returns their statuses, or the error of the first that
// failed. It reports instead of failing, so that it can run beside other requests.
func statuses(client *http.Client, path, cookie string, n int) ([]int, error) {
	return statusesOf(client, "https://"+fixture.ApplicationHostname+path, http.Header{"Cookie": {cookie}}, n)
}

// statusesOf sends n GET requests with the header to the URL, as statuses does.
func statusesOf(client *http.Client, url string, header http.Header, n int) ([]int, error) {
	var got []int
	for range n {
		request, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			return got, err
		}
		for name, values := range header {
			request.Header[name] = values
		}
		response, err := client.Do(request)
		if err != nil {
			return got, err
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		got = append(got, response.StatusCode)
	}
	return got, nil
}

// isClientAddress reports whether a limit counts by value as by a client address.
func isClientAddress(value string) bool { return net.ParseIP(value) != nil }

// V22 (design section 11): many users behind one client address use the API and reconnect at the
// same time, as many as the defaults file expects behind one address. Together they send more
// requests than the per-caller limit admits, so a budget that the address shared would refuse some.
// Each is limited by the limit key that Identity returns for them alone, so none is refused because
// of the others, and no limit counts by the client address while Identity returns the key. At the
// same time each reconnects to live editing in two documents, so that the address opens as many
// WebSocket connections as the class admits for one address, and each handshake is admitted.
//
// A point confirmed on the test baseline: each worker process opens a new connection to Valkey for
// each request that finds no idle one, and the TLS handshake runs within the limit's Valkey
// timeout. So in a burst of new connections some handshakes time out, and those requests pass
// uncounted, as while Valkey cannot be reached. The scenario logs how many.
//
// The scenario runs alone, before the parallel ones: its burst is the load that it verifies. Beside
// the others, the stub Identity in the test process answered some calls after forward-auth's
// timeout, which Edge answers with 503 (2026-12-03).
func TestManyUsersBehindOneAddressAreEachLimitedByTheirOwnKey(t *testing.T) {
	env := startEnvironment(t, options{})
	values := defaults(t)
	group, perCaller := values.GroupBehindOneAddress, values.TrafficClasses.API.PerCallerRequestsPerWindow
	each := perCaller/group + 1

	// Every user opens connections of their own, all at once.
	clients := make([]*http.Client, group)
	for user := range clients {
		clients[user] = env.edge.client(t, externalListener)
	}
	perUser := values.TrafficClasses.WebSocket.ConnectionsPerAddress / group
	sockets := make([]*http.Client, group*perUser)
	for i := range sockets {
		sockets[i] = env.edge.client(t, externalListener)
	}
	results, failures := make([][]int, group), make([]error, group)
	handshakes := make([]string, len(sockets))
	var users sync.WaitGroup
	for user := range group {
		users.Go(func() {
			results[user], failures[user] = statuses(clients[user], "/api/v1/projects", signedInAs(user), each)
		})
	}
	for i, client := range sockets {
		users.Go(func() {
			header := http.Header{"Cookie": {signedInAs(i / perUser)}, "Origin": {applicationOrigin}}
			conn, response, err := dialWith(t, client, liveEditing, header)
			if err != nil {
				handshakes[i] = statusOf(response, err)
				return
			}
			t.Cleanup(func() { conn.CloseNow() })
		})
	}
	users.Wait()
	for i, failed := range handshakes {
		if failed != "" {
			t.Errorf("handshake %d of user %d: %s, want a connection", i%perUser+1, i/perUser, failed)
		}
	}
	for user := range group {
		if failures[user] != nil {
			t.Fatalf("user %d: %v", user, failures[user])
		}
		if slices.ContainsFunc(results[user], func(got int) bool { return got != stubStatus }) {
			t.Errorf("user %d got %v, want each of %d requests admitted", user, results[user], each)
		}
	}

	keys := map[string]bool{}
	for user := range group {
		key, _ := env.identity.limitKeyOf(signedInAs(user))
		keys[key] = true
	}
	// countedOn checks the counters of the group that begins with prefix, in which each user sent at
	// most perUserAtMost requests, sent in all, and returns them.
	countedOn := func(prefix string, perUserAtMost, sent int) map[string]int {
		t.Helper()
		counted := countersOf(env.valkey.counters(t), prefix)
		if len(counted) == 0 {
			t.Fatalf("none of the %d requests on %s* counted in Valkey", sent, prefix)
		}
		uncounted := sent
		for _, value := range slices.Sorted(maps.Keys(counted)) {
			switch n := counted[value]; {
			case isClientAddress(value):
				t.Errorf("a limit of %s* counts by the client address %s while Identity returns the limit key", prefix, value)
			case !keys[value]:
				t.Errorf("a limit of %s* counts by %q, which is no user's limit key", prefix, value)
			case n > perUserAtMost:
				t.Errorf("the limit key %s counted %d requests on %s*, more than the %d of its user", value, n, prefix, perUserAtMost)
			}
			uncounted -= counted[value]
		}
		t.Logf("%s*: %d users with a counter of their own; %d of %d requests passed uncounted",
			prefix, len(counted), uncounted, sent)
		return counted
	}
	counted := countedOn(apiCallers, each, group*each)
	countedOn(webSocketCallers, perUser, len(sockets))

	// Each is limited by their own key: one user spends the rest of their budget and is refused
	// next, while another is still admitted. Once the burst is over, every worker process holds
	// idle connections to Valkey, so each of these requests counts.
	key, _ := env.identity.limitKeyOf(signedInAs(0))
	rest, err := statuses(clients[0], "/api/v1/projects", signedInAs(0), perCaller-counted[key]+1)
	if err != nil {
		t.Fatal(err)
	}
	last := len(rest) - 1
	if admitted := rest[:last]; slices.ContainsFunc(admitted, func(got int) bool { return got != stubStatus }) || rest[last] != http.StatusTooManyRequests {
		t.Errorf("user 0 got %d answers other than %d before the last, and %d last; want the whole budget of %d admitted and then 429",
			len(admitted)-countOf(admitted, stubStatus), stubStatus, rest[last], perCaller)
	}
	if other, err := statuses(clients[1], "/api/v1/projects", signedInAs(1), 1); err != nil || other[0] != stubStatus {
		t.Errorf("user 1 after user 0 was refused: got %v, %v; want the answer of projects", other, err)
	}
}

// countOf counts the statuses that equal status.
func countOf(statuses []int, status int) int {
	n := 0
	for _, got := range statuses {
		if got == status {
			n++
		}
	}
	return n
}

// V05, the part on the limits (design section 11): a client's own limit key changes no limit. Edge
// clears it before any plugin runs, so the per-caller limit counts by the limit key of Identity's
// answer, and the per-address limit of an anonymous route by the client address. The answer tells
// the client its limit and what remains of it, in the headers that APISIX sends by default.
func TestAClientsOwnLimitKeyChangesNoLimit(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{})
	own := http.Header{limitKeyHeader(t): {"the-clients-own-limit-key"}}
	signedInWithOwn := own.Clone()
	signedInWithOwn.Set("Cookie", signedIn)

	response := env.edge.get(t, externalListener, "/api/v1/projects", signedInWithOwn)
	if response.StatusCode != stubStatus {
		t.Fatalf("an authenticated route: got %d, want the answer of projects", response.StatusCode)
	}
	perCaller := defaults(t).TrafficClasses.API.PerCallerRequestsPerWindow
	for _, header := range []struct {
		name string
		want int
	}{{"X-RateLimit-Limit", perCaller}, {"X-RateLimit-Remaining", perCaller - 1}} {
		if got := response.Header.Get(header.name); got != strconv.Itoa(header.want) {
			t.Errorf("%s: got %q, want %d", header.name, got, header.want)
		}
	}
	if got := env.edge.get(t, externalListener, "/a-page-of-the-app", own).StatusCode; got != stubStatus {
		t.Fatalf("an anonymous route: got %d, want the answer of Authoring", got)
	}

	counters := env.valkey.counters(t)
	if got, want := countersOf(counters, apiCallers), map[string]int{env.identity.limitKey(): 1}; !maps.Equal(got, want) {
		t.Errorf("the per-caller limit counted %v, want %v", got, want)
	}
	anonymous := countersOf(counters, apiAddresses)
	if len(anonymous) != 1 || !isClientAddress(slices.Collect(maps.Keys(anonymous))[0]) {
		t.Errorf("the per-address limit counted %v, want one request of the client address", anonymous)
	}
}

// Design section 05, a point confirmed on the test baseline: where Identity's answer carries no
// limit key, the per-caller limit counts by the client address, without an error, so users behind
// one address would share a budget. The client's own key does not take the place of Identity's.
func TestWithoutTheLimitKeyThePerCallerLimitCountsByTheClientAddress(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{})
	env.identity.answers(identityAnswer{status: http.StatusOK, withoutLimitKey: true})

	header := http.Header{"Cookie": {signedIn}, limitKeyHeader(t): {"the-clients-own-limit-key"}}
	if got := env.edge.get(t, externalListener, "/api/v1/projects", header).StatusCode; got != stubStatus {
		t.Fatalf("got %d, want the answer of projects", got)
	}

	counted := countersOf(env.valkey.counters(t), apiCallers)
	if len(counted) != 1 || !isClientAddress(slices.Collect(maps.Keys(counted))[0]) {
		t.Errorf("the per-caller limit counted %v, want one request of the client address", counted)
	}
}

// Design section 05, a point confirmed on the test baseline: a condition of the route that reads
// the limit-key header before forward-auth sets it does not leave the per-caller limit a stale
// value, also when the client sent the header. The audit of 2026-11-19 saw on APISIX 3.20.0 that
// a header read early in a request kept its stale value. Edge clears the header before any route
// is matched, so the condition reads none, and the limit counts by the key that forward-auth set.
func TestThePerCallerLimitReadsTheKeyThatForwardAuthSetAfterARouteConditionReadTheHeader(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{edit: func(out string) {
		editRendered(t, out, func(file map[string]any) {
			// The condition reads the variable that the per-caller limit counts by.
			route := renderedRoute(t, file, projectsRoutes)
			variable := pluginOf(t, route, "limit-count")["key"]
			route["vars"] = append(route["vars"].([]any), []any{variable, "!", "==", "a value that no request carries"})
		})
	}})

	header := http.Header{"Cookie": {signedIn}, limitKeyHeader(t): {"the-clients-own-limit-key"}}
	if got := env.edge.get(t, externalListener, "/api/v1/projects", header).StatusCode; got != stubStatus {
		t.Fatalf("got %d, want the answer of projects", got)
	}

	if got, want := countersOf(env.valkey.counters(t), apiCallers), map[string]int{env.identity.limitKey(): 1}; !maps.Equal(got, want) {
		t.Errorf("the per-caller limit counted %v, want %v", got, want)
	}
}

// renderedRoute is the route of a rendered file whose id begins with prefix.
func renderedRoute(t *testing.T, file map[string]any, prefix string) map[string]any {
	t.Helper()
	for _, item := range file["routes"].([]any) {
		if route := item.(map[string]any); strings.HasPrefix(route["id"].(string), prefix) {
			return route
		}
	}
	t.Fatalf("the rendered file holds no route %s*", prefix)
	return nil
}

// pluginOf is the configuration of the named plugin of a route or a global rule of a rendered file.
func pluginOf(t *testing.T, item map[string]any, name string) map[string]any {
	t.Helper()
	plugin, ok := item["plugins"].(map[string]any)[name].(map[string]any)
	if !ok {
		t.Fatalf("%v carries no plugin %s", item["id"], name)
	}
	return plugin
}

// V23, the half on Valkey (design section 11): Edge's connection to Valkey uses TLS, the only
// connection that Valkey takes, and fails when Valkey's certificate does not verify, or when it
// carries another name of the installation's certificate authority than valkey, which every Valkey
// certificate carries. The limiter checks that name and not the address at which it reaches Valkey,
// host.docker.internal. A connection that fails lets the request pass and counts nothing, and the
// error log names it.
func TestEdgeCountsInValkeyOnlyOverTLSThatVerifiesItsCertificateAndItsName(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name            string
		otherAuthority  bool
		certificateName string
		counts          bool
	}{
		{"the installation's certificate for the name valkey", false, string(application.ValkeySlug), true},
		{"a certificate of another authority", true, string(application.ValkeySlug), false},
		{"a certificate of the installation's authority for another name", false, string(application.IdentitySlug), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s := projectsOnly(t)
			issuer := s.ca
			if c.otherAuthority {
				issuer = fixture.NewAuthority(t)
			}
			s.valkey = startValkey(t, issuer, c.certificateName)
			e := startEdge(t, s.ca, s.render(t))

			if got := e.get(t, externalListener, "/api/v1/projects", nil).StatusCode; got != stubStatus {
				t.Fatalf("got %d, want the answer of projects", got)
			}

			counted := countersOf(s.valkey.counters(t), apiAddresses)
			if c.counts && len(counted) != 1 {
				t.Errorf("counted %v, want one request", counted)
			}
			if !c.counts {
				if len(counted) != 0 {
					t.Errorf("counted %v, want nothing", counted)
				}
				if logs := e.logs(t); !strings.Contains(logs, "failed to limit count") {
					t.Errorf("the error log does not name the failed limit:\n%s", logs)
				}
			}
		})
	}
}

// Design section 05, a point confirmed on the test baseline: the limiter's redis-sentinel policy
// has no setting for TLS, while its redis policy has one. The schema of limit-count that the
// instance reports gives redis_ssl to the policy that names redis_host, and no setting whose name
// holds ssl to the policy that names redis_sentinels. So Edge uses the redis policy.
func TestTheLimitersSentinelPolicyHasNoSettingForTLS(t *testing.T) {
	t.Parallel()
	s := projectsOnly(t)
	e := startEdge(t, s.ca, s.render(t))

	var reported struct {
		Plugins map[string]struct {
			Schema any `json:"schema"`
		} `json:"plugins"`
	}
	if err := json.NewDecoder(e.control(t, "/v1/schema").Body).Decode(&reported); err != nil {
		t.Fatal(err)
	}
	policies := map[string][]string{}
	var walk func(node any)
	walk = func(node any) {
		switch node := node.(type) {
		case map[string]any:
			if properties, found := node["properties"].(map[string]any); found {
				for _, policy := range []string{"redis_host", "redis_sentinels"} {
					if _, names := properties[policy]; names {
						policies[policy] = slices.Sorted(maps.Keys(properties))
					}
				}
			}
			for _, child := range node {
				walk(child)
			}
		case []any:
			for _, child := range node {
				walk(child)
			}
		}
	}
	walk(reported.Plugins["limit-count"].Schema)

	tls := func(settings []string) bool {
		return slices.ContainsFunc(settings, func(setting string) bool { return strings.Contains(setting, "ssl") })
	}
	if !slices.Contains(policies["redis_host"], "redis_ssl") {
		t.Errorf("the redis policy has no redis_ssl: %v", policies["redis_host"])
	}
	if settings, found := policies["redis_sentinels"]; !found || tls(settings) {
		t.Errorf("the redis-sentinel policy: found %v, with %v; want it without a setting for TLS", found, settings)
	}
}

// Design section 05, points confirmed on the test baseline: a counter is tied to its limit's group
// (Q84 of Edge's plan). It survives a reload of the file, a change of its route that leaves the
// limit as it is, and a route without an id at another position in the file. A change of the
// limit's settings under a new group, as the renderer names it, starts a new counter. Under the
// same group, the worker keeps the settings that it read first for the group and refuses the
// changed route, which then answers Edge's 404: so the renderer ends the group's name with a
// digest of the settings.
func TestACounterFollowsItsLimitsGroup(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{})
	counted := func(t *testing.T) map[string]int {
		t.Helper()
		if got := env.signedInRequest(t).StatusCode; got != stubStatus {
			t.Fatalf("got %d, want the answer of projects", got)
		}
		return env.valkey.counters(t)
	}
	only := func(t *testing.T, counters map[string]int, want int) string {
		t.Helper()
		if len(counters) != 1 {
			t.Fatalf("got the counters %v, want one", counters)
		}
		key := slices.Collect(maps.Keys(counters))[0]
		if counters[key] != want {
			t.Fatalf("%s holds %d, want %d", key, counters[key], want)
		}
		return key
	}
	// projects is the route of projects, also once it has no id.
	projects := func(file map[string]any) map[string]any {
		for _, item := range file["routes"].([]any) {
			route := item.(map[string]any)
			if uris, _ := route["uris"].([]any); slices.Contains(uris, any("/api/v1/projects")) {
				return route
			}
		}
		t.Fatal("the file holds no route of /api/v1/projects")
		return nil
	}

	first := only(t, counted(t), 1)
	if !strings.Contains(first, ":"+apiCallers) {
		t.Errorf("the route counts in %s, want the group %s*", first, apiCallers)
	}
	steps := []struct {
		name string
		edit func(file map[string]any)
	}{
		{"a reload", func(map[string]any) {}},
		{"a change of the route's timeouts", func(file map[string]any) {
			projects(file)["timeout"] = map[string]any{"connect": 3, "send": 31, "read": 31}
		}},
		{"a route without an id", func(file map[string]any) { delete(projects(file), "id") }},
		{"a route without an id at another position", func(file map[string]any) {
			routes := file["routes"].([]any)
			index := slices.IndexFunc(routes, func(item any) bool { return item.(map[string]any)["id"] == nil })
			moved := routes[index]
			file["routes"] = append(slices.Delete(routes, index, index+1), moved)
		}},
	}
	for i, step := range steps {
		env.applyEdited(t, step.edit)
		if again := only(t, counted(t), i+2); again != first {
			t.Errorf("after %s the route counts in %s, want %s", step.name, again, first)
		}
	}
	unchanged := len(steps) + 1

	// The renderer names a new group for new settings.
	var group string
	env.applyEdited(t, func(file map[string]any) {
		limit := pluginOf(t, projects(file), "limit-count")
		limit["count"] = limit["count"].(int) + 1
		group = limit["group"].(string) + "-changed"
		limit["group"] = group
	})
	changed := counted(t)
	if changed[first] != unchanged || len(changed) != 2 {
		t.Fatalf("after a change of the limit under a new group: %v, want %s at %d and a new counter", changed, first, unchanged)
	}
	delete(changed, first)
	if settings := only(t, changed, 1); !strings.Contains(settings, ":"+group+":") {
		t.Errorf("the changed limit counts in %s, want the group %s", settings, group)
	}

	// The same group with other settings.
	env.applyEdited(t, func(file map[string]any) {
		limit := pluginOf(t, projects(file), "limit-count")
		limit["count"] = limit["count"].(int) + 1
	})
	before := env.valkey.counters(t)
	if got := env.signedInRequest(t).StatusCode; got != http.StatusNotFound {
		t.Errorf("the route with other settings under the same group: got %d, want Edge's 404 of a refused route", got)
	}
	if after := env.valkey.counters(t); !maps.Equal(after, before) {
		t.Errorf("the refused route counted: %v, before %v", after, before)
	}
}

// applyEdited changes the instance's apisix.yaml by hand, and waits until the instance applied it.
// The fixed-response route then answers a marker of the change, which each worker process answers
// once it has applied the file, and waitApplied waits until every worker answers it. APISIX
// ignores a file whose modification time lies in the second of the file it loaded last, so the
// change waits until the clock has left that second.
func (env environment) applyEdited(t *testing.T, edit func(file map[string]any)) {
	t.Helper()
	marker := "edit-" + time.Now().Format(time.RFC3339Nano)
	loaded, err := os.Stat(routesFile(env.out))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(loaded.ModTime().Truncate(time.Second).Add(time.Second)))
	editRendered(t, env.out, func(file map[string]any) {
		edit(file)
		for _, item := range file["routes"].([]any) {
			if route := item.(map[string]any); route["id"] == application.RevisionRouteID {
				pluginOf(t, route, "mocking")["response_example"] = marker
			}
		}
	})
	waitApplied(t, time.Now(), "the edited file", func() bool {
		return bodyOf(t, env.edge.internalGet(t, "/edge/revision")) == marker
	})
}

// loweredAPIBudget is the api class's per-caller count in the scenario of one budget across the
// routes of a class, lowered so that a few requests spend it.
const loweredAPIBudget = 3

// Design section 05 (Q84 of Edge's plan): the routes of one traffic class share its shared limit.
// One caller spends the api class's per-caller budget on one route of projects and is refused on
// the other, because both count in one counter.
func TestACallersBudgetIsOneAcrossTheRoutesOfItsClass(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{projectsFragment: splitProjectsFragment, edit: func(out string) {
		editRendered(t, out, func(file map[string]any) {
			for _, item := range file["routes"].([]any) {
				if route := item.(map[string]any); strings.HasPrefix(route["id"].(string), projectsRoutes) {
					pluginOf(t, route, "limit-count")["count"] = loweredAPIBudget
				}
			}
		})
	}})
	cookie := http.Header{"Cookie": {signedIn}}
	for i := range loweredAPIBudget {
		if got := env.edge.get(t, externalListener, "/api/v1/projects", cookie).StatusCode; got != stubStatus {
			t.Fatalf("request %d on the first route: got %d, want the answer of projects", i+1, got)
		}
	}
	if got := env.edge.get(t, externalListener, "/api/v1/projects/7", cookie).StatusCode; got != http.StatusTooManyRequests {
		t.Errorf("the next request, on the other route: got %d, want 429 of the class's one budget", got)
	}
	if counted := countersOf(env.valkey.counters(t), apiCallers); len(counted) != 1 {
		t.Errorf("the caller counts in %v, want one counter", counted)
	}
}
