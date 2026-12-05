//go:build scenario

package scenario

import (
	"cmp"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
	"github.com/ancyloce/contelys-cloud-edge/test/fixture"
)

// authenticatedFragment holds routes of projects that need an authenticated caller, the default.
const authenticatedFragment = `
routes:
  - paths: [/api/v1/projects, /api/v1/projects/*]
    methods: [GET, POST]
`

// identityFragment holds an anonymous route of Identity's own fragment, as its sign-in is.
const identityFragment = `
routes:
  - paths: [/api/v1/sign-in]
    methods: [GET]
    auth: anonymous
    traffic: authentication
`

// collaborationFragment holds a WebSocket route that needs an authenticated caller, as live editing
// does.
const collaborationFragment = `
routes:
  - paths: [/api/v1/collaboration/documents/*]
    methods: [GET]
    traffic: websocket
`

// environment is the environment that the authentication, header, WebSocket, limit and flood
// scenarios share, with every kind of route of the application hostname: routes to projects that
// need an authenticated caller, Authoring's anonymous remainder, an anonymous route of Identity's
// own, and a WebSocket route to the echo upstream that stands in for Collaboration. It holds an
// Edge instance, a stub Identity, stubs of projects and of Collaboration that refuse a request
// without an internal token of that Identity, and a stub of Authoring. Edge reaches Identity
// through identityProxy and projects through the proxy of its stub, each of which injects
// failures. Edge's shared limits count in its Valkey, and with a stub in Keycloak's place Edge
// publishes the routes to Keycloak.
type environment struct {
	identity      *identityStub
	identityProxy *faultProxy
	projects      *stub
	authoring     *stub
	collaboration *stub
	keycloak      *stub
	edge          *edge
	valkey        *valkey
	// telemetry, when the options ask for it, holds the telemetry products that watch Edge.
	telemetry *telemetry
	// out holds the rendered files that the instance mounts.
	out string
}

// options choose what the environment holds beside its fixed part.
type options struct {
	// keycloak adds a stub in Keycloak's place, for which Edge renders the routes to Keycloak.
	keycloak bool
	// edit, when set, changes the rendered files in out before Edge starts.
	edit func(out string)
	// projectsFragment, when set, is the fragment of projects in the place of
	// authenticatedFragment.
	projectsFragment string
	// telemetry adds the telemetry products, which start before Edge: the collector, to which Edge
	// sends its spans, Prometheus, the only address that the metrics route admits, the
	// blackbox_exporter and the Valkey exporter.
	telemetry bool
}

// startEnvironment starts the environment with what the options choose.
func startEnvironment(t *testing.T, o options) environment {
	t.Helper()
	ca := fixture.NewAuthority(t)
	// Valkey presents a certificate of the scenario's authority for the name valkey, as every
	// Valkey instance does.
	shared := startValkey(t, ca, string(application.ValkeySlug))
	var keycloak *stub
	keycloakPort := 0
	if o.keycloak {
		keycloak = startStub(t, ca, application.KeycloakSlug, string(application.KeycloakSlug))
		keycloakPort = keycloak.port
	}
	identity := startIdentity(t, ca)
	identityProxy := startFaultProxy(t, identity.port)
	projects := startStubVerifying(t, ca, "projects", "projects", identity)
	projects.proxy = startFaultProxy(t, projects.port)
	authoring := startStub(t, ca, application.AuthoringSlug, string(application.AuthoringSlug))
	collaboration := startEchoStub(t, ca, "collaboration", identity)
	var watching *telemetry
	var collectors []string
	if o.telemetry {
		watching = startTelemetry(t, ca, shared, fixture.Revision)
		collectors = []string{watching.prometheusAddress}
	}
	out := setup{
		ca: ca, stubs: []*stub{projects, authoring, collaboration}, identityPort: identityProxy.port,
		fragments: map[application.Slug]string{
			"projects":                cmp.Or(o.projectsFragment, authenticatedFragment),
			application.AuthoringSlug: authoringFragment,
			application.IdentitySlug:  identityFragment,
			"collaboration":           collaborationFragment,
		},
		valkey: shared, keycloakPort: keycloakPort, collectorAddresses: collectors,
	}.render(t)
	if watching != nil {
		watching.receiveSpans(t, out)
	}
	if o.edit != nil {
		o.edit(out)
	}
	env := environment{
		identity: identity, identityProxy: identityProxy, projects: projects, authoring: authoring, collaboration: collaboration,
		keycloak: keycloak, edge: startEdge(t, ca, out), valkey: shared, telemetry: watching, out: out,
	}
	if watching != nil {
		watching.watch(t, env.edge)
	}
	return env
}

// signedInRequest sends a request of the signed-in session to a route of projects.
func (env environment) signedInRequest(t *testing.T) *http.Response {
	t.Helper()
	return env.edge.get(t, externalListener, "/api/v1/projects", http.Header{"Cookie": {signedIn}})
}

// settle sends enough requests for every worker process of the instance to have answered, so that a
// reading of its memory afterwards compares like with like.
func (env environment) settle(t *testing.T) {
	t.Helper()
	for range 50 {
		if got := env.signedInRequest(t).StatusCode; got != stubStatus {
			t.Fatalf("got %d, want the answer of projects", got)
		}
	}
}

// loopbackBody is the fixed short body that the loopback route puts in the place of every body of
// Identity (design section 04).
const loopbackBody = "authentication\n"

// bodyOf reads the body of an answer.
func bodyOf(t *testing.T, response *http.Response) string {
	t.Helper()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// Design section 04, "What Identity must answer": on Identity's 200, which has no body, Edge
// forwards the request with the internal token and the limit key of that answer, and without the
// session cookie.
func TestAnAuthenticatedRequestReachesItsDeployableWithIdentitysTokenAndWithoutTheCookie(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{})

	response := env.edge.get(t, externalListener, "/api/v1/projects/42", http.Header{"Cookie": {signedIn}})

	if response.StatusCode != stubStatus || response.Header.Get(stubHeader) != "projects" {
		t.Fatalf("got %d from %q, want the answer of projects", response.StatusCode, response.Header.Get(stubHeader))
	}
	recorded := env.projects.recorded()
	if len(recorded) != 1 {
		t.Fatalf("projects received %d requests, want 1", len(recorded))
	}
	request := recorded[0].parsed(t)
	tokens := env.identity.issuedTokens()
	if len(tokens) != 1 || request.Header.Get("Authorization") != "Bearer "+tokens[0] {
		t.Errorf("Authorization: got %q, want the one internal token that Identity issued", request.Header.Get("Authorization"))
	}
	if got := request.Header.Get(env.identity.values.LimitKeyHeader); got != env.identity.limitKey() {
		t.Errorf("%s: got %q, want the limit key of Identity's answer", env.identity.values.LimitKeyHeader, got)
	}
	if cookies := request.Header.Values("Cookie"); len(cookies) != 0 {
		t.Errorf("projects received the cookie %q", cookies)
	}
}

// Design section 04: Identity's authentication endpoint is reached through the loopback listener
// alone. The route to it answers neither on the external nor on the internal listener, so nobody
// calls Identity with Edge's certificate from outside the instance.
func TestTheRouteToIdentitysAuthenticationEndpointAnswersOnNoListenerOfTheNetwork(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{})
	path := env.identity.values.AuthenticationPath

	if got := env.edge.get(t, externalListener, path, http.Header{"Cookie": {signedIn}}).StatusCode; got != http.StatusNotFound {
		t.Errorf("GET %s on the external listener: got %d, want 404", path, got)
	}
	if got := env.edge.internalGet(t, path).StatusCode; got != http.StatusNotFound {
		t.Errorf("GET %s on the internal listener: got %d, want 404", path, got)
	}
	if calls := len(env.identity.recorded()); calls != 0 {
		t.Errorf("Identity received %d calls from outside the instance", calls)
	}
}

// Design section 04, "What Identity must answer": a refusal by Identity causes no call to the
// domain service, and the caller receives Identity's status and its challenge, and never a body of
// Identity.
func TestARequestThatIdentityRefusesReachesNoDeployableAndReturnsIdentitysStatusWithoutItsBody(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{})
	cases := []struct {
		name      string
		cookie    string
		answer    identityAnswer
		status    int
		challenge string
	}{
		{"no session cookie", "", identityAnswer{}, http.StatusUnauthorized, "Session"},
		{"the cookie of a session that Identity does not know", sessionCookie + "=an-ended-session", identityAnswer{}, http.StatusUnauthorized, "Session"},
		{"403", signedIn, identityAnswer{status: http.StatusForbidden}, http.StatusForbidden, ""},
		{"503", signedIn, identityAnswer{status: http.StatusServiceUnavailable}, http.StatusServiceUnavailable, ""},
	}
	for _, c := range cases {
		env.identity.answers(c.answer)
		header := http.Header{}
		if c.cookie != "" {
			header.Set("Cookie", c.cookie)
		}

		response := env.edge.get(t, externalListener, "/api/v1/projects", header)

		if response.StatusCode != c.status || response.Header.Get("WWW-Authenticate") != c.challenge {
			t.Errorf("%s: got %d with the challenge %q, want %d with %q", c.name, response.StatusCode, response.Header.Get("WWW-Authenticate"), c.status, c.challenge)
		}
		if body := bodyOf(t, response); body != loopbackBody {
			t.Errorf("%s: got the body %q, want the loopback route's fixed body", c.name, body)
		}
		for _, name := range []string{"Authorization", env.identity.values.LimitKeyHeader} {
			if got := response.Header.Get(name); got != "" {
				t.Errorf("%s: the caller received Identity's %s: %q", c.name, name, got)
			}
		}
	}
	if calls := len(env.identity.recorded()); calls != len(cases) {
		t.Errorf("Identity received %d calls, want %d", calls, len(cases))
	}
	if recorded := env.projects.recorded(); len(recorded) != 0 {
		t.Errorf("projects received %d requests that Identity refused", len(recorded))
	}
}

// Design section 04: forward-auth sends Identity the cookie, the Origin, the trace context and the
// request ID, and the original method, scheme, host and URI, which the loopback route passes on
// because the loopback address is the one address that Edge trusts for forwarded headers. No other
// header of the request reaches Identity. The trace context names the caller's trace, with the span
// of Edge's telemetry rule as the parent (section 09).
func TestIdentityReceivesTheCredentialTheTraceContextAndTheOriginalRequestLine(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{})
	const (
		origin      = "https://" + fixture.ApplicationHostname
		traceparent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
		tracestate  = "vendor=value"
	)

	response := env.edge.do(t, externalListener, http.MethodPost, "/api/v1/projects/42?view=full&q=a%20b", http.Header{
		"Cookie": {signedIn}, "Origin": {origin}, "Traceparent": {traceparent}, "Tracestate": {tracestate},
		"X-Example": {"not for Identity"},
	})

	if response.StatusCode != stubStatus {
		t.Fatalf("got %d, want the answer of projects", response.StatusCode)
	}
	calls := env.identity.recorded()
	if len(calls) != 1 {
		t.Fatalf("Identity received %d calls, want 1", len(calls))
	}
	if calls[0].serverName != string(application.IdentitySlug) {
		t.Errorf("TLS server name: got %q, want Identity's slug", calls[0].serverName)
	}
	call := calls[0].parsed(t)
	if call.Method != http.MethodGet || call.RequestURI != env.identity.values.AuthenticationPath {
		t.Errorf("request line: got %s %s", call.Method, call.RequestURI)
	}
	for name, want := range map[string]string{
		"Cookie": signedIn, "Origin": origin, "Tracestate": tracestate,
		"X-Forwarded-Method": http.MethodPost,
		"X-Forwarded-Proto":  "https",
		"X-Forwarded-Host":   fixture.ApplicationHostname,
		"X-Forwarded-Uri":    "/api/v1/projects/42?view=full&q=a%20b",
		"X-Example":          "",
	} {
		if got := call.Header.Get(name); got != want {
			t.Errorf("%s: Identity received %q, want %q", name, got, want)
		}
	}

	sent := traceparentPattern.FindStringSubmatch(traceparent)
	if got := traceparentPattern.FindStringSubmatch(call.Header.Get("Traceparent")); got == nil ||
		got[1] != sent[1] || got[2] == sent[2] || got[3] != sent[3] {
		t.Errorf("Traceparent: Identity received %q, want the trace of %q under a span of Edge's",
			call.Header.Get("Traceparent"), traceparent)
	}

	// The caller sent no request ID, so Edge added one, and the call to Identity carries the one of
	// the request.
	requestID := call.Header.Get("X-Request-Id")
	forwarded := env.projects.recorded()[0].parsed(t)
	if requestID == "" || forwarded.Header.Get("X-Request-Id") != requestID || response.Header.Get("X-Request-Id") != requestID {
		t.Errorf("X-Request-Id: Identity received %q, projects %q and the caller %q, want one request ID",
			requestID, forwarded.Header.Get("X-Request-Id"), response.Header.Get("X-Request-Id"))
	}
}

// V01: Identity answers with a status outside its contract. A request reaches a domain service only
// with an internal token that Identity issued in that answer, whatever status below 300 carried it.
// A status of 300 or above is relayed, and no domain service is called.
func TestAStatusOutsideIdentitysContractAdmitsOnlyWithItsTokenOrIsRelayed(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{})
	call := func(status int) *http.Response {
		env.identity.answers(identityAnswer{status: status, header: http.Header{"Location": {"https://elsewhere.example.test/"}}})
		return env.signedInRequest(t)
	}

	admitted := []int{http.StatusCreated, http.StatusNoContent}
	for i, status := range admitted {
		response := call(status)

		if response.StatusCode != stubStatus {
			t.Errorf("Identity's %d: got %d, want the answer of projects", status, response.StatusCode)
		}
		recorded, tokens := env.projects.recorded(), env.identity.issuedTokens()
		if len(recorded) != i+1 || len(tokens) != i+1 {
			t.Fatalf("Identity's %d: projects received %d requests and Identity issued %d tokens, want %d of each", status, len(recorded), len(tokens), i+1)
		}
		if got := recorded[i].parsed(t).Header.Get("Authorization"); got != "Bearer "+tokens[i] {
			t.Errorf("Identity's %d: projects received the Authorization %q, want the token of that answer", status, got)
		}
	}

	for _, status := range []int{http.StatusFound, http.StatusNotModified, http.StatusInternalServerError} {
		response := call(status)

		if response.StatusCode != status {
			t.Errorf("Identity's %d: got %d, want the status relayed", status, response.StatusCode)
		}
		if body := bodyOf(t, response); strings.Contains(body, strings.TrimSpace(identityBody)) {
			t.Errorf("Identity's %d: the caller received a body of Identity: %q", status, body)
		}
		for _, name := range []string{"Location", "Authorization", env.identity.values.LimitKeyHeader} {
			if got := response.Header.Get(name); got != "" {
				t.Errorf("Identity's %d: the caller received Identity's %s: %q", status, name, got)
			}
		}
	}
	if recorded := env.projects.recorded(); len(recorded) != len(admitted) {
		t.Errorf("projects received %d requests on a status of 300 or above", len(recorded)-len(admitted))
	}
}

// V02: Identity answers 200 without a token. The domain service receives no Authorization header,
// not even the one that the caller sent, and refuses the request. The same holds for every other
// status below 300 (V01).
func TestAnAnswerThatAdmitsWithoutATokenReachesTheDeployableWithoutAuthorizationAndIsRefused(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{})

	for i, status := range []int{http.StatusOK, http.StatusCreated, http.StatusNoContent} {
		env.identity.answers(identityAnswer{status: status, withoutToken: true})

		response := env.edge.get(t, externalListener, "/api/v1/projects", http.Header{
			"Cookie": {signedIn}, "Authorization": {"Bearer a-token-of-the-callers-own"},
		})

		if response.StatusCode != stubRefusal || response.Header.Get(stubHeader) != "" {
			t.Errorf("Identity's %d: got %d from %q, want the refusal of projects, %d", status, response.StatusCode, response.Header.Get(stubHeader), stubRefusal)
		}
		recorded := env.projects.recorded()
		if len(recorded) != i+1 {
			t.Fatalf("Identity's %d: projects received %d requests, want %d, each of which it refuses", status, len(recorded), i+1)
		}
		if got := recorded[i].parsed(t).Header.Values("Authorization"); len(got) != 0 {
			t.Errorf("Identity's %d: projects received the Authorization %q, want none", status, got)
		}
	}
}

// Design section 05: the limit key comes from Identity's answer alone and replaces anything the
// caller sent, so an answer without it leaves the request without a limit key.
func TestALimitKeyOfTheCallersOwnNeverReachesTheDeployable(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{})
	name := env.identity.values.LimitKeyHeader

	for i, c := range []struct {
		answer identityAnswer
		want   []string
	}{
		{identityAnswer{}, []string{env.identity.limitKey()}},
		{identityAnswer{status: http.StatusOK, withoutLimitKey: true}, nil},
	} {
		env.identity.answers(c.answer)

		response := env.edge.get(t, externalListener, "/api/v1/projects", http.Header{"Cookie": {signedIn}, name: {"a-key-of-the-callers-own"}})

		if response.StatusCode != stubStatus {
			t.Fatalf("got %d, want the answer of projects", response.StatusCode)
		}
		if got := env.projects.recorded()[i].parsed(t).Header.Values(name); !slices.Equal(got, c.want) {
			t.Errorf("%s: projects received %q, want %q", name, got, c.want)
		}
	}
}

// V03: Identity does not answer, Identity's own handling runs long, and Identity refuses the
// connection. In the first two cases the caller receives 503 within Edge's timeout, and never 504.
// In the third the caller receives 502 at once. In no case is a domain service called.
func TestAnIdentityThatIsSlowSilentOrGoneNeverAdmitsAndNeverGives504(t *testing.T) {
	t.Parallel()
	class := defaults(t).TrafficClasses.Authentication
	timeout := class.IdentityCallTimeoutMS.Duration()
	// The loopback route would give up after the least of its own timeouts, with 504.
	loopback := min(class.LoopbackTimeoutsMS.Connect, class.LoopbackTimeoutsMS.Send, class.LoopbackTimeoutsMS.Read).Duration()
	// The answer of a slow Identity arrives after forward-auth gave up, and before the loopback route
	// would.
	late := (timeout + loopback) / 2
	// An answer that Edge's timeout ends arrives when the timeout has passed: a timer may fire a
	// little early, and the answer takes a moment to arrive.
	const early, slack = 50 * time.Millisecond, 400 * time.Millisecond

	for _, c := range []struct {
		name          string
		fail          func(env environment)
		want          int
		atLeast, less time.Duration
		// calls is how many calls Identity receives during the failure.
		calls int
	}{
		{"Identity does not answer", func(env environment) { env.identityProxy.inject(answersNothing, 0) },
			http.StatusServiceUnavailable, timeout - early, timeout + slack, 0},
		{"Identity's own handling runs long", func(env environment) { env.identity.answers(identityAnswer{after: late}) },
			http.StatusServiceUnavailable, timeout - early, timeout + slack, 1},
		{"Identity's answer travels slowly", func(env environment) { env.identityProxy.inject(answersLate, late) },
			http.StatusServiceUnavailable, timeout - early, timeout + slack, -1},
		// At once: long before any timeout.
		{"Identity refuses the connection", func(env environment) { env.identityProxy.inject(refusesConnections, 0) },
			http.StatusBadGateway, 0, timeout / 2, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			env := startEnvironment(t, options{})
			if got := env.signedInRequest(t).StatusCode; got != stubStatus {
				t.Fatalf("before the failure: got %d, want the answer of projects", got)
			}
			c.fail(env)

			started := time.Now()
			response := env.signedInRequest(t)
			took := time.Since(started)

			if response.StatusCode != c.want {
				t.Errorf("got %d, want %d", response.StatusCode, c.want)
			}
			if took < c.atLeast || took >= c.less {
				t.Errorf("the answer took %v, want at least %v and less than %v", took, c.atLeast, c.less)
			}
			// By now a slow Identity has answered, and its late answer admits nobody.
			time.Sleep(time.Until(started.Add(loopback)))
			// Behind the slow proxy the call reaches Identity only over a connection that was open before.
			if calls := len(env.identity.recorded()) - 1; c.calls >= 0 && calls != c.calls {
				t.Errorf("Identity received %d calls during the failure, want %d", calls, c.calls)
			}
			if recorded := env.projects.recorded(); len(recorded) != 1 {
				t.Errorf("projects received %d requests during the failure", len(recorded)-1)
			}
		})
	}
}

// The sizes of V04: a body and headers far above anything that Identity's contract allows, and the
// bound on the growth of Edge's memory, which ticket 09 wrote down before the first run.
const (
	oversizedBody    = 256 << 20
	oversizedHeaders = 32 << 10
	memoryBound      = 32 << 20
)

// V04: Identity answers with oversized headers or body. Oversized headers refuse the request with
// 502. An oversized body reaches neither the caller nor Edge's memory, because the loopback route
// replaces it: a refusal stays a refusal, and an answer that admits still admits only with the
// token that Identity issued in it (Edge ADR 0006). Edge's memory stays within the bound that was
// written down before the run.
func TestAnOversizedAnswerOfIdentityStaysOutOfEdgesMemoryAndAwayFromTheCaller(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{})
	env.settle(t)
	admitted := len(env.projects.recorded())
	before := env.edge.peakMemory(t)

	env.identity.answers(identityAnswer{status: http.StatusOK, header: http.Header{"X-Oversized": {strings.Repeat("h", oversizedHeaders)}}})
	if got := env.signedInRequest(t).StatusCode; got != http.StatusBadGateway {
		t.Errorf("oversized headers: got %d, want 502", got)
	}

	env.identity.answers(identityAnswer{status: http.StatusUnauthorized, bodyBytes: oversizedBody})
	response := env.signedInRequest(t)
	if body := bodyOf(t, response); response.StatusCode != http.StatusUnauthorized || body != loopbackBody {
		t.Errorf("an oversized body on a refusal: got %d with a body of %d bytes, want 401 with the loopback route's fixed body", response.StatusCode, len(body))
	}
	if recorded := env.projects.recorded(); len(recorded) != admitted {
		t.Errorf("projects received %d requests that the oversized answers refused", len(recorded)-admitted)
	}

	env.identity.answers(identityAnswer{status: http.StatusOK, bodyBytes: oversizedBody})
	response = env.signedInRequest(t)
	if response.StatusCode != stubStatus {
		t.Errorf("an oversized body on an answer that admits: got %d, want the answer of projects", response.StatusCode)
	}
	tokens, recorded := env.identity.issuedTokens(), env.projects.recorded()
	if got := recorded[len(recorded)-1].parsed(t).Header.Get("Authorization"); got != "Bearer "+tokens[len(tokens)-1] {
		t.Errorf("an oversized body on an answer that admits: projects received the Authorization %q, want the token of that answer", got)
	}

	grown := env.edge.peakMemory(t) - before
	t.Logf("Edge took %d MiB of Identity's two bodies, and its peak memory grew by %d KiB", env.identity.bodyBytesTaken()>>20, grown>>10)
	if grown > memoryBound {
		t.Errorf("Edge's peak memory grew by %d MiB, above the bound of %d MiB", grown>>20, memoryBound>>20)
	}
}
