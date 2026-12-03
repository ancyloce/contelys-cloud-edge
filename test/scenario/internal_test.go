//go:build scenario

package scenario

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
	"github.com/ancyloce/contelys-cloud-edge/test/fixture"
)

// These scenarios show how a deployable calls another through Edge's internal listener (design
// sections 03 and 07): under the target's slug, over TLS that both legs verify, with routing that
// follows the health of the target's instances.

// V12, on the internal listener: a call under the slug of a deployable reaches it over TLS that
// verifies it, without the slug and with its path decoded and normalized, and otherwise as the
// caller sent it: its method, its query, its body and its headers, the caller's Authorization and
// X-Request-Id among them, while Host carries the deployable's name (sections 03 and 06).
func TestACallThroughTheInternalListenerReachesItsDeployableWithoutTheSlugAndOtherwiseAsSent(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	projects := startStub(t, ca, "projects", "projects")
	edge := startEdge(t, ca, setup{ca: ca, stubs: []*stub{projects}}.render(t))

	sent := []string{
		"Authorization: Bearer the-internal-token-of-a-user",
		"X-Request-Id: the-request-id-of-the-caller",
		`If-Match: "7"`,
		"Idempotency-Key: 0b9c3e52-the-key-of-the-caller",
		"Content-Type: application/json",
		"X-Example: kept",
	}
	const body = `{"name":"a project"}`
	for _, c := range []struct{ sent, received string }{
		{"/projects/api/v1/projects/a%2Fb%2Bc;d=e%20f?q=1%2F2&r=%20", "/api/v1/projects/a/b+c;d=e%20f?q=1%2F2&r=%20"},
		{"/projects/api/v1/x/../projects/./7%41", "/api/v1/projects/7A"},
	} {
		before := len(projects.recorded())
		response := edge.internalCall(t, http.MethodPost, c.sent, body, sent...)

		if answer := bodyOf(t, response); response.StatusCode != stubStatus || response.Header.Get(stubHeader) != "projects" || answer != "answer of projects\n" {
			t.Fatalf("POST %s: the stub's answer changed on its way: %d %v %q", c.sent, response.StatusCode, response.Header, answer)
		}
		recorded := projects.recorded()[before]
		request := recorded.parsed(t)
		if recorded.serverName != "projects" || request.Host != "projects" {
			t.Errorf("POST %s: TLS server name %q and Host %q, want the name derived from the slug", c.sent, recorded.serverName, request.Host)
		}
		if request.Method != http.MethodPost || request.RequestURI != c.received {
			t.Errorf("POST %s: projects received %s %s, want POST %s", c.sent, request.Method, request.RequestURI, c.received)
		}
		for _, line := range sent {
			name, value, _ := strings.Cut(line, ": ")
			if got := request.Header.Values(name); len(got) != 1 || got[0] != value {
				t.Errorf("POST %s: %s: got %q, want %q as sent", c.sent, name, got, value)
			}
		}
		if received, _ := io.ReadAll(request.Body); string(received) != body {
			t.Errorf("POST %s: body: got %q, want %q", c.sent, received, body)
		}
	}
}

// Keycloak's back-channel logout reaches Identity through the internal listener like any other
// call (section 07), while Identity's authentication endpoint finds no route there: only Edge
// reaches it, through its loopback listener (section 04). V17 tries the endpoint's other spellings.
func TestTheBackChannelLogoutReachesIdentityThroughTheInternalListenerAndTheAuthenticationEndpointDoesNot(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	identity := startIdentity(t, ca)
	edge := startEdge(t, ca, setup{ca: ca, identityPort: identity.port}.render(t))

	const logout = "logout_token=a-signed-logout-token"
	response := edge.internalCall(t, http.MethodPost, "/identity/internal/v1/back-channel-logout", logout,
		"Content-Type: application/x-www-form-urlencoded")

	if response.StatusCode != stubStatus || response.Header.Get(stubHeader) != string(application.IdentitySlug) {
		t.Errorf("the back-channel logout: got %d %q, want the answer of Identity", response.StatusCode, bodyOf(t, response))
	}
	if recorded := identity.ownRoutes.recorded(); len(recorded) != 1 {
		t.Errorf("Identity received %d calls besides its authentication endpoint, want the logout", len(recorded))
	} else if request := recorded[0].parsed(t); request.Method != http.MethodPost || request.RequestURI != "/internal/v1/back-channel-logout" {
		t.Errorf("Identity received %s %s", request.Method, request.RequestURI)
	}

	path := "/identity" + defaults(t).Identity.AuthenticationPath
	if got := edge.internalCall(t, http.MethodGet, path, "", "Cookie: "+signedIn); got.StatusCode != http.StatusNotFound {
		t.Errorf("GET %s on the internal listener: got %d %q, want Edge's 404", path, got.StatusCode, bodyOf(t, got))
	}
	if recorded := identity.recorded(); len(recorded) != 0 {
		t.Errorf("Identity's authentication endpoint received %d calls through the internal listener", len(recorded))
	}
}

// within polls until holds, for at most d.
func within(t *testing.T, d time.Duration, what string, holds func() bool) {
	t.Helper()
	for deadline := time.Now().Add(d); !holds(); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s did not happen within %v", what, d)
		}
	}
}

// The health that APISIX's checks report for an instance.
const (
	healthy   = "healthy"
	unhealthy = "unhealthy"
)

// healthOf reads from the control listener the health that Edge's checks found for each instance of
// slug's upstream, by the instance's port. It is empty until a call of the upstream started the
// checks, while the listener answers 404. Every worker process of Edge reads and writes the same
// health state.
func (e *edge) healthOf(t *testing.T, slug application.Slug) map[int]string {
	t.Helper()
	response := e.control(t, "/v1/healthcheck/upstreams/"+string(slug))
	body := bodyOf(t, response)
	switch response.StatusCode {
	case http.StatusNotFound:
		return nil
	case http.StatusOK:
	default:
		t.Fatalf("the health of %s's instances: got %d %q", slug, response.StatusCode, body)
	}
	var checker struct {
		Nodes []struct {
			Port   int    `json:"port"`
			Status string `json:"status"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal([]byte(body), &checker); err != nil {
		t.Fatalf("the health of %s's instances: %v in %q", slug, err, body)
	}
	health := map[int]string{}
	for _, node := range checker.Nodes {
		health[node.Port] = node.Status
	}
	return health
}

// activeCheckBound bounds how long the active check takes to find an instance's health: one check
// per success or failure that it counts, one interval apart, an interval for the checker to start
// with the upstream's first call and an interval for the scheduling of the scenario's processes,
// and the check's own timeout.
func activeCheckBound(t *testing.T) time.Duration {
	t.Helper()
	active := defaults(t).HealthChecks.Active
	const startAndScheduling = 2
	checks := max(active.Successes, active.Failures) + startAndScheduling
	return time.Duration(checks)*active.IntervalS.Duration() + active.TimeoutS.Duration()
}

// untilHealth waits until Edge's checks report the instance s with the health status.
func untilHealth(t *testing.T, edge *edge, s *stub, status string) {
	t.Helper()
	within(t, activeCheckBound(t), "the health "+status+" of the instance at port "+strconv.Itoa(s.port), func() bool {
		return edge.healthOf(t, s.slug)[s.port] == status
	})
}

// callsPerWorkerRound is how many calls, each on a connection of its own, reach every one of Edge's
// worker processes but with a small chance: nginx hands each connection to any worker. The
// defaults file starts one worker for each CPU (worker_processes: auto), and with the eight CPUs
// of the workstation a round misses a worker with a chance of about 0.02 %.
const callsPerWorkerRound = 80

// callPath is the path under which a deployable calls slug through the internal listener in these
// scenarios.
func callPath(slug application.Slug) string {
	return "/" + string(slug) + "/api/v1/calls"
}

// reachedInARound sends a round of calls of s's deployable, each of which an instance of the
// deployable must answer, and returns how many of them reached s.
func reachedInARound(t *testing.T, edge *edge, s *stub) int {
	t.Helper()
	before := len(s.recorded())
	for i := range callsPerWorkerRound {
		got := edge.internalCall(t, http.MethodGet, callPath(s.slug), "")
		if got.StatusCode != stubStatus || got.Header.Get(stubHeader) != string(s.slug) {
			t.Fatalf("call %d of %s: got %d from %q: %q, want the answer of an instance of %[2]s",
				i+1, s.slug, got.StatusCode, got.Header.Get(stubHeader), bodyOf(t, got))
		}
	}
	return len(s.recorded()) - before
}

// untilEveryWorkerAvoids sends rounds of calls of s's deployable until a round reaches s no more,
// and returns how many calls reached s meanwhile. A worker process starts the checks of an upstream
// with its own first call of it, about a second later, and until then sends calls to every
// instance, so a round that avoids an unhealthy s shows that every worker checks the upstream (R17
// of Edge's plan).
func untilEveryWorkerAvoids(t *testing.T, edge *edge, s *stub) int {
	t.Helper()
	start := len(s.recorded())
	within(t, activeCheckBound(t), "a round of calls that avoids the instance at port "+strconv.Itoa(s.port), func() bool {
		return reachedInARound(t, edge, s) == 0
	})
	return len(s.recorded()) - start
}

// takeOut makes s not ready and calls its deployable, which starts Edge's checks of the upstream
// where no call started them yet, and waits until the checks find s unhealthy and every worker's
// calls avoid it. It returns how many calls of the rounds reached s meanwhile.
func takeOut(t *testing.T, edge *edge, s *stub) int {
	t.Helper()
	s.notReady.Store(true)
	edge.internalCall(t, http.MethodGet, callPath(s.slug), "")
	untilHealth(t, edge, s, unhealthy)
	return untilEveryWorkerAvoids(t, edge, s)
}

// everyWorkerChecks makes every worker process of Edge check the upstream of s, which is ready and
// has another instance that is ready: it takes s out of readiness until every worker's calls avoid
// it, and puts it back once the checks find it healthy again.
func everyWorkerChecks(t *testing.T, edge *edge, s *stub) {
	t.Helper()
	takeOut(t, edge, s)
	s.notReady.Store(false)
	untilHealth(t, edge, s, healthy)
}

// R17 of Edge's plan: Edge checks no instance of a deployable before the first call of it. Here the
// first call of billing starts the checks of billing alone.
func TestEdgeChecksNoInstanceOfADeployableBeforeItsFirstCall(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	projects, billing := startStub(t, ca, "projects", "projects"), startStub(t, ca, "billing", "billing")
	edge := startEdge(t, ca, setup{ca: ca, stubs: []*stub{projects, billing}}.render(t))

	edge.internalCall(t, http.MethodGet, callPath("billing"), "")
	within(t, activeCheckBound(t), "a check of billing", billing.probed)

	if projects.probed() || len(edge.healthOf(t, "projects")) != 0 {
		t.Errorf("Edge checked projects %d times before its first call", len(projects.probes.recorded()))
	}
}

// Section 07: an instance that is not ready receives no call once the active check of its upstream
// has found it so, while another instance is ready. Each worker process of Edge starts the checks
// with its own first call of the upstream, so until every worker has called it, calls can still
// reach the instance that is not ready (R17 of Edge's plan). The health state itself is shared by
// the workers.
func TestAnInstanceThatIsNotReadyReceivesNoCallOnceItsUpstreamWasChecked(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	ready, notReady := startStub(t, ca, "projects", "projects"), startStub(t, ca, "projects", "projects")
	notReady.notReady.Store(true)
	edge := startEdge(t, ca, setup{ca: ca, stubs: []*stub{ready, notReady}}.render(t))

	t.Logf("while the workers started their checks, the instance that is not ready received %d calls", takeOut(t, edge, notReady))

	if got := reachedInARound(t, edge, notReady); got != 0 {
		t.Errorf("the instance that is not ready received %d of %d calls once every worker checked it", got, callsPerWorkerRound)
	}
}

// V10, its last part, rehearsed for ticket 24: after an instance stops without draining, a call to
// it answers 502, the passive check takes the instance out at that answer, and no call reaches it
// afterwards, before the active check could have found it (section 07). This confirms on the test
// baseline that a failed connection reaches the passive check as a 502 (section 13).
func TestAnInstanceThatStopsWithoutDrainingAnswers502UntilThePassiveCheckTakesItOut(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	serving, stopping := startStub(t, ca, "projects", "projects"), startStub(t, ca, "projects", "projects")
	edge := startEdge(t, ca, setup{ca: ca, stubs: []*stub{serving, stopping}}.render(t))
	everyWorkerChecks(t, edge, stopping)

	stopping.stop()
	stopped := time.Now()
	const answeredInARow = 40
	var badGateways, calls int
	var lastBadGateway time.Duration
	for answered := 0; answered < answeredInARow; calls++ {
		switch got := edge.internalCall(t, http.MethodGet, callPath("projects"), ""); got.StatusCode {
		case http.StatusBadGateway:
			badGateways, answered, lastBadGateway = badGateways+1, 0, time.Since(stopped)
		case stubStatus:
			answered++
		default:
			t.Fatalf("call %d after the stop: got %d %q", calls+1, got.StatusCode, bodyOf(t, got))
		}
	}

	t.Logf("%d of %d calls after the stop answered 502, the last %v after it", badGateways, calls, lastBadGateway.Round(time.Millisecond))
	if badGateways == 0 {
		t.Error("no call to the stopped instance answered 502")
	}
	// The active check needs its failures, one interval apart, to find the stopped instance.
	if interval := defaults(t).HealthChecks.Active.IntervalS.Duration(); lastBadGateway >= interval {
		t.Errorf("calls answered 502 for %v after the stop, as long as the active check needs at least", lastBadGateway)
	}
	if got := edge.healthOf(t, "projects")[stopping.port]; got != unhealthy {
		t.Errorf("the stopped instance is reported %q", got)
	}
}

// Section 07: APISIX's passive check counts the status that the caller receives, so an instance
// that answers a call 502 itself, as one does that relays a failed call of its own, is taken out
// like one that Edge cannot reach, and only the active check brings it back.
func TestAnInstanceThatAnswers502ItselfIsTakenOutUntilTheActiveCheckFindsItReady(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	other, relaying := startStub(t, ca, "projects", "projects"), startStub(t, ca, "projects", "projects")
	edge := startEdge(t, ca, setup{ca: ca, stubs: []*stub{other, relaying}}.render(t))
	everyWorkerChecks(t, edge, relaying)

	relaying.fault.Store(relaysFailures)
	within(t, activeCheckBound(t), "a call that the relaying instance answers", func() bool {
		return edge.internalCall(t, http.MethodGet, callPath("projects"), "").StatusCode == http.StatusBadGateway
	})
	if got := edge.healthOf(t, "projects")[relaying.port]; got != unhealthy {
		t.Fatalf("after its own 502 the instance is reported %q, want %q", got, unhealthy)
	}
	relaying.fault.Store(answersCalls)
	out := time.Now()
	untilHealth(t, edge, relaying, healthy)
	t.Logf("the instance was out for %v after its own 502", time.Since(out).Round(100*time.Millisecond))
}

// When none of a deployable's instances is ready, APISIX sends calls to all of them, whatever the
// checks found, and no built-in setting keeps the calls away: its balancer keeps every instance
// when none is healthy. Issue 07 of the phase 1 platform therefore records the exception to its
// requirement that an unhealthy instance receive no new calls (F15 of Edge's plan). Every worker
// checks the upstream before the last instance stops being ready, so that no worker sends the calls
// for want of a check.
func TestWhenNoInstanceIsReadyCallsReachEveryInstance(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	first, second := startStub(t, ca, "projects", "projects"), startStub(t, ca, "projects", "projects")
	second.notReady.Store(true)
	edge := startEdge(t, ca, setup{ca: ca, stubs: []*stub{first, second}}.render(t))
	takeOut(t, edge, second)

	first.notReady.Store(true)
	untilHealth(t, edge, first, unhealthy)
	before := []int{len(first.recorded()), len(second.recorded())}
	for i := range callsPerWorkerRound {
		if got := edge.internalCall(t, http.MethodGet, callPath("projects"), ""); got.StatusCode != stubStatus {
			t.Fatalf("call %d: got %d %q, want the answer of an instance that is not ready", i+1, got.StatusCode, bodyOf(t, got))
		}
	}
	if len(first.recorded()) == before[0] || len(second.recorded()) == before[1] {
		t.Errorf("of %d calls the instances received %d and %d, want calls at both", callsPerWorkerRound,
			len(first.recorded())-before[0], len(second.recorded())-before[1])
	}
}

// An instance addressed by its IP address is checked under the name that Edge sends as Host: the
// active check sends the upstream's name as Host and as the TLS server name, and verifies the
// instance's certificate against it, so the check needs no name of its own (section 07). An
// instance whose certificate carries another name of the installation fails the check before any
// request.
func TestTheActiveCheckOfAnInstanceAtAnIPAddressVerifiesItUnderTheUpstreamsName(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	right := startStub(t, ca, "projects", "projects")
	impostor := startStub(t, ca, "projects", "billing-entitlements") // a valid certificate of the installation
	current := setup{ca: ca, stubs: []*stub{right, impostor}}
	out := current.render(t)
	edge := startEdge(t, ca, out)
	current.stubsAt = edge.hostGatewayIP(t)
	current.applied(t, edge, out)

	edge.internalCall(t, http.MethodGet, callPath("projects"), "")
	untilHealth(t, edge, impostor, unhealthy)
	within(t, activeCheckBound(t), "a check of the instance at "+current.stubsAt, right.probed)

	probe := right.probes.recorded()[0]
	request := probe.parsed(t)
	if probe.serverName != "projects" || request.Host != "projects" || request.URL.Path != defaults(t).HealthChecks.ReadinessPath {
		t.Errorf("the check of the instance at %s: TLS server name %q, Host %q, path %q; want the upstream's name and the readiness path",
			current.stubsAt, probe.serverName, request.Host, request.URL.Path)
	}
	if impostor.probed() {
		t.Errorf("the check reached the instance whose certificate carries another name %d times", len(impostor.probes.recorded()))
	}
}

// Edge never retries a call (section 06): a call that an instance fails reaches that instance once
// and no other, and the caller receives 502. The call is a GET, which nginx would retry at the next
// instance on its own.
func TestACallThatAnInstanceFailsIsNeverRetried(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	failing, other := startStub(t, ca, "projects", "projects"), startStub(t, ca, "projects", "projects")
	failing.fault.Store(dropsCalls)
	edge := startEdge(t, ca, setup{ca: ca, stubs: []*stub{failing, other}}.render(t))

	const attempts = 10
	var statuses []int
	for i := range attempts {
		marker := "X-Call: " + strconv.Itoa(i)
		if got := edge.internalCall(t, http.MethodGet, callPath("projects"), "", marker).StatusCode; got != http.StatusBadGateway {
			statuses = append(statuses, got)
			continue
		}
		if got := callsMarked(t, failing, marker); got != 1 {
			t.Errorf("the failing instance received the failed call %d times, want once", got)
		}
		if got := callsMarked(t, other, marker); got != 0 {
			t.Errorf("the other instance received the failed call %d times: Edge retried it", got)
		}
		return
	}
	t.Fatalf("none of %d calls answered 502: they answered %v, while the failing instance received %d of them",
		attempts, statuses, len(failing.recorded()))
}

// callsMarked counts the calls that s received with the header line marker.
func callsMarked(t *testing.T, s *stub, marker string) int {
	t.Helper()
	name, value, _ := strings.Cut(marker, ": ")
	count := 0
	for _, recorded := range s.recorded() {
		if recorded.parsed(t).Header.Get(name) == value {
			count++
		}
	}
	return count
}

// V18: a caller reaches the internal listener, and Edge reaches an upstream, where the peer's
// certificate does not verify, and each connection fails. Here the caller, Edge and the upstream
// share one host, the Docker host of the scenario, and Edge reaches the upstream at the host's own
// gateway address. The caller's leg shows that the listener serves Edge's own certificate, which
// the caller verifies.
func TestAConnectionWhosePeersCertificateDoesNotVerifyFailsOnBothLegs(t *testing.T) {
	t.Parallel()
	t.Run("a caller whose trust store does not hold the issuer of Edge's certificate", func(t *testing.T) {
		t.Parallel()
		ca := fixture.NewAuthority(t)
		projects := startStub(t, ca, "projects", "projects")
		edge := startEdge(t, ca, setup{ca: ca, stubs: []*stub{projects}, edgeIssuer: fixture.NewAuthority(t)}.render(t))

		conn, err := dialTLS(edge.address(t, internalListener),
			&tls.Config{RootCAs: ca.Pool(), ServerName: string(application.EdgeSlug)})
		if err == nil {
			conn.Close()
			t.Fatal("the caller's TLS handshake with the internal listener succeeded")
		}
		var unknown x509.UnknownAuthorityError
		if !errors.As(err, &unknown) {
			t.Errorf("the handshake failed with %v, want an unknown authority", err)
		}
		if len(projects.recorded()) != 0 {
			t.Errorf("projects received %d calls", len(projects.recorded()))
		}
	})
	for _, c := range []struct {
		name   string
		start  func(t *testing.T, ca *fixture.Authority) *stub
		reason string
	}{
		{"an upstream whose certificate another authority issued", func(t *testing.T, _ *fixture.Authority) *stub {
			return startStub(t, fixture.NewAuthority(t), "projects", "projects")
		}, "another authority"},
		{"an upstream whose certificate carries another name of the installation", func(t *testing.T, ca *fixture.Authority) *stub {
			return startStub(t, ca, "projects", "billing-entitlements")
		}, "another name"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ca := fixture.NewAuthority(t)
			upstream := c.start(t, ca)
			edge := startEdge(t, ca, setup{ca: ca, stubs: []*stub{upstream}}.render(t))

			if got := edge.internalCall(t, http.MethodGet, callPath("projects"), ""); got.StatusCode != http.StatusBadGateway {
				t.Errorf("a call to an upstream with a certificate of %s: got %d %q, want 502", c.reason, got.StatusCode, bodyOf(t, got))
			}
			if recorded := upstream.recorded(); len(recorded) != 0 {
				t.Errorf("the upstream received %d calls over a connection that should not verify", len(recorded))
			}
		})
	}
}
