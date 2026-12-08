//go:build scenario

package scenario

import (
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
	"github.com/ancyloce/contelys-cloud-edge/test/fixture"
)

// Ticket 25 proves the rows of design section 06, "Errors that Edge generates", and of section 08,
// "Dependency failures", that no other scenario proves. Each test names its row.

// headerLineLimit is the longest request line or header line that Edge reads: the size of nginx's
// large_client_header_buffers in Edge's config.yaml.
const headerLineLimit = 16 << 10

// Section 06, rows 400 and 414: a request that nginx cannot read is refused before any route, and
// reaches no domain service. A header line without a colon and a header line above the size limit
// give 400, and a request line above the size limit gives 414.
func TestARequestThatEdgeCannotReadIsRefusedWith400Or414AndReachesNoDomainService(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	projects := startStub(t, ca, "projects", "projects")
	edge := startEdge(t, ca, setup{
		ca: ca, stubs: []*stub{projects}, fragments: map[application.Slug]string{"projects": projectsFragment},
	}.render(t))
	if got := edge.rawGet(t, externalListener, "/api/v1/projects"); got.StatusCode != stubStatus {
		t.Fatalf("a well-formed request: got %d, want the stub's %d", got.StatusCode, stubStatus)
	}
	reached := len(projects.recorded())

	for _, c := range []struct {
		name        string
		target      string
		headerLines []string
		want        int
	}{
		{"a header line without a colon", "/api/v1/projects", []string{"NoColonInThisLine"}, http.StatusBadRequest},
		{"a header line above the size limit", "/api/v1/projects",
			[]string{"X-Long: " + strings.Repeat("h", headerLineLimit+1)}, http.StatusBadRequest},
		{"a request line above the size limit", "/api/v1/projects/" + strings.Repeat("p", headerLineLimit+1), nil,
			http.StatusRequestURITooLong},
	} {
		if got := edge.rawGet(t, externalListener, c.target, c.headerLines...); got.StatusCode != c.want {
			t.Errorf("%s: got %d %q, want %d", c.name, got.StatusCode, bodyOf(t, got), c.want)
		}
	}
	if got := len(projects.recorded()); got != reached {
		t.Errorf("projects received %d requests that Edge refused", got-reached)
	}
}

// Section 06, row 502: a domain service that answers with a malformed header line, or with headers
// above what Edge reads of an answer, gets the caller Edge's 502, and none of what the domain
// service sent.
func TestAnAnswerThatEdgeCannotReadGivesTheCaller502(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		fault stubFault
	}{
		{"an answer with a malformed header line", answersMalformed},
		{"an answer whose headers are above the limit", answersOversizedHeaders},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ca := fixture.NewAuthority(t)
			projects := startStub(t, ca, "projects", "projects")
			edge := startEdge(t, ca, setup{
				ca: ca, stubs: []*stub{projects}, fragments: map[application.Slug]string{"projects": projectsFragment},
			}.render(t))
			projects.fault.Store(c.fault)

			got := edge.get(t, externalListener, "/api/v1/projects", nil)
			if got.StatusCode != http.StatusBadGateway || got.Header.Get(stubHeader) != "" || got.Header.Get("X-Oversized") != "" {
				t.Errorf("got %d from %q, %q, want Edge's own 502", got.StatusCode, got.Header.Get(stubHeader),
					bodyOf(t, got))
			}
			if len(projects.recorded()) == 0 {
				t.Errorf("projects received no request, so the call never reached its answer")
			}
		})
	}
}

// Section 06, row 504: a domain service that does not answer within the read timeout of its route's
// traffic class gets the caller 504, once that timeout has passed. The route of projects is of the
// class api.
func TestADomainServiceThatAnswersAfterItsTimeoutGivesTheCaller504(t *testing.T) {
	t.Parallel()
	timeout := defaults(t).TrafficClasses.API.UpstreamTimeoutsMS.Read.Duration()
	// The stub answers lateBy after the timeout, the client waits until patience after it, and the
	// answer comes within early before the timeout, since a timer may fire a little early, or late
	// after it, a margin for a loaded machine.
	const (
		lateBy   = 5 * time.Second
		patience = 20 * time.Second
		early    = 50 * time.Millisecond
		late     = 5 * time.Second
	)
	ca := fixture.NewAuthority(t)
	projects := startStub(t, ca, "projects", "projects")
	edge := startEdge(t, ca, setup{
		ca: ca, stubs: []*stub{projects}, fragments: map[application.Slug]string{"projects": projectsFragment},
	}.render(t))
	projects.delay.Store(timeout + lateBy)

	client := edge.client(t, externalListener)
	client.Timeout = timeout + patience
	started := time.Now()
	response, err := client.Get("https://" + fixture.ApplicationHostname + "/api/v1/projects")
	if err != nil {
		t.Fatal(err)
	}
	took := time.Since(started)
	_, _ = io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusGatewayTimeout {
		t.Errorf("got %d, want 504", response.StatusCode)
	}
	if took < timeout-early || took >= timeout+late {
		t.Errorf("the answer took %v, want about the read timeout, %v", took, timeout)
	}
}

// Section 08, row "Every instance of a domain service is down": its routes answer 502, at every
// worker process, while the routes of other deployables keep answering.
func TestWhenEveryInstanceOfADeployableIsDownItsRoutesAnswer502(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	first, second := startStub(t, ca, "projects", "projects"), startStub(t, ca, "projects", "projects")
	authoring := startStub(t, ca, application.AuthoringSlug, string(application.AuthoringSlug))
	edge := startEdge(t, ca, setup{
		ca: ca, stubs: []*stub{first, second, authoring},
		fragments: map[application.Slug]string{"projects": projectsFragment, application.AuthoringSlug: authoringFragment},
	}.render(t))
	if got := edge.get(t, externalListener, "/api/v1/projects", nil); got.StatusCode != stubStatus {
		t.Fatalf("before the instances stop: got %d, want the stub's %d", got.StatusCode, stubStatus)
	}

	first.stop()
	second.stop()
	for i := range callsPerWorkerRound {
		got := edge.get(t, externalListener, "/api/v1/projects", nil)
		if got.StatusCode != http.StatusBadGateway || got.Header.Get(stubHeader) != "" {
			t.Fatalf("call %d: got %d from %q, %q, want Edge's own 502", i+1, got.StatusCode,
				got.Header.Get(stubHeader), bodyOf(t, got))
		}
	}
	if got := edge.get(t, externalListener, "/a-page-of-the-app", nil); got.StatusCode != stubStatus ||
		got.Header.Get(stubHeader) != string(application.AuthoringSlug) {
		t.Errorf("Authoring's route: got %d from %q, %q, want Authoring's answer", got.StatusCode,
			got.Header.Get(stubHeader), bodyOf(t, got))
	}
}

// Section 08, row "Identity cannot be reached": while Identity refuses connections or answers
// nothing, the anonymous routes of other deployables keep answering, and the instance stays live
// and ready, so an Identity outage never restarts Edge or takes it out of the load balancer. The
// authenticated route answers as section 04 says, which shows that Identity is out of reach.
func TestWhileIdentityCannotBeReachedEdgeStaysReadyAndItsAnonymousRoutesAnswer(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name          string
		fault         fault
		authenticated int
	}{
		{"Identity refuses connections", refusesConnections, http.StatusBadGateway},
		{"Identity answers nothing", answersNothing, http.StatusServiceUnavailable},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			env := startEnvironment(t, options{})
			env.identityProxy.inject(c.fault, 0)

			if got := env.signedInRequest(t).StatusCode; got != c.authenticated {
				t.Fatalf("the authenticated route: got %d, want %d", got, c.authenticated)
			}
			if got := env.edge.get(t, externalListener, "/a-page-of-the-app", nil); got.StatusCode != stubStatus ||
				got.Header.Get(stubHeader) != string(application.AuthoringSlug) {
				t.Errorf("Authoring's anonymous route: got %d from %q, want Authoring's answer",
					got.StatusCode, got.Header.Get(stubHeader))
			}
			// Liveness: the control listener answers. Readiness: the fixed-response route answers
			// with the loaded revision (section 08).
			if got := env.edge.control(t, "/v1/healthcheck"); got.StatusCode != http.StatusOK {
				t.Errorf("liveness: got %d, want 200", got.StatusCode)
			}
			ready := env.edge.internalGet(t, "/edge/revision")
			if body := bodyOf(t, ready); ready.StatusCode != http.StatusOK || !strings.Contains(body, fixture.Revision) {
				t.Errorf("readiness: got %d %q, want 200 with the revision %s", ready.StatusCode, body, fixture.Revision)
			}
		})
	}
}

// Section 08, row "Git or Ansible is unavailable": an instance reads nothing at run time but the
// files that its deployment mounts, its config.yaml, its trust store and its rendered routes, so
// without a rendering it keeps serving the revision that it applied and confirms it, poll after
// poll.
func TestWithoutARenderingEdgeKeepsServingTheRevisionThatItApplied(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	projects := startStub(t, ca, "projects", "projects")
	s := setup{ca: ca, stubs: []*stub{projects}, fragments: map[application.Slug]string{"projects": projectsFragment}}
	out := s.render(t)
	edge := startEdge(t, ca, out)

	inspected, err := edge.container.Inspect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var mounted []string
	for _, m := range inspected.Mounts {
		mounted = append(mounted, m.Destination)
	}
	slices.Sort(mounted)
	want := []string{application.TrustStorePath, "/etc/edge/routes", "/usr/local/apisix/conf/config.yaml"}
	slices.Sort(want)
	if !slices.Equal(mounted, want) {
		t.Errorf("the instance mounts %v, want its rendered files and its trust store alone, %v", mounted, want)
	}

	// APISIX checks its file once per polling interval; three polls change nothing.
	for poll := range 3 {
		time.Sleep(pollingInterval)
		edge.confirmed(t, out, edgeAddress, s.renderedRevision())
		if got := edge.get(t, externalListener, "/api/v1/projects", nil); got.StatusCode != stubStatus {
			t.Fatalf("poll %d: got %d %q, want the stub's %d", poll+1, got.StatusCode, bodyOf(t, got), stubStatus)
		}
	}
}
