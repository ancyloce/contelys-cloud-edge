//go:build scenario

package scenario

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
	"github.com/ancyloce/contelys-cloud-edge/test/fixture"
)

// These scenarios rehearse the draining of design section 07 with stub instances of one deployable
// on one host, and repeat on the test baseline what the drain relies on. Ticket 24 runs V10 on the
// test bed, which is the run that counts.

// traffic calls a deployable through the internal listener without a pause until it ends, as the
// deployables of an installation do: half of its callers keep their connections to Edge, and half
// open one for each call. It counts the calls that it made and describes each that failed.
type traffic struct {
	made     atomic.Int64
	mu       sync.Mutex
	failures []string
	stop     chan struct{}
	done     sync.WaitGroup
}

// trafficCallers is how many callers of traffic call at once.
const trafficCallers = 4

// startTraffic starts calling slug through edge's internal listener, until the traffic ends or the
// test does.
func startTraffic(t *testing.T, edge *edge, slug application.Slug) *traffic {
	t.Helper()
	url := "https://" + edge.address(t, internalListener) + callPath(slug)
	tr := &traffic{stop: make(chan struct{})}
	uses := [...]connectionUse{keptConnections, aConnectionPerCall}
	for i := range trafficCallers {
		client := edge.internalClient(uses[i%len(uses)])
		tr.done.Go(func() {
			for {
				select {
				case <-tr.stop:
					return
				default:
					tr.call(client, url)
				}
			}
		})
	}
	t.Cleanup(tr.end)
	return tr
}

// call makes one call, and describes it among the failures unless the deployable answered it whole.
func (tr *traffic) call(client *http.Client, url string) {
	tr.made.Add(1)
	failure := ""
	if response, err := client.Get(url); err != nil {
		failure = err.Error()
	} else {
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		switch {
		case err != nil:
			failure = fmt.Sprintf("%d, its body cut off: %v", response.StatusCode, err)
		case response.StatusCode != stubStatus:
			failure = fmt.Sprintf("%d %q", response.StatusCode, body)
		}
	}
	if failure != "" {
		tr.mu.Lock()
		tr.failures = append(tr.failures, time.Now().Format(time.StampMilli)+": "+failure)
		tr.mu.Unlock()
	}
}

// end stops the calls and waits for those in flight.
func (tr *traffic) end() {
	select {
	case <-tr.stop:
	default:
		close(tr.stop)
	}
	tr.done.Wait()
}

// untilReady waits until the readiness endpoint of s answers 200, as a role does after it starts
// an instance, for a stub whose certificate carries its slug.
func untilReady(t *testing.T, ca *fixture.Authority, s *stub) {
	t.Helper()
	client := &http.Client{Timeout: exchangeTimeout, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), ServerName: string(s.slug)},
	}}
	url := "https://127.0.0.1:" + strconv.Itoa(s.port) + s.readiness
	within(t, readinessBound, "the readiness of the instance at port "+strconv.Itoa(s.port), func() bool {
		response, err := client.Get(url)
		if err != nil {
			return false
		}
		response.Body.Close()
		return response.StatusCode == http.StatusOK
	})
}

// readinessBound bounds how long the scenario waits for a restarted instance to report ready.
const readinessBound = 10 * time.Second

// callDuration is how long the instances of the rehearsal take to answer a call, so that calls
// are in flight when an instance drains and when it stops.
const callDuration = 200 * time.Millisecond

// V10, its part for a deployable, rehearsed: the deployable restarts its two instances one at a
// time and drains each before it stops it, and no call through the internal listener fails
// meanwhile. For each instance the scenario takes the role's four steps of section 07: it writes
// the weight 0, renders and confirms; stops the instance, which answers its calls in flight first;
// starts it again and waits until it is ready; and writes the weight 1 back, renders and confirms,
// and waits until Edge reports the instance healthy. The instance stays down until the checks find
// it so, as an instance does whose restart takes longer than the stub's. The instances are
// addressed by IP address, where a rendering keeps the health that the checks found, so that the
// last step waits for the checks to find the restarted instance healthy (step 4 of section 07).
func TestRestartingTheInstancesOfADeployableOneAtATimeFailsNoCall(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	first, second := startStub(t, ca, "projects", "projects"), startStub(t, ca, "projects", "projects")
	instances := []*stub{first, second}
	for _, instance := range instances {
		instance.delay.Store(callDuration)
	}
	installation := setup{ca: ca, stubs: instances}
	out := installation.render(t)
	edge := startEdge(t, ca, out)
	installation.stubsAt = edge.hostGatewayIP(t)
	installation.applied(t, edge, out)
	background := startTraffic(t, edge, "projects")

	restarted := map[*stub]int{}
	for _, instance := range instances {
		instance.drained = true
		installation.applied(t, edge, out)
		instance.shutDown(t)
		untilHealth(t, edge, instance, unhealthy)
		instance.restart(t)
		untilReady(t, ca, instance)
		restarted[instance] = len(instance.recorded())
		instance.drained = false
		installation.applied(t, edge, out)
		untilHealth(t, edge, instance, healthy)
	}
	within(t, activeCheckBound(t), "a call of each restarted instance", func() bool {
		return len(first.recorded()) > restarted[first] && len(second.recorded()) > restarted[second]
	})
	background.end()

	made := background.made.Load()
	t.Logf("%d calls during the two restarts", made)
	if made == 0 {
		t.Fatal("no call was made during the restarts")
	}
	if len(background.failures) != 0 {
		t.Errorf("%d of %d calls failed during the restarts:\n%s", len(background.failures), made, strings.Join(background.failures, "\n"))
	}
}

// The finding of milestone M4, repeated on the test baseline: a weight of 0 takes an instance out
// only while another instance of its upstream serves. Where every instance has the weight 0,
// APISIX still sends every call to the instances, so the weight cannot drain the last one, and
// stopping it would fail its calls. The renderer therefore never writes such a file (section 07);
// here it is edited by hand.
func TestWhenEveryInstanceHasTheWeight0CallsStillReachTheInstances(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	first, second := startStub(t, ca, "projects", "projects"), startStub(t, ca, "projects", "projects")
	out := setup{ca: ca, stubs: []*stub{first, second}}.render(t)
	editRendered(t, out, func(file map[string]any) {
		for _, upstream := range file["upstreams"].([]any) {
			if upstream := upstream.(map[string]any); upstream["id"] == "projects" {
				for _, node := range upstream["nodes"].([]any) {
					node.(map[string]any)["weight"] = 0
				}
			}
		}
	})
	edge := startEdge(t, ca, out)

	const calls = 20
	for range calls {
		if got := edge.internalCall(t, http.MethodGet, callPath("projects"), ""); got.StatusCode != stubStatus {
			t.Errorf("got %d from %q: %q, want the answer of projects", got.StatusCode, got.Header.Get(stubHeader), bodyOf(t, got))
		}
	}
	t.Logf("the instances received %d and %d of %d calls", len(first.recorded()), len(second.recorded()), calls)
	if reached := len(first.recorded()) + len(second.recorded()); reached != calls {
		t.Errorf("the instances received %d of %d calls", reached, calls)
	}
}

// R17 of Edge's plan, with section 07: a rendering changes the version of every upstream, and each
// worker then reconciles the targets of its checker with the upstream's instances on a timer of one
// second. An instance at an IP address keeps its target and the health that the checks found, so
// an instance that is not ready receives no call after a rendering, as before it. At a DNS name a
// worker can add the instance again as healthy, depending on the timing of its timers, so the
// scenario addresses its instances by IP (section 13). The reconcile gives no sign for a target
// that it keeps, so the scenario calls until the active check's bound has passed, well past every
// worker's reconcile.
func TestARenderingKeepsTheHealthThatTheChecksFoundAtAnIPAddress(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	ready, notReady := startStub(t, ca, "projects", "projects"), startStub(t, ca, "projects", "projects")
	installation := setup{ca: ca, stubs: []*stub{ready, notReady}}
	out := installation.render(t)
	edge := startEdge(t, ca, out)
	installation.stubsAt = edge.hostGatewayIP(t)
	installation.applied(t, edge, out)
	takeOut(t, edge, notReady)

	installation.revision = revisionB
	installation.applied(t, edge, out)
	for round, deadline := 1, time.Now().Add(activeCheckBound(t)); time.Now().Before(deadline); round++ {
		if reached := reachedInARound(t, edge, notReady); reached != 0 {
			t.Fatalf("in round %d after the rendering %d of %d calls reached the instance that is not ready",
				round, reached, callsPerWorkerRound)
		}
	}
}
