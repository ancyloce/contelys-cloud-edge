//go:build scenario

// Package scenario holds Edge's verification scenarios (Edge detailed design, section 11). Each
// scenario renders its own files with the edge command, starts the image that the image target
// built, and drives Edge at its listeners against stubs that run in this test process (Edge ADR
// 0002). testcontainers-go removes the containers, also when a run crashes, and the keys of the
// throwaway certificate authority live only in memory and in temporary directories outside the
// repository.
package scenario

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
	"github.com/testcontainers/testcontainers-go/wait"
	"go.yaml.in/yaml/v3"

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
	"github.com/ancyloce/contelys-cloud-edge/internal/infrastructure"
	"github.com/ancyloce/contelys-cloud-edge/test/fixture"
)

const (
	// image is the image that the image target built. The renderer's trial load starts it too.
	image       = fixture.Image
	edgeAddress = "edge-1"
	// The container reaches the stubs in this process through Docker's host gateway.
	hostGateway = "host.docker.internal"
)

// Edge's listeners, named by the container port that each listens on.
const (
	externalListener = "9443/tcp"
	internalListener = "9444/tcp"
	controlListener  = "9090/tcp"
	// adminAPI is where APISIX's Admin API would listen; file-driven mode opens no listener there.
	adminAPI = "9180/tcp"
)

// edgeCommand is the edge command, built once for the run, which renders every scenario's files
// through its command line.
var edgeCommand string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "edge-scenario-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	edgeCommand = filepath.Join(dir, "edge")
	build := exec.Command("go", "build", "-o", edgeCommand, "github.com/ancyloce/contelys-cloud-edge/cmd/edge")
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "build the edge command:", err)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// The stub's answer, which a scenario expects to return to the client unchanged.
const (
	stubStatus = http.StatusAccepted
	stubHeader = "X-Stub-Answer"
)

// stub is an upstream in this process. It answers every request over TLS with a certificate for one
// name, and records each request byte for byte as it arrived after TLS, with the name that the
// caller asked for in the TLS handshake.
type stub struct {
	recorder
	slug application.Slug
	port int
	// identity, when set, is the Identity whose internal tokens this stub verifies, as a domain
	// service does: it refuses a request that carries none of them.
	identity *identityStub
	// proxy, when set, stands between Edge and this stub and injects failures.
	proxy *faultProxy
	// echoes makes the stub a WebSocket echo upstream: it upgrades a handshake that it admits and
	// sends every frame back.
	echoes bool
	// readiness is the path of the readiness endpoint, which Edge's active health check calls. The
	// stub answers it apart from its record, ready unless notReady holds, and keeps the calls in
	// probes, so that a scenario counts its own calls alone.
	readiness string
	notReady  atomic.Bool
	probes    recorder
	// fault is how the stub fails each call that it records: answersCalls unless a scenario sets
	// another.
	fault atomicOf[stubFault]
	// drained gives the stub the weight 0 in the instances file, which a deployable's role writes
	// to drain an instance (section 07).
	drained bool
	// delay holds every call that long before the stub answers it, so that calls are in flight
	// when the stub stops.
	delay atomicOf[time.Duration]
	// config is the TLS configuration of the stub's server, which serves again after a restart.
	config *tls.Config
	server *http.Server
}

// stubFault is how a stub fails a call that it recorded, as an instance can.
type stubFault int64

const (
	// answersCalls answers the call.
	answersCalls stubFault = iota
	// dropsCalls closes the connection of the call without answering, so that Edge answers
	// the call 502.
	dropsCalls
	// relaysFailures answers the call 502 itself, as an instance does that relays a failed
	// call of its own.
	relaysFailures
	// answersMalformed answers the call with a status line and a header line without a colon, so
	// that Edge answers the call 502. An answer without a status line would pass through instead:
	// nginx reads it as an answer of HTTP/0.9 (ticket 25).
	answersMalformed
	// answersOversizedHeaders answers the call with headers of oversizedHeaders bytes, above
	// what Edge reads of an answer's headers, so that Edge answers the call 502.
	answersOversizedHeaders
)

// atomicOf holds a value that the stub's handlers read while a scenario sets it.
type atomicOf[T ~int64] struct{ value atomic.Int64 }

// Load returns the value.
func (a *atomicOf[T]) Load() T { return T(a.value.Load()) }

// Store sets the value.
func (a *atomicOf[T]) Store(value T) { a.value.Store(int64(value)) }

// stop stops the stub's server and closes its connections, as an instance that stops does: a
// connection to its port is then refused.
func (s *stub) stop() {
	s.server.Close()
}

// shutDown stops the stub as the shared service library stops an instance on SIGTERM: it accepts
// no more connections, closes the idle ones and answers the calls in flight, for at most
// libraryShutdownBound.
func (s *stub) shutDown(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), libraryShutdownBound)
	defer cancel()
	if err := s.server.Shutdown(ctx); err != nil {
		t.Fatalf("the instance at port %d did not stop in time: %v", s.port, err)
	}
}

// libraryShutdownBound is how long an instance built from the shared service library's template
// answers its calls in flight after SIGTERM before it stops (design section 07).
const libraryShutdownBound = 10 * time.Second

// restart serves the stub again on its port after a stop, as an instance does that starts again.
func (s *stub) restart(t *testing.T) {
	t.Helper()
	_, s.server = serveOn(t, s.config, s.port, s.answer)
}

// weight is the stub's weight in the instances file: 0 while it drains, and 1 to serve.
func (s *stub) weight() int {
	if s.drained {
		return 0
	}
	return 1
}

// probed reports whether the stub received a call of its readiness endpoint.
func (s *stub) probed() bool { return len(s.probes.recorded()) > 0 }

// reachedAt is the port at which Edge reaches the stub: its proxy's, when it has one.
func (s *stub) reachedAt() int {
	if s.proxy != nil {
		return s.proxy.port
	}
	return s.port
}

// answerAs writes the answer of the stub of the deployable slug.
func answerAs(w http.ResponseWriter, slug application.Slug) {
	w.Header().Set(stubHeader, string(slug))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(stubStatus)
	fmt.Fprintf(w, "answer of %s\n", slug)
}

// recorder keeps the requests that a stub received.
type recorder struct {
	mu       sync.Mutex
	requests []recordedRequest
}

// record reads the request to its end and keeps it as its connection read it, byte for byte.
func (rec *recorder) record(r *http.Request) {
	io.Copy(io.Discard, r.Body)
	conn := r.Context().Value(connectionKey{}).(*recordingConn)
	request := recordedRequest{raw: conn.take(), serverName: conn.ConnectionState().ServerName}
	rec.mu.Lock()
	rec.requests = append(rec.requests, request)
	rec.mu.Unlock()
}

// recorded are the requests that the stub received so far.
func (rec *recorder) recorded() []recordedRequest {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return append([]recordedRequest(nil), rec.requests...)
}

// stubRefusal is what a stub answers a request without an internal token of its Identity.
const stubRefusal = http.StatusUnauthorized

type recordedRequest struct {
	raw        []byte
	serverName string
}

// lines cuts the recorded bytes into the request line, the header lines in their order, and the
// body.
func (r recordedRequest) lines(t *testing.T) (string, []string, string) {
	t.Helper()
	head, body, found := strings.Cut(string(r.raw), "\r\n\r\n")
	if !found {
		t.Fatalf("the recorded request has no end of its header: %q", r.raw)
	}
	lines := strings.Split(head, "\r\n")
	return lines[0], lines[1:], body
}

// parsed reads the recorded bytes back as a request.
func (r recordedRequest) parsed(t *testing.T) *http.Request {
	t.Helper()
	request, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(r.raw)))
	if err != nil {
		t.Fatalf("the recorded bytes are not a request: %v\n%s", err, r.raw)
	}
	return request
}

// startStub starts a stub for the deployable slug that presents a certificate for certificateName.
func startStub(t *testing.T, ca *fixture.Authority, slug application.Slug, certificateName string) *stub {
	t.Helper()
	return startStubVerifying(t, ca, slug, certificateName, nil)
}

// startStubVerifying starts a stub that refuses a request without an internal token of identity.
func startStubVerifying(t *testing.T, ca *fixture.Authority, slug application.Slug, certificateName string, identity *identityStub) *stub {
	t.Helper()
	return serveStub(t, ca, certificateName, &stub{slug: slug, identity: identity})
}

// startEchoStub starts the WebSocket echo upstream that stands in for a deployable with live
// connections, as Collaboration is. It records every handshake byte for byte, refuses one without
// an internal token of identity, as a domain service verifies the token at connect, and sends
// every frame of an admitted connection back.
func startEchoStub(t *testing.T, ca *fixture.Authority, slug application.Slug, identity *identityStub) *stub {
	t.Helper()
	return serveStub(t, ca, string(slug), &stub{slug: slug, identity: identity, echoes: true})
}

// serveStub starts the server of a stub, with a certificate for certificateName, from ca. Its
// readiness endpoint has the path of the defaults file, which the active health check calls.
func serveStub(t *testing.T, ca *fixture.Authority, certificateName string, s *stub) *stub {
	t.Helper()
	_, _, pair := ca.Issue(t, certificateName)
	s.readiness = defaults(t).HealthChecks.ReadinessPath
	s.config = &tls.Config{Certificates: []tls.Certificate{pair}}
	s.port, s.server = serveOn(t, s.config, 0, s.answer)
	return s
}

// serve starts a TLS server in this process whose connections record what they read, and returns
// its port, which the container reaches through the host gateway.
func serve(t *testing.T, config *tls.Config, handler http.HandlerFunc) int {
	t.Helper()
	port, _ := serveOn(t, config, 0, handler)
	return port
}

// serveOn is serve on port, or on any free port for 0, that also returns the server.
func serveOn(t *testing.T, config *tls.Config, port int, handler http.HandlerFunc) (int, *http.Server) {
	t.Helper()
	listener, err := net.Listen("tcp", "0.0.0.0:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{
		Handler: handler,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connectionKey{}, c)
		},
		ReadHeaderTimeout: 10 * time.Second,
	}
	go server.Serve(&recordingListener{Listener: listener, config: config})
	t.Cleanup(func() { server.Close() })
	return listener.Addr().(*net.TCPAddr).Port, server
}

type connectionKey struct{}

func (s *stub) answer(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == s.readiness {
		s.probes.record(r)
		if s.notReady.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		return
	}
	s.record(r)
	time.Sleep(s.delay.Load())
	switch s.fault.Load() {
	case dropsCalls:
		if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
			conn.Close()
		}
		return
	case relaysFailures:
		w.Header().Set(stubHeader, string(s.slug))
		w.WriteHeader(http.StatusBadGateway)
		return
	case answersMalformed:
		if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nNoColonInThisLine\r\n\r\n")
			conn.Close()
		}
		return
	case answersOversizedHeaders:
		w.Header().Set("X-Oversized", strings.Repeat("h", oversizedHeaders))
		answerAs(w, s.slug)
		return
	}
	if s.identity != nil && !s.identity.issued(r.Header.Get("Authorization")) {
		w.WriteHeader(stubRefusal)
		return
	}
	if s.echoes {
		s.echo(w, r)
		return
	}
	answerAs(w, s.slug)
}

// echo upgrades the request to a WebSocket connection and sends every frame back until the
// connection closes. The handshake comes from the application origin, which Edge alone lets pass.
func (s *stub) echo(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: []string{fixture.ApplicationHostname}})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(-1) // a frame of live editing may be larger than the library's own limit
	for {
		kind, frame, err := conn.Read(r.Context())
		if err != nil {
			return
		}
		if err := conn.Write(r.Context(), kind, frame); err != nil {
			return
		}
	}
}

// recordingListener ends TLS and hands the server connections that record what they read.
type recordingListener struct {
	net.Listener
	config *tls.Config
}

func (l *recordingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &recordingConn{Conn: tls.Server(conn, l.config)}, nil
}

type recordingConn struct {
	*tls.Conn
	mu   sync.Mutex
	read []byte
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.read = append(c.read, p[:n]...)
	c.mu.Unlock()
	return n, err
}

// take returns the bytes read since the last call.
func (c *recordingConn) take() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	taken := c.read
	c.read = nil
	return taken
}

// setup is the renderer's input for one scenario.
type setup struct {
	ca                    *fixture.Authority
	stubs                 []*stub
	fragments             map[application.Slug]string
	loadBalancerAddresses []string
	// collectorAddresses are the addresses of the telemetry collectors that the installation file
	// lists, which the metrics route admits.
	collectorAddresses []string
	// identityPort is the port at which Edge reaches Identity through the host gateway. Without it
	// the installation has no Identity. keycloakPort is the same for Keycloak.
	identityPort, keycloakPort int
	// revision is the configuration revision, fixture.Revision unless set, and edges are the
	// addresses of the Edge instances, edgeAddress alone unless set.
	revision string
	edges    []string
	// stubsAt is the address of every stub in the instances file, gatewayIP unless set.
	stubsAt string
	// edgeIssuer, when set, issues Edge's own certificate for the name edge in the place of ca.
	edgeIssuer *fixture.Authority
	// valkey, when set, is the Valkey in which Edge's shared limits count, which the container
	// reaches through the host gateway. Unless it is set, the scenario's renderings share one that
	// they start, because every installation has Valkey (ADR 0011).
	valkey *valkey
}

// valkeys holds the Valkey that a scenario's renderings share when their setup names none, by the
// scenario and the authority that issued its certificate.
var valkeys sync.Map

// valkeyOwner is the key of valkeys.
type valkeyOwner struct {
	t  *testing.T
	ca *fixture.Authority
}

// valkeyOf is the Valkey of the setup: its own, or the one that the scenario's renderings share,
// which the first of them starts and which valkeys forgets when the scenario ends.
func (s setup) valkeyOf(t *testing.T) *valkey {
	t.Helper()
	if s.valkey != nil {
		return s.valkey
	}
	owner := valkeyOwner{t: t, ca: s.ca}
	if shared, started := valkeys.Load(owner); started {
		return shared.(*valkey)
	}
	shared := startValkey(t, s.ca, string(application.ValkeySlug))
	valkeys.Store(owner, shared)
	t.Cleanup(func() { valkeys.Delete(owner) })
	return shared
}

// render writes the inputs and renders them with the edge command, whose trial load starts the
// image. It returns the directory that holds config.yaml and the instance's apisix.yaml.
func (s setup) render(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out")
	if output, err := s.renderInto(t, out); err != nil {
		t.Fatalf("edge render: %v: %s", err, output)
	}
	return out
}

// renderInto renders the inputs into out, which may hold the files of a running instance, and
// returns what the edge command wrote and the error of its exit status. Each deployable except
// Authoring gets an OpenAPI contract that holds the paths of its fragment, a prefix such as
// /api/v1/projects/* as /api/v1/projects/{id}.
func (s setup) renderInto(t *testing.T, out string) (string, error) {
	t.Helper()
	in := fixture.NewInputs(t, s.ca, edgeAddress)
	if s.edgeIssuer != nil {
		certificate, key, _ := s.edgeIssuer.Issue(t, string(application.EdgeSlug))
		in.Write(t, filepath.Join("secrets", infrastructure.EdgeCertificateFile), string(certificate))
		in.Write(t, filepath.Join("secrets", infrastructure.EdgeKeyFile), string(key))
	}
	instances := application.Instances{}
	for _, address := range s.edgeAddresses() {
		instances[application.EdgeSlug] = append(instances[application.EdgeSlug], application.Instance{Address: address, Port: 9444, Weight: 1})
	}
	// Two stubs of one deployable are two instances of it.
	for _, stub := range s.stubs {
		instances[stub.slug] = append(instances[stub.slug], application.Instance{Address: cmp.Or(s.stubsAt, gatewayIP(t)), Port: stub.reachedAt(), Weight: stub.weight()})
	}
	if s.identityPort != 0 {
		instances[application.IdentitySlug] = []application.Instance{{Address: gatewayIP(t), Port: s.identityPort, Weight: 1}}
	}
	if s.keycloakPort != 0 {
		instances[application.KeycloakSlug] = []application.Instance{{Address: gatewayIP(t), Port: s.keycloakPort, Weight: 1}}
	}
	shared := s.valkeyOf(t)
	instances[application.ValkeySlug] = []application.Instance{{Address: gatewayIP(t), Port: shared.port, Weight: 1}}
	in.Write(t, filepath.Join("secrets", infrastructure.ValkeyPasswordFile), shared.password+"\n")
	in.Instances(t, instances)
	in.InstallationOf(t, application.Installation{
		ApplicationHostname:    fixture.ApplicationHostname,
		AuthenticationHostname: fixture.AuthenticationHostname,
		LoadBalancerAddresses:  append([]string{}, s.loadBalancerAddresses...),
		CollectorAddresses:     append([]string{}, s.collectorAddresses...),
	})
	for slug, fragment := range s.fragments {
		in.Fragment(t, string(slug), fragment)
		if slug != application.AuthoringSlug {
			in.Contract(t, string(slug), contractPaths(t, fragment)...)
		}
	}
	args := in.Args(out)
	args[slices.Index(args, "--revision")+1] = s.renderedRevision()
	output, err := exec.Command(edgeCommand, args...).CombinedOutput()
	return string(output), err
}

// edgeAddresses are the addresses of the scenario's Edge instances.
func (s setup) edgeAddresses() []string {
	if len(s.edges) == 0 {
		return []string{edgeAddress}
	}
	return s.edges
}

// apply renders the inputs into out, which holds the files of running instances, and gives each
// instance's apisix.yaml to the user that Edge runs as, as a deployment does: here the file is made
// readable for every user. An instance that polls before that cannot open the file, and retries at
// its next poll (section 03).
func (s setup) apply(t *testing.T, out string) {
	t.Helper()
	if output, err := s.renderInto(t, out); err != nil {
		t.Fatalf("edge render: %v: %s", err, output)
	}
	for _, address := range s.edgeAddresses() {
		if err := os.Chmod(filepath.Join(out, address, "apisix.yaml"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// applied applies the rendering into out and waits until Edge confirms its revision.
func (s setup) applied(t *testing.T, edge *edge, out string) {
	t.Helper()
	s.apply(t, out)
	edge.confirmed(t, out, edgeAddress, s.renderedRevision())
}

// renderedRevision is the revision that the rendering writes: the scenario's own, or else the
// fixture's.
func (s setup) renderedRevision() string {
	return cmp.Or(s.revision, fixture.Revision)
}

// contractPaths are the path templates of a contract that holds every path of a fragment.
func contractPaths(t *testing.T, fragment string) []string {
	t.Helper()
	var decoded struct {
		Routes []struct {
			Paths []string `yaml:"paths"`
		} `yaml:"routes"`
	}
	if err := yaml.Unmarshal([]byte(fragment), &decoded); err != nil {
		t.Fatalf("the scenario's fragment: %v", err)
	}
	var paths []string
	for _, route := range decoded.Routes {
		for _, path := range route.Paths {
			if base, isPrefix := strings.CutSuffix(path, "*"); isPrefix {
				path = base + "{id}"
			}
			paths = append(paths, path)
		}
	}
	return paths
}

// edge is one running Edge instance.
type edge struct {
	container *testcontainers.DockerContainer
	ca        *fixture.Authority
}

// startEdge starts an Edge instance with the rendered files in out, mounted as a deployment mounts
// them: config.yaml and the trust store as files, and the instance's directory, which holds its
// apisix.yaml, at /etc/edge/routes. A file renamed into that directory is applied without a
// restart. The renderer writes apisix.yaml for its owner alone, and the deployment gives it to the
// user that Edge runs as. Here the files are made readable for every user instead.
func startEdge(t *testing.T, ca *fixture.Authority, out string) *edge {
	t.Helper()
	return startEdgeMounting(t, ca, out, directoryMount(out), controlAnswers(http.StatusOK))
}

// routesDirectory is where an Edge instance mounts the directory that holds its apisix.yaml.
const routesDirectory = "/etc/edge/routes"

// routesFile is the instance's apisix.yaml in the rendered output out.
func routesFile(out string) string { return filepath.Join(out, edgeAddress, "apisix.yaml") }

// directoryMount mounts the instance's directory, as a deployment does (Edge ADR 0003).
func directoryMount(out string) string {
	return filepath.Dir(routesFile(out)) + ":" + routesDirectory + ":ro"
}

// fileMount mounts the instance's apisix.yaml itself, the mount that Edge ADR 0003 rejects.
func fileMount(out string) string {
	return routesFile(out) + ":" + routesDirectory + "/apisix.yaml:ro"
}

// controlAnswers is ready when the control listener answers the list of loaded routes with status.
func controlAnswers(status int) wait.Strategy {
	return wait.ForHTTP("/v1/routes").WithPort(controlListener).WithStartupTimeout(60 * time.Second).
		WithStatusCodeMatcher(func(got int) bool { return got == status })
}

// startEdgeAt starts the Edge instance at address of the rendered output out, which mounts its own
// directory there.
func startEdgeAt(t *testing.T, ca *fixture.Authority, out, address string) *edge {
	t.Helper()
	return startEdgeMountingAt(t, ca, out, address, filepath.Join(out, address)+":"+routesDirectory+":ro", controlAnswers(http.StatusOK))
}

// startEdgeMounting starts an Edge instance whose routes come in through the bind mount
// routesMount, and waits until ready holds.
func startEdgeMounting(t *testing.T, ca *fixture.Authority, out, routesMount string, ready wait.Strategy) *edge {
	t.Helper()
	return startEdgeMountingAt(t, ca, out, edgeAddress, routesMount, ready)
}

// startEdgeMountingAt is startEdgeMounting for the Edge instance at address.
func startEdgeMountingAt(t *testing.T, ca *fixture.Authority, out, address, routesMount string, ready wait.Strategy) *edge {
	t.Helper()
	trustStore := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(trustStore, ca.PEM, 0o644); err != nil {
		t.Fatal(err)
	}
	routes := filepath.Join(out, address, "apisix.yaml")
	for path, mode := range map[string]os.FileMode{
		filepath.Dir(routes): 0o755, routes: 0o644, filepath.Join(out, "config.yaml"): 0o644,
	} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	c, err := testcontainers.GenericContainer(context.Background(), testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        image,
			ExposedPorts: []string{externalListener, internalListener, controlListener, adminAPI},
			HostConfigModifier: func(hc *container.HostConfig) {
				hc.ExtraHosts = append(hc.ExtraHosts, hostGateway+":host-gateway")
				hc.Binds = append(hc.Binds,
					filepath.Join(out, "config.yaml")+":/usr/local/apisix/conf/config.yaml:ro",
					trustStore+":"+application.TrustStorePath+":ro",
					routesMount,
				)
			},
			WaitingFor: ready,
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatalf("start Edge: %v", err)
	}
	e := &edge{container: c.(*testcontainers.DockerContainer), ca: ca}
	// A failed scenario shows what the instance logged, before the container is removed.
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("the log of Edge:\n%s", e.logs(t))
		}
	})
	return e
}

// logs is what the instance wrote to its standard output and standard error so far: its access log
// and its error log.
func (e *edge) logs(t *testing.T) string {
	t.Helper()
	reader, err := e.container.Logs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	content, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// peakMemory is the largest amount of memory, in bytes, that the instance's container has used
// since it started, as its control group records it: memory.peak of control groups v2, which Linux
// has from version 5.19 on.
func (e *edge) peakMemory(t *testing.T) int {
	t.Helper()
	code, output := e.runInContainer(t, "cat", "/sys/fs/cgroup/memory.peak")
	peak, err := strconv.Atoi(strings.TrimSpace(output))
	if code != 0 || err != nil {
		t.Fatalf("the container's control group reports no peak of its memory: exit code %d: %s", code, output)
	}
	return peak
}

// runInContainerTimeout bounds how long a scenario waits for a command in an instance's container.
// The commands are short reads, such as getent and cat, so it leaves room for a busy Docker host.
const runInContainerTimeout = 10 * time.Second

// runInContainer runs command in the instance's container, waits for it at most
// runInContainerTimeout, and returns its exit code and its output. At the deadline the scenario
// fails, while Docker lets the command run on.
func (e *edge) runInContainer(t *testing.T, command ...string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), runInContainerTimeout)
	defer cancel()
	code, reader, err := e.container.Exec(ctx, command, tcexec.Multiplexed())
	if err != nil {
		t.Fatalf("%v in the container: %v", command, err)
	}
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	return code, string(output)
}

// defaults are the values of the defaults file, which a scenario measures Edge against.
func defaults(t *testing.T) application.Defaults {
	t.Helper()
	values, err := infrastructure.Defaults()
	if err != nil {
		t.Fatal(err)
	}
	return values
}

// containerAddress is the container's own address on its Docker network.
func (e *edge) containerAddress(t *testing.T) string {
	t.Helper()
	address, err := e.container.ContainerIP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return address
}

// address is where this test process reaches one of Edge's listeners.
func (e *edge) address(t *testing.T, listener string) string {
	t.Helper()
	address, err := e.container.PortEndpoint(context.Background(), listener, "")
	if err != nil {
		t.Fatal(err)
	}
	return address
}

// client sends requests for the application hostname to one TLS listener of Edge, and verifies
// Edge's certificate against the scenario's certificate authority.
func (e *edge) client(t *testing.T, listener string) *http.Client {
	t.Helper()
	return e.clientFor(t, listener, fixture.ApplicationHostname)
}

// clientFor is client for one of the two public hostnames.
func (e *edge) clientFor(t *testing.T, listener, hostname string) *http.Client {
	t.Helper()
	return e.clientAt(e.address(t, listener), hostname)
}

// clientAt is clientFor at a listener's address that the caller has already looked up, so that it
// can run on a goroutine other than the test's, which may not fail the test.
func (e *edge) clientAt(address, hostname string) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		// A redirect is an answer like any other, which a scenario reads and does not follow.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, address)
			},
			TLSClientConfig: &tls.Config{RootCAs: e.ca.Pool(), ServerName: hostname},
		},
	}
}

func (e *edge) get(t *testing.T, listener, path string, header http.Header) *http.Response {
	t.Helper()
	return e.do(t, listener, http.MethodGet, path, header)
}

// do sends a request for the application hostname to one TLS listener of Edge.
func (e *edge) do(t *testing.T, listener, method, path string, header http.Header) *http.Response {
	t.Helper()
	return e.doOn(t, fixture.ApplicationHostname, listener, method, path, header)
}

// doOn sends a request for one of the two public hostnames to one TLS listener of Edge.
func (e *edge) doOn(t *testing.T, hostname, listener, method, path string, header http.Header) *http.Response {
	t.Helper()
	request, err := http.NewRequest(method, "https://"+hostname+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range header {
		request.Header[name] = values
	}
	response, err := e.clientFor(t, listener, hostname).Do(request)
	if err != nil {
		t.Fatalf("%s %s for %s on %s: %v", method, path, hostname, listener, err)
	}
	t.Cleanup(func() { response.Body.Close() })
	return response
}

// rawGet sends a GET for the application hostname whose request target and header lines are written
// exactly as given, which Go's client would clean, and returns the answer. It names the application
// hostname as Host unless a header line does.
func (e *edge) rawGet(t *testing.T, listener, target string, headerLines ...string) *http.Response {
	t.Helper()
	return e.raw(t, listener, fixture.ApplicationHostname, http.MethodGet, target, "", headerLines...)
}

// internalCall sends a call to the internal listener as a deployable does, over TLS that verifies
// Edge's certificate for the name edge, with the request target and header lines written exactly as
// given, and returns the answer.
func (e *edge) internalCall(t *testing.T, method, target, body string, headerLines ...string) *http.Response {
	t.Helper()
	return e.raw(t, internalListener, string(application.EdgeSlug), method, target, body, headerLines...)
}

// raw sends a request over TLS that verifies Edge's certificate for serverName, on a connection of
// its own, with the request target and header lines written exactly as given and the body, and
// returns the answer.
func (e *edge) raw(t *testing.T, listener, serverName, method, target, body string, headerLines ...string) *http.Response {
	t.Helper()
	conn, err := dialTLS(e.address(t, listener), &tls.Config{RootCAs: e.ca.Pool(), ServerName: serverName})
	if err != nil {
		t.Fatal(err)
	}
	return exchange(t, conn, serverName, method, target, body, headerLines...)
}

// getBehindProxyHeader sends a GET for the application hostname to the external listener on a
// connection that starts with a PROXY protocol header naming destinationPort, as a load balancer's
// does, with the header lines given, and returns the answer.
func (e *edge) getBehindProxyHeader(t *testing.T, destinationPort int, target string, headerLines ...string) *http.Response {
	t.Helper()
	conn, err := net.DialTimeout("tcp", e.address(t, externalListener), exchangeTimeout)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, proxyLine(destinationPort)); err != nil {
		t.Fatal(err)
	}
	secured := tls.Client(conn, &tls.Config{RootCAs: e.ca.Pool(), ServerName: fixture.ApplicationHostname})
	return exchange(t, secured, fixture.ApplicationHostname, http.MethodGet, target, "", headerLines...)
}

// proxyClient is the client address that proxyLine names.
const proxyClient = "198.51.100.7"

// proxyLine is the PROXY protocol header of a client connection that a load balancer passes on to
// destinationPort.
func proxyLine(destinationPort int) string {
	return "PROXY TCP4 " + proxyClient + " 192.0.2.20 40000 " + strconv.Itoa(destinationPort) + "\r\n"
}

// dialTLS opens a connection of its own to address and completes its TLS handshake within
// exchangeTimeout.
func dialTLS(address string, config *tls.Config) (*tls.Conn, error) {
	return tls.DialWithDialer(&net.Dialer{Timeout: exchangeTimeout}, "tcp", address, config)
}

// exchangeTimeout bounds each step of a request on a connection of its own: the connection with
// its TLS handshake, and the request with its answer.
const exchangeTimeout = 10 * time.Second

// exchange writes a request on conn, which it closes when the test ends, with the request target
// and header lines written exactly as given and the body, and returns the answer. It names host as
// Host, and writes the body's Content-Length, unless a header line names one.
func exchange(t *testing.T, conn net.Conn, host, method, target, body string, headerLines ...string) *http.Response {
	t.Helper()
	t.Cleanup(func() { conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(exchangeTimeout)); err != nil {
		t.Fatal(err)
	}
	names := func(name string) bool {
		return slices.ContainsFunc(headerLines, func(line string) bool { return strings.HasPrefix(line, name+":") })
	}
	request := method + " " + target + " HTTP/1.1\r\nConnection: close\r\n"
	if !names("Host") {
		request += "Host: " + host + "\r\n"
	}
	if body != "" && !names("Content-Length") {
		request += "Content-Length: " + strconv.Itoa(len(body)) + "\r\n"
	}
	for _, line := range headerLines {
		request += line + "\r\n"
	}
	if _, err := io.WriteString(conn, request+"\r\n"+body); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	t.Cleanup(func() { response.Body.Close() })
	return response
}

// refusedByEdge reports whether Edge answered a request itself with 404, as it does when no route
// matches, without a stub's answer.
func refusedByEdge(response *http.Response) bool {
	return response.StatusCode == http.StatusNotFound && response.Header.Get(stubHeader) == ""
}

// gatewayIP is the IP address of the host gateway, at which a container reaches this test process:
// the gateway of Docker's default bridge, to which host-gateway maps. The instances file names
// every instance but Edge's own by IP address (design section 03), so a rendering writes it in the
// place of hostGateway.
var gatewayIP = func() func(t *testing.T) string {
	address := sync.OnceValues(func() (string, error) {
		provider, err := testcontainers.NewDockerProvider()
		if err != nil {
			return "", err
		}
		defer provider.Close()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		return provider.GetGatewayIP(ctx)
	})
	return func(t *testing.T) string {
		t.Helper()
		ip, err := address()
		if err != nil {
			t.Fatalf("the address of Docker's host gateway: %v", err)
		}
		return ip
	}
}()

// control sends a request to the control listener, as the VM's probe does.
func (e *edge) control(t *testing.T, path string) *http.Response {
	t.Helper()
	response, err := (&http.Client{Timeout: 10 * time.Second}).Get("http://" + e.address(t, controlListener) + path)
	if err != nil {
		t.Fatalf("GET %s on the control listener: %v", path, err)
	}
	t.Cleanup(func() { response.Body.Close() })
	return response
}

// loadedIDs reads the ids of the loaded routes or upstreams from the control listener.
func (e *edge) loadedIDs(t *testing.T, kind string) []string {
	t.Helper()
	body, err := io.ReadAll(e.control(t, "/v1/"+kind).Body)
	if err != nil {
		t.Fatal(err)
	}
	var items []struct {
		Value struct {
			ID string `json:"id"`
		} `json:"value"`
	}
	// APISIX encodes an empty list as an empty object, or answers with no body at all.
	if trimmed := strings.TrimSpace(string(body)); trimmed != "" && trimmed != "{}" {
		if err := json.Unmarshal(body, &items); err != nil {
			t.Fatalf("/v1/%s: %v: %s", kind, err, body)
		}
	}
	ids := make([]string, len(items))
	for i, item := range items {
		ids[i] = item.Value.ID
	}
	return ids
}

// renderedIDs reads the ids of the rendered routes or upstreams from an apisix.yaml.
func renderedIDs(t *testing.T, out, kind string) []string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(out, edgeAddress, "apisix.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var file map[string][]struct {
		ID string `yaml:"id"`
	}
	if err := yaml.Unmarshal(content, &file); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, item := range file[kind] {
		ids = append(ids, item.ID)
	}
	return ids
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	content, err := yaml.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// confirm runs edge confirm against the instance, as both profiles run it after a rendering, for
// the instance at address of the rendered output out. It returns what the command wrote and the
// error of its exit status.
func (e *edge) confirm(t *testing.T, out, address, revision string) (string, error) {
	t.Helper()
	secrets := t.TempDir()
	if err := os.WriteFile(filepath.Join(secrets, "ca.crt"), e.ca.PEM, 0o644); err != nil {
		t.Fatal(err)
	}
	output, err := exec.Command(edgeCommand, "confirm", "--out", out, "--instance", address, "--revision", revision,
		"--internal", e.address(t, internalListener), "--control", e.address(t, controlListener), "--secrets", secrets).CombinedOutput()
	return string(output), err
}

// confirmed runs edge confirm and fails the scenario unless the instance applied revision.
func (e *edge) confirmed(t *testing.T, out, address, revision string) {
	t.Helper()
	if output, err := e.confirm(t, out, address, revision); err != nil {
		t.Fatalf("edge confirm %s: %v: %s", revision, err, output)
	}
}

// internalGet sends a request to the internal listener under the name edge, which its certificate
// carries, as a deployable or the confirmation does.
func (e *edge) internalGet(t *testing.T, path string) *http.Response {
	t.Helper()
	response, err := e.internalClient(keptConnections).Get("https://" + e.address(t, internalListener) + path)
	if err != nil {
		t.Fatalf("GET %s on the internal listener: %v", path, err)
	}
	t.Cleanup(func() { response.Body.Close() })
	return response
}

// connectionUse is how a client of the internal listener uses its connections to Edge.
type connectionUse int

const (
	// keptConnections keeps each connection for the calls that follow.
	keptConnections connectionUse = iota
	// aConnectionPerCall opens a connection for each call.
	aConnectionPerCall
)

// internalClient is a client of the internal listener that verifies Edge's certificate for the name
// edge, as a deployable's client does, and uses its connections to Edge as use says.
func (e *edge) internalClient(use connectionUse) *http.Client {
	return &http.Client{Timeout: exchangeTimeout, Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: e.ca.Pool(), ServerName: string(application.EdgeSlug)},
		DisableKeepAlives: use == aConnectionPerCall,
	}}
}

// started is when the container last started, and how often Docker restarted it.
func (e *edge) started(t *testing.T) (string, int) {
	t.Helper()
	inspected, err := e.container.Inspect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return inspected.State.StartedAt, inspected.RestartCount
}

// distributedAnswer is the answer of the fixed-response route that the apisix.yaml of the instance
// at address in out carries.
func distributedAnswer(t *testing.T, out, address string) string {
	t.Helper()
	var file struct {
		Routes []struct {
			ID      string `yaml:"id"`
			Plugins struct {
				Mocking struct {
					ResponseExample string `yaml:"response_example"`
				} `yaml:"mocking"`
			} `yaml:"plugins"`
		} `yaml:"routes"`
	}
	decodeFile(t, filepath.Join(out, address, "apisix.yaml"), &file)
	for _, route := range file.Routes {
		if route.ID == application.RevisionRouteID {
			return route.Plugins.Mocking.ResponseExample
		}
	}
	t.Fatalf("the apisix.yaml of %s holds no fixed-response route", address)
	return ""
}
