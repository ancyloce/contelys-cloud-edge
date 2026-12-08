//go:build scenario

package scenario

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
	"github.com/ancyloce/contelys-cloud-edge/test/fixture"
)

const projectsFragment = `
routes:
  - paths: [/api/v1/projects, /api/v1/projects/*]
    methods: [GET, POST]
    auth: anonymous
`

func TestAnAnonymousRequestThroughTheExternalListenerReachesItsDeployableAndReturnsUnchanged(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	projects := startStub(t, ca, "projects", "projects")
	out := setup{ca: ca, stubs: []*stub{projects}, fragments: map[application.Slug]string{"projects": projectsFragment}}.render(t)
	edge := startEdge(t, ca, out)

	response := edge.get(t, externalListener, "/api/v1/projects/42?view=full", http.Header{"X-Example": {"kept"}})

	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != stubStatus || response.Header.Get(stubHeader) != "projects" || string(body) != "answer of projects\n" {
		t.Errorf("the stub's answer changed on its way: %d %v %q", response.StatusCode, response.Header, body)
	}
	if got := response.Header.Get("Strict-Transport-Security"); got != "max-age=31536000" {
		t.Errorf("Strict-Transport-Security: got %q", got)
	}
	recorded := projects.recorded()
	if len(recorded) != 1 {
		t.Fatalf("the stub received %d requests, want 1", len(recorded))
	}
	request := recorded[0].parsed(t)
	if recorded[0].serverName != "projects" {
		t.Errorf("TLS server name: got %q, want the slug", recorded[0].serverName)
	}
	if request.Method != http.MethodGet || request.RequestURI != "/api/v1/projects/42?view=full" {
		t.Errorf("request line: got %s %s", request.Method, request.RequestURI)
	}
	if request.Host != "projects" {
		t.Errorf("Host: got %q, want the name derived from the slug", request.Host)
	}
	if got := request.Header.Get("X-Forwarded-Host"); got != fixture.ApplicationHostname {
		t.Errorf("X-Forwarded-Host: got %q, want the original host", got)
	}
	if got := request.Header.Get("X-Example"); got != "kept" {
		t.Errorf("X-Example: got %q", got)
	}
}

const authoringFragment = `
routes:
  - paths: [/*]
    methods: [GET]
    auth: anonymous
`

// Design section 03: Authoring answers every path outside /api/ that no other route claims. An
// unclaimed path under /api/ gets Edge's 404, and so does a path under /internal, which no fragment
// may claim, whatever its case and also percent-encoded.
func TestAuthoringAnswersTheRemainderOutsideTheAPIAndNeverAnInternalPath(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	authoring := startStub(t, ca, application.AuthoringSlug, string(application.AuthoringSlug))
	projects := startStub(t, ca, "projects", "projects")
	edge := startEdge(t, ca, authoringAndProjects(ca, authoring, projects).render(t))

	answered := map[string]string{"/": "authoring", "/editor/page": "authoring", "/apiary": "authoring", "/api/v1/projects/42": "projects"}
	for path, slug := range answered {
		response := edge.get(t, externalListener, path, nil)
		if response.StatusCode != stubStatus || response.Header.Get(stubHeader) != slug {
			t.Errorf("GET %s: got %d from %q, want %d from %s", path, response.StatusCode, response.Header.Get(stubHeader), stubStatus, slug)
		}
	}
	for _, path := range []string{"/api", "/api/", "/api/v1/unknown", "/internal", "/internal/v1/authentication", "/INTERNAL/v1/authentication", "/%69nternal/v1/authentication"} {
		if response := edge.get(t, externalListener, path, nil); !refusedByEdge(response) {
			t.Errorf("GET %s: got %d from %q, want Edge's 404", path, response.StatusCode, response.Header.Get(stubHeader))
		}
	}
	if got := len(authoring.recorded()); got != 3 {
		t.Errorf("Authoring received %d requests, want the 3 outside /api/", got)
	}
}

// authoringAndProjects is an installation in which Authoring claims the remainder of the
// application hostname and projects its paths under /api/.
func authoringAndProjects(ca *fixture.Authority, authoring, projects *stub) setup {
	return setup{ca: ca, stubs: []*stub{authoring, projects}, fragments: map[application.Slug]string{
		application.AuthoringSlug: authoringFragment,
		"projects":                projectsFragment,
	}}
}

// V12, on the external listener: a request reaches its domain service byte for byte, its request
// line, its header lines in their order, with the letters and the spaces of each, and its body,
// except the headers that Edge writes in place of the client's: Host, which carries the domain
// service's name, the forwarded headers, X-Real-IP, the request ID and the trace context of Edge's
// span. A path that nginx had to
// normalize arrives normalized and decoded (section 06). nginx frames the body itself: it writes
// Content-Length, with the client's value, ahead of the client's header lines, and drops
// Connection, which concerns the client's connection alone.
func TestAnExternalRequestReachesItsDomainServiceByteForByte(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	projects := startStub(t, ca, "projects", "projects")
	edge := startEdge(t, ca, setup{ca: ca, stubs: []*stub{projects}, fragments: map[application.Slug]string{"projects": projectsFragment}}.render(t))

	const body = "{\"name\":\"a project\",\r\n\"bytes\":\"\\u00e9\"}"
	sent := []string{
		`If-Match: "7"`,
		`If-None-Match: W/"6", "5"`,
		"Idempotency-Key: 0b9c3e52-the-key-of-the-client",
		"Content-Type: application/json; charset=utf-8",
		"x-ExAmPle: kept  as   sent",
		"Accept: application/json",
		"Accept: application/problem+json",
	}
	// The client writes Content-Length last, so that its place shows where nginx writes its own.
	contentLength := "Content-Length: " + strconv.Itoa(len(body))
	for _, c := range []struct{ sent, received string }{
		{"/api/v1/projects/a%2Fb%2Bc;d=e%20f?q=1%2F2&r=%20", "/api/v1/projects/a%2Fb%2Bc;d=e%20f?q=1%2F2&r=%20"},
		{"/api/v1/x/../projects/./7%41", "/api/v1/projects/7A"},
	} {
		before := len(projects.recorded())
		got := edge.raw(t, externalListener, fixture.ApplicationHostname, http.MethodPost, c.sent, body, slices.Concat(sent, []string{contentLength})...)
		if got.StatusCode != stubStatus {
			t.Fatalf("POST %s: got %d %q, want the answer of projects", c.sent, got.StatusCode, bodyOf(t, got))
		}
		line, headers, received := projects.recorded()[before].lines(t)
		if want := "POST " + c.received + " HTTP/1.1"; line != want {
			t.Errorf("request line: got %q, want %q", line, want)
		}
		written := map[string][]string{}
		var kept []string
		for _, header := range headers {
			name, value, _ := strings.Cut(header, ": ")
			if lower := strings.ToLower(name); slices.Contains(writtenByEdge, lower) {
				written[lower] = append(written[lower], value)
				continue
			}
			kept = append(kept, header)
		}
		if want := slices.Concat([]string{contentLength}, sent); !slices.Equal(kept, want) {
			t.Errorf("POST %s: header lines:\n got %q\nwant %q", c.sent, kept, want)
		}
		for _, header := range []struct{ name, value string }{
			{"host", "projects"}, {"x-forwarded-host", fixture.ApplicationHostname},
			{"x-forwarded-proto", "https"}, {"x-forwarded-port", "443"},
		} {
			if got := written[header.name]; !slices.Equal(got, []string{header.value}) {
				t.Errorf("POST %s: %s: got %q, want %q once", c.sent, header.name, got, header.value)
			}
		}
		if client := written["x-real-ip"]; len(client) != 1 || net.ParseIP(client[0]) == nil || !slices.Equal(written["x-forwarded-for"], client) {
			t.Errorf("POST %s: X-Real-IP %q and X-Forwarded-For %q, want the client's address once in each", c.sent, client, written["x-forwarded-for"])
		}
		if got := written["x-request-id"]; len(got) != 1 || got[0] == "" {
			t.Errorf("POST %s: X-Request-Id %q, want one request ID of Edge's own", c.sent, got)
		}
		if got := written["traceparent"]; len(got) != 1 || !traceparentPattern.MatchString(got[0]) {
			t.Errorf("POST %s: traceparent %q, want the one of Edge's span", c.sent, got)
		}
		if received != body {
			t.Errorf("POST %s: body: got %q, want %q", c.sent, received, body)
		}
	}
}

// writtenByEdge are the headers, in lower case, that Edge writes on an external request in place of
// the client's (section 06).
var writtenByEdge = []string{"host", "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-forwarded-port", "x-real-ip", "x-request-id", "traceparent"}

func TestAnUpstreamWhoseCertificateCarriesAnotherNameIsNeverCalled(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	impostor := startStub(t, ca, "projects", "billing-entitlements") // a valid certificate of the installation, for another name
	out := setup{ca: ca, stubs: []*stub{impostor}, fragments: map[application.Slug]string{"projects": projectsFragment}}.render(t)
	edge := startEdge(t, ca, out)

	if got := edge.get(t, externalListener, "/api/v1/projects", nil).StatusCode; got != http.StatusBadGateway {
		t.Errorf("status: got %d, want 502", got)
	}
	if recorded := impostor.recorded(); len(recorded) != 0 {
		t.Errorf("the upstream received %d requests over a connection that should not verify", len(recorded))
	}
}

func TestBehindALoadBalancerTheExternalListenerAcceptsOnlyThePROXYProtocol(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	projects := startStub(t, ca, "projects", "projects")
	out := setup{
		ca: ca, stubs: []*stub{projects}, fragments: map[application.Slug]string{"projects": projectsFragment},
		loadBalancerAddresses: []string{"192.0.2.10"},
	}.render(t)
	edge := startEdge(t, ca, out)
	address := edge.address(t, externalListener)
	config := &tls.Config{RootCAs: ca.Pool(), ServerName: fixture.ApplicationHostname}

	direct, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", address, config)
	if err == nil {
		direct.Close()
		t.Error("a TLS connection without a PROXY protocol header was accepted")
	}

	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			if _, err := io.WriteString(conn, proxyLine(443)); err != nil {
				return nil, err
			}
			return tls.Client(conn, config), nil
		},
	}}
	response, err := client.Get("https://" + fixture.ApplicationHostname + "/api/v1/projects")
	if err != nil {
		t.Fatalf("a request behind a PROXY protocol header: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != stubStatus {
		t.Errorf("status: got %d, want the stub's %d", response.StatusCode, stubStatus)
	}
}

// Section 06, row "Client address": behind a load balancer the client address comes from the PROXY
// protocol header, which Edge takes only from the balancer's addresses. The test process reaches
// Edge's published port from the gateway of Docker's default bridge, so an installation that names
// the gateway as its balancer trusts its header, and one that names another address does not. A
// client's own X-Forwarded-For and X-Real-IP never reach the upstream (V05).
func TestBehindALoadBalancerTheClientAddressComesFromTheBalancersPROXYHeaderAlone(t *testing.T) {
	t.Parallel()
	const sentByClient = "203.0.113.9"
	for _, c := range []struct {
		name     string
		balancer func(t *testing.T) string
		trusted  bool
	}{
		{"from the balancer", gatewayIP, true},
		{"from another address", func(*testing.T) string { return "192.0.2.10" }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ca := fixture.NewAuthority(t)
			projects := startStub(t, ca, "projects", "projects")
			edge := startEdge(t, ca, setup{
				ca: ca, stubs: []*stub{projects}, fragments: map[application.Slug]string{"projects": projectsFragment},
				loadBalancerAddresses: []string{c.balancer(t)},
			}.render(t))

			got := edge.getBehindProxyHeader(t, 443, "/api/v1/projects",
				"X-Forwarded-For: "+sentByClient, "X-Real-IP: "+sentByClient)
			if got.StatusCode != stubStatus {
				t.Fatalf("status: got %d %q, want the stub's %d", got.StatusCode, bodyOf(t, got), stubStatus)
			}
			// From the balancer the client is the header's; from another address it is the peer,
			// the gateway, whatever the header or the client's own headers say.
			want := proxyClient
			if !c.trusted {
				want = gatewayIP(t)
			}
			received := projects.recorded()[0].parsed(t).Header
			forwarded, realIP := received.Values("X-Forwarded-For"), received.Values("X-Real-IP")
			if !slices.Equal(forwarded, []string{want}) || !slices.Equal(realIP, []string{want}) {
				t.Errorf("X-Forwarded-For %q and X-Real-IP %q, want %s in each alone (the client sent %s)",
					forwarded, realIP, want, sentByClient)
			}
		})
	}
}
