//go:build scenario

package scenario

import (
	"encoding/json"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ancyloce/contelys-cloud-edge/test/fixture"
)

// forged are the headers of V05 that a caller sends to state an identity, a client address, a path,
// a method or a request ID of its own: the reserved identity headers of design section 06 with the
// limit key among them, the forwarded headers and the request ID. Every value names itself, so that
// it is found wherever it arrives.
func forged(limitKeyHeader string) http.Header {
	return http.Header{
		"Authorization":            {"Bearer forged-internal-token"},
		limitKeyHeader:             {"forged-limit-key"},
		"Forwarded":                {"for=forged-forwarded;host=forged.example.test;proto=http"},
		"X-Real-Ip":                {"forged-real-ip"},
		"X-Client-Ip":              {"forged-client-ip"},
		"True-Client-Ip":           {"forged-true-client-ip"},
		"X-Original-Forwarded-For": {"forged-original-forwarded-for"},
		"X-Original-Url":           {"/forged-original-url"},
		"X-Rewrite-Url":            {"/forged-rewrite-url"},
		"X-Http-Method-Override":   {"FORGED-METHOD"},
		"X-Method-Override":        {"FORGED-OTHER-METHOD"},
		"X-Forwarded-For":          {"forged-forwarded-for"},
		"X-Forwarded-Proto":        {"forged-scheme"},
		"X-Forwarded-Host":         {"forged-host.example.test"},
		"X-Forwarded-Port":         {"61234"},
		"X-Request-Id":             {"forged-request-id"},
	}
}

// expectNothingForged fails the scenario for every header of sent that request, which receiver
// received, carries with the value that the caller sent.
func expectNothingForged(t *testing.T, receiver string, request *http.Request, sent http.Header) {
	t.Helper()
	for name, values := range sent {
		for _, got := range request.Header.Values(name) {
			if strings.Contains(got, values[0]) {
				t.Errorf("%s received what the caller forged: %s: %s", receiver, name, got)
			}
		}
	}
}

// withSession adds the session cookie of the signed-in session to a caller's headers.
func withSession(header http.Header) http.Header {
	header = header.Clone()
	header.Set("Cookie", signedIn)
	return header
}

// V05, on a route that needs an authenticated caller: none of the reserved identity headers, the
// caller's limit key, its X-Forwarded-* headers or its X-Request-Id reaches the domain service or
// Identity as sent. The domain service receives Identity's token and limit key and Edge's own
// forwarded headers and request ID, and no cookie.
func TestOnAnAuthenticatedRouteNothingForgedReachesTheDeployableOrIdentity(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{})
	sent := forged(env.identity.values.LimitKeyHeader)

	response := env.edge.get(t, externalListener, "/api/v1/projects/42", withSession(sent))

	if response.StatusCode != stubStatus {
		t.Fatalf("got %d, want the answer of projects", response.StatusCode)
	}
	calls, recorded, tokens := env.identity.recorded(), env.projects.recorded(), env.identity.issuedTokens()
	if len(calls) != 1 || len(recorded) != 1 || len(tokens) != 1 {
		t.Fatalf("Identity received %d calls and issued %d tokens, and projects received %d requests, want 1 of each", len(calls), len(tokens), len(recorded))
	}
	call, request := calls[0].parsed(t), recorded[0].parsed(t)
	expectNothingForged(t, "Identity", call, sent)
	expectNothingForged(t, "projects", request, sent)
	if got := request.Header.Values("Authorization"); !slices.Equal(got, []string{"Bearer " + tokens[0]}) {
		t.Errorf("Authorization: projects received %q, want Identity's token alone", got)
	}
	if got := request.Header.Values(env.identity.values.LimitKeyHeader); !slices.Equal(got, []string{env.identity.limitKey()}) {
		t.Errorf("the limit key: projects received %q, want Identity's alone", got)
	}
	if got := request.Header.Values("Cookie"); len(got) != 0 {
		t.Errorf("projects received the cookie %q", got)
	}
	// Edge writes the forwarded headers itself: the original scheme and host, the caller's address,
	// and the public port, which is that of HTTPS where the caller's Host names none.
	for name, want := range map[string]string{
		"X-Forwarded-Proto": "https", "X-Forwarded-Host": fixture.ApplicationHostname, "X-Forwarded-Port": "443",
	} {
		if got := request.Header.Values(name); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: projects received %q, want %q", name, got, want)
		}
	}
	for _, name := range []string{"X-Forwarded-For", "X-Real-Ip"} {
		if got := request.Header.Values(name); len(got) != 1 || net.ParseIP(got[0]) == nil {
			t.Errorf("%s: projects received %q, want the caller's address alone", name, got)
		}
	}
	// Every request ID on the external listener is Edge's own, and the call to Identity carries it.
	requestID := request.Header.Get("X-Request-Id")
	if requestID == "" || call.Header.Get("X-Request-Id") != requestID || response.Header.Get("X-Request-Id") != requestID {
		t.Errorf("X-Request-Id: projects received %q, Identity %q and the caller %q, want one request ID of Edge's own",
			requestID, call.Header.Get("X-Request-Id"), response.Header.Get("X-Request-Id"))
	}
}

// Design section 06: X-Forwarded-Port carries the port that the caller used. A caller on another
// port than that of HTTPS names it in Host, and Edge passes that port on, and never the one that
// the caller wrote into the header itself.
func TestXForwardedPortCarriesThePortOfTheCallersHost(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{})

	response := env.edge.rawGet(t, externalListener, "/editor/page", "Host: "+fixture.ApplicationHostname+":8443", "X-Forwarded-Port: 61234")

	if response.StatusCode != stubStatus {
		t.Fatalf("got %d, want the answer of authoring", response.StatusCode)
	}
	request := env.authoring.recorded()[0].parsed(t)
	if got := request.Header.Values("X-Forwarded-Port"); !slices.Equal(got, []string{"8443"}) {
		t.Errorf("X-Forwarded-Port: authoring received %q, want the port of the caller's Host", got)
	}
	if got := request.Header.Get("X-Forwarded-Host"); got != fixture.ApplicationHostname+":8443" {
		t.Errorf("X-Forwarded-Host: authoring received %q, want the caller's Host", got)
	}
}

// V05, for a reserved header that arrives on several lines or in other letters: Edge clears every
// line of it, so the request ID stays Edge's own, and nginx refuses a request with two
// Authorization lines before any route sees it.
func TestAReservedHeaderOnSeveralLinesOrInOtherLettersIsClearedToo(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{})

	response := env.edge.rawGet(t, externalListener, "/api/v1/projects/42", "Cookie: "+signedIn,
		"x-request-id: forged-request-id", "X-REQUEST-ID: forged-request-id-again",
		"X-Client-IP: forged-client-ip", "x-client-ip: forged-client-ip-again")

	if response.StatusCode != stubStatus {
		t.Fatalf("got %d, want the answer of projects", response.StatusCode)
	}
	recorded := env.projects.recorded()
	if len(recorded) != 1 {
		t.Fatalf("projects received %d requests, want 1", len(recorded))
	}
	if raw := string(recorded[0].raw); strings.Contains(raw, "forged") {
		t.Errorf("projects received what the caller forged:\n%s", raw)
	}
	if raw := string(env.identity.recorded()[0].raw); strings.Contains(raw, "forged") {
		t.Errorf("Identity received what the caller forged:\n%s", raw)
	}

	twice := env.edge.rawGet(t, externalListener, "/api/v1/projects/42", "Cookie: "+signedIn,
		"Authorization: Bearer forged-internal-token", "authorization: Bearer forged-internal-token-again")
	if twice.StatusCode != http.StatusBadRequest {
		t.Errorf("two Authorization lines: got %d, want nginx's 400", twice.StatusCode)
	}
	if recorded := env.projects.recorded(); len(recorded) != 1 {
		t.Errorf("projects received %d requests with two Authorization lines", len(recorded)-1)
	}
}

// V05, on an anonymous route of another deployable than Identity: neither an internal token nor the
// session cookie nor any other forged header reaches the deployable, and Identity is not called.
func TestOnAnAnonymousRouteNeitherATokenNorTheSessionCookieReachesTheDeployable(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{})
	sent := forged(env.identity.values.LimitKeyHeader)

	response := env.edge.get(t, externalListener, "/editor/page", withSession(sent))

	if response.StatusCode != stubStatus || response.Header.Get(stubHeader) != "authoring" {
		t.Fatalf("got %d from %q, want the answer of authoring", response.StatusCode, response.Header.Get(stubHeader))
	}
	recorded := env.authoring.recorded()
	if len(recorded) != 1 {
		t.Fatalf("authoring received %d requests, want 1", len(recorded))
	}
	request := recorded[0].parsed(t)
	expectNothingForged(t, "authoring", request, sent)
	for _, name := range []string{"Authorization", "Cookie", env.identity.values.LimitKeyHeader} {
		if got := request.Header.Values(name); len(got) != 0 {
			t.Errorf("%s: authoring received %q, want none", name, got)
		}
	}
	if calls := len(env.identity.recorded()); calls != 0 {
		t.Errorf("Identity received %d calls for an anonymous route", calls)
	}
}

// ADR 0051: Identity's own anonymous routes, for registration, sign-in and its callback, are the
// only ones of the application hostname that receive the cookie. They lose the forged headers like
// every other route.
func TestIdentitysOwnAnonymousRoutesReceiveTheCookieAndNothingForged(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{})
	sent := forged(env.identity.values.LimitKeyHeader)

	response := env.edge.get(t, externalListener, "/api/v1/sign-in", withSession(sent))

	if response.StatusCode != stubStatus || response.Header.Get(stubHeader) != "identity" {
		t.Fatalf("got %d from %q, want the answer of Identity's own route", response.StatusCode, response.Header.Get(stubHeader))
	}
	recorded := env.identity.ownRoutes.recorded()
	if len(recorded) != 1 {
		t.Fatalf("Identity received %d requests on its own routes, want 1", len(recorded))
	}
	request := recorded[0].parsed(t)
	if got := request.Header.Values("Cookie"); !slices.Equal(got, []string{signedIn}) {
		t.Errorf("Cookie: Identity received %q, want the cookie as the caller sent it", got)
	}
	expectNothingForged(t, "Identity", request, sent)
	if got := request.Header.Values("Authorization"); len(got) != 0 {
		t.Errorf("Authorization: Identity received %q on an anonymous route, want none", got)
	}
}

// errorLogLine is a line of Edge's error log, as its container writes it to its output: it starts
// with a date. A line of the access log is one JSON object (design section 09).
var errorLogLine = regexp.MustCompile(`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} \[`)

// logged is what an Edge instance wrote to its output: all of it, and its lines of the access log
// and of the error log.
type logged struct {
	all       string
	accessLog []accessLine
	errLog    []string
}

// accessLine is one line of the access log, as written and decoded into its fields.
type accessLine struct {
	raw    string
	fields map[string]string
}

// ofPath are the lines of the access log for requests to path.
func (l logged) ofPath(path string) []accessLine {
	return slices.DeleteFunc(slices.Clone(l.accessLog), func(line accessLine) bool { return line.fields["url.path"] != path })
}

// logged waits until the access log holds a line for each of paths, which nginx writes within a few
// seconds, and returns what the instance wrote.
func (e *edge) logged(t *testing.T, paths ...string) logged {
	t.Helper()
	return e.loggedWhen(t, func(logged) bool { return true }, paths...)
}

// loggedWhen is logged that also waits until holds accepts what the instance wrote.
func (e *edge) loggedWhen(t *testing.T, holds func(logged) bool, paths ...string) logged {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		output := logged{all: e.logs(t)}
		for _, line := range strings.Split(output.all, "\n") {
			var fields map[string]string
			switch {
			case errorLogLine.MatchString(line):
				output.errLog = append(output.errLog, line)
			case strings.HasPrefix(line, "{") && json.Unmarshal([]byte(line), &fields) == nil:
				output.accessLog = append(output.accessLog, accessLine{raw: line, fields: fields})
			}
		}
		missing := slices.DeleteFunc(slices.Clone(paths), func(path string) bool { return len(output.ofPath(path)) > 0 })
		if len(missing) == 0 && holds(output) {
			return output
		}
		if time.Now().After(deadline) {
			t.Fatalf("the access log holds no line for %q, or not what the scenario waits for:\n%s", missing, output.all)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// V16, for the logs: the session cookie is used on a request that is admitted, on requests that
// Edge refuses, and on one whose upstream fails. Its value appears nowhere in what Edge writes, and
// neither does an internal token. The access log holds no query string. The error-log lines of a
// request carry its request line with the query string, which no setting removes (design section
// 06).
func TestNeitherTheCookieNorATokenAppearsInALogAndTheAccessLogHoldsNoQueryString(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{})
	header := http.Header{"Cookie": {signedIn}}
	requests := []struct {
		path, query string
		before      func()
		want        int
	}{
		{"/api/v1/projects/admitted", "word=query-of-the-admitted-request", func() {}, stubStatus},
		{"/api/v1/unclaimed", "word=query-without-a-route", func() {}, http.StatusNotFound},
		{"/api/v1/projects/forbidden", "word=query-of-the-refused-request",
			func() { env.identity.answers(identityAnswer{status: http.StatusForbidden}) }, http.StatusForbidden},
		{"/api/v1/projects/failing", "word=query-of-the-failed-request", func() {
			env.identity.answers(identityAnswer{})
			env.projects.proxy.inject(refusesConnections, 0)
		}, http.StatusBadGateway},
	}
	var paths []string
	for _, r := range requests {
		r.before()
		if got := env.edge.get(t, externalListener, r.path+"?"+r.query, header).StatusCode; got != r.want {
			t.Fatalf("GET %s: got %d, want %d", r.path, got, r.want)
		}
		paths = append(paths, r.path)
	}

	output := env.edge.logged(t, paths...)

	tokens := env.identity.issuedTokens()
	if len(tokens) == 0 {
		t.Fatal("Identity issued no token, so the search for one proves nothing")
	}
	for _, secret := range append(tokens, strings.TrimPrefix(signedIn, sessionCookie+"=")) {
		if strings.Contains(output.all, secret) {
			t.Errorf("what Edge wrote carries the cookie or an internal token: %q", secret)
		}
	}
	for _, line := range output.accessLog {
		if strings.Contains(line.raw, "?") || strings.Contains(line.raw, "word=") {
			t.Errorf("an access-log line carries a query string: %s", line.raw)
		}
	}
	// The error log has lines for the request whose upstream failed, and each carries the request
	// line.
	failed := "GET /api/v1/projects/failing?word=query-of-the-failed-request HTTP/1.1"
	ofTheFailedRequest := slices.DeleteFunc(slices.Clone(output.errLog), func(line string) bool {
		return !strings.Contains(line, "/api/v1/projects/failing")
	})
	if len(ofTheFailedRequest) == 0 {
		t.Errorf("the error log holds no line for the request whose upstream failed:\n%s", strings.Join(output.errLog, "\n"))
	}
	for _, line := range ofTheFailedRequest {
		if !strings.Contains(line, failed) {
			t.Errorf("an error-log line of the request lacks its request line with the query string: %s", line)
		}
	}
}
