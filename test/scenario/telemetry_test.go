//go:build scenario

package scenario

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
	"github.com/ancyloce/contelys-cloud-edge/test/fixture"
)

// The scenarios of Edge's telemetry (design section 09, ticket 19 of Edge's plan): the traces and
// the log lines that name them, V16 over logs, traces and metrics, the metrics half of V23, and the
// series of the six alert rules.

// traceparentPattern is a W3C traceparent header: the version, the trace ID, the parent's span ID
// and the flags.
var traceparentPattern = regexp.MustCompile(`^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$`)

// The identifiers that the opentelemetry plugin writes into a log line.
var (
	traceIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanIDPattern  = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

// otherRevision is a configuration revision that no instance applied, whose probe fails.
const otherRevision = "fedcba9876543210fedcba9876543210fedcba98"

// traceOf is the trace ID of a traceparent header, which must be sampled.
func traceOf(t *testing.T, who, traceparent string) string {
	t.Helper()
	parts := traceparentPattern.FindStringSubmatch(traceparent)
	if parts == nil || parts[3] != "01" {
		t.Fatalf("%s received the traceparent %q, want a sampled one", who, traceparent)
	}
	return parts[1]
}

// Every request that reaches a plugin gets a trace, which the opentelemetry plugin of the telemetry
// rule starts and samples: an admitted request, one that matches no route, one that forward-auth
// refuses, one that a flood limit refuses and one whose upstream fails. The access-log line of each
// names the trace, and the collector receives its spans. The stub upstream and the stub Identity
// receive the trace context of the admitted request. A request that nginx refuses before any
// plugin runs logs an empty trace.
//
// V16 over logs and traces: the admitted request and the one whose upstream fails carry the session
// cookie, a query string and a body. The access log holds none of them, and the spans hold neither
// the cookie nor the body nor an internal token. A span carries the request target with its query
// string, which no setting of the plugin removes (design section 07).
func TestEveryRequestThatReachesAPluginHasATraceThatItsLogLineNames(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{telemetry: true, edit: func(out string) { lowerFloodLimit(t, out) }})
	const (
		admittedPath = "/api/v1/projects/traced"
		query        = "word=query-of-the-traced-request"
		body         = "the-body-of-the-traced-request"
		unclaimed    = "/api/v1/unclaimed-traced"
		refusedPath  = "/api/v1/projects/refused"
		floodedPath  = "/api/v1/flooded"
		failedPath   = "/api/v1/projects/failed"
	)

	if got := env.edge.raw(t, externalListener, fixture.ApplicationHostname, http.MethodPost, admittedPath+"?"+query, body,
		"Cookie: "+signedIn).StatusCode; got != stubStatus {
		t.Fatalf("the admitted request: got %d, want the answer of projects", got)
	}
	if response := env.edge.get(t, externalListener, unclaimed, nil); !refusedByEdge(response) {
		t.Fatalf("the request without a route: got %d, want Edge's 404", response.StatusCode)
	}
	env.identity.answers(identityAnswer{status: http.StatusUnauthorized})
	if got := env.edge.get(t, externalListener, refusedPath, http.Header{"Cookie": {signedIn}}).StatusCode; got != http.StatusUnauthorized {
		t.Fatalf("the request that Identity refuses: got %d, want 401", got)
	}
	env.identity.answers(identityAnswer{})
	env.projects.proxy.inject(refusesConnections, 0)
	if got := env.edge.raw(t, externalListener, fixture.ApplicationHostname, http.MethodPost, failedPath+"?"+query, body,
		"Cookie: "+signedIn).StatusCode; got != http.StatusBadGateway {
		t.Fatalf("the request whose upstream fails: got %d, want 502", got)
	}
	if flooded := floodWith(t, getting(t, env.edge, fixture.ApplicationHostname, floodedPath, nil), 2); !slices.Contains(flooded, http.StatusTooManyRequests) {
		t.Fatalf("the flood: got %v, want a 429", flooded)
	}
	// nginx refuses a path that leaves the root with 400 before APISIX sees the request.
	if got := env.edge.rawGet(t, externalListener, "/../before-any-plugin").StatusCode; got != http.StatusBadRequest {
		t.Fatalf("the request that leaves the root: got %d, want nginx's 400", got)
	}

	// The stub upstream and the stub Identity receive the trace context of the admitted request.
	var upstream *http.Request
	for _, recorded := range env.projects.recorded() {
		if request := recorded.parsed(t); request.URL.Path == admittedPath {
			upstream = request
		}
	}
	if upstream == nil {
		t.Fatal("projects received no admitted request")
	}
	traceID := traceOf(t, "projects", upstream.Header.Get("traceparent"))
	calls := slices.DeleteFunc(env.identity.recorded(), func(call recordedRequest) bool {
		return !strings.HasPrefix(call.parsed(t).Header.Get("X-Forwarded-Uri"), admittedPath)
	})
	if len(calls) != 1 {
		t.Fatalf("Identity received %d calls for the admitted request, want 1", len(calls))
	}
	if got := traceOf(t, "Identity", calls[0].parsed(t).Header.Get("traceparent")); got != traceID {
		t.Errorf("Identity received the trace %s, want the upstream's %s", got, traceID)
	}

	// The line of each request that reached a plugin names a trace that the collector received.
	// The request that nginx refuses comes last, so its line may come last too. The scrapes of
	// Prometheus over plain HTTP get 400 too, on the internal listener.
	refusedByNginx := func(line accessLine) bool {
		return line.fields["http.response.status_code"] == "400" && line.fields["server.port"] == portNumber(externalListener)
	}
	output := env.edge.loggedWhen(t, func(l logged) bool { return slices.ContainsFunc(l.accessLog, refusedByNginx) },
		admittedPath, unclaimed, refusedPath, floodedPath, failedPath)
	traced := func(what string, line accessLine) string {
		t.Helper()
		got := line.fields["trace_id"]
		if !traceIDPattern.MatchString(got) || !spanIDPattern.MatchString(line.fields["span_id"]) {
			t.Errorf("the line of %s names no trace and span: %s", what, line.raw)
			return ""
		}
		if spans := env.telemetry.spans.ofTrace(t, got); spans[0].Service != string(application.EdgeSlug) {
			t.Errorf("the spans of %s name the service %q, want edge", what, spans[0].Service)
		}
		return got
	}
	admittedLines := output.ofPath(admittedPath)
	if len(admittedLines) != 1 {
		t.Fatalf("the access log holds %d lines of the admitted request, want 1", len(admittedLines))
	}
	if got := traced("the admitted request", admittedLines[0]); got != traceID {
		t.Errorf("the line of the admitted request names the trace %s, want the upstream's %s", got, traceID)
	}
	for _, line := range output.ofPath(unclaimed) {
		traced("the request without a route", line)
	}
	for _, line := range output.ofPath(refusedPath) {
		traced("the request that forward-auth refuses", line)
	}
	failedLines := output.ofPath(failedPath)
	for _, line := range failedLines {
		traced("the request whose upstream fails", line)
		if strings.Contains(line.raw, query) {
			t.Errorf("the access log carries the query string: %s", line.raw)
		}
	}
	refusedByTheLimit := 0
	for _, line := range output.ofPath(floodedPath) {
		if line.fields["http.response.status_code"] == "429" {
			refusedByTheLimit++
			traced("a request that the flood limit refuses", line)
		}
	}
	if refusedByTheLimit == 0 {
		t.Error("the access log holds no line of a request that the flood limit refused")
	}
	for _, line := range slices.DeleteFunc(slices.Clone(output.accessLog), func(line accessLine) bool { return !refusedByNginx(line) }) {
		t.Logf("the line of the request that nginx refused: %s", line.raw)
		if line.fields["trace_id"] != "" || line.fields["span_id"] != "" {
			t.Errorf("the line of a request that no plugin saw names a trace: %s", line.raw)
		}
	}

	// V16 over logs and traces.
	tokens := env.identity.issuedTokens()
	if len(tokens) == 0 {
		t.Fatal("Identity issued no token, so the search for one proves nothing")
	}
	spans := env.telemetry.spans.received()
	for _, secret := range append(tokens, strings.TrimPrefix(signedIn, sessionCookie+"="), body) {
		if strings.Contains(output.all, secret) {
			t.Errorf("what Edge wrote carries %q", secret)
		}
		if strings.Contains(spans, secret) {
			t.Errorf("a span carries %q", secret)
		}
	}
	if strings.Contains(admittedLines[0].raw, query) {
		t.Errorf("the access log carries the query string: %s", admittedLines[0].raw)
	}
	targets := 0
	for _, span := range env.telemetry.spans.ofTrace(t, traceID) {
		if span.Attributes["url.path"] == admittedPath {
			targets++
			if span.Attributes["http.target"] != admittedPath+"?"+query {
				t.Errorf("the span of the admitted request carries the target %q, want it with its query string",
					span.Attributes["http.target"])
			}
		}
	}
	if targets == 0 {
		t.Errorf("no span of the trace %s names the path %s", traceID, admittedPath)
	}
}

// The metrics half of V23 (design section 11): Prometheus scrapes Edge's metrics route over TLS,
// and the scrape fails when Edge's certificate does not verify against the authority that it
// trusts, and over plain HTTP. This process reaches the internal listener through the address of
// Docker's host gateway, which the metrics route does not admit, so it is refused there. On the
// external listener the path is Authoring's, as every path outside /api/ and /internal is.
//
// Each of the six alert rules of design section 09 then finds its series in what Prometheus
// scraped, after traffic that gives each one: a 502 of an upstream that refuses connections and
// the 502 that forward-auth passes on while Identity does, both of which Edge generates, the failed
// call to Identity on the loopback route, Valkey's availability, the health of the upstream's
// instances, the probe of the fixed-response route, which fails for a revision that no instance
// applied, and the expiry of Edge's three certificates.
//
// No label of Edge's metrics holds a request's path, a user's limit key, a request ID, the session
// cookie or an internal token (V16 over metrics).
func TestOnlyTheCollectorsScrapeTheMetricsAndEachAlertRuleFindsItsSeries(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{telemetry: true})
	tel := env.telemetry

	for job, want := range map[string]struct{ health, lastError string }{
		"edge":                 {"up", ""},
		"edge-other-authority": {"down", "certificate"},
		"edge-plain-http":      {"down", "400"},
	} {
		for _, target := range tel.scrapedAs(t, job, want.health) {
			if target.Health != want.health || !strings.Contains(target.LastError, want.lastError) {
				t.Errorf("the scrape of %s is %s with the error %q, want %s with an error that names %q",
					job, target.Health, target.LastError, want.health, want.lastError)
			}
		}
	}
	if got := env.edge.internalGet(t, application.MetricsPath).StatusCode; got != http.StatusForbidden {
		t.Errorf("the metrics from an address that is not admitted: got %d, want 403", got)
	}
	if response := env.edge.get(t, externalListener, application.MetricsPath, nil); response.Header.Get(stubHeader) == "" ||
		strings.Contains(bodyOf(t, response), "apisix_") {
		t.Errorf("the metrics path on the external listener: got %d from %q, want Authoring's answer and no metric",
			response.StatusCode, response.Header.Get(stubHeader))
	}

	const (
		admittedPath = "/api/v1/projects/labelled"
		unclaimed    = "/api/v1/unclaimed-labelled"
	)
	cookie := http.Header{"Cookie": {signedIn}}
	if got := env.edge.get(t, externalListener, admittedPath, cookie).StatusCode; got != stubStatus {
		t.Fatalf("the admitted request: got %d, want the answer of projects", got)
	}
	if response := env.edge.get(t, externalListener, unclaimed, nil); !refusedByEdge(response) {
		t.Fatalf("the request without a route: got %d, want Edge's 404", response.StatusCode)
	}
	env.projects.proxy.inject(refusesConnections, 0)
	if got := env.edge.get(t, externalListener, admittedPath, cookie).StatusCode; got != http.StatusBadGateway {
		t.Fatalf("the request whose upstream refuses connections: got %d, want 502", got)
	}
	env.identityProxy.inject(refusesConnections, 0)
	if got := env.edge.get(t, externalListener, admittedPath, cookie).StatusCode; got != http.StatusBadGateway {
		t.Fatalf("the request while Identity refuses connections: got %d, want the loopback route's 502", got)
	}

	loopback := loopbackRouteName(t, env.out)
	generated := func(code, source string) func(map[string]string) bool {
		return func(series map[string]string) bool {
			return series["code"] == code && series["response_source"] == source
		}
	}
	for _, rule := range []struct {
		name, expression string
		accepts          func(map[string]string) bool
		series           int
	}{
		{"the 5xx responses that Edge generates, of an upstream", `apisix_http_status{job="edge",code=~"5..",response_source!="upstream"}`,
			generated("502", "nginx"), 1},
		{"the 5xx responses that Edge generates, of forward-auth", `apisix_http_status{job="edge",code=~"5..",response_source!="upstream"}`,
			generated("502", "apisix"), 1},
		{"failures of the authentication call", `apisix_http_status{job="edge",code=~"5..",route="` + loopback + `"}`, anySeries, 1},
		{"latency of the authentication call", `apisix_http_latency_bucket{job="edge",type="request",route="` + loopback + `"}`, anySeries, 1},
		{"failures of the shared limiter", `redis_up{job="valkey"}`, func(s map[string]string) bool { return s["value"] == "1" }, 1},
		{"upstreams with no healthy instance", `apisix_upstream_status{job="edge"}`,
			func(s map[string]string) bool { return strings.Contains(s["name"], "projects") }, 1},
		{"the applied revision", `probe_success{job="revision"}`, func(s map[string]string) bool { return s["value"] == "1" }, 1},
		{"a revision that no instance applied", `probe_success{job="other-revision"}`, func(s map[string]string) bool { return s["value"] == "0" }, 1},
		{"the expiry of Edge's certificates", `probe_ssl_earliest_cert_expiry{job="certificates"}`, anySeries, 3},
	} {
		found := tel.eventually(t, rule.expression, rule.accepts)
		if len(found) < rule.series {
			t.Errorf("%s: %s answers %d series, want %d", rule.name, rule.expression, len(found), rule.series)
		}
		t.Logf("%s: %s answers %v", rule.name, rule.expression, found)
	}
	tel.rulesReadOnlyScrapedSeries(t)

	// No label holds a path, a user, a request ID or a secret.
	forbidden := []string{admittedPath, unclaimed, env.identity.limitKey(), strings.TrimPrefix(signedIn, sessionCookie+"=")}
	forbidden = append(forbidden, env.identity.issuedTokens()...)
	for _, recorded := range env.projects.recorded() {
		forbidden = append(forbidden, recorded.parsed(t).Header.Get("X-Request-Id"))
	}
	values := tel.labelValues(t, "edge")
	if len(values) == 0 {
		t.Error("Prometheus holds no label of Edge's metrics, so the search proves nothing")
	}
	for _, value := range values {
		for _, held := range forbidden {
			if held != "" && strings.Contains(value, held) {
				t.Errorf("a label of Edge's metrics holds %q: %q", held, value)
			}
		}
	}

	// APISIX exports no metric of the limiter, so none shows that it fails while it lets requests
	// pass, and none of the configuration revision, which the probe of the fixed-response route reads
	// instead (design section 09).
	names := tel.metricNames(t, "edge")
	t.Logf("Edge exports %v", names)
	if !slices.Contains(names, "apisix_http_status") {
		t.Errorf("Edge's metrics lack apisix_http_status, so the search proves nothing: %v", names)
	}
	for _, name := range names {
		if strings.Contains(name, "limit") || strings.Contains(name, "redis") || strings.Contains(name, "revision") {
			t.Errorf("Edge exports %s", name)
		}
	}
}

// loopbackRouteName is the name of the loopback route in the rendered file in out, which labels
// the metrics of the call to Identity.
func loopbackRouteName(t *testing.T, out string) string {
	t.Helper()
	var file map[string]any
	decodeFile(t, routesFile(out), &file)
	for _, item := range file["routes"].([]any) {
		if route := item.(map[string]any); strings.HasPrefix(route["id"].(string), "loopback.") {
			return route["name"].(string)
		}
	}
	t.Fatal("the rendered file holds no loopback route")
	return ""
}
