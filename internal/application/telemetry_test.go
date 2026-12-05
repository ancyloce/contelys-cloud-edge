package application_test

import (
	"encoding/json"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
)

// The rules of Edge's telemetry (design section 09): one global rule traces, counts and identifies
// every request, the trace collector is plugin metadata, a route on the internal listener publishes
// the metrics to the collectors alone, and the access log is one JSON line without a secret.

// withTelemetryDefaults adds the value of the defaults file that the telemetry uses.
func withTelemetryDefaults(in *application.Inputs) {
	in.Defaults.Telemetry.TraceCollector = "host.docker.internal:4318"
}

// renderedOutput renders in and returns what the trial load received: the apisix.yaml and the
// config.yaml.
func renderedOutput(t *testing.T, in application.Inputs) application.Candidate {
	t.Helper()
	loads := &trial{}
	if err, _ := renderWith(in, loads); err != nil {
		t.Fatal(err)
	}
	return loads.candidates[0]
}

// Section 09: the opentelemetry plugin samples every request, so that the trace that a log line
// names exists, and prometheus labels a request with its route's name. Both, and request-id, sit in
// one global rule, which runs for every request on the external, internal and loopback listeners,
// also one that matches no route. No route carries them.
func TestOneGlobalRuleTracesCountsAndIdentifiesEveryRequest(t *testing.T) {
	in := validInputs()
	withTelemetryDefaults(&in)
	withIdentity(&in)
	file := renderedFile(t, in)

	rule := slices.IndexFunc(file.GlobalRules, func(r application.GlobalRule) bool { return r.ID == application.TelemetryRuleID })
	if rule < 0 {
		t.Fatalf("global rules %+v, want one with the id %s", file.GlobalRules, application.TelemetryRuleID)
	}
	want := map[string]any{
		"opentelemetry": application.OpenTelemetry{Sampler: application.Sampler{Name: "always_on"}},
		"prometheus":    application.Prometheus{PreferName: true},
		"request-id":    application.RequestID{},
	}
	if got := file.GlobalRules[rule].Plugins; !reflect.DeepEqual(got, want) {
		t.Errorf("the rule carries %+v, want %+v", got, want)
	}
	for _, route := range file.Routes {
		for _, plugin := range slices.Sorted(maps.Keys(want)) {
			if _, carried := route.Plugins[plugin]; carried {
				t.Errorf("%s carries %s of its own", route.Name, plugin)
			}
		}
	}
}

// Section 09: APISIX 3.21.0 reads the collector's address and set_ngx_var, which makes the plugin
// write the trace and span identifiers into nginx variables, from the plugin's metadata alone. The
// spans name Edge as their service.
func TestTheTraceCollectorAndTheTraceVariablesArePluginMetadata(t *testing.T) {
	in := validInputs()
	withTelemetryDefaults(&in)
	file := renderedFile(t, in)

	want := []any{application.OpenTelemetryMetadata{
		ID:        "opentelemetry",
		SetNgxVar: true,
		Collector: application.Collector{Address: "host.docker.internal:4318"},
		Resource:  map[string]string{"service.name": "edge"},
	}}
	if !reflect.DeepEqual(file.PluginMetadata, want) {
		t.Errorf("plugin metadata %+v, want %+v", file.PluginMetadata, want)
	}
}

// Section 09: the metrics are published under Edge's slug on the internal listener alone, which
// speaks TLS, and only to the addresses of the telemetry collectors that the installation file
// lists. The route has no upstream: public-api answers it with the prometheus plugin's export.
func TestTheMetricsRouteAdmitsOnlyTheCollectorsOnTheInternalListener(t *testing.T) {
	in := validInputs()
	withTelemetryDefaults(&in)
	in.Installation.CollectorAddresses = []string{"10.0.8.0/24", "10.0.7.4"}
	file := renderedFile(t, in)

	index := slices.IndexFunc(file.Routes, func(r application.Route) bool { return r.ID == application.MetricsRouteID })
	if index < 0 {
		t.Fatalf("no route with the id %s among %v", application.MetricsRouteID, file.Routes)
	}
	want := application.Route{
		ID:      application.MetricsRouteID,
		Name:    "edge GET " + application.MetricsPath,
		URIs:    []string{application.MetricsPath},
		Methods: []string{"GET"},
		Vars:    [][]any{{"server_port", "==", in.Defaults.Listeners.InternalPort}},
		Plugins: map[string]any{
			"public-api":     application.PublicAPI{URI: "/apisix/prometheus/metrics"},
			"ip-restriction": application.IPRestriction{Whitelist: []string{"10.0.8.0/24", "10.0.7.4"}},
		},
	}
	if got := file.Routes[index]; !reflect.DeepEqual(got, want) {
		t.Errorf("the metrics route %+v, want %+v", got, want)
	}
}

// An installation without a telemetry collector, as the evaluation profile is today, publishes no
// metrics: no address would be admitted.
func TestWithoutACollectorNoMetricsRouteIsRendered(t *testing.T) {
	in := validInputs()
	withTelemetryDefaults(&in)
	in.Installation.CollectorAddresses = nil
	for _, route := range renderedFile(t, in).Routes {
		if route.ID == application.MetricsRouteID {
			t.Errorf("a metrics route without a collector: %+v", route)
		}
	}
}

// Section 09: the access log writes one JSON line for each request, its fields named by the
// OpenTelemetry semantic conventions, with the trace and span identifiers. Section 06: it carries
// no query string, no header of the request but the request ID, and no body.
func TestTheAccessLogIsOneJSONLineWithTheTraceAndNoSecret(t *testing.T) {
	in := validInputs()
	withTelemetryDefaults(&in)
	http := renderedOutput(t, in).Config.NginxConfig.HTTP

	if http.AccessLogFormatEscape != "json" {
		t.Errorf("the access log escapes its values as %q, want json", http.AccessLogFormatEscape)
	}
	variable := regexp.MustCompile(`\$[a-z_]+`)
	fields := map[string]string{}
	if err := json.Unmarshal([]byte(http.AccessLogFormat), &fields); err != nil {
		t.Fatalf("the access log's line %s is no JSON object of strings: %v", http.AccessLogFormat, err)
	}
	for field, value := range map[string]string{
		"trace_id":                         "$opentelemetry_trace_id",
		"span_id":                          "$opentelemetry_span_id",
		"http.request.header.x-request-id": "$apisix_request_id",
		"http.request.method":              "$request_method",
		"url.path":                         "$uri",
		"http.response.status_code":        "$status",
	} {
		if fields[field] != value {
			t.Errorf("the field %s holds %q, want %q", field, fields[field], value)
		}
	}
	for _, carried := range variable.FindAllString(http.AccessLogFormat, -1) {
		if carried == "$request" || carried == "$request_uri" || carried == "$args" || carried == "$query_string" ||
			carried == "$request_body" || strings.HasPrefix(carried, "$arg_") || strings.HasPrefix(carried, "$cookie_") ||
			(strings.HasPrefix(carried, "$http_") && carried != "$http_x_request_id") {
			t.Errorf("the access log carries %s", carried)
		}
	}
}
