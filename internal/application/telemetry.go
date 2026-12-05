package application

import (
	"encoding/json"
	"net/http"
	"slices"
)

// TelemetryRuleID is the id of the global rule that traces, counts and identifies every request.
const TelemetryRuleID = "telemetry"

// MetricsPath is the path of the metrics route, under Edge's own slug on the internal listener
// (section 09).
const MetricsPath = "/" + string(EdgeSlug) + "/metrics"

// MetricsRouteID is the id of the metrics route, which answers GET on the internal listener.
var MetricsRouteID = routeID(internalListener, EdgeSlug, metricsPaths, metricsMethods)

// metricsPaths and metricsMethods are what the metrics route matches.
var metricsPaths, metricsMethods = []string{MetricsPath}, []string{http.MethodGet}

// prometheusExport is the path at which the prometheus plugin offers its export to public-api,
// while its own export server is off (section 09).
const prometheusExport = "/apisix/prometheus/metrics"

// telemetryRule renders the global rule of section 09. Its plugins run for every request on the
// external, internal and loopback listeners, also one that matches no route, and in their rewrite
// phase, before any limit or forward-auth can refuse the request in the access phase:
//   - request-id gives the request Edge's own ID on the external listener, which clears the
//     caller's first (section 06), and keeps the ID that a deployable or forward-auth sends on the
//     other listeners;
//   - opentelemetry starts the request's span, as the child of the caller's trace context when the
//     request carries one, and passes the context on to the upstream and to forward-auth's call. It
//     samples every request, so that the trace that a log line names exists;
//   - prometheus counts the request under its route's name.
func telemetryRule() GlobalRule {
	return GlobalRule{ID: TelemetryRuleID, Plugins: map[string]any{
		"request-id":    RequestID{},
		"opentelemetry": OpenTelemetry{Sampler: Sampler{Name: "always_on"}},
		"prometheus":    Prometheus{PreferName: true},
	}}
}

// telemetryMetadata renders the opentelemetry plugin's metadata: the collector on the instance's
// own VM, from the defaults file, Edge's slug as the service of every span, and the nginx variables
// that the access log reads.
func telemetryMetadata(in Inputs) OpenTelemetryMetadata {
	return OpenTelemetryMetadata{
		ID:        "opentelemetry",
		SetNgxVar: true,
		Collector: Collector{Address: in.Defaults.Telemetry.TraceCollector},
		Resource:  map[string]string{"service.name": string(EdgeSlug)},
	}
}

// metricsRoute renders the route that publishes the metrics on the internal listener to the
// telemetry collectors that the installation file lists, and to no other address. An installation
// without a collector gets none.
func metricsRoute(in Inputs) (Route, bool) {
	collectors := in.Installation.CollectorAddresses
	if len(collectors) == 0 {
		return Route{}, false
	}
	return Route{
		ID:      MetricsRouteID,
		Name:    routeName(EdgeSlug, metricsPaths, metricsMethods),
		URIs:    metricsPaths,
		Methods: metricsMethods,
		Vars:    onListener(in.Defaults.Listeners.InternalPort),
		Plugins: map[string]any{
			"public-api":     PublicAPI{URI: prometheusExport},
			"ip-restriction": IPRestriction{Whitelist: slices.Clone(collectors)},
		},
	}, true
}

// accessLogFields are the fields of the access log's line, in its order, each with the nginx
// variable that it writes. They carry no query string, no body and no header of the request but the
// request ID, so that neither a cookie nor a credential reaches the log (section 06). The names are
// those of the OpenTelemetry semantic conventions (ADR 0026), and trace_id and span_id those of the
// shared service library's log. A request that nginx or APISIX refuses before any plugin runs logs
// an empty trace_id and span_id.
var accessLogFields = []logField{
	{"time", "$time_iso8601"},
	{"trace_id", "$opentelemetry_trace_id"},
	{"span_id", "$opentelemetry_span_id"},
	{"http.request.header.x-request-id", "$apisix_request_id"},
	{"client.address", "$remote_addr"},
	{"server.port", "$server_port"},
	{"http.request.method", "$request_method"},
	{"url.path", "$uri"},
	{"http.response.status_code", "$status"},
	{"http.response.body.size", "$body_bytes_sent"},
	{"http.server.request.duration", "$request_time"},
	{"apisix.upstream.address", "$upstream_addr"},
	{"apisix.upstream.status_code", "$upstream_status"},
	{"apisix.upstream.duration", "$upstream_response_time"},
}

// logField is one field of the access log's line: its name and the nginx variable that it writes.
type logField struct{ name, variable string }

// accessLogFormat is the access log's line: one JSON object of strings. config.yaml escapes each
// value as JSON.
func accessLogFormat() string {
	line := []byte{'{'}
	for i, field := range accessLogFields {
		if i > 0 {
			line = append(line, ',')
		}
		// Neither a name nor a variable holds a character that JSON escapes.
		name, _ := json.Marshal(field.name)
		value, _ := json.Marshal(field.variable)
		line = append(append(append(line, name...), ':'), value...)
	}
	return string(append(line, '}'))
}
