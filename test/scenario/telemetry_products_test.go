//go:build scenario

package scenario

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
	"github.com/ancyloce/contelys-cloud-edge/test/fixture"
)

// The telemetry products that watch Edge in a scenario, as containers until those of issues 11 and
// 19 of the phase 1 platform exist (X11 and X15 of Edge's plan): an OpenTelemetry Collector that
// receives Edge's spans and hands them on to this process, a Prometheus that scrapes Edge's metrics
// route, the Prometheus blackbox_exporter that reads the fixed-response route and Edge's
// certificates (ADR 0066), and a Valkey exporter. Each image is pinned by digest.
const (
	collectorImage      = "otel/opentelemetry-collector:0.139.0@sha256:8ac5df2a931e9264667b236d65bf7591fa4ba633a7a634e6caa2f0a4fc549c07"
	prometheusImage     = "prom/prometheus:v3.7.3@sha256:49214755b6153f90a597adcbff0252cc61069f8ab69ce8411285cd4a560e8038"
	blackboxImage       = "prom/blackbox-exporter:v0.27.0@sha256:a50c4c0eda297baa1678cd4dc4712a67fdea713b832d43ce7fcc5f9bea05094d"
	valkeyExporterImage = "oliver006/redis_exporter:v1.80.0@sha256:cd5fad1591e585db5b58beec7fca427027c61a4349f50109af67cf2f07964d02"
)

// The ports of the telemetry products in their containers.
const (
	otlpHTTPPort       = "4318/tcp"
	prometheusPort     = "9090/tcp"
	blackboxPort       = "9115/tcp"
	valkeyExporterPort = "9121/tcp"
)

// telemetryDeadline is how long a scenario waits for what the telemetry products show: a scrape
// every second and the batches of the plugin and of the collector show it within a few seconds.
const telemetryDeadline = 45 * time.Second

// startupDeadline is how long a telemetry product may take to start.
const startupDeadline = time.Minute

// portNumber is the number of a container port such as "4318/tcp".
func portNumber(port string) string { return strings.TrimSuffix(port, "/tcp") }

// telemetryFiles is where each telemetry product mounts its configuration and the scenario's
// certificate authority.
const telemetryFiles = "/etc/scenario"

// telemetry holds the telemetry products of one scenario.
type telemetry struct {
	spans *spanSink
	// collector is where Edge reaches the collector, through the host gateway.
	collector  string
	prometheus *testcontainers.DockerContainer
	// prometheusAddress is Prometheus's own address on its Docker network, from which it scrapes
	// Edge.
	prometheusAddress string
	// targets is the directory of the files from which Prometheus reads the addresses of its
	// targets, which the scenario writes once Edge runs.
	targets string
}

// startTelemetry starts the telemetry products: they trust the scenario's authority ca, the Valkey
// exporter reads shared, and the blackbox_exporter expects revision on the fixed-response route.
func startTelemetry(t *testing.T, ca *fixture.Authority, shared *valkey, revision string) *telemetry {
	t.Helper()
	dir := t.TempDir()
	other := fixture.NewAuthority(t)
	files := map[string]string{
		"ca.crt":       string(ca.PEM),
		"other-ca.crt": string(other.PEM),
		"blackbox.yml": blackboxConfig(revision),
		alertRules:     readAlertRules(t),
	}
	for name, content := range files {
		writeReadable(t, filepath.Join(dir, name), content)
	}
	spans := startSpanSink(t, ca)
	writeReadable(t, filepath.Join(dir, "collector.yaml"), collectorConfig(spans.port))
	collector := startTelemetryProduct(t, dir, product{
		Image: collectorImage, ports: []string{otlpHTTPPort},
		arguments: []string{"--config=" + telemetryFiles + "/collector.yaml"},
		ready:     wait.ForLog("Everything is ready").WithStartupTimeout(startupDeadline),
	})
	blackbox := startTelemetryProduct(t, dir, product{
		Image: blackboxImage, ports: []string{blackboxPort},
		arguments: []string{"--config.file=" + telemetryFiles + "/blackbox.yml"},
		ready:     wait.ForLog("Listening on").WithStartupTimeout(startupDeadline),
	})
	exporter := startTelemetryProduct(t, dir, product{
		Image: valkeyExporterImage, ports: []string{valkeyExporterPort},
		// The exporter verifies Valkey's certificate against the name in its address, so it reaches
		// Valkey under the name that every Valkey certificate carries.
		extraHosts: []string{string(application.ValkeySlug) + ":host-gateway"},
		arguments: []string{
			"--redis.addr=rediss://" + string(application.ValkeySlug) + ":" + strconv.Itoa(shared.port),
			"--redis.user=scenario", "--redis.password=" + shared.readerPassword,
			"--tls-ca-cert-file=" + telemetryFiles + "/ca.crt",
		},
		ready: wait.ForLog("Providing metrics at").WithStartupTimeout(startupDeadline),
	})
	targets := filepath.Join(dir, "targets")
	if err := os.Mkdir(targets, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"edge.json", "revision.json", "other-revision.json", "certificates.json"} {
		writeReadable(t, filepath.Join(targets, name), "[]")
	}
	writeReadable(t, filepath.Join(dir, "prometheus.yml"),
		prometheusConfig(net.JoinHostPort(containerAddress(t, blackbox), portNumber(blackboxPort)),
			net.JoinHostPort(containerAddress(t, exporter), portNumber(valkeyExporterPort))))
	prometheus := startTelemetryProduct(t, dir, product{
		Image: prometheusImage, ports: []string{prometheusPort},
		arguments: []string{"--config.file=" + telemetryFiles + "/prometheus.yml", "--storage.tsdb.path=/prometheus"},
		ready:     wait.ForHTTP("/-/ready").WithPort(prometheusPort).WithStartupTimeout(startupDeadline),
	})
	return &telemetry{
		spans:             spans,
		collector:         hostGateway + ":" + mappedPort(t, collector, otlpHTTPPort),
		prometheus:        prometheus,
		prometheusAddress: containerAddress(t, prometheus),
		targets:           targets,
	}
}

// product is one telemetry product: its image, which the check of test/seams reads from each
// literal of this type, the ports that it publishes, the host names that it resolves beside the
// host gateway, its command's arguments, and what shows that it is ready.
type product struct {
	Image                        string
	ports, extraHosts, arguments []string
	ready                        wait.Strategy
}

// startTelemetryProduct starts the product with the directory dir mounted at telemetryFiles, and
// waits until it is ready. Every product reaches this process through the host gateway.
func startTelemetryProduct(t *testing.T, dir string, p product) *testcontainers.DockerContainer {
	t.Helper()
	c, err := testcontainers.GenericContainer(context.Background(), testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        p.Image,
			ExposedPorts: p.ports,
			Cmd:          p.arguments,
			HostConfigModifier: func(hc *container.HostConfig) {
				hc.ExtraHosts = append(hc.ExtraHosts, append(p.extraHosts, hostGateway+":host-gateway")...)
				hc.Binds = append(hc.Binds, dir+":"+telemetryFiles+":ro")
			},
			WaitingFor: p.ready,
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatalf("start %s: %v", p.Image, err)
	}
	return c.(*testcontainers.DockerContainer)
}

// receiveSpans points the opentelemetry plugin's metadata in the rendered file in out at the
// scenario's collector. The renderer writes the collector on the instance's own VM, which the
// scenario's container reaches through the host gateway at a port that Docker chose.
func (tel *telemetry) receiveSpans(t *testing.T, out string) {
	t.Helper()
	editRendered(t, out, func(file map[string]any) {
		for _, item := range file["plugin_metadata"].([]any) {
			if metadata := item.(map[string]any); metadata["id"] == "opentelemetry" {
				metadata["collector"].(map[string]any)["address"] = tel.collector
			}
		}
	})
}

// watch gives Prometheus the addresses of the running instance edge: its metrics route on the
// internal listener, its fixed-response route, and the certificates of its external and internal
// listeners, which the blackbox_exporter reads under the name that each presents its certificate
// for.
func (tel *telemetry) watch(t *testing.T, edge *edge) {
	t.Helper()
	address := edge.containerAddress(t)
	internal := net.JoinHostPort(address, portNumber(internalListener))
	external := net.JoinHostPort(address, portNumber(externalListener))
	revision := "https://" + internal + application.RevisionPath
	// certificate is a listener whose certificate the exporter reads under a name, labelled as the
	// roles of Identity and Notifications label theirs.
	certificate := func(listener, name string) map[string]any {
		return map[string]any{"targets": []string{listener},
			"labels": map[string]string{"deployable": string(application.EdgeSlug), "server_name": name}}
	}
	targets := map[string]any{
		"edge.json": []any{map[string]any{"targets": []string{internal}}},
		"revision.json": []any{map[string]any{"targets": []string{revision},
			"labels": map[string]string{"deployable": string(application.EdgeSlug), "module": revisionModule}}},
		"other-revision.json": []any{map[string]any{"targets": []string{revision},
			"labels": map[string]string{"module": otherRevisionModule}}},
		"certificates.json": []any{
			certificate(external, fixture.ApplicationHostname),
			certificate(external, fixture.AuthenticationHostname),
			certificate(internal, string(application.EdgeSlug)),
		},
	}
	for name, content := range targets {
		encoded, err := json.Marshal(content)
		if err != nil {
			t.Fatal(err)
		}
		renameIntoPlace(t, filepath.Join(tel.targets, name), encoded)
	}
}

// query evaluates a PromQL expression at Prometheus's API and returns the labels of each series of
// its answer with the series' value under the label "value".
func (tel *telemetry) query(t *testing.T, expression string) []map[string]string {
	t.Helper()
	var answer struct {
		Data struct {
			Result []struct {
				Metric map[string]string `json:"metric"`
				Value  []any             `json:"value"`
			} `json:"result"`
		} `json:"data"`
	}
	tel.api(t, "/api/v1/query?query="+url.QueryEscape(expression), &answer)
	found := make([]map[string]string, 0, len(answer.Data.Result))
	for _, series := range answer.Data.Result {
		series.Metric["value"] = fmt.Sprint(series.Value[1])
		found = append(found, series.Metric)
	}
	return found
}

// eventually waits until the expression's answer holds at least one series that accepts, which a
// scrape every second shows within a few seconds, and returns the answer.
func (tel *telemetry) eventually(t *testing.T, expression string, accepts func(series map[string]string) bool) []map[string]string {
	t.Helper()
	var found []map[string]string
	poll(t, func() bool {
		found = tel.query(t, expression)
		return slices.ContainsFunc(found, accepts)
	}, func() string { return fmt.Sprintf("Prometheus answers %s with %v", expression, found) })
	return found
}

// poll calls holds until it returns true, and fails with what describes once telemetryDeadline has
// passed.
func poll(t *testing.T, holds func() bool, describe func() string) {
	t.Helper()
	pollWithin(t, telemetryDeadline, holds, describe)
}

// pollWithin is poll with a deadline of its own.
func pollWithin(t *testing.T, within time.Duration, holds func() bool, describe func() string) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !holds() {
		if time.Now().After(deadline) {
			t.Fatal(describe())
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// anySeries accepts every series.
func anySeries(map[string]string) bool { return true }

// scrapeTarget is one of Prometheus's scrape targets, as its API describes it.
type scrapeTarget struct {
	Labels    map[string]string `json:"labels"`
	Health    string            `json:"health"`
	LastError string            `json:"lastError"`
}

// scrapedAs waits until Prometheus has scraped a target of job with the health, and returns the
// targets of job that it has scraped. Edge's metrics route answers 500 to a scrape before APISIX
// has filled its cache of metrics, so a target that is up may read down at its first scrape (ticket
// 19).
func (tel *telemetry) scrapedAs(t *testing.T, job, health string) []scrapeTarget {
	t.Helper()
	var answer struct {
		Data struct {
			ActiveTargets []scrapeTarget `json:"activeTargets"`
		} `json:"data"`
	}
	var found []scrapeTarget
	poll(t, func() bool {
		tel.api(t, "/api/v1/targets?state=active", &answer)
		found = nil
		for _, active := range answer.Data.ActiveTargets {
			if active.Labels["job"] == job && active.Health != "unknown" {
				found = append(found, active)
			}
		}
		return slices.ContainsFunc(found, func(target scrapeTarget) bool { return target.Health == health })
	}, func() string {
		return fmt.Sprintf("Prometheus has scraped no target of the job %s as %s: %+v", job, health, answer.Data.ActiveTargets)
	})
	return found
}

// labelValues are the values of every label of every series that Prometheus holds for job.
func (tel *telemetry) labelValues(t *testing.T, job string) []string {
	t.Helper()
	var answer struct {
		Data []map[string]string `json:"data"`
	}
	tel.api(t, "/api/v1/series?match[]="+url.QueryEscape(`{job="`+job+`"}`), &answer)
	var values []string
	for _, series := range answer.Data {
		for _, value := range series {
			values = append(values, value)
		}
	}
	return values
}

// metricNames are the names of the metrics that Prometheus holds for job.
func (tel *telemetry) metricNames(t *testing.T, job string) []string {
	t.Helper()
	var answer struct {
		Data []string `json:"data"`
	}
	tel.api(t, "/api/v1/label/__name__/values?match[]="+url.QueryEscape(`{job="`+job+`"}`), &answer)
	return answer.Data
}

// api reads path from Prometheus's API into answer.
func (tel *telemetry) api(t *testing.T, path string, answer any) {
	t.Helper()
	response, err := (&http.Client{Timeout: 10 * time.Second}).Get("http://" + endpoint(t, tel.prometheus, prometheusPort) + path)
	if err != nil {
		t.Fatalf("Prometheus's API: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("Prometheus's API answers %s with %d: %v %s", path, response.StatusCode, err, body)
	}
	if err := json.Unmarshal(body, answer); err != nil {
		t.Fatalf("Prometheus's API answers %s with %s: %v", path, body, err)
	}
}

// collectorConfig receives spans over OTLP/HTTP and hands each batch on, as OTLP/HTTP in JSON over
// TLS, to the span sink at port in this process, whose certificate it verifies against the
// scenario's authority.
func collectorConfig(port int) string {
	return fmt.Sprintf(`receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:%s
exporters:
  otlphttp:
    endpoint: https://%s:%d
    tls: {ca_file: %s/ca.crt}
    encoding: json
    compression: none
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [otlphttp]
  telemetry:
    metrics:
      level: none
`, portNumber(otlpHTTPPort), hostGateway, port, telemetryFiles)
}

// revisionModule is the exporter's module that reads Edge's fixed-response route, which Edge's
// Ansible role is to write with the revision that it distributed last, and which the label module
// of the route's targets names (design section 09, ticket 23). otherRevisionModule is the
// scenario's own, which expects a revision that no instance applied.
const (
	revisionModule      = "edge_revision"
	otherRevisionModule = "other_revision"
)

// certificateModule is the scenario's module that reads a certificate under the name that the
// label server_name of its target holds. The platform's scrape configuration is to choose the
// module from that label, as for every deployable's listeners (issue 19 of the phase 1 platform).
const certificateModule = "certificate_"

// blackboxConfig holds the modules of the blackbox_exporter: the two modules of the revision read
// the fixed-response route and fail unless its body names their revision, revision, the
// configuration revision that was distributed last, or otherRevision, and a module of a certificate
// for each name that Edge presents a certificate for, which completes a TLS handshake under that
// name and reports the expiry of its chain. Each verifies Edge's certificate against the scenario's
// authority and presents none of its own.
func blackboxConfig(revision string) string {
	tls := func(name string) string {
		return fmt.Sprintf("{ca_file: %s/ca.crt, server_name: %s}", telemetryFiles, name)
	}
	route := func(module, revision string) string {
		return fmt.Sprintf(`  %s:
    prober: http
    timeout: 5s
    http:
      valid_status_codes: [200]
      fail_if_body_not_matches_regexp: ['"revision":"%s"']
      tls_config: %s
`, module, revision, tls(string(application.EdgeSlug)))
	}
	config := "modules:\n" + route(revisionModule, revision) + route(otherRevisionModule, otherRevision)
	for _, name := range []string{fixture.ApplicationHostname, fixture.AuthenticationHostname, string(application.EdgeSlug)} {
		config += fmt.Sprintf("  %s%s:\n    prober: tcp\n    timeout: 5s\n    tcp: {tls: true, tls_config: %s}\n",
			certificateModule, name, tls(name))
	}
	return config
}

// prometheusConfig scrapes every second and evaluates Edge's alert rules every second: Edge's
// metrics route over TLS that verifies Edge's certificate, the same route with the certificate of
// another authority and over plain HTTP, both of which must fail, the probes of the
// blackbox_exporter at blackbox, and the Valkey exporter at exporter. A probe of the revision takes
// its module from the label module of its target, and a probe of a certificate from the label
// server_name.
func prometheusConfig(blackbox, exporter string) string {
	targets := func(name string) string {
		return fmt.Sprintf("file_sd_configs: [{files: [%s/targets/%s], refresh_interval: 1s}]", telemetryFiles, name)
	}
	edgeOverHTTP := func(name, scheme string) string {
		return fmt.Sprintf("  - job_name: %s\n    scheme: %s\n    metrics_path: %s\n    %s\n", name, scheme, application.MetricsPath, targets("edge.json"))
	}
	edgeOverTLS := func(name, authority string) string {
		return edgeOverHTTP(name, "https") +
			fmt.Sprintf("    tls_config: {ca_file: %s/%s, server_name: %s}\n", telemetryFiles, authority, application.EdgeSlug)
	}
	// probe relabels a target of the blackbox_exporter, whose module the relabelling moduleFrom
	// chooses.
	moduleFromLabel := "{source_labels: [module], target_label: __param_module}"
	moduleFromServerName := fmt.Sprintf("{source_labels: [server_name], target_label: __param_module, replacement: %s$1}", certificateModule)
	probe := func(moduleFrom string) string {
		return fmt.Sprintf(`    relabel_configs:
      - {source_labels: [__address__], target_label: __param_target}
      - %s
      - {source_labels: [__param_target], target_label: instance}
      - {target_label: __address__, replacement: %q}
`, moduleFrom, blackbox)
	}
	return "global: {scrape_interval: 1s, scrape_timeout: 1s, evaluation_interval: 1s}\n" +
		fmt.Sprintf("rule_files: [%s/%s]\n", telemetryFiles, alertRules) + "scrape_configs:\n" +
		edgeOverTLS("edge", "ca.crt") + edgeOverTLS("edge-other-authority", "other-ca.crt") + edgeOverHTTP("edge-plain-http", "http") +
		"  - job_name: revision\n    metrics_path: /probe\n    " + targets("revision.json") + "\n" + probe(moduleFromLabel) +
		"  - job_name: other-revision\n    metrics_path: /probe\n    " + targets("other-revision.json") + "\n" + probe(moduleFromLabel) +
		"  - job_name: certificates\n    metrics_path: /probe\n    " + targets("certificates.json") + "\n" + probe(moduleFromServerName) +
		fmt.Sprintf("  - job_name: valkey\n    static_configs: [{targets: [%q]}]\n", exporter)
}

// spanSink receives the spans that the collector hands on, as OTLP/HTTP in JSON, in this process.
type spanSink struct {
	port   int
	mu     sync.Mutex
	bodies []string
	spans  []exportedSpan
}

// exportedSpan is one span that Edge exported, with the service of its resource and its
// attributes, each as its value reads in JSON.
type exportedSpan struct {
	TraceID, SpanID, ParentSpanID, Name, Service string
	Attributes                                   map[string]string
}

// otlpAttribute is one attribute in OTLP's JSON.
type otlpAttribute struct {
	Key   string         `json:"key"`
	Value map[string]any `json:"value"`
}

// attributes decodes attributes into their values as strings.
func attributes(encoded []otlpAttribute) map[string]string {
	decoded := map[string]string{}
	for _, attribute := range encoded {
		for _, value := range attribute.Value {
			decoded[attribute.Key] = fmt.Sprint(value)
		}
	}
	return decoded
}

// startSpanSink starts the span sink as a TLS server of its own, with a certificate from ca for the
// name of the host gateway, under which the collector reaches it.
func startSpanSink(t *testing.T, ca *fixture.Authority) *spanSink {
	t.Helper()
	_, _, pair := ca.Issue(t, hostGateway)
	sink := &spanSink{}
	sink.port = serve(t, &tls.Config{Certificates: []tls.Certificate{pair}}, sink.receive)
	return sink
}

// receive records the spans of one batch that the collector hands on, and answers as an OTLP
// receiver does.
func (s *spanSink) receive(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var request struct {
		ResourceSpans []struct {
			Resource struct {
				Attributes []otlpAttribute `json:"attributes"`
			} `json:"resource"`
			ScopeSpans []struct {
				Spans []struct {
					TraceID      string          `json:"traceId"`
					SpanID       string          `json:"spanId"`
					ParentSpanID string          `json:"parentSpanId"`
					Name         string          `json:"name"`
					Attributes   []otlpAttribute `json:"attributes"`
				} `json:"spans"`
			} `json:"scopeSpans"`
		} `json:"resourceSpans"`
	}
	if err := json.Unmarshal(body, &request); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bodies = append(s.bodies, string(body))
	for _, resource := range request.ResourceSpans {
		service := attributes(resource.Resource.Attributes)["service.name"]
		for _, scope := range resource.ScopeSpans {
			for _, span := range scope.Spans {
				s.spans = append(s.spans, exportedSpan{
					TraceID: span.TraceID, SpanID: span.SpanID, ParentSpanID: span.ParentSpanID, Name: span.Name,
					Service: service, Attributes: attributes(span.Attributes),
				})
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, "{}")
}

// ofTrace waits until the sink holds a span of the trace, which the plugin's batch processor and
// the collector hand on within a few seconds, and returns the trace's spans.
func (s *spanSink) ofTrace(t *testing.T, traceID string) []exportedSpan {
	t.Helper()
	var found []exportedSpan
	poll(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		found = nil
		for _, span := range s.spans {
			if span.TraceID == traceID {
				found = append(found, span)
			}
		}
		return len(found) > 0
	}, func() string { return "the collector handed on no span of the trace " + traceID })
	return found
}

// received is everything that the collector handed on so far, as it arrived.
func (s *spanSink) received() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.bodies, "\n")
}

// writeReadable writes content into the file at path, readable for every user, as the telemetry
// products run as a user of their own.
func writeReadable(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
}

// containerAddress is a container's own address on its Docker network.
func containerAddress(t *testing.T, c *testcontainers.DockerContainer) string {
	t.Helper()
	address, err := c.ContainerIP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return address
}

// endpoint is where this process reaches a container's port.
func endpoint(t *testing.T, c *testcontainers.DockerContainer, port string) string {
	t.Helper()
	address, err := c.PortEndpoint(context.Background(), port, "")
	if err != nil {
		t.Fatal(err)
	}
	return address
}

// mappedPort is the port of the Docker host that Docker published a container's port on.
func mappedPort(t *testing.T, c *testcontainers.DockerContainer, port string) string {
	t.Helper()
	_, published, err := net.SplitHostPort(endpoint(t, c, port))
	if err != nil {
		t.Fatal(err)
	}
	return published
}
