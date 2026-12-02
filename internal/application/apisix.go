package application

import "time"

// ApisixFile is the content of one Edge instance's apisix.yaml, the file that APISIX reads in
// file-driven mode. Every value a fragment contributes sits in a typed field, so that it cannot
// inject YAML.
type ApisixFile struct {
	Routes    []Route    `yaml:"routes"`
	Upstreams []Upstream `yaml:"upstreams"`
	SSLs      []SSL      `yaml:"ssls"`
}

// routeIDs are the ids of the file's routes, in its order.
func (f ApisixFile) routeIDs() []string {
	ids := make([]string, len(f.Routes))
	for i, route := range f.Routes {
		ids[i] = route.ID
	}
	return ids
}

// upstreamIDs are the ids of the file's upstreams, in its order.
func (f ApisixFile) upstreamIDs() []string {
	ids := make([]string, len(f.Upstreams))
	for i, upstream := range f.Upstreams {
		ids[i] = upstream.ID
	}
	return ids
}

// sslIDs are the ids of the file's certificates, in its order.
func (f ApisixFile) sslIDs() []string {
	ids := make([]string, len(f.SSLs))
	for i, ssl := range f.SSLs {
		ids[i] = ssl.ID
	}
	return ids
}

// Route is one APISIX route. Every route carries an explicit id, a name and a listener condition.
// A route without a host answers whatever name the caller asks for, and a route without an upstream
// is answered by one of its plugins.
type Route struct {
	ID         string         `yaml:"id"`
	Name       string         `yaml:"name"`
	Host       string         `yaml:"host,omitempty"`
	URIs       []string       `yaml:"uris"`
	Methods    []string       `yaml:"methods"`
	Vars       [][]any        `yaml:"vars"`
	UpstreamID string         `yaml:"upstream_id,omitempty"`
	Plugins    map[string]any `yaml:"plugins,omitempty"`
	// EnableWebSocket asks nginx to relay the connection that a WebSocket handshake upgrades.
	EnableWebSocket bool `yaml:"enable_websocket,omitempty"`
	// Timeout takes the place of the upstream's timeouts on this route. Only a WebSocket route
	// carries one.
	Timeout *Timeouts `yaml:"timeout,omitempty"`
}

// Upstream is one APISIX upstream: the instances of one deployable.
type Upstream struct {
	ID           string      `yaml:"id"`
	Name         string      `yaml:"name"`
	Type         string      `yaml:"type"`
	Scheme       string      `yaml:"scheme"`
	PassHost     string      `yaml:"pass_host"`
	UpstreamHost string      `yaml:"upstream_host"`
	TLS          UpstreamTLS `yaml:"tls"`
	Retries      int         `yaml:"retries"`
	// Timeout is set on the loopback route's upstream alone. Every other upstream keeps APISIX's own
	// timeouts until ticket 16 renders those of the traffic classes.
	Timeout *Timeouts `yaml:"timeout,omitempty"`
	Nodes   []Node    `yaml:"nodes"`
}

// UpstreamTLS asks APISIX to verify the upstream's certificate against the trust store of
// config.yaml and the name that Edge sends as Host. The loopback route's upstream also presents
// Edge's own certificate, and no other upstream does (section 04).
type UpstreamTLS struct {
	Verify     bool   `yaml:"verify"`
	ClientCert string `yaml:"client_cert,omitempty"`
	ClientKey  string `yaml:"client_key,omitempty"`
}

// Timeouts holds the timeouts of an upstream or of a route in seconds, as APISIX reads them. APISIX
// applies them between two operations of a request, and to a connection that a handshake upgraded.
type Timeouts struct {
	Connect float64 `yaml:"connect"`
	Send    float64 `yaml:"send"`
	Read    float64 `yaml:"read"`
}

// timeouts renders three timeouts in APISIX's seconds.
func timeouts(connect, send, read time.Duration) *Timeouts {
	return &Timeouts{Connect: connect.Seconds(), Send: send.Seconds(), Read: read.Seconds()}
}

// Node is one instance in an upstream.
type Node struct {
	Host   string `yaml:"host"`
	Port   int    `yaml:"port"`
	Weight int    `yaml:"weight"`
}

// SSL is a certificate that a listener presents for the names in SNIs.
type SSL struct {
	ID   string   `yaml:"id"`
	SNIs []string `yaml:"snis"`
	Cert string   `yaml:"cert"`
	Key  string   `yaml:"key"`
}

// ResponseRewrite is the configuration of the built-in response-rewrite plugin, which Edge uses only
// for the Strict-Transport-Security header and for the fixed body of the loopback route.
type ResponseRewrite struct {
	Headers *ResponseHeaders `yaml:"headers,omitempty"`
	// Body replaces the body of an answer: the plugin ends the answer with it at the first chunk.
	Body string `yaml:"body,omitempty"`
	// Vars are the conditions on which the plugin changes an answer. Without them it changes every one.
	Vars [][]any `yaml:"vars,omitempty"`
}

// ResponseHeaders are the headers that response-rewrite sets on an answer.
type ResponseHeaders struct {
	Set map[string]string `yaml:"set"`
}

// TrafficLabel is the configuration of the built-in traffic-label plugin, which Edge uses only to
// clear the Cookie header on a route: its one rule applies to every request, and its one action sets
// headers of the request.
type TrafficLabel struct {
	Rules []TrafficLabelRule `yaml:"rules"`
}

// TrafficLabelRule is one rule of traffic-label. Without a condition it applies to every request.
type TrafficLabelRule struct {
	Actions []TrafficLabelAction `yaml:"actions"`
}

// TrafficLabelAction sets headers of the request. A header that is set to nothing is cleared.
type TrafficLabelAction struct {
	SetHeaders map[string]string `yaml:"set_headers"`
}

// ForwardAuth is the configuration of the built-in forward-auth plugin, with the settings of section
// 04. The plugin also sends the original method, scheme, host and URI as X-Forwarded-* headers.
type ForwardAuth struct {
	URI string `yaml:"uri"`
	// RequestHeaders are the headers of the request that the plugin sends to Identity.
	RequestHeaders []string `yaml:"request_headers"`
	// UpstreamHeaders are set on the request from Identity's answer. One that the answer does not
	// carry is removed from the request.
	UpstreamHeaders []string `yaml:"upstream_headers"`
	// ClientHeaders are the headers of a refusal that the caller receives.
	ClientHeaders    []string `yaml:"client_headers"`
	StatusOnError    int      `yaml:"status_on_error"`
	AllowDegradation bool     `yaml:"allow_degradation"`
	// Timeout bounds the whole call, in milliseconds.
	Timeout Milliseconds `yaml:"timeout"`
}

// RequestID is the configuration of the built-in request-id plugin, which keeps its defaults: it adds
// X-Request-Id to a request that carries none, and to the answer.
type RequestID struct{}

// Mocking is the configuration of the built-in mocking plugin, which answers the fixed-response
// route itself. The plugin reads a $ in the body as a variable, and adds a header that names APISIX
// unless WithMockHeader is false.
type Mocking struct {
	ContentType     string `yaml:"content_type"`
	ResponseExample string `yaml:"response_example"`
	WithMockHeader  bool   `yaml:"with_mock_header"`
}
