package application

import "time"

// ApisixFile is the content of one Edge instance's apisix.yaml, the file that APISIX reads in
// file-driven mode. Every value a fragment contributes sits in a typed field, so that it cannot
// inject YAML.
type ApisixFile struct {
	Routes      []Route      `yaml:"routes"`
	Upstreams   []Upstream   `yaml:"upstreams"`
	SSLs        []SSL        `yaml:"ssls"`
	GlobalRules []GlobalRule `yaml:"global_rules"`
	// PluginMetadata holds the settings of a plugin that apply to every route and global rule that
	// carries it, each item under the plugin's name as its id.
	PluginMetadata []any `yaml:"plugin_metadata"`
}

// GlobalRule is one APISIX global rule. Its plugins run for every request on a listener that APISIX
// serves through its routes, before the plugins of the route that the request matches, and also for
// a request that matches no route, unless a plugin's filter leaves the request out (section 05).
// The control listener runs none: APISIX serves its control API from a server of its own.
type GlobalRule struct {
	ID      string         `yaml:"id"`
	Plugins map[string]any `yaml:"plugins"`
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
	ID   string   `yaml:"id"`
	Name string   `yaml:"name"`
	Host string   `yaml:"host,omitempty"`
	URIs []string `yaml:"uris"`
	// Methods are the methods that the route answers. A route without them answers every method.
	Methods    []string       `yaml:"methods,omitempty"`
	Vars       [][]any        `yaml:"vars"`
	UpstreamID string         `yaml:"upstream_id,omitempty"`
	Plugins    map[string]any `yaml:"plugins,omitempty"`
	// EnableWebSocket asks nginx to relay the connection that a WebSocket handshake upgrades.
	EnableWebSocket bool `yaml:"enable_websocket,omitempty"`
	// Timeout takes the place of the upstream's timeouts on this route. A WebSocket route and an
	// internal route carry one.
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
	// timeouts, which a route's own take the place of: an internal route's, and a WebSocket route's.
	Timeout *Timeouts `yaml:"timeout,omitempty"`
	// Checks are the health checks of a deployable's instances. Keycloak's upstream has none.
	Checks *HealthChecks `yaml:"checks,omitempty"`
	Nodes  []Node        `yaml:"nodes"`
}

// HealthChecks are APISIX's health checks of an upstream (section 07). An instance that they find
// unhealthy receives no call while another instance of the upstream is healthy. A checker starts
// with the first call of its upstream, and every target starts healthy.
type HealthChecks struct {
	Active  ActiveCheck  `yaml:"active"`
	Passive PassiveCheck `yaml:"passive"`
}

// ActiveCheck calls the readiness endpoint of every instance. It sends the name that Edge sends as
// Host, which pass_host and upstream_host give it, as Host and as the TLS server name, and verifies
// the instance's certificate against it and the trust store of config.yaml. It presents no client
// certificate.
type ActiveCheck struct {
	Type                   string          `yaml:"type"`
	HTTPPath               string          `yaml:"http_path"`
	Timeout                float64         `yaml:"timeout"`
	HTTPSVerifyCertificate bool            `yaml:"https_verify_certificate"`
	Healthy                ActiveHealthy   `yaml:"healthy"`
	Unhealthy              ActiveUnhealthy `yaml:"unhealthy"`
}

// ActiveHealthy counts the answers that make an instance healthy, one check every Interval.
type ActiveHealthy struct {
	Interval     Seconds `yaml:"interval"`
	HTTPStatuses []int   `yaml:"http_statuses"`
	Successes    int     `yaml:"successes"`
}

// ActiveUnhealthy counts the failures that make an instance unhealthy, one check every Interval.
// The statuses that count are APISIX's own list, which holds the 503 of an instance that is not
// ready.
type ActiveUnhealthy struct {
	Interval     Seconds `yaml:"interval"`
	HTTPFailures int     `yaml:"http_failures"`
	TCPFailures  int     `yaml:"tcp_failures"`
	Timeouts     int     `yaml:"timeouts"`
}

// PassiveCheck counts the answers of the calls themselves. A count of 0 counts nothing.
type PassiveCheck struct {
	Healthy   PassiveHealthy   `yaml:"healthy"`
	Unhealthy PassiveUnhealthy `yaml:"unhealthy"`
}

// PassiveHealthy counts the answers of calls that make an instance healthy again.
type PassiveHealthy struct {
	Successes int `yaml:"successes"`
}

// PassiveUnhealthy counts the answers of calls, and their failed connections and timeouts, that
// make an instance unhealthy.
type PassiveUnhealthy struct {
	HTTPStatuses []int `yaml:"http_statuses"`
	HTTPFailures int   `yaml:"http_failures"`
	TCPFailures  int   `yaml:"tcp_failures"`
	Timeouts     int   `yaml:"timeouts"`
}

// ProxyRewrite is the configuration of the built-in proxy-rewrite plugin, which Edge uses only to
// remove the slug from the path of an internal route. RegexURI holds a pattern and its replacement,
// which apply to the decoded, normalized path, and the plugin forwards the result decoded.
type ProxyRewrite struct {
	RegexURI []string `yaml:"regex_uri"`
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

// rendered renders the timeouts of the defaults file in APISIX's seconds.
func (t TimeoutsMS) rendered() *Timeouts {
	return timeouts(t.Connect.Duration(), t.Send.Duration(), t.Read.Duration())
}

// LimitCount is the configuration of the built-in limit-count plugin, which Edge renders only as a
// shared limit: with its redis policy, whose counters every Edge instance shares in Valkey (section
// 05). Every route that names the same group counts in the group's counters, and APISIX refuses a
// route whose settings differ from those that its worker read first for the group.
type LimitCount struct {
	// Group names the counters of the limit, which the routes of one traffic class share (Q84 of
	// Edge's plan).
	Group string `yaml:"group"`
	Count int    `yaml:"count"`
	// TimeWindow is the window over which the limit counts.
	TimeWindow Seconds `yaml:"time_window"`
	// Key names the variable whose value the limit counts by. Where it is empty, the plugin counts by
	// the client address.
	Key              string `yaml:"key"`
	KeyType          string `yaml:"key_type"`
	RejectedCode     int    `yaml:"rejected_code"`
	Policy           string `yaml:"policy"`
	AllowDegradation bool   `yaml:"allow_degradation"`
	RedisHost        string `yaml:"redis_host"`
	RedisPort        int    `yaml:"redis_port"`
	RedisUsername    string `yaml:"redis_username"`
	RedisPassword    string `yaml:"redis_password"`
	// RedisTimeout bounds connecting to Valkey, sending to it and reading from it, each on its own.
	RedisTimeout    Milliseconds `yaml:"redis_timeout"`
	RedisSSL        bool         `yaml:"redis_ssl"`
	RedisSSLVerify  bool         `yaml:"redis_ssl_verify"`
	RedisServerName string       `yaml:"redis_server_name"`
}

// PluginMeta is the part of a plugin's settings that APISIX reads for every plugin: here the
// priority that orders the plugin among the route's others in the phase in which they run, and the
// filter, a condition on the request's variables: the plugin skips a request that does not meet it.
type PluginMeta struct {
	Priority int     `yaml:"priority,omitempty"`
	Filter   [][]any `yaml:"filter,omitempty"`
}

// LimitReq is the configuration of the built-in limit-req plugin, a local flood limit: each Edge
// instance counts the requests of each value of Key in its own memory, apart for each route or
// global rule that carries the plugin, and delays a request above Rate to the rate while no more
// than Burst wait, refusing the rest.
type LimitReq struct {
	Rate         int        `yaml:"rate"`
	Burst        int        `yaml:"burst"`
	Key          string     `yaml:"key"`
	RejectedCode int        `yaml:"rejected_code"`
	Meta         PluginMeta `yaml:"_meta"`
}

// RealIP is the configuration of the built-in real-ip plugin, which replaces a request's client
// address with the value of the nginx variable Source, but only on a connection whose peer is one
// of TrustedAddresses. Every later plugin, nginx's forwarded headers and the access log then see
// the replaced address.
type RealIP struct {
	Source           string     `yaml:"source"`
	TrustedAddresses []string   `yaml:"trusted_addresses"`
	Meta             PluginMeta `yaml:"_meta"`
}

// LimitConn is the configuration of the built-in limit-conn plugin, a local limit of connections:
// each Edge instance counts the open requests of each value of Key in its own memory, apart for
// each route or global rule that carries the plugin, a WebSocket connection for as long as it
// lasts, and refuses one above Conn.
type LimitConn struct {
	Conn  int `yaml:"conn"`
	Burst int `yaml:"burst"`
	// DefaultConnDelay is how long a request within the burst waits. Edge renders no burst, so no
	// request waits, but the plugin's schema requires the setting.
	DefaultConnDelay Seconds    `yaml:"default_conn_delay"`
	Key              string     `yaml:"key"`
	RejectedCode     int        `yaml:"rejected_code"`
	Meta             PluginMeta `yaml:"_meta"`
}

// ClientControl is the configuration of the built-in client-control plugin, which limits the size
// of a request's body on one route: a larger body is answered 413.
type ClientControl struct {
	MaxBodySize Bytes `yaml:"max_body_size"`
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

// ResponseRewrite is the configuration of the built-in response-rewrite plugin, which Edge uses
// only for the Strict-Transport-Security header and for the fixed body of the loopback route.
type ResponseRewrite struct {
	Headers *ResponseHeaders `yaml:"headers,omitempty"`
	// Body replaces the body of an answer: the plugin ends the answer with it at the first chunk.
	Body string `yaml:"body,omitempty"`
	// Vars are the conditions on which the plugin changes an answer. Without them it changes every
	// one.
	Vars [][]any `yaml:"vars,omitempty"`
}

// ResponseHeaders are the headers that response-rewrite sets on an answer.
type ResponseHeaders struct {
	Set map[string]string `yaml:"set"`
}

// TrafficLabel is the configuration of the built-in traffic-label plugin, which Edge uses only to
// clear the Cookie header on a route: its one rule applies to every request, and its one action
// sets headers of the request.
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

// ForwardAuth is the configuration of the built-in forward-auth plugin, with the settings of
// section 04. The plugin also sends the original method, scheme, host and URI as X-Forwarded-*
// headers.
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

// RequestID is the configuration of the built-in request-id plugin, which keeps its defaults: it
// adds X-Request-Id to a request that carries none, keeps the one that a request carries, and adds
// it to the answer.
type RequestID struct{}

// OpenTelemetry is the configuration of the built-in opentelemetry plugin: which requests it
// samples. Its collector and set_ngx_var are plugin metadata.
type OpenTelemetry struct {
	Sampler Sampler `yaml:"sampler"`
}

// Sampler names the opentelemetry plugin's sampler.
type Sampler struct {
	Name string `yaml:"name"`
}

// OpenTelemetryMetadata is the metadata of the opentelemetry plugin: the collector that receives
// the spans over OTLP/HTTP, the resource attributes of every span, and set_ngx_var, which makes the
// plugin write the trace and span identifiers into nginx variables for the access log.
type OpenTelemetryMetadata struct {
	ID        string            `yaml:"id"`
	SetNgxVar bool              `yaml:"set_ngx_var"`
	Collector Collector         `yaml:"collector"`
	Resource  map[string]string `yaml:"resource"`
}

// Collector is the address, host:port, of the collector that receives the spans.
type Collector struct {
	Address string `yaml:"address"`
}

// Prometheus is the configuration of the built-in prometheus plugin, which counts each request.
// PreferName labels a request's metrics with its route's name in place of its id.
type Prometheus struct {
	PreferName bool `yaml:"prefer_name"`
}

// PublicAPI is the configuration of the built-in public-api plugin, which answers a route with the
// API of another plugin that URI names.
type PublicAPI struct {
	URI string `yaml:"uri"`
}

// IPRestriction is the configuration of the built-in ip-restriction plugin, which answers 403 to a
// client whose address is in none of the Whitelist's addresses and networks.
type IPRestriction struct {
	Whitelist []string `yaml:"whitelist"`
}

// Mocking is the configuration of the built-in mocking plugin, which answers the fixed-response
// route itself. The plugin reads a $ in the body as a variable, and adds a header that names APISIX
// unless WithMockHeader is false.
type Mocking struct {
	ContentType     string `yaml:"content_type"`
	ResponseExample string `yaml:"response_example"`
	WithMockHeader  bool   `yaml:"with_mock_header"`
}
