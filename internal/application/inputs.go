// Package application renders Edge's configuration from its inputs: the instances file, the
// installation file, the route fragments, the defaults file, the secret files and the
// configuration revision (Edge detailed design, section 03).
package application

import (
	"cmp"
	"net/http"
	"regexp"
	"time"
)

// Request names the renderer's inputs and its output directory, as the command line gives them.
type Request struct {
	Instances    string
	Installation string
	Fragments    string
	// Contracts is the directory of the deployables' OpenAPI contracts, openapi/ of the shared
	// contracts, which holds the contract of each domain service under its slug.
	Contracts string
	Secrets   string
	Revision  string
	// Image is Edge's image as the version manifest pins it, which the trial load starts.
	Image string
	Out   string
}

// Inputs is everything the renderer reads, decoded from its files. The renderer checks the rules of
// the application before it renders them. The configuration revision joins them with the route
// that confirms it (ticket 08 of Edge's plan).
type Inputs struct {
	Defaults     Defaults
	Instances    Instances
	Installation Installation
	// Fragments are sorted by slug.
	Fragments []Fragment
	// Contracts hold the paths of the OpenAPI contract of each deployable that ships a fragment, as
	// the contract writes them, such as /api/v1/projects/{projectId}. A deployable without a
	// contract has no entry.
	Contracts map[Slug][]string
	Secrets   Secrets
	// Revision is the configuration revision, the Git commit that the fixed-response route answers.
	Revision string
}

// Slug is a deployable's name in lower case with hyphens, such as organization-access.
type Slug string

var slugPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

func (s Slug) valid() bool { return slugPattern.MatchString(string(s)) }

// Instances maps a deployable's slug, and keycloak, to its instances, in the order of the file.
type Instances map[Slug][]Instance

// EdgeSlug is Edge's own slug. Its instances in the instances file are the Edge instances that the
// renderer writes an apisix.yaml for.
const EdgeSlug Slug = "edge"

// KeycloakSlug names Keycloak's instances in the instances file and Keycloak's own certificate.
// Keycloak is an infrastructure product and not a deployable, so Edge's own template holds its
// routes (section 03).
const KeycloakSlug Slug = "keycloak"

// IdentitySlug is Identity's slug. Its instances in the instances file are the ones that the
// loopback route calls for every request that needs an authenticated caller (section 04).
const IdentitySlug Slug = "identity"

// AuthoringSlug is Authoring's slug. Its fragment alone may claim the remainder of the application
// hostname, and it has no OpenAPI contract (section 03).
const AuthoringSlug Slug = "authoring"

// ValkeySlug names Valkey in the instances file, where it lists the one address at which Edge's
// shared limits reach it, and the one name that the certificate of every Valkey instance carries
// (section 05). Valkey is an infrastructure product and not a deployable, so it gets no upstream
// and no route.
const ValkeySlug Slug = "valkey"

// Instance is one instance of a deployable. A weight of 1 serves and 0 drains.
type Instance struct {
	Address string `yaml:"address"`
	Port    int    `yaml:"port"`
	Weight  int    `yaml:"weight"`
}

// serves reports whether the instance receives calls: its weight is 1, while 0 drains it.
func (i Instance) serves() bool { return i.Weight == 1 }

// Installation holds the values of the installation as a whole, in the form that section 03 of the
// design gives the installation file. The authentication hostname and the collectors' addresses are
// rendered from tickets 11 and 19 on, and are checked from the start.
type Installation struct {
	ApplicationHostname    string   `yaml:"application_hostname"`
	AuthenticationHostname string   `yaml:"authentication_hostname"`
	LoadBalancerAddresses  []string `yaml:"load_balancer_addresses"`
	CollectorAddresses     []string `yaml:"collector_addresses"`
}

// Secrets are the contents of the secret files: the certificates and keys that the renderer copies
// into apisix.yaml, one for each public hostname and Edge's own for the internal listener, and the
// trust store, which each instance mounts and the trial load hands to its instance.
type Secrets struct {
	ApplicationCertificate    string
	ApplicationKey            string
	AuthenticationCertificate string
	AuthenticationKey         string
	EdgeCertificate           string
	EdgeKey                   string
	TrustStore                string
	// ValkeyPassword is the password of Edge's user at Valkey, which the shared limits present. It
	// is read only when the instances file lists Valkey.
	ValkeyPassword string
}

// Fragment is the route fragment of one deployable. Its slug is the name of its directory.
type Fragment struct {
	Slug   Slug
	Routes []FragmentRoute
}

// FragmentRoute is one route of a fragment, with the four fields of the fragment schema. An empty
// Auth or Traffic takes its default.
type FragmentRoute struct {
	Paths   []string     `yaml:"paths"`
	Methods []string     `yaml:"methods"`
	Auth    Auth         `yaml:"auth"`
	Traffic TrafficClass `yaml:"traffic"`
}

// auth is the route's auth field, or its default: a route needs an authenticated caller unless it
// says otherwise.
func (r FragmentRoute) auth() Auth { return cmp.Or(r.Auth, AuthRequired) }

// traffic is the route's traffic field, or its default.
func (r FragmentRoute) traffic() TrafficClass { return cmp.Or(r.Traffic, TrafficAPI) }

// methodGroups are the methods of each route that the route renders on the external listener
// (section 05): its own, except for a transfer route whose methods include an upload and a
// download, which renders a route for its uploads and one for its downloads, so that each counts
// its concurrent requests apart. Each group keeps the fragment's order.
func (r FragmentRoute) methodGroups() [][]string {
	if r.traffic() != TrafficTransfer {
		return [][]string{r.Methods}
	}
	var uploads, downloads []string
	for _, method := range r.Methods {
		if carriesABody(method) {
			uploads = append(uploads, method)
		} else {
			downloads = append(downloads, method)
		}
	}
	if len(uploads) == 0 || len(downloads) == 0 {
		return [][]string{r.Methods}
	}
	return [][]string{uploads, downloads}
}

// carriesABody reports whether a request of the method carries a body, which makes it an upload
// on a transfer route.
func carriesABody(method string) bool {
	return method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch
}

// Auth says whether a route needs an authenticated caller.
type Auth string

// The values of a route's auth field.
const (
	AuthRequired  Auth = "required"
	AuthAnonymous Auth = "anonymous"
)

// TrafficClass is a kind of traffic that shares one set of limits, timeouts and sizes (section 05).
type TrafficClass string

// The values of a route's traffic field.
const (
	TrafficAPI            TrafficClass = "api"
	TrafficAuthentication TrafficClass = "authentication"
	TrafficWebSocket      TrafficClass = "websocket"
	TrafficTransfer       TrafficClass = "transfer"
)

// Defaults holds the values of the defaults file that the renderer and the scenarios read so far.
// The file holds more, which later parts of the renderer read.
type Defaults struct {
	// GroupBehindOneAddress is the largest group of users expected behind one client address,
	// which the limits admit and with which the scenarios run V22 (section 05).
	GroupBehindOneAddress   int                 `yaml:"group_behind_one_address"`
	Identity                IdentityDefaults    `yaml:"identity"`
	Keycloak                KeycloakDefaults    `yaml:"keycloak"`
	Listeners               Listeners           `yaml:"listeners"`
	HTTPSPort               int                 `yaml:"https_port"`
	Instance                InstanceDefaults    `yaml:"instance"`
	StrictTransportSecurity string              `yaml:"strict_transport_security"`
	LocalFlood              LocalFloodLimits    `yaml:"local_flood"`
	TrafficClasses          TrafficClasses      `yaml:"traffic_classes"`
	HealthChecks            HealthCheckDefaults `yaml:"health_checks"`
}

// HealthCheckDefaults are the values of the health checks of every deployable's upstream (section
// 07): the readiness endpoint of the shared service library, which the active check calls, and the
// counts of both checks.
type HealthCheckDefaults struct {
	ReadinessPath string               `yaml:"readiness_path"`
	Active        ActiveCheckDefaults  `yaml:"active"`
	Passive       PassiveCheckDefaults `yaml:"passive"`
}

// ActiveCheckDefaults are the values of the active check: how long it waits for an answer, how
// often it calls each instance, and how many answers in a row make an instance healthy or
// unhealthy. Failures counts failed answers, failed connections and timeouts alike.
type ActiveCheckDefaults struct {
	TimeoutS  Seconds `yaml:"timeout_s"`
	IntervalS Seconds `yaml:"interval_s"`
	Successes int     `yaml:"successes"`
	Failures  int     `yaml:"failures"`
}

// PassiveCheckDefaults are the values of the passive check: how many answers with the status 502
// make an instance unhealthy.
type PassiveCheckDefaults struct {
	BadGateways int `yaml:"bad_gateways"`
}

// IdentityDefaults are the values of Identity's contract that Edge depends on. They are provisional
// until Identity's OpenAPI contract states them (section 13). The renderer writes the path and the
// name of the limit-key header, and the stub Identity of the scenarios keeps to the sizes.
type IdentityDefaults struct {
	AuthenticationPath    string `yaml:"authentication_path"`
	LimitKeyHeader        string `yaml:"limit_key_header"`
	LimitKeyMaxBytes      int    `yaml:"limit_key_max_bytes"`
	InternalTokenMaxBytes int    `yaml:"internal_token_max_bytes"`
}

// KeycloakDefaults are the values of Keycloak that Edge's own routes to it carry. Identity owns the
// application realm and names it.
type KeycloakDefaults struct {
	ApplicationRealm string `yaml:"application_realm"`
}

// TrafficClasses hold the values of the four traffic classes (section 05). A class carries only the
// count of the shared limit that its routes need: an authentication route is anonymous and a
// transfer route needs an authenticated caller, as the fragment schema requires.
type TrafficClasses struct {
	Authentication AuthenticationClass `yaml:"authentication"`
	API            APIClass            `yaml:"api"`
	WebSocket      WebSocketClass      `yaml:"websocket"`
	Transfer       TransferClass       `yaml:"transfer"`
}

// SharedLimit holds what every shared limit of a class shares: the window over which it counts,
// and how long it waits for Valkey before it lets the request pass.
type SharedLimit struct {
	WindowS         Seconds      `yaml:"window_s"`
	ValkeyTimeoutMS Milliseconds `yaml:"valkey_timeout_ms"`
}

// APIClass holds the values of ordinary API requests. Its timeouts also bound every call between
// deployables on the internal listener (section 07). Longer work is a job.
type APIClass struct {
	UpstreamTimeoutsMS          TimeoutsMS `yaml:"upstream_timeouts_ms"`
	BodyMaxBytes                Bytes      `yaml:"body_max_bytes"`
	PerCallerRequestsPerWindow  int        `yaml:"per_caller_requests_per_window"`
	PerAddressRequestsPerWindow int        `yaml:"per_address_requests_per_window"`
	SharedLimit                 `yaml:",inline"`
}

// WebSocketClass holds the values of a WebSocket route: the wait for the upstream's connection, the
// idle timeout, after which Edge closes a connection on which nothing passes, and the count of
// handshakes per caller.
type WebSocketClass struct {
	UpstreamTimeoutsMS           TimeoutsMS `yaml:"upstream_timeouts_ms"`
	IdleTimeoutS                 Seconds    `yaml:"idle_timeout_s"`
	PerCallerHandshakesPerWindow int        `yaml:"per_caller_handshakes_per_window"`
	// ConnectionsPerAddress is the most connections of one client address on one route, which take
	// the place of the local flood limit's connections, above them.
	ConnectionsPerAddress int `yaml:"connections_per_address"`
	SharedLimit           `yaml:",inline"`
}

// LocalFloodLimits are the limits of every external route that each Edge instance counts in its own
// memory, by the client address, before the call to Identity (section 05).
type LocalFloodLimits struct {
	RequestsPerSecond int `yaml:"requests_per_second"`
	// Burst is how many requests above the rate the limit delays to the rate instead of refusing.
	Burst       int `yaml:"burst"`
	Connections int `yaml:"connections"`
}

// AuthenticationClass holds the timeouts of the call to Identity: the one that bounds
// forward-auth's whole call, and the loopback route's own toward Identity, which lie above it. It
// also holds the values of the routes to Keycloak and of Identity's anonymous routes.
type AuthenticationClass struct {
	IdentityCallTimeoutMS       Milliseconds `yaml:"identity_call_timeout_ms"`
	LoopbackTimeoutsMS          TimeoutsMS   `yaml:"loopback_timeouts_ms"`
	UpstreamTimeoutsMS          TimeoutsMS   `yaml:"upstream_timeouts_ms"`
	BodyMaxBytes                Bytes        `yaml:"body_max_bytes"`
	PerAddressRequestsPerWindow int          `yaml:"per_address_requests_per_window"`
	SharedLimit                 `yaml:",inline"`
}

// TransferClass holds the values of large content transfers.
type TransferClass struct {
	UpstreamTimeoutsMS TimeoutsMS `yaml:"upstream_timeouts_ms"`
	// UploadMaxBytes is the largest body of a request. Edge limits no download: Content limits its
	// size (ADR 0047).
	UploadMaxBytes Bytes `yaml:"upload_max_bytes"`
	// ConcurrentUploadsPerAddress and ConcurrentDownloadsPerAddress are the most open requests of
	// one client address on one route: uploads, with a method that carries a body, and downloads,
	// with any other method. They take the place of the local flood limit's connections.
	ConcurrentUploadsPerAddress   int `yaml:"concurrent_uploads_per_address"`
	ConcurrentDownloadsPerAddress int `yaml:"concurrent_downloads_per_address"`
	PerCallerRequestsPerWindow    int `yaml:"per_caller_requests_per_window"`
	SharedLimit                   `yaml:",inline"`
}

// TimeoutsMS are the timeouts of an upstream in milliseconds. Each bounds the wait between two
// operations, not a whole request.
type TimeoutsMS struct {
	Connect Milliseconds `yaml:"connect"`
	Send    Milliseconds `yaml:"send"`
	Read    Milliseconds `yaml:"read"`
}

// Milliseconds and Seconds are durations written as a whole number in the unit of their name: those
// of the defaults file, whose keys name the unit, and a setting that APISIX reads in that unit,
// such as forward-auth's timeout. Duration gives the value as a time.Duration, from which the
// renderer takes the unit that APISIX reads elsewhere and a test its waits.
type (
	Milliseconds int
	Seconds      int
)

// Duration gives the milliseconds as a time.Duration.
func (m Milliseconds) Duration() time.Duration { return time.Duration(m) * time.Millisecond }

// Duration gives the seconds as a time.Duration.
func (s Seconds) Duration() time.Duration { return time.Duration(s) * time.Second }

// Bytes is a size written as a whole number of bytes: a size of the defaults file, whose key names
// the unit, and the size of a body that client-control reads.
type Bytes int

// Listeners are the ports of an Edge instance's listeners.
type Listeners struct {
	ExternalPort int `yaml:"external_port"`
	InternalPort int `yaml:"internal_port"`
	LoopbackPort int `yaml:"loopback_port"`
	ControlPort  int `yaml:"control_port"`
}

// InstanceDefaults are the values of a whole Edge instance, rendered into config.yaml.
type InstanceDefaults struct {
	WorkerProcesses          string `yaml:"worker_processes"`
	WorkerConnections        int    `yaml:"worker_connections"`
	WorkerRlimitNofile       int    `yaml:"worker_rlimit_nofile"`
	ClientHeaderBufferSize   string `yaml:"client_header_buffer_size"`
	LargeClientHeaderBuffers string `yaml:"large_client_header_buffers"`
	ProxyBufferSize          string `yaml:"proxy_buffer_size"`
	Drain                    struct {
		WorkerShutdownTimeoutS Seconds `yaml:"worker_shutdown_timeout_s"`
	} `yaml:"drain"`
}
