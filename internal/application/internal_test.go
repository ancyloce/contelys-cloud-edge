package application_test

import (
	"maps"
	"net/http"
	"reflect"
	"slices"
	"testing"

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
)

// The rules of the internal listener (design sections 03 and 07): every deployable is reached under
// its slug, through one upstream of its own whose instances are health-checked.

// withInternalDefaults adds the values of the defaults file that the internal listener uses.
func withInternalDefaults(in *application.Inputs) {
	in.Defaults.Identity.AuthenticationPath = "/internal/v1/authentication"
	in.Defaults.TrafficClasses.API.UpstreamTimeoutsMS = application.TimeoutsMS{Connect: 2000, Send: 30000, Read: 30000}
	in.Defaults.HealthChecks = application.HealthCheckDefaults{
		ReadinessPath: "/readyz",
		Active:        application.ActiveCheckDefaults{TimeoutS: 2, IntervalS: 3, Successes: 4, Failures: 5},
		Passive:       application.PassiveCheckDefaults{BadGateways: 6},
	}
}

// renderedFile renders in and returns the apisix.yaml that the trial load received.
func renderedFile(t *testing.T, in application.Inputs) application.ApisixFile {
	t.Helper()
	loads := &trial{}
	if err, _ := renderWith(in, loads); err != nil {
		t.Fatal(err)
	}
	return loads.candidates[0].File
}

// withEveryKindOfInstance adds Identity, a deployable without a fragment and Keycloak.
func withEveryKindOfInstance(in *application.Inputs) {
	withIdentity(in)
	in.Instances["search"] = []application.Instance{{Address: "10.0.4.1", Port: 8443, Weight: 1}}
	in.Instances[application.KeycloakSlug] = []application.Instance{{Address: "10.0.5.1", Port: 8443, Weight: 1}}
}

// internalRoutes are the rendered routes of the internal listener, which listens on port, by their
// upstream, but the fixed-response route and the metrics route, which a plugin answers.
func internalRoutes(file application.ApisixFile, port int) map[string]application.Route {
	onInternal := []any{"server_port", "==", port}
	routes := map[string]application.Route{}
	for _, route := range file.Routes {
		if route.UpstreamID != "" && slices.ContainsFunc(route.Vars, func(condition []any) bool {
			return slices.Equal(condition, onInternal)
		}) {
			routes[route.UpstreamID] = route
		}
	}
	return routes
}

// upstreamsByID are the rendered upstreams by their id.
func upstreamsByID(file application.ApisixFile) map[string]application.Upstream {
	upstreams := map[string]application.Upstream{}
	for _, upstream := range file.Upstreams {
		upstreams[upstream.ID] = upstream
	}
	return upstreams
}

// Every deployable that the instances file lists is reached under its slug, with every method,
// whether it ships a route fragment or not, on a route whose name, which metric labels carry, names
// the deployable and its path alone. Edge, whose slug carries the fixed-response route, and
// Keycloak, which is no deployable, are not.
func TestEveryDeployableOfTheInstancesFileIsReachedOnTheInternalListenerUnderItsSlug(t *testing.T) {
	in := validInputs()
	withInternalDefaults(&in)
	withEveryKindOfInstance(&in)

	file := renderedFile(t, in)

	routes := internalRoutes(file, in.Defaults.Listeners.InternalPort)
	want := []string{"identity", "projects", "search"}
	if got := slices.Sorted(maps.Keys(routes)); !slices.Equal(got, want) {
		t.Fatalf("deployables reached on the internal listener: %v, want %v", got, want)
	}
	for _, slug := range want {
		route := routes[slug]
		if !slices.Equal(route.URIs, []string{"/" + slug + "/*"}) || len(route.Methods) != 0 || route.Host != "" {
			t.Errorf("route to %s: paths %v, methods %v, host %q; want /%s/* for every method and host", slug, route.URIs, route.Methods, route.Host, slug)
		}
		if want := slug + " /" + slug + "/*"; route.Name != want {
			t.Errorf("route to %s: name %q, want %q", slug, route.Name, want)
		}
	}
	upstreams := upstreamsByID(file)
	for _, id := range []string{"identity", "projects", "search", "keycloak", "loopback.identity"} {
		if _, rendered := upstreams[id]; !rendered {
			t.Errorf("no upstream %s", id)
		}
	}
	if len(upstreams) != 5 {
		t.Errorf("upstreams: %v, want one for each deployable, Keycloak's and the loopback route's", slices.Sorted(maps.Keys(upstreams)))
	}
}

// No caller reaches Identity's authentication endpoint through the internal listener: the route to
// Identity leaves out its path, every path under it and the path with a parameter after a
// semicolon, in any letters, as the remainder of the application hostname leaves out /internal
// (section 04).
func TestTheRouteToIdentityLeavesOutItsAuthenticationEndpoint(t *testing.T) {
	in := validInputs()
	withInternalDefaults(&in)
	withEveryKindOfInstance(&in)

	routes := internalRoutes(renderedFile(t, in), in.Defaults.Listeners.InternalPort)

	leftOut := []any{"uri", "!", "~*", `^/identity/internal/v1/authentication([/;]|$)`}
	if !slices.ContainsFunc(routes["identity"].Vars, func(condition []any) bool { return slices.Equal(condition, leftOut) }) {
		t.Errorf("the route to identity: conditions %v, want %v among them", routes["identity"].Vars, leftOut)
	}
	for _, slug := range []string{"projects", "search"} {
		if len(routes[slug].Vars) != 1 {
			t.Errorf("the route to %s: conditions %v, want its listener's alone", slug, routes[slug].Vars)
		}
	}
}

// A call between deployables is an API call, bounded by the timeouts of the api class (section 07).
func TestAnInternalRouteCarriesTheTimeoutsOfTheAPIClass(t *testing.T) {
	in := validInputs()
	withInternalDefaults(&in)

	route := internalRoutes(renderedFile(t, in), in.Defaults.Listeners.InternalPort)["projects"]

	want := application.Timeouts{Connect: 2, Send: 30, Read: 30}
	if route.Timeout == nil || *route.Timeout != want {
		t.Errorf("timeouts of the route to projects: %+v, want %+v", route.Timeout, want)
	}
}

// Every upstream of a deployable, the loopback route's to Identity among them, is checked actively
// on the readiness endpoint of the shared service library, over TLS that verifies the instance, and
// passively on the status 502 alone, the one that Edge answers when it cannot connect. Keycloak
// serves no such endpoint, so its upstream is not checked.
func TestEveryUpstreamOfADeployableIsHealthChecked(t *testing.T) {
	in := validInputs()
	withInternalDefaults(&in)
	withEveryKindOfInstance(&in)

	upstreams := upstreamsByID(renderedFile(t, in))

	want := application.HealthChecks{
		Active: application.ActiveCheck{
			Type: "https", HTTPPath: "/readyz", Timeout: 2, HTTPSVerifyCertificate: true,
			Healthy:   application.ActiveHealthy{Interval: 3, HTTPStatuses: []int{http.StatusOK}, Successes: 4},
			Unhealthy: application.ActiveUnhealthy{Interval: 3, HTTPFailures: 5, TCPFailures: 5, Timeouts: 5},
		},
		Passive: application.PassiveCheck{
			Healthy:   application.PassiveHealthy{Successes: 0},
			Unhealthy: application.PassiveUnhealthy{HTTPStatuses: []int{http.StatusBadGateway}, HTTPFailures: 6, TCPFailures: 0, Timeouts: 0},
		},
	}
	for _, id := range []string{"identity", "projects", "search", "loopback.identity"} {
		checks := upstreams[id].Checks
		if checks == nil || !reflect.DeepEqual(*checks, want) {
			t.Errorf("checks of upstream %s: %+v, want %+v", id, checks, want)
		}
	}
	if checks := upstreams["keycloak"].Checks; checks != nil {
		t.Errorf("checks of upstream keycloak: %+v, want none", checks)
	}
}
