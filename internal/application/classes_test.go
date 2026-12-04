package application_test

import (
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
)

// Section 05: every external route carries the values of its traffic class, and a shared limit
// that counts by the limit key on a route that needs an authenticated caller, and by the client
// address on an anonymous one. Every count below is the class's own, so a test that finds it knows
// which class and which limit gave it.

// limitKeyHeader is the name of the limit-key header that these inputs give Identity.
const limitKeyHeader = "X-Contelys-Limit-Key"

// classInputs hold one route for each combination of auth and traffic that the fragment schema
// allows, a transfer route with an upload and a download method, the routes to Keycloak, and
// Valkey.
func classInputs() application.Inputs {
	in := validInputs()
	withIdentity(&in)
	in.Instances[application.KeycloakSlug] = []application.Instance{{Address: "10.0.4.1", Port: 8443, Weight: 1}}
	in.Instances[application.ValkeySlug] = []application.Instance{{Address: "127.0.0.1", Port: 6380, Weight: 1}}
	in.Secrets.ValkeyPassword = "the password of edge"
	in.Defaults.Identity.LimitKeyHeader = limitKeyHeader
	in.Defaults.Keycloak.ApplicationRealm = "contelys"
	in.Defaults.LocalFlood = application.LocalFloodLimits{RequestsPerSecond: 300, Burst: 600, Connections: 1000}
	shared := application.SharedLimit{WindowS: 60, ValkeyTimeoutMS: 100}
	in.Defaults.TrafficClasses = application.TrafficClasses{
		Authentication: application.AuthenticationClass{
			UpstreamTimeoutsMS: application.TimeoutsMS{Connect: 2000, Send: 10000, Read: 10000},
			BodyMaxBytes:       65536, PerAddressRequestsPerWindow: 1500, SharedLimit: shared,
		},
		API: application.APIClass{
			UpstreamTimeoutsMS: application.TimeoutsMS{Connect: 2000, Send: 30000, Read: 30000},
			BodyMaxBytes:       8388608, PerCallerRequestsPerWindow: 600, PerAddressRequestsPerWindow: 6000, SharedLimit: shared,
		},
		WebSocket: application.WebSocketClass{
			UpstreamTimeoutsMS: application.TimeoutsMS{Connect: 2000}, IdleTimeoutS: 300,
			PerCallerHandshakesPerWindow: 30, ConnectionsPerAddress: 500, SharedLimit: shared,
		},
		Transfer: application.TransferClass{
			UpstreamTimeoutsMS: application.TimeoutsMS{Connect: 2000, Send: 120000, Read: 120000},
			UploadMaxBytes:     536870912, ConcurrentUploadsPerAddress: 50, ConcurrentDownloadsPerAddress: 100,
			PerCallerRequestsPerWindow: 120, SharedLimit: shared,
		},
	}
	in.Fragments = []application.Fragment{{Slug: "projects", Routes: []application.FragmentRoute{
		{Paths: []string{"/api/v1/projects"}, Methods: []string{"GET"}},
		anonymous([]string{"/api/v1/projects"}, "HEAD"),
		{Paths: []string{"/api/v1/projects/*"}, Methods: []string{"GET", "PUT"}, Traffic: application.TrafficTransfer},
	}}}
	withFragment(&in, "collaboration", []string{"/api/v1/collaboration/documents/{document}"},
		webSocket("/api/v1/collaboration/documents/*"))
	withFragment(&in, application.IdentitySlug, []string{"/api/identity/v1/registrations"}, application.FragmentRoute{
		Paths: []string{"/api/identity/v1/registrations"}, Methods: []string{"POST"},
		Auth: application.AuthAnonymous, Traffic: application.TrafficAuthentication,
	})
	return in
}

// renderedRoutes renders the inputs and returns the routes of the file that the trial load got, by
// name.
func renderedRoutes(t *testing.T, in application.Inputs) map[string]application.Route {
	t.Helper()
	loads := &trial{}
	if err, written := renderWith(in, loads); err != nil || !written {
		t.Fatalf("got %v, written %v; want the files written", err, written)
	}
	routes := map[string]application.Route{}
	for _, route := range loads.candidates[0].File.Routes {
		routes[route.Name] = route
	}
	return routes
}

func TestEachCombinationOfAuthAndTrafficRendersThePluginsAndValuesOfItsClass(t *testing.T) {
	routes := renderedRoutes(t, classInputs())

	everyRoute := []string{"limit-conn", "limit-req", "request-id", "response-rewrite"}
	cases := []struct {
		route    string
		plugins  []string
		count    int
		key      string
		timeouts application.Timeouts
		body     application.Bytes
	}{
		{"projects GET /api/v1/projects", []string{"client-control", "forward-auth", "limit-count"},
			600, "http_x_contelys_limit_key", application.Timeouts{Connect: 2, Send: 30, Read: 30}, 8388608},
		{"projects HEAD /api/v1/projects", []string{"client-control", "limit-count", "traffic-label"},
			6000, "remote_addr", application.Timeouts{Connect: 2, Send: 30, Read: 30}, 8388608},
		{"projects PUT /api/v1/projects/*", []string{"client-control", "forward-auth", "limit-count"},
			120, "http_x_contelys_limit_key", application.Timeouts{Connect: 2, Send: 120, Read: 120}, 536870912},
		{"projects GET /api/v1/projects/*", []string{"client-control", "forward-auth", "limit-count"},
			120, "http_x_contelys_limit_key", application.Timeouts{Connect: 2, Send: 120, Read: 120}, 536870912},
		{"collaboration GET /api/v1/collaboration/documents/*", []string{"forward-auth", "limit-count"},
			30, "http_x_contelys_limit_key", application.Timeouts{Connect: 2, Send: 300, Read: 300}, 0},
		// Identity's anonymous routes keep the session cookie, which Identity alone receives.
		{"identity POST /api/identity/v1/registrations", []string{"client-control", "limit-count"},
			1500, "remote_addr", application.Timeouts{Connect: 2, Send: 10, Read: 10}, 65536},
		{"keycloak GET /realms/contelys/protocol/openid-connect/auth", []string{"client-control", "limit-count"},
			1500, "remote_addr", application.Timeouts{Connect: 2, Send: 10, Read: 10}, 65536},
	}
	for _, c := range cases {
		t.Run(c.route, func(t *testing.T) {
			route, found := routes[c.route]
			if !found {
				t.Fatalf("no route %q among %v", c.route, slices.Sorted(maps.Keys(routes)))
			}
			if got, want := slices.Sorted(maps.Keys(route.Plugins)), slices.Sorted(slices.Values(append(c.plugins, everyRoute...))); !slices.Equal(got, want) {
				t.Errorf("plugins %v, want %v", got, want)
			}
			limit := route.Plugins["limit-count"].(application.LimitCount)
			if limit.Count != c.count || limit.Key != c.key || limit.TimeWindow != 60 || !limit.AllowDegradation {
				t.Errorf("limit-count counts %d by %s over %d s, degrading %v; want %d by %s over 60 s, degrading",
					limit.Count, limit.Key, limit.TimeWindow, limit.AllowDegradation, c.count, c.key)
			}
			if route.Timeout == nil || *route.Timeout != c.timeouts {
				t.Errorf("timeouts %v, want %v", route.Timeout, c.timeouts)
			}
			body, limited := route.Plugins["client-control"].(application.ClientControl)
			if limited != (c.body > 0) || body.MaxBodySize != c.body {
				t.Errorf("body limit %v, want %d", route.Plugins["client-control"], c.body)
			}
		})
	}
}

// The routes of the internal and loopback listeners and the fixed-response route carry no limit
// (section 05).
func TestNoRouteButAnExternalOneHasASharedLimit(t *testing.T) {
	in := classInputs()
	for name, route := range renderedRoutes(t, in) {
		_, limited := route.Plugins["limit-count"]
		if external := route.Vars[0][2] == in.Defaults.Listeners.ExternalPort; limited != external {
			t.Errorf("%s: shared limit %v, on the external listener %v", name, limited, external)
		}
	}
}

// forwardAuthPriority is forward-auth's priority on the test baseline, APISIX 3.21.0: a plugin of
// the route with a higher one runs before it in the access phase.
const forwardAuthPriority = 2002

// Section 05: every external route carries the local flood limits, by the client address, with 429
// and a priority above forward-auth's, so that a flood is refused before it reaches Identity. A
// WebSocket route counts the connections per address of its class in the place of the flood
// limit's. The shared limit keeps its own priority, below forward-auth's, because it reads the
// limit key that forward-auth sets.
func TestEveryExternalRouteCarriesTheLocalFloodLimitsBeforeForwardAuth(t *testing.T) {
	in := classInputs()
	for name, route := range renderedRoutes(t, in) {
		requests, limitsRequests := route.Plugins["limit-req"].(application.LimitReq)
		connections, limitsConnections := route.Plugins["limit-conn"].(application.LimitConn)
		if external := route.Vars[0][2] == in.Defaults.Listeners.ExternalPort; !external {
			if limitsRequests || limitsConnections {
				t.Errorf("%s, not an external route, has a local flood limit", name)
			}
			continue
		}
		if requests.Rate != 300 || requests.Burst != 600 || requests.Key != "remote_addr" || requests.RejectedCode != 429 {
			t.Errorf("%s: limit-req %+v, want 300 a second with a burst of 600 by remote_addr, refused with 429", name, requests)
		}
		want := map[string]int{
			"collaboration GET /api/v1/collaboration/documents/*": 500,
			"projects PUT /api/v1/projects/*":                     50,
			"projects GET /api/v1/projects/*":                     100,
		}[name]
		if want == 0 {
			want = 1000
		}
		if connections.Conn != want || connections.Burst != 0 || connections.Key != "remote_addr" || connections.RejectedCode != 429 {
			t.Errorf("%s: limit-conn %+v, want %d by remote_addr without a burst, refused with 429", name, connections, want)
		}
		// APISIX's own order, limit-conn before limit-req, stays.
		if requests.Meta.Priority <= forwardAuthPriority || connections.Meta.Priority <= requests.Meta.Priority {
			t.Errorf("%s: priorities %d of limit-req and %d of limit-conn, want both above forward-auth's %d, limit-conn first",
				name, requests.Meta.Priority, connections.Meta.Priority, forwardAuthPriority)
		}
	}
}

// Section 05: a transfer route counts its concurrent uploads and its concurrent downloads apart,
// and one route has one limit of connections. So a route of a fragment whose methods include one
// that carries a body, an upload, and one that does not renders one route for each kind, each with
// an id of its own. A route of the trial load that the instance does not load still refuses its
// fragment.
func TestATransferRouteRendersItsUploadsAndItsDownloadsAsTwoRoutes(t *testing.T) {
	routes := renderedRoutes(t, classInputs())
	uploads, downloads := routes["projects PUT /api/v1/projects/*"], routes["projects GET /api/v1/projects/*"]
	if !slices.Equal(uploads.Methods, []string{"PUT"}) || !slices.Equal(downloads.Methods, []string{"GET"}) || uploads.ID == downloads.ID {
		t.Fatalf("uploads %s %v and downloads %s %v, want PUT and GET with two ids", uploads.ID, uploads.Methods, downloads.ID, downloads.Methods)
	}

	err, written := renderWith(classInputs(), &trial{drop: []string{downloads.ID}})

	var refusal *application.Refusal
	if !errors.As(err, &refusal) || refusal.Fragment != "projects" || written {
		t.Errorf("got %v, written %v; want a refusal of the fragment projects and nothing written", err, written)
	}
}

// Valkey is an infrastructure product of the installation. Without it in the instances file no
// route has a shared limit, and every route keeps the rest of its class.
func TestWithoutValkeyNoRouteHasASharedLimit(t *testing.T) {
	in := classInputs()
	delete(in.Instances, application.ValkeySlug)

	for name, route := range renderedRoutes(t, in) {
		if _, limited := route.Plugins["limit-count"]; limited {
			t.Errorf("%s has a shared limit", name)
		}
	}
	if route := renderedRoutes(t, in)["projects GET /api/v1/projects"]; route.Timeout == nil {
		t.Error("an external route lost the timeouts of its class")
	}
}

// The shared limits reach Valkey at one address (section 05).
func TestAnInstancesFileWithTwoInstancesOfValkeyIsAnErrorOfTheInputs(t *testing.T) {
	in := classInputs()
	in.Instances[application.ValkeySlug] = append(in.Instances[application.ValkeySlug], application.Instance{Address: "127.0.0.2", Port: 6380, Weight: 1})

	err, written := render(in)

	if err == nil || written {
		t.Fatalf("got %v, written %v; want an error and nothing written", err, written)
	}
	if _, isRefusal := err.(*application.Refusal); isRefusal {
		t.Errorf("got the refusal %v, want an error of the inputs", err)
	}
}
