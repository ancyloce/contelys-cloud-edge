//go:build scenario

package scenario

import (
	"fmt"
	"net/http"
	"path"
	"strings"
	"testing"

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
	"github.com/ancyloce/contelys-cloud-edge/test/fixture"
)

// These scenarios show what stays apart on Edge's listeners (design sections 03 and 06): nothing
// internal is reachable from the external listener, and no deployable reaches Identity's
// authentication endpoint through the internal listener.

// internalPathSpellings are spellings of paths under /internal, which no fragment may claim: in
// other letters, with a trailing slash, encoded, with a parameter after a semicolon, and with
// segments that nginx normalizes, also after a claimed prefix.
var internalPathSpellings = []string{
	"/internal", "/internal/", "/internal/v1/authentication", "/internal/v1/authentication/",
	"/INTERNAL/v1/authentication", "/%69nternal/v1/authentication", "/internal%2Fv1%2Fauthentication",
	"/internal;x", "/internal%3Bx/v1/authentication",
	"//internal/v1/authentication", "/./internal/v1/authentication", "/x/../internal/v1/authentication",
	"/api/v1/projects/../../internal/v1/authentication", "/internal/v1/back-channel-logout",
}

// internalRouteAndControlPaths are paths that reach something internal on another listener: the
// internal routes of projects, of Identity and of Edge's fixed-response route, and the endpoints
// of APISIX's control listener, Admin API, metrics export and status. V11 sends each in every
// spelling of spellingsOf.
var internalRouteAndControlPaths = []string{
	"/projects/api/v1/projects", "/identity/internal/v1/back-channel-logout",
	"/identity/internal/v1/authentication", application.RevisionPath, "/v1/routes", "/v1/healthcheck",
	"/v1/upstreams", "/v1/schema", "/v1/plugins/reload", "/apisix/admin/routes",
	"/apisix/prometheus/metrics", "/apisix/status", "/status", "/status/ready",
}

// spellingsOf are the spellings of target that V11 sends: as written, with a trailing slash, with
// its first letter encoded, and, where it has more than one segment, with its inner slashes
// encoded.
func spellingsOf(target string) []string {
	spellings := []string{target, target + "/", encodedFirstLetter(target)}
	if strings.Count(target, "/") > 1 {
		spellings = append(spellings, "/"+strings.ReplaceAll(target[1:], "/", "%2F"))
	}
	return spellings
}

// encodedFirstLetter is target with the letter after its leading slash percent-encoded.
func encodedFirstLetter(target string) string {
	return fmt.Sprintf("/%%%02X", target[1]) + target[2:]
}

// V11: from the external listener no request reaches a path under /internal, an internal route or
// a control endpoint. Without Authoring each gets Edge's 404. With Authoring, which answers every
// path outside /api/ that no route claims, a path under /internal still gets Edge's 404, and every
// other one reaches Authoring alone. The loopback listener accepts no connection from the network
// (ticket 06's port scan). The control listener binds every address of its container, and the
// deployment keeps its port off the network (ticket 23), so here its paths go to the external
// listener.
func TestNoRequestFromOutsideReachesAnythingInternal(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name          string
		withAuthoring bool
	}{{"without Authoring", false}, {"with Authoring", true}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ca := fixture.NewAuthority(t)
			projects, identity := startStub(t, ca, "projects", "projects"), startIdentity(t, ca)
			installation := setup{ca: ca, stubs: []*stub{projects}, fragments: map[application.Slug]string{"projects": projectsFragment}}
			var authoring *stub
			if c.withAuthoring {
				authoring = startStub(t, ca, application.AuthoringSlug, string(application.AuthoringSlug))
				installation = authoringAndProjects(ca, authoring, projects)
			}
			installation.identityPort = identity.port
			edge := startEdge(t, ca, installation.render(t))

			for _, path := range internalPathSpellings {
				if got := edge.rawGet(t, externalListener, path); !refusedByEdge(got) {
					t.Errorf("GET %s: got %d from %q: %q, want Edge's 404", path, got.StatusCode, got.Header.Get(stubHeader), bodyOf(t, got))
				}
			}
			for _, path := range internalRouteAndControlPaths {
				for _, spelling := range spellingsOf(path) {
					got := edge.rawGet(t, externalListener, spelling)
					if authoring == nil && !refusedByEdge(got) || authoring != nil && got.Header.Get(stubHeader) != string(authoring.slug) {
						t.Errorf("GET %s: got %d from %q: %q, want Edge's 404, or Authoring's answer where it serves",
							spelling, got.StatusCode, got.Header.Get(stubHeader), bodyOf(t, got))
					}
				}
			}
			if got := len(projects.recorded()); got != 0 {
				t.Errorf("projects received %d requests from outside", got)
			}
			if got := len(identity.recorded()) + len(identity.ownRoutes.recorded()); got != 0 {
				t.Errorf("Identity received %d requests from outside", got)
			}
		})
	}
}

// V11, behind a load balancer: the port that a PROXY protocol header names is not the port of the
// listener, so a request whose header names the internal or the loopback listener's port is matched
// as one of the external listener and reaches neither listener's routes.
func TestAPROXYHeaderThatNamesAnotherListenersPortReachesNoRouteOfIt(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	projects, identity := startStub(t, ca, "projects", "projects"), startIdentity(t, ca)
	edge := startEdge(t, ca, setup{
		ca: ca, stubs: []*stub{projects}, identityPort: identity.port,
		fragments:             map[application.Slug]string{"projects": projectsFragment},
		loadBalancerAddresses: []string{"192.0.2.10"},
	}.render(t))
	listeners := defaults(t).Listeners

	for _, c := range []struct {
		port int
		path string
	}{
		{listeners.InternalPort, "/projects/api/v1/projects"},
		{listeners.InternalPort, application.RevisionPath},
		{listeners.LoopbackPort, defaults(t).Identity.AuthenticationPath},
	} {
		if got := edge.getBehindProxyHeader(t, c.port, c.path); !refusedByEdge(got) {
			t.Errorf("GET %s behind a header that names the port %d: got %d from %q: %q, want Edge's 404",
				c.path, c.port, got.StatusCode, got.Header.Get(stubHeader), bodyOf(t, got))
		}
	}
	if got := len(projects.recorded()) + len(identity.recorded()); got != 0 {
		t.Errorf("the deployables received %d requests", got)
	}
}

// V17, through the internal listener: a deployable that calls Identity's authentication endpoint
// under Identity's slug gets Edge's 404 in every spelling of the path, and the endpoint receives
// nothing. Only Edge reaches it, through its loopback listener (section 04). The other half of V17,
// a deployable that calls Identity directly, rests on Identity's rule that the endpoint admits only
// the certificate named edge (Identity's ticket 08) and on the network rules (ticket 23), which no
// scenario of Edge can show.
func TestTheInternalListenerRefusesIdentitysAuthenticationEndpointInEverySpelling(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	identity := startIdentity(t, ca)
	edge := startEdge(t, ca, setup{ca: ca, identityPort: identity.port}.render(t))
	endpoint, prefix := defaults(t).Identity.AuthenticationPath, "/"+string(application.IdentitySlug)

	for _, spelling := range []string{
		prefix + endpoint, prefix + endpoint + "/", prefix + endpoint + "/x", prefix + endpoint + "?x=1",
		prefix + endpoint + ";x", prefix + endpoint + "%3Bx", prefix + strings.ToUpper(endpoint),
		prefix + strings.ReplaceAll(endpoint, "/", "%2F"), prefix + encodedFirstLetter(endpoint), prefix + "/" + endpoint,
		prefix + "/." + endpoint, prefix + path.Dir(endpoint) + "/x/../" + path.Base(endpoint), prefix + "/x/.." + endpoint,
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			if got := edge.internalCall(t, method, spelling, ""); !refusedByEdge(got) {
				t.Errorf("%s %s: got %d from %q: %q, want Edge's 404",
					method, spelling, got.StatusCode, got.Header.Get(stubHeader), bodyOf(t, got))
			}
		}
	}
	if got := len(identity.recorded()); got != 0 {
		t.Errorf("Identity's authentication endpoint received %d calls through the internal listener", got)
	}
}
