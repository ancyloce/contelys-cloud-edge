//go:build scenario

package scenario

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
	"github.com/ancyloce/contelys-cloud-edge/test/fixture"
)

// keycloakImage is Keycloak at its test baseline, 26.8.2, pinned by the index digest that section
// 09 of the Identity detailed design records.
const keycloakImage = "quay.io/keycloak/keycloak:26.8.2@sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3"

// keycloakListener is the port on which Keycloak serves HTTPS.
const keycloakListener = "8443/tcp"

// The test realm has one client, as Identity is the one client of the application realm, and one
// account that can sign in.
const (
	testClient  = "identity"
	testAccount = "author@example.test"
)

// keycloak is a running Keycloak with the test realm.
type keycloak struct {
	// port is where the Docker host publishes Keycloak's listener, which Edge reaches through the
	// host gateway and this process directly, as Identity reaches Keycloak on its internal address.
	port int
	ca   *fixture.Authority
	// password is the password of the test account, made for this run.
	password string
}

// testRealm is the realm that the scenarios import with Keycloak's own realm import: the
// application realm by its name, with the test client and the test account.
func testRealm(t *testing.T, password string) []byte {
	t.Helper()
	realm, err := json.Marshal(map[string]any{
		"realm":   defaults(t).Keycloak.ApplicationRealm,
		"enabled": true,
		"clients": []any{map[string]any{
			"clientId": testClient, "enabled": true, "publicClient": true, "standardFlowEnabled": true,
			"redirectUris": []string{"https://" + fixture.ApplicationHostname + "/*"},
		}},
		"users": []any{map[string]any{
			"username": testAccount, "email": testAccount, "emailVerified": true, "enabled": true,
			"firstName": "An", "lastName": "Author",
			"credentials": []any{map[string]any{"type": "password", "value": password, "temporary": false}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return realm
}

// startKeycloak starts the Keycloak image with the settings that section 04 of the design depends
// on: its hostname is the full public URL of the authentication hostname, which fixes the issuer;
// it reads the forwarded headers that Edge writes and accepts them only from the address at which
// it sees Edge, the Docker host's gateway; the PROXY protocol is off; and its certificate carries
// the name keycloak, from the scenario's certificate authority. It imports the test realm.
func startKeycloak(t *testing.T, ca *fixture.Authority) *keycloak {
	t.Helper()
	ctx := context.Background()
	provider, err := testcontainers.NewDockerProvider()
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	gateway, err := provider.GetGatewayIP(ctx)
	if err != nil {
		t.Fatal(err)
	}

	k := &keycloak{ca: ca, password: rand.Text()}
	dir := t.TempDir()
	certificate, key, _ := ca.Issue(t, string(application.KeycloakSlug))
	for name, content := range map[string][]byte{"keycloak.crt": certificate, "keycloak.key": key, "realm.json": testRealm(t, k.password)} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        keycloakImage,
			ExposedPorts: []string{keycloakListener},
			Cmd: []string{"start", "--import-realm",
				// The realm is all that a scenario needs of Keycloak's database.
				"--db=dev-file",
				"--hostname=https://" + fixture.AuthenticationHostname,
				"--hostname-backchannel-dynamic=false",
				"--http-enabled=false",
				"--https-certificate-file=/etc/keycloak/keycloak.crt",
				"--https-certificate-key-file=/etc/keycloak/keycloak.key",
				"--proxy-headers=xforwarded",
				"--proxy-trusted-addresses=" + gateway,
				"--proxy-protocol-enabled=false",
			},
			HostConfigModifier: func(hc *container.HostConfig) {
				hc.Binds = append(hc.Binds,
					dir+":/etc/keycloak:ro",
					filepath.Join(dir, "realm.json")+":/opt/keycloak/data/import/realm.json:ro",
				)
			},
			WaitingFor: wait.ForLog("Listening on: https://0.0.0.0:8443").WithStartupTimeout(3 * time.Minute),
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatalf("start Keycloak: %v", err)
	}
	endpoint, err := c.PortEndpoint(ctx, keycloakListener, "")
	if err != nil {
		t.Fatal(err)
	}
	_, published, err := net.SplitHostPort(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if k.port, err = strconv.Atoi(published); err != nil {
		t.Fatal(err)
	}
	return k
}

// get asks Keycloak directly, on its internal address and under its own name, as Identity does.
func (k *keycloak) get(t *testing.T, path string) *http.Response {
	t.Helper()
	client := &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: k.ca.Pool(), ServerName: string(application.KeycloakSlug)}},
	}
	response, err := client.Get("https://localhost:" + strconv.Itoa(k.port) + path)
	if err != nil {
		t.Fatalf("GET %s on Keycloak: %v", path, err)
	}
	t.Cleanup(func() { response.Body.Close() })
	return response
}

// routed reports whether a route of Edge answered: every external route sets
// Strict-Transport-Security, and the 404 that Edge gives a request without a route carries none.
func routed(response *http.Response) bool {
	return response.Header.Get("Strict-Transport-Security") != ""
}

// V19: on the authentication hostname the three published path families of ADR 0064 answer,
// including HEAD on login-actions/action-token and a /resources/ path with a stale tag, which gets
// a 307 to the current one, and a person signs in through them. Keycloak's master realm,
// administration console, account console, client registration, health and metrics, and the paths
// that the design leaves unpublished, find no route. The issuer that Keycloak reports on its
// internal address is the authentication hostname.
func TestV19TheAuthenticationHostnamePublishesKeycloaksSignInPagesAndNothingElse(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	keycloak := startKeycloak(t, ca)
	edge := startEdge(t, ca, setup{ca: ca, keycloakPort: keycloak.port}.render(t))
	realm := "/realms/" + defaults(t).Keycloak.ApplicationRealm
	origin := "https://" + fixture.AuthenticationHostname
	callback := "https://" + fixture.ApplicationHostname + "/callback"
	ask := func(method, path string) *http.Response {
		return edge.doOn(t, fixture.AuthenticationHostname, externalListener, method, path, nil)
	}

	// The authorization endpoint answers with Keycloak's login form, whose action names the
	// authentication hostname.
	authorization := realm + "/protocol/openid-connect/auth?" + url.Values{
		"client_id": {testClient}, "response_type": {"code"}, "scope": {"openid"}, "redirect_uri": {callback},
	}.Encode()
	response := ask(http.MethodGet, authorization)
	page := bodyOf(t, response)
	form := regexp.MustCompile(`action="` + regexp.QuoteMeta(origin) + `(` + regexp.QuoteMeta(realm) + `/login-actions/authenticate[^"]*)"`).FindStringSubmatch(page)
	stylesheet := regexp.MustCompile(`/resources/([0-9a-z]{5})/login/[^"]+\.css`).FindStringSubmatch(page)
	if response.StatusCode != http.StatusOK || !routed(response) || form == nil || stylesheet == nil {
		t.Fatalf("the authorization endpoint: got %d, routed %v, with a login form %v and a stylesheet %v", response.StatusCode, routed(response), form != nil, stylesheet != nil)
	}

	// The person signs in: the form posts to login-actions/ with Keycloak's own cookies, which pass
	// Edge in both directions, and Keycloak sends the browser to the callback with a code.
	signIn, err := http.NewRequest(http.MethodPost, origin+strings.ReplaceAll(form[1], "&amp;", "&"),
		strings.NewReader(url.Values{"username": {testAccount}, "password": {keycloak.password}}.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	signIn.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, cookie := range response.Cookies() {
		signIn.AddCookie(cookie)
	}
	signedInResponse, err := edge.clientFor(t, externalListener, fixture.AuthenticationHostname).Do(signIn)
	if err != nil {
		t.Fatalf("POST the login form: %v", err)
	}
	signedInResponse.Body.Close()
	if location := signedInResponse.Header.Get("Location"); signedInResponse.StatusCode != http.StatusFound ||
		!strings.HasPrefix(location, callback+"?") || !strings.Contains(location, "code=") {
		t.Errorf("POST the login form: got %d to %q, want 302 to the callback with a code", signedInResponse.StatusCode, location)
	}
	if !slices.ContainsFunc(signedInResponse.Cookies(), func(c *http.Cookie) bool { return c.Name == "KEYCLOAK_IDENTITY" }) {
		t.Errorf("POST the login form: the answer sets no cookie of Keycloak's login session: %q", signedInResponse.Header.Values("Set-Cookie"))
	}

	// A mail scanner sends HEAD to the link of an action email.
	if response := ask(http.MethodHead, realm+"/login-actions/action-token?key=of-an-email"); response.StatusCode != http.StatusOK || !routed(response) {
		t.Errorf("HEAD on login-actions/action-token: got %d, routed %v, want Keycloak's 200", response.StatusCode, routed(response))
	}

	// The theme's files answer under the current tag, and a stale tag is sent on to it.
	current, tag := stylesheet[0], stylesheet[1]
	if response := ask(http.MethodGet, current); response.StatusCode != http.StatusOK || !routed(response) {
		t.Errorf("GET %s: got %d, routed %v, want the stylesheet", current, response.StatusCode, routed(response))
	}
	stale := strings.Replace(current, "/"+tag+"/", "/00000/", 1)
	if response := ask(http.MethodGet, stale); response.StatusCode != http.StatusTemporaryRedirect || response.Header.Get("Location") != origin+current {
		t.Errorf("GET %s: got %d to %q, want 307 to %s", stale, response.StatusCode, response.Header.Get("Location"), origin+current)
	}

	// Nothing else of Keycloak has a route. Keycloak itself answers these on the address that Edge
	// reaches, so only Edge keeps them from the network.
	protocol := realm + "/protocol/openid-connect"
	servedByKeycloak := []string{
		"/realms/master", "/realms/master/protocol/openid-connect/auth", "/realms/master/.well-known/openid-configuration",
		"/admin/", "/admin/master/console/",
		realm, realm + "/account",
		protocol + "/token", protocol + "/userinfo", protocol + "/certs", protocol + "/logout",
		realm + "/.well-known/openid-configuration",
		protocol + "/login-status-iframe.html", protocol + "/3p-cookies/step1.html",
	}
	for _, path := range servedByKeycloak {
		if got := keycloak.get(t, path).StatusCode; got == http.StatusNotFound {
			t.Errorf("GET %s on Keycloak itself: got 404, so that Edge refuses it proves nothing", path)
		}
	}
	// Keycloak serves health and metrics on its management port alone, which Edge never proxies, and
	// the others answer only with their own method or with a configured identity provider.
	notServedSo := []string{
		"/", "/admin/realms/master", realm + "/", realm + "/account/",
		"/health", "/health/ready", "/metrics",
		realm + "/clients-registrations/openid-connect",
		protocol + "/token/introspect", protocol + "/revoke", protocol + "/logout/backchannel-logout",
		"/.well-known/oauth-authorization-server" + realm,
		realm + "/broker/provider/endpoint",
		protocol + "/auth/device", protocol + "/ext/par/request",
		protocol + "/registrations", protocol + "/forgot-credentials",
		protocol + "/auth/",
	}
	for _, path := range slices.Concat(servedByKeycloak, notServedSo) {
		if response := ask(http.MethodGet, path); response.StatusCode != http.StatusNotFound || routed(response) {
			t.Errorf("GET %s: got %d, routed %v, want Edge's 404", path, response.StatusCode, routed(response))
		}
	}
	// The authorization endpoint answers GET alone, login-actions/ no other method than GET and POST,
	// and the theme's files GET alone.
	for method, path := range map[string]string{http.MethodPost: authorization, http.MethodPut: realm + "/login-actions/authenticate", http.MethodHead: current} {
		if response := ask(method, path); response.StatusCode != http.StatusNotFound || routed(response) {
			t.Errorf("%s %s: got %d, routed %v, want Edge's 404", method, path, response.StatusCode, routed(response))
		}
	}
	// The application hostname publishes nothing of Keycloak.
	if response := edge.get(t, externalListener, authorization, nil); response.StatusCode != http.StatusNotFound || routed(response) {
		t.Errorf("GET the authorization endpoint on the application hostname: got %d, want Edge's 404", response.StatusCode)
	}

	// The issuer is the authentication hostname, also where Keycloak is asked on its internal address.
	var configuration struct {
		Issuer string `json:"issuer"`
	}
	if err := json.NewDecoder(keycloak.get(t, realm+"/.well-known/openid-configuration").Body).Decode(&configuration); err != nil {
		t.Fatal(err)
	}
	if want := origin + realm; configuration.Issuer != want {
		t.Errorf("the issuer on Keycloak's internal address: got %q, want %q", configuration.Issuer, want)
	}
}

// ADR 0064: a request on the authentication hostname reaches Keycloak without the Authorization
// header that the caller sent and without any other header of V05, and with its Cookie unchanged,
// because Keycloak's pages depend on Keycloak's own cookies.
func TestARequestOnTheAuthenticationHostnameReachesKeycloakWithItsCookieAndWithoutAuthorization(t *testing.T) {
	t.Parallel()
	ca := fixture.NewAuthority(t)
	recording := startStub(t, ca, application.KeycloakSlug, string(application.KeycloakSlug))
	edge := startEdge(t, ca, setup{ca: ca, stubs: []*stub{recording}}.render(t))
	sent := forged(defaults(t).Identity.LimitKeyHeader)
	const cookies = "AUTH_SESSION_ID=a-session-of-keycloak; KC_RESTART=a-restart-of-keycloak"
	header := sent.Clone()
	header.Set("Cookie", cookies)
	path := "/realms/" + defaults(t).Keycloak.ApplicationRealm + "/login-actions/authenticate?session_code=a-code"

	response := edge.doOn(t, fixture.AuthenticationHostname, externalListener, http.MethodGet, path, header)

	if response.StatusCode != stubStatus || response.Header.Get(stubHeader) != string(application.KeycloakSlug) {
		t.Fatalf("got %d from %q, want the answer of Keycloak's stub", response.StatusCode, response.Header.Get(stubHeader))
	}
	recorded := recording.recorded()
	if len(recorded) != 1 {
		t.Fatalf("Keycloak received %d requests, want 1", len(recorded))
	}
	request := recorded[0].parsed(t)
	if request.RequestURI != path || request.Host != string(application.KeycloakSlug) || recorded[0].serverName != string(application.KeycloakSlug) {
		t.Errorf("Keycloak received %s for the host %q under the TLS name %q", request.RequestURI, request.Host, recorded[0].serverName)
	}
	if got := request.Header.Values("Cookie"); !slices.Equal(got, []string{cookies}) {
		t.Errorf("Cookie: Keycloak received %q, want the cookies as the caller sent them", got)
	}
	if got := request.Header.Values("Authorization"); len(got) != 0 {
		t.Errorf("Authorization: Keycloak received %q, want none", got)
	}
	expectNothingForged(t, "Keycloak", request, sent)
	if got := request.Header.Get("X-Forwarded-Host"); got != fixture.AuthenticationHostname {
		t.Errorf("X-Forwarded-Host: Keycloak received %q, want the authentication hostname", got)
	}
}
