//go:build scenario

package scenario

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/ancyloce/contelys-cloud-edge/test/fixture"
)

// applicationOrigin is the origin of the authoring app, the only one whose WebSocket handshake
// finds a route (design section 04).
const applicationOrigin = "https://" + fixture.ApplicationHostname

// liveEditing is a path of the WebSocket route of the scenarios.
const liveEditing = "/api/v1/collaboration/documents/42"

// dial sends a WebSocket handshake for the application hostname to Edge's external listener. A
// handshake that Edge or a stub refuses returns its answer with the error.
func (e *edge) dial(t *testing.T, path string, header http.Header) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	return dialWith(t, e.client(t, externalListener), path, header)
}

// dialWith is dial with a client of the external listener that the scenario created beforehand,
// for handshakes that it sends from several goroutines at once.
func dialWith(t *testing.T, client *http.Client, path string, header http.Header) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, response, err := websocket.Dial(ctx, "wss://"+fixture.ApplicationHostname+path, &websocket.DialOptions{
		HTTPClient: client,
		HTTPHeader: header,
	})
	if conn != nil {
		// A frame of live editing may be larger than the library's own limit on a message.
		conn.SetReadLimit(-1)
		t.Cleanup(func() { conn.CloseNow() })
	}
	return conn, response, err
}

// shortIdleTimeout is the idle timeout that V13 writes into the rendered WebSocket route by hand,
// because the traffic class's own, 300 s, is too long to wait for.
const shortIdleTimeout = 2 * time.Second

// withAShortIdleTimeout gives the rendered WebSocket route shortIdleTimeout in the place of the
// traffic class's idle timeout.
func withAShortIdleTimeout(t *testing.T) func(out string) {
	return func(out string) {
		editRendered(t, out, func(file map[string]any) {
			for _, item := range file["routes"].([]any) {
				if route := item.(map[string]any); route["enable_websocket"] == true {
					timeout := route["timeout"].(map[string]any)
					timeout["send"], timeout["read"] = shortIdleTimeout.Seconds(), shortIdleTimeout.Seconds()
					return
				}
			}
			t.Fatal("the rendered file holds no WebSocket route")
		})
	}
}

// V13: a WebSocket handshake with the session cookie of a signed-in session connects, idles and
// reconnects, and a handshake with the cookie of an ended session is attempted. The first handshake
// is admitted and the upstream receives no cookie; the idle timeout closes the connection; the
// reconnect is admitted with the same cookie; the handshake with the ended session is refused with
// 401. A frame larger than 65,535 bytes passes in both directions, because nginx relays the
// upgraded connection.
func TestLiveEditingConnectsWithTheSessionCookieIdlesOutAndReconnects(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{edit: withAShortIdleTimeout(t)})
	header := http.Header{"Cookie": {signedIn}, "Origin": {applicationOrigin}}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	conn, _, err := env.edge.dial(t, liveEditing, header)
	if err != nil {
		t.Fatalf("the handshake of the signed-in session: %v", err)
	}
	// The echo upstream sends every frame back, so a frame that returns has passed in both directions.
	frame := bytes.Repeat([]byte("live editing "), 10_000)
	if err := conn.Write(ctx, websocket.MessageBinary, frame); err != nil {
		t.Fatalf("send a frame of %d bytes: %v", len(frame), err)
	}
	if _, echoed, err := conn.Read(ctx); err != nil || !bytes.Equal(echoed, frame) {
		t.Fatalf("the frame of %d bytes returned as %d bytes: %v", len(frame), len(echoed), err)
	}

	// The timeout is an idle timeout: a connection on which frames keep passing stays open for longer
	// than it, as a heartbeat of Collaboration keeps a quiet editing session open.
	var idleSince time.Time
	for opened := time.Now(); time.Since(opened) < 2*shortIdleTimeout; {
		time.Sleep(shortIdleTimeout / 4)
		if err := conn.Write(ctx, websocket.MessageText, []byte("heartbeat")); err != nil {
			t.Fatalf("a frame after %v on a connection that is in use: %v", time.Since(opened), err)
		}
		if _, _, err := conn.Read(ctx); err != nil {
			t.Fatalf("the echo of a frame after %v on a connection that is in use: %v", time.Since(opened), err)
		}
		idleSince = time.Now()
	}

	// Nothing passes any more, and Edge closes the connection when the idle timeout has passed.
	_, _, err = conn.Read(ctx)
	idle := time.Since(idleSince)
	if err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the idle connection stayed open: %v", err)
	}
	if idle < shortIdleTimeout-500*time.Millisecond || idle > shortIdleTimeout+2*time.Second {
		t.Errorf("the idle connection closed after %v, want the idle timeout of %v", idle, shortIdleTimeout)
	}

	// A reconnect sends the same cookie and needs nothing new.
	if _, _, err := env.edge.dial(t, liveEditing, header); err != nil {
		t.Fatalf("the reconnect with the same cookie: %v", err)
	}
	tokens := env.identity.issuedTokens()
	handshakes := env.collaboration.recorded()
	if len(handshakes) != 2 || len(tokens) != 2 {
		t.Fatalf("the echo upstream received %d handshakes and Identity issued %d tokens, want 2 of each", len(handshakes), len(tokens))
	}
	// Identity is asked with the handshake's cookie and Origin, and with https as the scheme.
	for i, recorded := range env.identity.recorded() {
		call := recorded.parsed(t)
		if call.Header.Get("Cookie") != signedIn || call.Header.Get("Origin") != applicationOrigin || call.Header.Get("X-Forwarded-Proto") != "https" {
			t.Errorf("handshake %d: Identity received the cookie %q, the Origin %q and the scheme %q", i+1,
				call.Header.Get("Cookie"), call.Header.Get("Origin"), call.Header.Get("X-Forwarded-Proto"))
		}
	}
	for i, recorded := range handshakes {
		handshake := recorded.parsed(t)
		if got := handshake.Header.Values("Cookie"); len(got) != 0 {
			t.Errorf("handshake %d reached the echo upstream with the cookie %q", i+1, got)
		}
		if got := handshake.Header.Get("Authorization"); got != "Bearer "+tokens[i] {
			t.Errorf("handshake %d: the echo upstream received the Authorization %q, want Identity's token", i+1, got)
		}
		if handshake.RequestURI != liveEditing || handshake.Header.Get("Upgrade") != "websocket" {
			t.Errorf("handshake %d: the echo upstream received %s with Upgrade %q", i+1, handshake.RequestURI, handshake.Header.Get("Upgrade"))
		}
	}

	// The cookie of a session that has ended is refused, and reaches no upstream.
	_, response, err := env.edge.dial(t, liveEditing, http.Header{"Cookie": {sessionCookie + "=an-ended-session"}, "Origin": {applicationOrigin}})
	if err == nil || response == nil || response.StatusCode != http.StatusUnauthorized {
		t.Errorf("the handshake of an ended session: got %v, want 401", statusOf(response, err))
	}
	if got := len(env.collaboration.recorded()); got != 2 {
		t.Errorf("the echo upstream received %d handshakes, want the 2 that Identity admitted", got)
	}
}

// V15: a WebSocket handshake from another origin than the application's finds no route, so it
// reaches neither Identity nor the upstream.
func TestAHandshakeFromAnotherOriginFindsNoRoute(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{})

	for name, origin := range map[string][]string{
		"another site":                 {"https://elsewhere.example.test"},
		"the hostname in plain HTTP":   {"http://" + fixture.ApplicationHostname},
		"the hostname on another port": {applicationOrigin + ":8443"},
		"a name that only starts so":   {applicationOrigin + ".elsewhere.example.test"},
		"the origin null":              {"null"},
		"two Origin headers":           {applicationOrigin, "https://elsewhere.example.test"},
		"no Origin":                    nil,
	} {
		header := http.Header{"Cookie": {signedIn}}
		if origin != nil {
			header["Origin"] = origin
		}
		_, response, err := env.edge.dial(t, liveEditing, header)
		if err == nil || response == nil || response.StatusCode != http.StatusNotFound {
			t.Errorf("%s: got %v, want Edge's 404", name, statusOf(response, err))
		}
	}
	if calls := len(env.identity.recorded()); calls != 0 {
		t.Errorf("Identity received %d calls for handshakes from another origin", calls)
	}
	if handshakes := len(env.collaboration.recorded()); handshakes != 0 {
		t.Errorf("the echo upstream received %d handshakes from another origin", handshakes)
	}
}

// APISIX's router falls back to another route that matches a request when a route's condition
// fails. A route whose prefix covers the WebSocket route's path would therefore take a handshake
// from another origin in its place, as a plain request. The renderer refuses such a fragment, and
// this scenario writes the covering route into the rendered file by hand.
func TestARouteThatCoversAWebSocketRoutesPathTakesAHandshakeFromAnotherOrigin(t *testing.T) {
	t.Parallel()
	env := startEnvironment(t, options{edit: func(out string) {
		addRoute(t, out, map[string]any{"id": "covering", "name": "covering", "uri": "/api/v1/collaboration/*", "methods": []string{"GET"},
			"upstream_id": "projects", "vars": [][]any{{"server_port", "==", portOf(externalListener)}}})
	}})

	_, response, err := env.edge.dial(t, liveEditing, http.Header{"Cookie": {signedIn}, "Origin": {"https://elsewhere.example.test"}})

	if err == nil || response == nil || response.StatusCode == http.StatusNotFound {
		t.Errorf("got %v, want an answer of the covering route's upstream", statusOf(response, err))
	}
	if got := len(env.projects.recorded()); got != 1 {
		t.Errorf("the covering route's upstream received %d requests, want the handshake as 1 plain request", got)
	}
	if got := len(env.collaboration.recorded()); got != 0 {
		t.Errorf("the echo upstream received %d handshakes from another origin", got)
	}
}

// statusOf describes how a handshake ended.
func statusOf(response *http.Response, err error) string {
	switch {
	case err == nil:
		return "a connection"
	case response == nil:
		return err.Error()
	default:
		return response.Status
	}
}
