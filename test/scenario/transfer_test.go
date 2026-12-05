//go:build scenario

package scenario

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
	"github.com/ancyloce/contelys-cloud-edge/test/fixture"
)

// These scenarios verify the transfer class of design section 05: V20, and the points of section 05
// that ticket 18 confirms on the test baseline.

// contentFragment holds a transfer route of Content's, with an upload and a download method, which
// needs an authenticated caller, as every transfer route does.
const contentFragment = `
routes:
  - paths: [/api/v1/content/*]
    methods: [GET, PUT]
    traffic: transfer
`

// contentPath is a path of contentFragment's route.
const contentPath = "/api/v1/content/a-file"

// content is the upstream of the transfer scenarios in Content's place. It reads every upload to
// its end and counts its bytes without keeping them, and answers a download with as many bytes as
// its query's size names. A download whose query names hold sends its header and the first
// heldBytes of its body, because nginx postpones a shorter output, and then holds the rest until
// the scenario releases it. Its server keeps nothing that it reads, unlike a stub's.
type content struct {
	// port is where Edge reaches it through the host gateway.
	port     int
	received atomic.Int64
	held     atomic.Int64
	release  chan struct{}
}

// startContent starts the upstream with a certificate for the name content from ca.
func startContent(t *testing.T, ca *fixture.Authority) *content {
	t.Helper()
	c := &content{release: make(chan struct{})}
	readiness := defaults(t).HealthChecks.ReadinessPath
	_, _, pair := ca.Issue(t, "content")
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == readiness:
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPut:
			n, _ := io.Copy(io.Discard, r.Body)
			c.received.Store(n)
			w.WriteHeader(stubStatus)
		case r.URL.Query().Has("hold"):
			c.held.Add(1)
			defer c.held.Add(-1)
			w.WriteHeader(stubStatus)
			io.CopyN(w, zeros{}, heldBytes)
			http.NewResponseController(w).Flush()
			select {
			case <-c.release:
			case <-r.Context().Done():
			}
		default:
			size, _ := strconv.ParseInt(r.URL.Query().Get("size"), 10, 64)
			w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
			io.CopyN(w, zeros{}, size)
		}
	})}
	go server.Serve(tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{pair}}))
	t.Cleanup(func() { server.Close() })
	c.port = listener.Addr().(*net.TCPAddr).Port
	return c
}

// heldBytes is how much of a held download Content sends before it holds the rest.
const heldBytes = 64 << 10

// zeros reads as an endless run of zero bytes.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// transfer is the environment of the transfer scenarios: an Edge instance, a stub Identity, Valkey,
// in which Edge counts its shared limits as in an installation, and the upstream in Content's
// place. Each request of a scenario comes from a caller of its own, as from many users behind one
// client address, so that no caller's own limit refuses one.
type transfer struct {
	identity *identityStub
	content  *content
	edge     *edge
	// callers counts the callers whose requests the scenario sent.
	callers *atomic.Int64
}

func startTransfer(t *testing.T) transfer {
	t.Helper()
	ca := fixture.NewAuthority(t)
	identity := startIdentity(t, ca)
	content := startContent(t, ca)
	shared := startValkey(t, ca, string(application.ValkeySlug))
	out := setup{ca: ca, stubs: []*stub{{slug: "content", port: content.port}}, identityPort: identity.port, valkey: shared,
		fragments: map[application.Slug]string{"content": contentFragment}}.render(t)
	return transfer{identity: identity, content: content, edge: startEdge(t, ca, out), callers: new(atomic.Int64)}
}

// caller is the session cookie of the next caller.
func (env transfer) caller() string { return signedInAs(int(env.callers.Add(1))) }

// dial opens a TLS connection to Edge's external listener.
func (env transfer) dial(t *testing.T) *tls.Conn {
	t.Helper()
	conn, err := tls.Dial("tcp", env.edge.address(t, externalListener),
		&tls.Config{RootCAs: env.edge.ca.Pool(), ServerName: fixture.ApplicationHostname})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// framing is how an upload tells the size of its body.
type framing int

const (
	// byLength sends a Content-Length.
	byLength framing = iota
	// byChunks sends HTTP/1.1's chunked transfer coding.
	byChunks
)

func (f framing) String() string { return [...]string{"with a Content-Length", "chunked"}[f] }

// startUpload sends the header of an upload of size bytes of the next caller.
func (env transfer) startUpload(t *testing.T, conn net.Conn, size int64, f framing) {
	t.Helper()
	length := "Content-Length: " + strconv.FormatInt(size, 10)
	if f == byChunks {
		length = "Transfer-Encoding: chunked"
	}
	_, err := fmt.Fprintf(conn, "PUT %s HTTP/1.1\r\nHost: %s\r\nCookie: %s\r\n%s\r\n\r\n",
		contentPath, fixture.ApplicationHostname, env.caller(), length)
	if err != nil {
		t.Fatal(err)
	}
}

// upload sends an upload of size bytes and returns the status of its answer. The body goes out
// beside the reading of the answer, because Edge may answer before it has read all of it.
func (env transfer) upload(t *testing.T, size int64, f framing) int {
	t.Helper()
	conn := env.dial(t)
	env.startUpload(t, conn, size, f)
	go func() {
		body := io.Writer(conn)
		if f == byChunks {
			body = &chunkWriter{conn}
		}
		if _, err := io.CopyN(body, zeros{}, size); err == nil && f == byChunks {
			io.WriteString(conn, "0\r\n\r\n")
		}
	}()
	conn.SetReadDeadline(time.Now().Add(5 * time.Minute))
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("the answer of an upload of %d bytes: %v", size, err)
	}
	response.Body.Close()
	return response.StatusCode
}

// chunkWriter writes each write as one chunk of HTTP/1.1's chunked transfer coding.
type chunkWriter struct{ w io.Writer }

func (c *chunkWriter) Write(p []byte) (int, error) {
	if _, err := fmt.Fprintf(c.w, "%x\r\n", len(p)); err != nil {
		return 0, err
	}
	if _, err := c.w.Write(p); err != nil {
		return 0, err
	}
	_, err := io.WriteString(c.w, "\r\n")
	return len(p), err
}

// downloadRequest is the request of a download of the next caller with the query.
func (env transfer) downloadRequest(t *testing.T, query string) *http.Request {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, "https://"+fixture.ApplicationHostname+contentPath+"?"+query, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Cookie", env.caller())
	return request
}

// download requests a download of the next caller with the query and returns its answer, whose
// body the scenario reads or leaves open.
func (env transfer) download(t *testing.T, query string) *http.Response {
	t.Helper()
	return env.edge.get(t, externalListener, contentPath+"?"+query, http.Header{"Cookie": {env.caller()}})
}

// V20 (design section 11), the upload size: an upload of the transfer class's upload size passes
// whole, and one of a byte more is refused with 413, with a Content-Length and chunked alike, so
// client-control limits an upload's size. Edge limits no download, which Content does (ADR 0047): a
// download larger than the upload size passes whole.
func TestAnUploadPassesUpToTheUploadSizeAndADownloadOfAnySize(t *testing.T) {
	t.Parallel()
	env := startTransfer(t)
	limit := int64(defaults(t).TrafficClasses.Transfer.UploadMaxBytes)

	if got := env.upload(t, limit, byLength); got != stubStatus || env.content.received.Load() != limit {
		t.Errorf("an upload of %d bytes: got %d with %d bytes received, want the answer of Content with all of them",
			limit, got, env.content.received.Load())
	}
	for _, f := range []framing{byLength, byChunks} {
		if got := env.upload(t, limit+1, f); got != http.StatusRequestEntityTooLarge {
			t.Errorf("an upload of %d bytes %v: got %d, want 413", limit+1, f, got)
		}
	}

	response := env.download(t, "size="+strconv.FormatInt(limit+1, 10))
	n, err := io.Copy(io.Discard, response.Body)
	if response.StatusCode != http.StatusOK || n != limit+1 || err != nil {
		t.Errorf("a download of %d bytes: got %d with %d bytes, %v", limit+1, response.StatusCode, n, err)
	}
}

// V20 (design section 11), the concurrency limits, each apart from the other: one client address
// holds as many uploads open as the transfer class allows, and its next upload is refused with 429
// while a download passes. Once those uploads end, it holds as many downloads open as the class
// allows, and its next download is refused while an upload passes. Once the downloads end, a
// download passes again.
func TestUploadsAndDownloadsEachPassUpToTheirOwnConcurrencyLimit(t *testing.T) {
	t.Parallel()
	env := startTransfer(t)
	class := defaults(t).TrafficClasses.Transfer

	// An upload is counted before forward-auth calls Identity, so once Identity has received a
	// call for each, every upload is counted.
	before := len(env.identity.recorded())
	var uploads []net.Conn
	for range class.ConcurrentUploadsPerAddress {
		conn := env.dial(t)
		env.startUpload(t, conn, 1<<20, byLength)
		if _, err := io.CopyN(conn, zeros{}, 1<<10); err != nil {
			t.Fatal(err)
		}
		uploads = append(uploads, conn)
	}
	within(t, 30*time.Second, "a call of Identity for each open upload", func() bool {
		return len(env.identity.recorded())-before == class.ConcurrentUploadsPerAddress
	})
	if got := env.upload(t, 1, byLength); got != http.StatusTooManyRequests {
		t.Errorf("an upload beyond %d open ones: got %d, want 429", class.ConcurrentUploadsPerAddress, got)
	}
	if response := env.download(t, "size=1"); response.StatusCode != http.StatusOK {
		t.Errorf("a download beside %d open uploads: got %d, want 200", class.ConcurrentUploadsPerAddress, response.StatusCode)
	}

	// Once the uploads' connections close, Edge counts none of them, which it does once nginx has
	// seen each close.
	for _, conn := range uploads {
		conn.Close()
	}
	within(t, 10*time.Second, "an upload once the others ended", func() bool {
		return env.upload(t, 1, byLength) == stubStatus
	})

	// Each held download gets Content's header and stays open until Content's release.
	held := make([]*http.Response, class.ConcurrentDownloadsPerAddress)
	failures := make([]error, len(held))
	requests := make([]*http.Request, len(held))
	clients := make([]*http.Client, len(held))
	for i := range clients {
		requests[i], clients[i] = env.downloadRequest(t, "hold"), env.edge.client(t, externalListener)
	}
	var downloads sync.WaitGroup
	for i, client := range clients {
		downloads.Go(func() { held[i], failures[i] = client.Do(requests[i]) })
	}
	downloads.Wait()
	t.Cleanup(func() {
		for _, response := range held {
			if response != nil {
				response.Body.Close()
			}
		}
	})
	for i, response := range held {
		switch {
		case failures[i] != nil:
			t.Fatalf("download %d of %d held open: %v", i+1, len(held), failures[i])
		case response.StatusCode != stubStatus:
			t.Fatalf("download %d of %d held open: got %d, %s", i+1, len(held), response.StatusCode, bodyOf(t, response))
		}
	}
	if response := env.download(t, "size=1"); response.StatusCode != http.StatusTooManyRequests {
		t.Errorf("a download beyond %d open ones: got %d, want 429", len(held), response.StatusCode)
	}
	if got := env.upload(t, 1, byLength); got != stubStatus {
		t.Errorf("an upload beside %d open downloads: got %d, want Content's answer", len(held), got)
	}

	// Once the downloads have ended, Edge counts none of them.
	close(env.content.release)
	for _, response := range held {
		io.Copy(io.Discard, response.Body)
	}
	within(t, 10*time.Second, "a download once the others ended", func() bool {
		return env.download(t, "size=1").StatusCode == http.StatusOK
	})
}
