//go:build scenario

package scenario

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
	"github.com/ancyloce/contelys-cloud-edge/test/fixture"
)

// The session cookie of ADR 0051, with the one session that the stub Identity knows as signed in.
const (
	sessionCookie = "__Host-session"
	signedIn      = sessionCookie + "=the-signed-in-session"
	// aUsersCookiePrefix begins the cookie of a session of one user of a group, each of whom the stub
	// Identity knows as signed in with a limit key of their own.
	aUsersCookiePrefix = sessionCookie + "=the-session-of-user-"
)

// signedInAs is the session cookie of user n of a group of users behind one client address.
func signedInAs(n int) string { return aUsersCookiePrefix + strconv.Itoa(n) }

// requiredOfEdge are the headers that Identity's contract requires on every call, which Edge always
// sends, each with the largest size that the contract gives it, where it gives one.
var requiredOfEdge = map[string]int{
	"X-Forwarded-Method": 16,
	"X-Forwarded-Proto":  len("https"),
	"X-Forwarded-Host":   253,
	"X-Forwarded-Uri":    0,
	"X-Request-Id":       128,
}

// identityBody is the body of every refusal of the stub Identity, which no caller may receive.
const identityBody = `{"title":"a body of the stub Identity"}` + "\n"

// identityStub is a stub Identity in this process (design section 04). It asks every caller for a
// certificate and requires one on its authentication endpoint alone, where the name must be edge,
// as Identity does. There it records every call byte for byte and answers what the scenario
// selected. It keeps to the authentication operation of Identity's OpenAPI contract, with the
// values of the defaults file, which the target contract-test checks against that contract (ticket
// 26): the path, the name of the limit-key header, and an internal token and a limit key of the
// largest size and in the form that the contract allows. On every other path it answers as the stub
// of a deployable does, without asking for a certificate, as Identity does on the routes of its own
// fragment.
type identityStub struct {
	// recorder keeps the calls of the authentication endpoint, and ownRoutes the requests of every
	// other path.
	recorder
	ownRoutes recorder
	values    application.IdentityDefaults
	readiness string
	port      int

	mu       sync.Mutex
	answer   identityAnswer
	tokens   []string
	bodySent int
}

// identityAnswer is what the stub Identity answers a call with. The zero value keeps Identity's
// contract: 200 with an internal token and the limit key and without a body for the signed-in
// session, and 401 with the challenge and a problem for any other. An answer whose status a
// scenario selects carries an internal token and the limit key whatever the status, as a faulty
// Identity might, unless it leaves one out.
type identityAnswer struct {
	status                        int
	withoutToken, withoutLimitKey bool
	// header holds further headers of the answer.
	header http.Header
	// after is how long Identity's own handling runs before it answers.
	after time.Duration
	// bodyBytes is the size of a body that the contract does not allow.
	bodyBytes int
	// stalls sends the first chunk of that body and then nothing more.
	stalls bool
}

// startIdentity starts a stub Identity that presents a certificate for the name identity.
func startIdentity(t *testing.T, ca *fixture.Authority) *identityStub {
	t.Helper()
	_, _, pair := ca.Issue(t, string(application.IdentitySlug))
	s := &identityStub{values: defaults(t).Identity, readiness: defaults(t).HealthChecks.ReadinessPath}
	s.port = serve(t, &tls.Config{
		Certificates: []tls.Certificate{pair},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    ca.Pool(),
	}, s.handle)
	return s
}

// calledByEdge reports whether the caller presented the certificate named edge, which the TLS
// handshake verified against the scenario's certificate authority.
func calledByEdge(r *http.Request) bool {
	return len(r.TLS.PeerCertificates) > 0 && slices.Equal(r.TLS.PeerCertificates[0].DNSNames, []string{string(application.EdgeSlug)})
}

// answers selects the answer of every later call.
func (s *identityStub) answers(answer identityAnswer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answer = answer
}

func (s *identityStub) handle(w http.ResponseWriter, r *http.Request) {
	// Edge's active health check calls the readiness endpoint of both upstreams of Identity, apart
	// from the calls that a scenario counts.
	if r.URL.Path == s.readiness {
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.URL.Path != s.values.AuthenticationPath {
		s.ownRoutes.record(r)
		answerAs(w, application.IdentitySlug)
		return
	}
	s.record(r)
	s.mu.Lock()
	answer := s.answer
	s.mu.Unlock()

	// The contract: only Edge may call this operation.
	if !calledByEdge(r) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	// The contract: a call that lacks a header that Edge always sends, or carries one outside its
	// form, is Edge's defect, and Identity answers it 503.
	for name, largest := range requiredOfEdge {
		value := r.Header.Get(name)
		if value == "" || largest > 0 && len(value) > largest || name == "X-Forwarded-Proto" && value != "https" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
	}

	key, known := s.limitKeyOf(r.Header.Get("Cookie"))
	status, selected := answer.status, answer.status != 0
	if !selected {
		status = http.StatusOK
		if !known {
			status = http.StatusUnauthorized
			w.Header().Set("WWW-Authenticate", "Session")
		}
	}
	if !known {
		key = s.limitKey()
	}
	time.Sleep(answer.after)
	// The contract issues the two with a 200 alone. A faulty Identity might attach them to any status.
	issuesCredentials := selected || status == http.StatusOK
	if issuesCredentials && !answer.withoutToken {
		w.Header().Set("Authorization", "Bearer "+s.issue())
	}
	if issuesCredentials && !answer.withoutLimitKey {
		w.Header().Set(s.values.LimitKeyHeader, key)
	}
	for name, values := range answer.header {
		w.Header()[name] = values
	}

	switch {
	case answer.bodyBytes > 0:
		w.WriteHeader(status)
		s.sendBody(w, r, answer)
	case status >= http.StatusMultipleChoices:
		// The contract: a refusal carries a problem.
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(status)
		io.WriteString(w, identityBody)
	default:
		// The contract: an answer that admits never has a body.
		w.WriteHeader(status)
	}
}

// sendBody writes the body that a scenario selected, and counts what Edge took of it.
func (s *identityStub) sendBody(w http.ResponseWriter, r *http.Request, answer identityAnswer) {
	chunk := []byte(strings.Repeat(identityBody, (64<<10)/len(identityBody)))
	for written := 0; written < answer.bodyBytes; written += len(chunk) {
		n, err := w.Write(chunk)
		s.mu.Lock()
		s.bodySent += n
		s.mu.Unlock()
		if err != nil {
			return
		}
		if answer.stalls {
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
	}
}

// issue returns a new internal token in the form of the contract, three parts of a JWT, and of the
// largest size that it allows.
func (s *identityStub) issue() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	token := fmt.Sprintf("stub.%d.", len(s.tokens)+1)
	token += strings.Repeat("t", s.values.InternalTokenMaxBytes-len(token))
	s.tokens = append(s.tokens, token)
	return token
}

// limitKey is the limit key of the signed-in session, in the form of the contract and of the
// largest size that it allows.
func (s *identityStub) limitKey() string {
	key, _ := s.limitKeyOf(signedIn)
	return key
}

// limitKeyOf is the limit key of the session that cookie names, of the largest size that the
// contract allows, and whether the session is signed in: the one signed-in session, or the session
// of a user of a group.
func (s *identityStub) limitKeyOf(cookie string) (string, bool) {
	var key string
	switch user, isUser := strings.CutPrefix(cookie, aUsersCookiePrefix); {
	case cookie == signedIn:
		key = "limit-key-of-the-signed-in-session-"
	case isUser && user != "":
		key = "limit-key-of-user-" + user + "-"
	default:
		return "", false
	}
	return key + strings.Repeat("k", s.values.LimitKeyMaxBytes-len(key)), true
}

// issued reports whether authorization is the header of a request with an internal token that this
// Identity issued.
func (s *identityStub) issued(authorization string) bool {
	token, isBearer := strings.CutPrefix(authorization, "Bearer ")
	s.mu.Lock()
	defer s.mu.Unlock()
	return isBearer && slices.Contains(s.tokens, token)
}

// issuedTokens are the internal tokens that this Identity issued, in the order of its calls.
func (s *identityStub) issuedTokens() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.tokens)
}

// bodyBytesTaken is how many bytes of the bodies that a scenario selected Edge took from this
// Identity.
func (s *identityStub) bodyBytesTaken() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bodySent
}
