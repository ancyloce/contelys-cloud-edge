//go:build scenario

package scenario

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/ancyloce/contelys-cloud-edge/test/fixture"
)

// valkeyImage is Valkey at the version that the stack review of 2026-11-20 checked, 9.2.0, pinned
// by its index digest.
const valkeyImage = "valkey/valkey:9.2.0@sha256:1c2b25b09f354c66fe994733acdf12fcfd4bdf6f3bd92b88a93a70378d884056"

// valkeyPort is the port on which Valkey takes TLS connections, the only port it opens, and
// valkeyExposedPort the same port with its protocol, as the container exposes it.
const (
	valkeyPort        = "6379"
	valkeyExposedPort = valkeyPort + "/tcp"
)

// valkey is a Valkey instance in a container, as design section 05 needs it: it takes TLS
// connections alone, presents a certificate for one name from one authority, accepts a client
// without a certificate, and authenticates Edge by the user edge and a password. That user may run
// the limiter's script on the limiter's keys and nothing else. A second user, the scenario's own,
// reads the counters, and the default user is off.
type valkey struct {
	container *testcontainers.DockerContainer
	// port is where Edge reaches Valkey through the host gateway.
	port int
	// password is Edge's, and readerPassword the scenario user's.
	password, readerPassword string
}

// valkeyFiles is where the container mounts its certificate, its key and its authority.
const valkeyFiles = "/etc/valkey"

// startValkey starts Valkey with a certificate for certificateName that issuer issued.
func startValkey(t *testing.T, issuer *fixture.Authority, certificateName string) *valkey {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	certificate, key, _ := issuer.Issue(t, certificateName)
	for name, content := range map[string][]byte{"valkey.crt": certificate, "valkey.key": key, "ca.crt": issuer.PEM} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	v := &valkey{password: rand.Text(), readerPassword: rand.Text()}
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        valkeyImage,
			ExposedPorts: []string{valkeyExposedPort},
			Cmd: []string{"valkey-server",
				"--port", "0", "--tls-port", valkeyPort,
				"--tls-cert-file", valkeyFiles + "/valkey.crt", "--tls-key-file", valkeyFiles + "/valkey.key",
				"--tls-ca-cert-file", valkeyFiles + "/ca.crt", "--tls-auth-clients", "optional",
				// The counters need no persistence (ADR 0011).
				"--save", "", "--appendonly", "no",
				"--user", "default", "off",
				// Edge's user, as the parent repository's tooling writes it for the evaluation
				// profile: the limiter's script on the limiter's counters alone.
				"--user", "edge", "on", ">" + v.password, "resetkeys", "~plugin-limit-count:*", "resetchannels",
				"-@all", "+eval", "+evalsha", "+pttl", "+set", "+incrby",
				"--user", "scenario", "on", ">" + v.readerPassword, "~*", "+@all",
			},
			HostConfigModifier: func(hc *container.HostConfig) {
				hc.Binds = append(hc.Binds, dir+":"+valkeyFiles+":ro")
			},
			WaitingFor: wait.ForLog("Ready to accept connections tls").WithStartupTimeout(time.Minute),
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatalf("start Valkey: %v", err)
	}
	v.container = c.(*testcontainers.DockerContainer)
	endpoint, err := c.PortEndpoint(ctx, valkeyExposedPort, "")
	if err != nil {
		t.Fatal(err)
	}
	_, published, err := net.SplitHostPort(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if v.port, err = strconv.Atoi(published); err != nil {
		t.Fatal(err)
	}
	return v
}

// countersScript returns every counter of the limiter, key and value one after the other.
const countersScript = `local found = {}
for _, key in ipairs(redis.call("KEYS", "plugin-limit-count:*")) do
  table.insert(found, key)
  table.insert(found, redis.call("GET", key))
end
return found`

// counters reads every counter of the shared limits, by its key, as the scenario's own user.
func (v *valkey) counters(t *testing.T) map[string]int {
	t.Helper()
	output := v.cli(t, "--raw", "EVAL", countersScript, "0")
	counters := map[string]int{}
	lines := strings.Fields(output)
	for i := 0; i+1 < len(lines); i += 2 {
		value, err := strconv.Atoi(lines[i+1])
		if err != nil {
			t.Fatalf("the counter %s holds %q", lines[i], lines[i+1])
		}
		counters[lines[i]] = value
	}
	return counters
}

// cli runs valkey-cli in the container as the scenario's own user, over TLS, and returns its
// output.
func (v *valkey) cli(t *testing.T, arguments ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), runInContainerTimeout)
	defer cancel()
	command := append([]string{"valkey-cli", "--tls", "--cacert", valkeyFiles + "/ca.crt",
		"-h", "127.0.0.1", "-p", valkeyPort,
		"--user", "scenario", "--pass", v.readerPassword, "--no-auth-warning"}, arguments...)
	code, reader, err := v.container.Exec(ctx, command, tcexec.Multiplexed())
	if err != nil {
		t.Fatalf("valkey-cli in the container: %v", err)
	}
	output, err := io.ReadAll(reader)
	if err != nil || code != 0 {
		t.Fatalf("valkey-cli %v: exit code %d, %v: %s", arguments, code, err, output)
	}
	return string(output)
}

// countersOf are the counters of the shared limit whose group begins with prefix, such as
// api.caller., by the value that each counts by: the limit key or the client address, the last
// part of the counter's key, which begins with the group.
func countersOf(counters map[string]int, prefix string) map[string]int {
	found := map[string]int{}
	for key, value := range counters {
		if strings.Contains(key, ":"+prefix) {
			found[key[strings.LastIndex(key, ":")+1:]] = value
		}
	}
	return found
}

// sumOf is the number of requests that the counters hold between them.
func sumOf(counters map[string]int) int {
	total := 0
	for _, value := range counters {
		total += value
	}
	return total
}
