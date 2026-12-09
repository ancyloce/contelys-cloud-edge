package commands_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
	"github.com/ancyloce/contelys-cloud-edge/internal/interfaces/commands"
)

// The command line's exit codes (Edge ADR 0002), each with a failing fixture.

var complete = []string{"render",
	"--instances", "instances.yaml", "--installation", "installation.yaml", "--fragments", "fragments",
	"--contracts", "contracts/openapi", "--secrets", "secrets", "--revision", "0123456789abcdef",
	"--image", "contelys/edge@sha256:0123", "--out", "out",
}

func TestTheCommandLineReachesTheRendererAndEachOutcomeHasItsExitCode(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		outcome error
		code    int
		message string
	}{
		{"rendered", complete, nil, 0, ""},
		{"a refusal", complete, &application.Refusal{Fragment: "projects", Rule: "breaks the fragment schema"}, 1,
			"edge render: refused: fragment projects: breaks the fragment schema"},
		{"an error of the inputs", complete, errors.New("the instances file lists no instance of edge"), 2,
			"edge render: the instances file lists no instance of edge"},
		{"no command", nil, nil, 2, "usage: edge render"},
		{"another command", []string{"apply"}, nil, 2, "usage: edge render"},
		{"a missing flag", complete[:len(complete)-2], nil, 2, "edge render: --out is required"},
		{"an argument after the flags", append(append([]string{}, complete...), "extra"), nil, 2, "usage: edge render"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var received *application.Request
			render := func(req application.Request) error {
				received = &req
				return c.outcome
			}
			var stdout, stderr bytes.Buffer

			code := commands.Run(c.args, &stdout, &stderr, commands.UseCases{Render: render})

			if code != c.code || !strings.Contains(stderr.String(), c.message) {
				t.Errorf("exit code %d, stderr %q; want %d and %q", code, stderr.String(), c.code, c.message)
			}
			reached := c.name == "rendered" || c.name == "a refusal" || c.name == "an error of the inputs"
			if reached != (received != nil) {
				t.Errorf("the renderer was called: %v, want %v", received != nil, reached)
			}
			if received != nil && (received.Instances != "instances.yaml" || received.Contracts != "contracts/openapi" ||
				received.Revision != "0123456789abcdef" || received.Image != "contelys/edge@sha256:0123" || received.Out != "out") {
				t.Errorf("the renderer received %+v", *received)
			}
		})
	}
}

// edge stop-timeout prints the container's stop timeout in whole seconds, which Edge's Ansible role
// gives the container, so that the value has one source, Edge's defaults file (section 08).
func TestTheCommandLinePrintsTheContainersStopTimeoutInSeconds(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		outcome error
		code    int
		stdout  string
		stderr  string
	}{
		{"printed", []string{"stop-timeout"}, nil, 0, "125\n", ""},
		{"an error", []string{"stop-timeout"}, errors.New("the embedded defaults file: broken"), 2, "",
			"edge stop-timeout: the embedded defaults file: broken"},
		{"an argument", []string{"stop-timeout", "extra"}, nil, 2, "", "usage: edge render"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stopTimeout := func() (time.Duration, error) { return 125 * time.Second, c.outcome }
			var stdout, stderr bytes.Buffer

			code := commands.Run(c.args, &stdout, &stderr, commands.UseCases{StopTimeout: stopTimeout})

			if code != c.code || stdout.String() != c.stdout || !strings.Contains(stderr.String(), c.stderr) {
				t.Errorf("exit code %d, stdout %q, stderr %q; want %d, %q and %q", code, stdout.String(), stderr.String(),
					c.code, c.stdout, c.stderr)
			}
		})
	}
}

var completeConfirm = []string{"confirm",
	"--out", "out", "--instance", "10.0.0.5", "--revision", "0123456789abcdef",
	"--internal", "127.0.0.1:9444", "--control", "127.0.0.1:9090", "--secrets", "secrets",
}

func TestTheCommandLineReachesTheConfirmationAndEachOutcomeHasItsExitCode(t *testing.T) {
	applied := application.Answer{Revision: "0123456789abcdef", Digest: "sha256:ab"}
	cases := []struct {
		name    string
		args    []string
		outcome error
		code    int
		stdout  string
		stderr  string
	}{
		{"confirmed", completeConfirm, nil, 0, "edge confirm: 10.0.0.5 applied revision 0123456789abcdef with digest sha256:ab", ""},
		{"not applied", completeConfirm, &application.NotApplied{Instance: "10.0.0.5", Reason: "it answers revision 0ld"}, 1, "",
			"edge confirm: the instance at 10.0.0.5 has not applied its distributed apisix.yaml: it answers revision 0ld"},
		{"an error", completeConfirm, errors.New("the control listener of the instance at 10.0.0.5: refused"), 2, "",
			"edge confirm: the control listener of the instance at 10.0.0.5: refused"},
		{"a missing flag", completeConfirm[:len(completeConfirm)-2], nil, 2, "", "edge confirm: --secrets is required"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var received *application.ConfirmRequest
			confirm := func(req application.ConfirmRequest) (application.Answer, error) {
				received = &req
				if c.outcome != nil {
					return application.Answer{}, c.outcome
				}
				return applied, nil
			}
			var stdout, stderr bytes.Buffer

			code := commands.Run(c.args, &stdout, &stderr, commands.UseCases{Confirm: confirm})

			if code != c.code || !strings.Contains(stdout.String(), c.stdout) || !strings.Contains(stderr.String(), c.stderr) {
				t.Errorf("exit code %d, stdout %q, stderr %q; want %d, %q and %q", code, stdout.String(), stderr.String(), c.code, c.stdout, c.stderr)
			}
			if c.name != "a missing flag" && (received == nil || received.Out != "out" || received.Instance != "10.0.0.5" ||
				received.Internal != "127.0.0.1:9444" || received.Control != "127.0.0.1:9090" || received.Secrets != "secrets") {
				t.Errorf("the confirmation received %+v", received)
			}
		})
	}
}

// edge apply puts the files of a candidate directory into place (ticket 33). Both flags are
// required, and the command refuses a candidate that is the output directory itself.
func TestTheCommandLineReachesTheApplyAndEachOutcomeHasItsExitCode(t *testing.T) {
	complete := []string{"apply", "--from", "candidate", "--out", "rendered"}
	cases := []struct {
		name    string
		args    []string
		outcome error
		code    int
		stderr  string
		reached bool
	}{
		{"applied", complete, nil, 0, "", true},
		{"an error", complete, errors.New("candidate/config.yaml: no such file"), 2, "edge apply: candidate/config.yaml: no such file", true},
		{"a missing flag", complete[:3], nil, 2, "edge apply: --out is required", false},
		{"the same directory", []string{"apply", "--from", "rendered", "--out", "rendered"}, nil, 2,
			"edge apply: --from and --out name the same directory", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var received *application.ApplyRequest
			apply := func(req application.ApplyRequest) error {
				received = &req
				return c.outcome
			}
			var stdout, stderr bytes.Buffer

			code := commands.Run(c.args, &stdout, &stderr, commands.UseCases{Apply: apply})

			if code != c.code || !strings.Contains(stderr.String(), c.stderr) {
				t.Errorf("exit code %d, stderr %q; want %d and %q", code, stderr.String(), c.code, c.stderr)
			}
			if c.reached != (received != nil) || received != nil && (received.From != "candidate" || received.Out != "rendered") {
				t.Errorf("the apply received %+v, want it reached: %v", received, c.reached)
			}
		})
	}
}
