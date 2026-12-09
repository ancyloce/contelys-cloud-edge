//go:build contract

package contract

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/ancyloce/contelys-cloud-edge/internal/infrastructure"
)

// Each change of Identity's contract in contracts/ that breaks what Edge depends on fails the
// check, and the failure says what broke.
func TestAChangeOfWhatEdgeDependsOnFailsTheCheck(t *testing.T) {
	document, err := os.ReadFile(filepath.Join(parent, "contracts", IdentityFile))
	if err != nil {
		t.Fatalf("contract-test runs only in a checkout of the parent repository: %v", err)
	}
	defaults, err := infrastructure.Defaults()
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckIdentity(document, defaults); err != nil {
		t.Fatalf("Identity's contract in contracts/: %v", err)
	}

	changes := []struct {
		name, failure string
		change        func(operation map[string]any)
	}{
		{"a fifth answer", "429", func(operation map[string]any) {
			responses(operation)["429"] = map[string]any{"description": "Too many requests."}
		}},
		{"a default answer", "default", func(operation map[string]any) {
			responses(operation)["default"] = map[string]any{"description": "Anything else."}
		}},
		{"an answer less", "503", func(operation map[string]any) {
			delete(responses(operation), "503")
		}},
		{"a limit key that 200 may leave out", "X-Contelys-Limit-Key", func(operation map[string]any) {
			headers(operation, "200")["X-Contelys-Limit-Key"].(map[string]any)["required"] = false
		}},
		{"an internal token that 200 may leave out", "Authorization", func(operation map[string]any) {
			delete(headers(operation, "200"), "Authorization")
		}},
		{"a 401 without WWW-Authenticate", "WWW-Authenticate", func(operation map[string]any) {
			delete(headers(operation, "401"), "WWW-Authenticate")
		}},
		{"another deadline", "deadlineMilliseconds", func(operation map[string]any) {
			values(operation)["deadlineMilliseconds"] = 400
		}},
		{"another limit-key header", "limitKeyHeader", func(operation map[string]any) {
			values(operation)["limitKeyHeader"] = "X-Limit-Key"
		}},
		{"a larger limit key", "limitKeyMaxBytes", func(operation map[string]any) {
			values(operation)["limitKeyMaxBytes"] = 128
		}},
		{"a larger internal token", "internalTokenMaxBytes", func(operation map[string]any) {
			values(operation)["internalTokenMaxBytes"] = 2048
		}},
		{"a maximum length of the forwarded URI", "X-Forwarded-Uri", func(operation map[string]any) {
			parameter(operation, "X-Forwarded-Uri")["schema"].(map[string]any)["maxLength"] = 2048
		}},
		{"a maximum length of the session cookie", "__Host-session", func(operation map[string]any) {
			parameter(operation, "__Host-session")["schema"].(map[string]any)["maxLength"] = 64
		}},
	}
	for _, change := range changes {
		changed := changeAuthenticate(t, document, change.change)
		err := CheckIdentity(changed, defaults)
		if err == nil || !strings.Contains(err.Error(), change.failure) {
			t.Errorf("%s: the check did not fail on %s: %v", change.name, change.failure, err)
		}
	}

	// Identity's deadline must lie below the time that Edge waits for the call, so a timeout of
	// Edge's at the deadline fails the check too, with the contract unchanged.
	defaults.TrafficClasses.Authentication.IdentityCallTimeoutMS = defaults.Identity.DeadlineMS
	if err := CheckIdentity(document, defaults); err == nil || !strings.Contains(err.Error(), "must lie below Edge's timeout") {
		t.Errorf("a timeout of Edge's at Identity's deadline: the check did not fail: %v", err)
	}
}

// changeAuthenticate changes the operation authenticate in a copy of Identity's contract.
func changeAuthenticate(t *testing.T, document []byte, change func(map[string]any)) []byte {
	t.Helper()
	var contract map[string]any
	if err := yaml.Unmarshal(document, &contract); err != nil {
		t.Fatal(err)
	}
	_, _, operation, err := authenticate(contract)
	if err != nil {
		t.Fatal(err)
	}
	change(operation)
	changed, err := yaml.Marshal(contract)
	if err != nil {
		t.Fatal(err)
	}
	return changed
}

func responses(operation map[string]any) map[string]any {
	return operation["responses"].(map[string]any)
}

func headers(operation map[string]any, status string) map[string]any {
	return responses(operation)[status].(map[string]any)["headers"].(map[string]any)
}

func values(operation map[string]any) map[string]any {
	return operation["x-contelys-authentication"].(map[string]any)
}

func parameter(operation map[string]any, name string) map[string]any {
	for _, p := range operation["parameters"].([]any) {
		if p := p.(map[string]any); p["name"] == name {
			return p
		}
	}
	panic("the operation authenticate has no parameter " + name)
}
