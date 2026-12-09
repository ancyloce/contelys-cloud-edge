//go:build contract

// Package contract holds the tests of the target contract-test (ticket 26, Edge ADR 0002): the fast
// checks of Edge against the shared contracts. Every route fragment is checked against its
// deployable's OpenAPI contract, and Identity's contract against the values that Edge depends on,
// in each baseline of ADR 0032 and ADR 0057: the contracts as they are in contracts/, as they were
// in the previous released version, and as they are in the latest product version. The tests find
// the baselines and the fragments in the checkout of the parent repository, where Edge is mounted
// beside the shared contracts and the deployables.
package contract

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
	"github.com/ancyloce/contelys-cloud-edge/internal/infrastructure"
)

// IdentityFile is Identity's OpenAPI contract in a version of the shared contracts.
const IdentityFile = "openapi/identity/openapi.yaml"

// authenticateAnswers are the answers of Identity's authentication endpoint that Edge depends on,
// and the only ones that the contract may allow (design section 04).
var authenticateAnswers = []string{"200", "401", "403", "503"}

// clientHeaders are the headers of the call to the authentication endpoint that carry what a client
// sent. With the cookies, Identity reads them at any length that Edge admits, so that the four
// answers hold for every call, and the contract gives them no maximum length.
var clientHeaders = []string{"Origin", "X-Forwarded-Uri", "traceparent", "tracestate"}

// CheckIdentity checks that Identity's contract, document, keeps what Edge depends on: the
// operation authenticate under the path and with the values of the defaults file, a deadline below
// Edge's timeout on the call, exactly the four answers, the internal token and the limit key on
// every 200 and WWW-Authenticate on every 401, and no maximum length on an input that a client
// controls. The error names everything that breaks.
func CheckIdentity(document []byte, defaults application.Defaults) error {
	want := defaults.Identity
	var contract map[string]any
	if err := yaml.Unmarshal(document, &contract); err != nil {
		return fmt.Errorf("Identity's contract: %w", err)
	}
	path, method, operation, err := authenticate(contract)
	if err != nil {
		return err
	}
	var failures []error
	fail := func(format string, a ...any) { failures = append(failures, fmt.Errorf(format, a...)) }

	if path != want.AuthenticationPath {
		fail("the operation authenticate lies under %s, and Edge calls %s", path, want.AuthenticationPath)
	}
	if method != http.MethodGet {
		fail("the operation authenticate takes %s, and Edge calls it with %s", method, http.MethodGet)
	}
	values := object(contract, operation["x-contelys-authentication"])
	for _, value := range []struct {
		name string
		want any
	}{
		{"limitKeyHeader", want.LimitKeyHeader},
		{"limitKeyMaxBytes", want.LimitKeyMaxBytes},
		{"deadlineMilliseconds", int(want.DeadlineMS)},
		{"internalTokenMaxBytes", want.InternalTokenMaxBytes},
	} {
		if got := values[value.name]; fmt.Sprint(got) != fmt.Sprint(value.want) {
			fail("x-contelys-authentication states %s: %v, and Edge's defaults file %v", value.name, got, value.want)
		}
	}
	// Edge gives up on the call only after Identity's deadline has passed, so that Identity answers
	// 503 itself (design section 04).
	timeout := defaults.TrafficClasses.Authentication.IdentityCallTimeoutMS
	if deadline, isInt := values["deadlineMilliseconds"].(int); !isInt || deadline >= int(timeout) {
		fail("x-contelys-authentication states deadlineMilliseconds: %v, which must lie below Edge's timeout on the call, %d ms",
			values["deadlineMilliseconds"], timeout)
	}

	responses := object(contract, operation["responses"])
	if answers := slices.Sorted(maps.Keys(responses)); !slices.Equal(answers, authenticateAnswers) {
		fail("the operation authenticate allows the answers %s, and Edge depends on exactly %s",
			strings.Join(answers, ", "), strings.Join(authenticateAnswers, ", "))
	}
	for _, required := range []struct{ status, header string }{
		{"200", "Authorization"},
		{"200", want.LimitKeyHeader},
		{"401", "WWW-Authenticate"},
	} {
		headers := object(contract, object(contract, responses[required.status])["headers"])
		if header := object(contract, lookup(headers, required.header)); header["required"] != true {
			fail("the answer %s does not always carry %s", required.status, required.header)
		}
	}

	for _, p := range list(operation["parameters"]) {
		p := object(contract, p)
		name, _ := p["name"].(string)
		fromClient := p["in"] == "cookie" ||
			p["in"] == "header" && slices.ContainsFunc(clientHeaders, func(h string) bool { return strings.EqualFold(h, name) })
		if maxLength, found := object(contract, p["schema"])["maxLength"]; fromClient && found {
			fail("the input %s, which a client controls, has the maximum length %v", name, maxLength)
		}
	}
	return errors.Join(failures...)
}

// authenticate finds the one operation of the contract whose operationId is authenticate.
func authenticate(contract map[string]any) (path, method string, operation map[string]any, err error) {
	found := 0
	paths := object(contract, contract["paths"])
	for _, p := range slices.Sorted(maps.Keys(paths)) {
		item := object(contract, paths[p])
		for _, m := range slices.Sorted(maps.Keys(item)) {
			if candidate := object(contract, item[m]); candidate["operationId"] == "authenticate" {
				path, method, operation = p, strings.ToUpper(m), candidate
				found++
			}
		}
	}
	if found != 1 {
		return "", "", nil, fmt.Errorf("Identity's contract has %d operations authenticate, and Edge calls one", found)
	}
	return path, method, operation, nil
}

// object returns value as an object of the contract, following a reference within the contract, or
// an empty object for a value that is none.
func object(contract map[string]any, value any) map[string]any {
	o, _ := value.(map[string]any)
	if ref, isRef := o["$ref"].(string); isRef && strings.HasPrefix(ref, "#/") {
		var target any = contract
		for _, name := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
			target = object(contract, target)[name]
		}
		return object(contract, target)
	}
	if o == nil {
		return map[string]any{}
	}
	return o
}

func list(value any) []any {
	l, _ := value.([]any)
	return l
}

// lookup returns the value of a header in headers, whose names HTTP compares without case.
func lookup(headers map[string]any, name string) any {
	for key, value := range headers {
		if strings.EqualFold(key, name) {
			return value
		}
	}
	return nil
}

// Baseline is one version of the shared contracts on disk.
type Baseline struct {
	// Name says which version it is, such as "the previous released contracts, v0.1.0".
	Name string
	// Dir holds the openapi/ tree of that version.
	Dir string
	// Released is true for a released version. A deployable whose contract it does not hold yet was
	// published after it, so the fragment is not checked against it. The contracts in contracts/
	// hold the contract of every deployable that ships a fragment, or the renderer refuses it.
	Released bool
}

// CheckFragments checks the route fragments in dir, one per <slug>/route-fragment.yaml as
// the tooling image gathers them, by the renderer's rules against the OpenAPI contracts of each
// baseline. The error names each baseline that a fragment breaks.
func CheckFragments(dir string, baselines []Baseline) error {
	fragments, err := infrastructure.ReadFragments(dir)
	if err != nil {
		return err
	}
	var failures []error
	for _, baseline := range baselines {
		if err := checkBaseline(fragments, baseline); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", baseline.Name, err))
		}
	}
	return errors.Join(failures...)
}

// checkBaseline checks the fragments against the contracts of one baseline.
func checkBaseline(fragments []application.Fragment, baseline Baseline) error {
	contracts, err := infrastructure.ReadContracts(filepath.Join(baseline.Dir, "openapi"), fragments)
	if err != nil {
		return err
	}
	checked := fragments
	if baseline.Released {
		checked = nil
		for _, fragment := range fragments {
			if _, found := contracts[fragment.Slug]; found || fragment.Slug == application.AuthoringSlug {
				checked = append(checked, fragment)
			}
		}
	}
	return application.CheckFragments(checked, contracts)
}
