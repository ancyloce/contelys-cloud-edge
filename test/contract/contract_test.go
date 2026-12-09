//go:build contract

package contract

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ancyloce/contelys-cloud-edge/internal/infrastructure"
)

// Every route fragment of the parent checkout keeps the renderer's rules against its deployable's
// contract in each baseline, so that a domain team learns in CI, and not in an installation, that
// Edge would refuse its fragment.
func TestEveryRouteFragmentMatchesItsContractInEveryBaseline(t *testing.T) {
	baselines := findBaselines(t)
	if err := CheckFragments(gatherFragments(t), baselines); err != nil {
		t.Fatal(err)
	}
	for _, baseline := range baselines {
		t.Logf("checked against %s", baseline.Name)
	}
}

// Identity's contract keeps, in each baseline, what Edge depends on and the values of Edge's
// defaults file.
func TestIdentitysContractKeepsWhatEdgeDependsOnInEveryBaseline(t *testing.T) {
	defaults, err := infrastructure.Defaults()
	if err != nil {
		t.Fatal(err)
	}
	for _, baseline := range findBaselines(t) {
		// Every released version of the contracts holds Identity's contract, which the first release
		// brought, so a baseline without it is a broken archive and not an old version.
		document, err := os.ReadFile(filepath.Join(baseline.Dir, IdentityFile))
		if err != nil {
			t.Fatalf("%s: %v", baseline.Name, err)
		}
		if err := CheckIdentity(document, defaults); err != nil {
			t.Errorf("%s: %v", baseline.Name, err)
			continue
		}
		t.Logf("checked against %s", baseline.Name)
	}
}

// The directories of the parent repository that hold deployables, each of which may ship its route
// fragment at its root (layout standard), as the tooling image gathers them.
var deployableGroups = []string{"services", "platform", "apps"}

// gatherFragments copies the route fragment of every deployable of the parent checkout into
// <dir>/<slug>/route-fragment.yaml, as the tooling image does, and returns dir.
func gatherFragments(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	gathered := 0
	for _, group := range deployableGroups {
		found, err := filepath.Glob(filepath.Join(parent, group, "*", infrastructure.FragmentFile))
		if err != nil {
			t.Fatal(err)
		}
		for _, fragment := range found {
			slug := filepath.Base(filepath.Dir(fragment))
			content, err := os.ReadFile(fragment)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(dir, slug), 0o755); err != nil {
				t.Fatalf("the fragment of %s: %v", fragment, err)
			}
			if err := os.WriteFile(filepath.Join(dir, slug, infrastructure.FragmentFile), content, 0o644); err != nil {
				t.Fatal(err)
			}
			t.Logf("the route fragment of %s", slug)
			gathered++
		}
	}
	// Identity ships a fragment, so finding none means that the deployables are not checked out.
	if gathered == 0 {
		t.Fatalf("no route fragment under %s of the parent checkout: are its submodules checked out?",
			strings.Join(deployableGroups, ", "))
	}
	return dir
}
