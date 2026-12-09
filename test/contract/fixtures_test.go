//go:build contract

package contract

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// parent is the checkout of the parent repository, in which Edge is mounted beside the shared
// contracts and the deployables. The target contract-test runs only there (layout standard).
const parent = "../../../.."

// The fixtures of the checks: a route fragment of the deployable example under testdata/fragments,
// and its contract under testdata/contracts, which each test copies into the baselines it needs.
const (
	fixtureFragments = "testdata/fragments"
	fixtureContracts = "testdata/contracts"
	fixtureContract  = "openapi/example/openapi.yaml"
)

// The names of the three baselines in the fixtures, in the order in which the target checks them.
var fixtureBaselines = []string{
	"the contracts as they are in contracts/",
	"the previous released contracts, v0.0.1",
	"the contracts of the latest product version, product/2027.1.0, v0.0.1",
}

func TestTheFixtureFragmentMatchesEveryBaseline(t *testing.T) {
	if err := CheckFragments(fixtureFragments, baselinesOfTheFixture(t)); err != nil {
		t.Fatal(err)
	}
}

// A path that a fixture removes from the contract of one baseline fails the check, whichever of the
// three baselines loses it, and the failure names that baseline and no other.
func TestAPathRemovedFromAnyBaselineFailsTheCheck(t *testing.T) {
	removals := []struct{ removed, refusal string }{
		{"/api/example/v1/things", "/api/example/v1/things is not a path of the deployable's OpenAPI contract"},
		{"/api/example/v1/things/{thing}", "/api/example/v1/things/* stands for no parameter of a path of the deployable's OpenAPI contract"},
	}
	for _, removal := range removals {
		for removedFrom, name := range fixtureBaselines {
			baselines := baselinesOfTheFixture(t)
			removePath(t, filepath.Join(baselines[removedFrom].Dir, fixtureContract), removal.removed)

			err := CheckFragments(fixtureFragments, baselines)
			if err == nil {
				t.Fatalf("removing %s from %s: the check passed", removal.removed, name)
			}
			if !strings.Contains(err.Error(), name+": ") || !strings.Contains(err.Error(), removal.refusal) {
				t.Errorf("removing %s from %s: the failure names neither the baseline nor the path:\n%v", removal.removed, name, err)
			}
			for other, otherName := range fixtureBaselines {
				if other != removedFrom && strings.Contains(err.Error(), otherName+": ") {
					t.Errorf("removing %s from %s: the failure names %s too:\n%v", removal.removed, name, otherName, err)
				}
			}
		}
	}
}

// A released baseline that does not hold the deployable's contract yet leaves the deployable out,
// because it was released before the deployable had one; the contracts in contracts/ must hold it.
func TestOnlyAReleasedBaselineMayLackTheDeployablesContract(t *testing.T) {
	for i, name := range fixtureBaselines {
		baselines := baselinesOfTheFixture(t)
		if err := os.RemoveAll(filepath.Join(baselines[i].Dir, filepath.Dir(fixtureContract))); err != nil {
			t.Fatal(err)
		}
		err := CheckFragments(fixtureFragments, baselines)
		switch {
		case baselines[i].Released && err != nil:
			t.Errorf("%s without the contract: %v", name, err)
		case !baselines[i].Released && (err == nil || !strings.Contains(err.Error(), "the deployable has no OpenAPI contract")):
			t.Errorf("%s without the contract: the check did not refuse the fragment: %v", name, err)
		}
	}
}

// baselinesOfTheFixture copies the fixture's contracts into one directory for each baseline.
func baselinesOfTheFixture(t *testing.T) []Baseline {
	t.Helper()
	baselines := make([]Baseline, len(fixtureBaselines))
	for i, name := range fixtureBaselines {
		dir := t.TempDir()
		if err := os.CopyFS(dir, os.DirFS(fixtureContracts)); err != nil {
			t.Fatal(err)
		}
		baselines[i] = Baseline{Name: name, Dir: dir, Released: i > 0}
	}
	return baselines
}

// removePath removes one path, with all of its operations, from the contract in file.
func removePath(t *testing.T, file, path string) {
	t.Helper()
	content, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(content, &document); err != nil {
		t.Fatal(err)
	}
	paths, _ := document["paths"].(map[string]any)
	if _, found := paths[path]; !found {
		t.Fatalf("%s holds no path %s", file, path)
	}
	delete(paths, path)
	content, err = yaml.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, content, fs.FileMode(0o644)); err != nil {
		t.Fatal(err)
	}
}
