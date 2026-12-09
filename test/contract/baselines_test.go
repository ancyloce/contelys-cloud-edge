//go:build contract

package contract

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// findBaselines finds the baselines of ADR 0032 and ADR 0057 in the parent checkout: the contracts
// as they are in contracts/, as they were in the previous released version, and as they are in the
// latest product version. A baseline that does not exist yet is left out, and the test says so.
// Identity's contract tests find them the same way, in their own copy (layout standard, "Shared
// code").
func findBaselines(t *testing.T) []Baseline {
	t.Helper()
	baselines := []Baseline{current(t)}
	if previous, found := previousRelease(t); found {
		baselines = append(baselines, previous)
	}
	if product, found := latestProductVersion(t); found {
		baselines = append(baselines, product)
	}
	return baselines
}

// current is the baseline of the contracts as they are in contracts/, with the changes that are not
// released yet.
func current(t *testing.T) Baseline {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join(parent, "contracts"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, IdentityFile)); err != nil {
		t.Fatalf("contract-test runs only in a checkout of the parent repository, beside the shared contracts: %v", err)
	}
	return Baseline{Name: "the contracts as they are in contracts/", Dir: dir}
}

// release is the form of a version tag of the shared contracts.
var release = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

// previousRelease is the baseline of the previous released contracts: the highest version tag
// before the revision in contracts/. A tag on the revision itself counts only while contracts/
// holds changes that are not committed, because then the revision is the release that those
// changes follow.
func previousRelease(t *testing.T) (Baseline, bool) {
	t.Helper()
	contracts := filepath.Join(parent, "contracts")
	if git(t, contracts, "rev-parse", "--is-shallow-repository") == "true" {
		t.Fatal("the contracts are a shallow clone: their history and their tags are needed to find the previous release")
	}
	arguments := []string{"for-each-ref", "--sort=-version:refname", "--format=%(refname:short)", "--merged", "HEAD"}
	if git(t, contracts, "status", "--porcelain", "--", "openapi") == "" {
		arguments = append(arguments, "--no-contains", "HEAD")
	}
	for _, tag := range strings.Fields(git(t, contracts, append(arguments, "refs/tags/v*")...)) {
		if release.MatchString(tag) {
			return Baseline{Name: "the previous released contracts, " + tag, Dir: archived(t, contracts, tag), Released: true}, true
		}
	}
	t.Log("no released contracts precede the revision in contracts/, so that baseline is left out")
	return Baseline{}, false
}

// latestProductVersion is the baseline of the contracts in the latest product version: the version
// of the contracts that the version manifest of the newest tag product/… of the parent repository
// names (ADR 0057).
func latestProductVersion(t *testing.T) (Baseline, bool) {
	t.Helper()
	if git(t, parent, "rev-parse", "--is-shallow-repository") == "true" {
		t.Fatal("the parent repository is a shallow clone: its tags are needed to find the latest product version")
	}
	tags := strings.Fields(git(t, parent, "for-each-ref", "--sort=-version:refname", "--format=%(refname:short)", "refs/tags/product/*"))
	if len(tags) == 0 {
		t.Log("the parent repository has no product version yet, so that baseline is left out")
		return Baseline{}, false
	}
	tag, err := contractsOf([]byte(git(t, parent, "show", tags[0]+":version-manifest.yaml")))
	if err != nil {
		t.Fatalf("the version manifest of %s: %v", tags[0], err)
	}
	if tag == "" {
		t.Logf("the version manifest of %s names no version of the contracts, so that baseline is left out", tags[0])
		return Baseline{}, false
	}
	return Baseline{
		Name:     "the contracts of the latest product version, " + tags[0] + ", " + tag,
		Dir:      archived(t, filepath.Join(parent, "contracts"), tag),
		Released: true,
	}, true
}

// contractsOf returns the version tag of the shared contracts that a version manifest names, or ""
// when it names none yet.
func contractsOf(manifest []byte) (string, error) {
	var named struct {
		Contracts string `yaml:"contracts"`
	}
	if err := yaml.Unmarshal(manifest, &named); err != nil {
		return "", err
	}
	if named.Contracts == "" {
		return "", nil
	}
	return "v" + strings.TrimPrefix(named.Contracts, "v"), nil
}

// archived writes the openapi/ tree of the contracts at tag into a temporary directory and returns
// it.
func archived(t *testing.T, contracts, tag string) string {
	t.Helper()
	command := exec.Command("git", "-C", contracts, "archive", "--format=tar", tag, "openapi")
	var failure bytes.Buffer
	command.Stderr = &failure
	archive, err := command.Output()
	if err != nil {
		t.Fatalf("the contracts at %s: %v\n%s", tag, err, failure.String())
	}
	dir := t.TempDir()
	reader := tar.NewReader(bytes.NewReader(archive))
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return dir
		}
		if err != nil {
			t.Fatal(err)
		}
		if !filepath.IsLocal(header.Name) {
			t.Fatalf("the contracts at %s hold the path %q", tag, header.Name)
		}
		target := filepath.Join(dir, header.Name)
		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				t.Fatal(err)
			}
		case tar.TypeReg:
			content, err := io.ReadAll(reader)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(target, content, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// git runs git with arguments in dir and returns what it wrote, without the space around it.
func git(t *testing.T, dir string, arguments ...string) string {
	t.Helper()
	command := exec.Command("git", append([]string{"-C", dir}, arguments...)...)
	var failure bytes.Buffer
	command.Stderr = &failure
	output, err := command.Output()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(arguments, " "), err, failure.String())
	}
	return strings.TrimSpace(string(output))
}
