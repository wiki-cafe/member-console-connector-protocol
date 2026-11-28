// SPDX-License-Identifier: Apache-2.0

package checks_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"membcons.dev/connector/cmd/membcons-check/internal/checks"
)

func TestATemporalPackageAmongTheImportsIsAFinding(t *testing.T) {
	got := checks.CheckImports("sidecar", []string{"fmt", "go.temporal.io/sdk/client", "go.temporal.io/api/enums/v1", "go.temporal.io/sdk/client", "connectrpc.com/connect", "go.temporal.iox/other"})
	if len(got) != 2 {
		t.Fatalf("%v", got)
	}
	for _, f := range got {
		if f.Check != checks.Dependencies || f.Where != "sidecar" || !strings.Contains(f.Msg, "go.temporal.io/") {
			t.Errorf("%v", f)
		}
	}
	if got := checks.CheckImports(".", []string{"fmt", "connectrpc.com/connect"}); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}

func TestATemporalRequirementInAGoModIsAFinding(t *testing.T) {
	gomod := []byte("module x\n\ngo 1.26\n\nrequire (\n\tconnectrpc.com/connect v1.21.1\n\tgo.temporal.io/sdk v1.30.0 // indirect\n)\n\nrequire go.temporal.io/api v1.40.0\n")
	got := checks.CheckGoMod("conformance", gomod)
	if len(got) != 2 {
		t.Fatalf("%v", got)
	}
	if got := checks.CheckGoMod(".", []byte("module x\n\nrequire connectrpc.com/connect v1.21.1\n")); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}

// write makes the files of a repository whose modules are the three the check reads.
func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// repo builds a repository of the three modules offline. A Temporal SDK is stood in
// for by a local module under the SDK's path, so no network is used.
func repo(t *testing.T, sidecarImportsTemporal bool, nestedImportsInternal ...string) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"go.mod":             "module example.test/root\n\ngo 1.26\n",
		"a/a.go":             "package a\n",
		"conformance/go.mod": "module example.test/root/conformance\n\ngo 1.26\n",
		"conformance/c.go":   "package c\n",
		"sidecar/go.mod":     "module example.test/root/sidecar\n\ngo 1.26\n",
		"sidecar/s.go":       "package s\n",
		"fake/go.mod":        "module go.temporal.io/sdk\n\ngo 1.26\n",
		"fake/client/c.go":   "package client\n",
	}
	if sidecarImportsTemporal {
		files["sidecar/go.mod"] = "module example.test/root/sidecar\n\ngo 1.26\n\nrequire go.temporal.io/sdk v0.0.0\n\nreplace go.temporal.io/sdk => ../fake\n"
		files["sidecar/s.go"] = "package s\n\nimport _ \"go.temporal.io/sdk/client\"\n"
	}
	for _, m := range nestedImportsInternal {
		pkg, file := "c", "c.go"
		if m == "sidecar" {
			pkg, file = "s", "s.go"
		}
		files[m+"/go.mod"] = "module example.test/root/" + m + "\n\ngo 1.26\n\nrequire example.test/root v0.0.0\n\nreplace example.test/root => ../\n"
		files[m+"/"+file] = "package " + pkg + "\n\nimport _ \"example.test/root/internal/x\"\n"
		files["internal/x/x.go"] = "package x\n"
	}
	write(t, root, files)
	return root
}

var offline = []string{"GOWORK=off", "GOPROXY=off", "GOFLAGS=-mod=mod"}

func TestTheCheckPassesWhenNoModuleHoldsATemporalSDK(t *testing.T) {
	got, err := checks.CheckDependencies(repo(t, false), offline...)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("%v", got)
	}
}

func TestTheCheckFailsWhenAModuleImportsATemporalSDK(t *testing.T) {
	got, err := checks.CheckDependencies(repo(t, true), offline...)
	if err != nil {
		t.Fatal(err)
	}
	var inGoMod, inImports bool
	for _, f := range got {
		if f.Where == "sidecar/go.mod" {
			inGoMod = true
		}
		if f.Where == "sidecar" && strings.Contains(f.Msg, "go.temporal.io/sdk/client") {
			inImports = true
		}
	}
	if !inGoMod || !inImports {
		t.Fatalf("%v", got)
	}
}

func TestANestedModuleThatImportsTheRootModulesInternalIsAFinding(t *testing.T) {
	for _, m := range []string{"conformance", "sidecar"} {
		got, err := checks.CheckDependencies(repo(t, false, m), offline...)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].Where != m || !strings.Contains(got[0].Msg, "example.test/root/internal/x") {
			t.Fatalf("%s: %v", m, got)
		}
	}
	// The root module's own packages may import it.
	root := repo(t, false)
	write(t, root, map[string]string{"a/a.go": "package a\n\nimport _ \"example.test/root/internal/x\"\n", "internal/x/x.go": "package x\n"})
	if got, err := checks.CheckDependencies(root, offline...); err != nil || len(got) != 0 {
		t.Fatalf("%v %v", got, err)
	}
}

// The repository itself holds none.
func TestTheRepositoryHoldsNoTemporalSDK(t *testing.T) {
	got, err := checks.CheckDependencies(repoRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("%v", got)
	}
}
