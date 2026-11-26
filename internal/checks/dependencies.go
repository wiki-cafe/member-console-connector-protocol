// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// Dependencies is the name of the check that the helpers, the conformance suite and
// the sidecar hold no Temporal SDK (design.md, rulings 44 and 61; task 5.7). The
// protocol is the same whether the console runs its workflows on Temporal or not,
// and every connector imports the root module, so a Temporal package among its
// dependencies would be a dependency forced on every connector's build.
const Dependencies = "dependencies"

// forbidden are the import path prefixes no module of the repository may depend on.
// `go.temporal.io/` covers the SDK and the API module it brings.
var forbidden = []string{"go.temporal.io/"}

// Modules are the Go modules of the repository, as directories under its root.
var Modules = []string{".", "conformance", "sidecar"}

func isForbidden(path string) bool {
	for _, p := range forbidden {
		if strings.HasPrefix(path+"/", p) || strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// CheckImports returns a finding for each forbidden package among the import paths
// `go list -deps ./...` printed for a module.
func CheckImports(module string, imports []string) []Finding {
	var out []Finding
	seen := map[string]bool{}
	for _, p := range imports {
		p = strings.TrimSpace(p)
		if p != "" && isForbidden(p) && !seen[p] {
			seen[p] = true
			out = append(out, finding(Dependencies, module, "the dependencies hold %s, a Temporal package", p))
		}
	}
	return sortFindings(out)
}

// CheckGoMod returns a finding for each requirement of a go.mod that names a
// forbidden module, direct or indirect.
func CheckGoMod(module string, gomod []byte) []Finding {
	var out []Finding
	sc := bufio.NewScanner(bytes.NewReader(gomod))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		line = strings.TrimPrefix(line, "require ")
		if i := strings.IndexByte(line, ' '); i > 0 {
			line = line[:i]
		}
		if line != "" && !strings.HasPrefix(line, "//") && isForbidden(line) {
			out = append(out, finding(Dependencies, filepath.Join(module, "go.mod"), "requires %s, a Temporal module", line))
		}
	}
	return out
}

// GoListDeps runs `go list -deps ./...` in dir, as `go` resolves modules there
// (a workspace's go.work included), and returns the import paths it prints. env
// adds to the environment.
func GoListDeps(dir string, env ...string) ([]string, error) {
	cmd := exec.Command("go", "list", "-deps", "./...")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go list -deps in %s: %v: %s", dir, err, strings.TrimSpace(errb.String()))
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	sort.Strings(lines)
	return lines, nil
}

// CheckDependencies checks each module of the repository under root: its go.mod
// and the packages `go list -deps ./...` finds in it. env is added to the
// environment of `go list`.
func CheckDependencies(root string, env ...string) ([]Finding, error) {
	var all []Finding
	for _, m := range Modules {
		dir := filepath.Join(root, m)
		gomod, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err != nil {
			return nil, err
		}
		all = append(all, CheckGoMod(m, gomod)...)
		imports, err := GoListDeps(dir, env...)
		if err != nil {
			return nil, err
		}
		all = append(all, CheckImports(m, imports)...)
	}
	return sortFindings(all), nil
}
