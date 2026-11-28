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
// the sidecar hold no Temporal SDK, and that the conformance suite and the sidecar
// import nothing under the root module's internal/ (design.md, rulings 44 and 61;
// tasks 2.1 and 5.7). The
// protocol is the same whether the console runs its workflows on Temporal or not,
// and every connector imports the root module, so a Temporal package among its
// dependencies would be a dependency forced on every connector's build.
const Dependencies = "dependencies"

// forbidden are the import path prefixes no module of the repository may depend on.
// `go.temporal.io/` covers the SDK and the API module it brings.
var forbidden = []string{"go.temporal.io/"}

// Modules are the Go modules of the repository that a connector or a console
// imports or runs, as directories under its root. The module of membcons-check,
// the repository's own program, is not among them: nothing outside the repository
// imports it.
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

// CheckInternalImports returns a finding for each import path among imports, the
// packages a nested module's own packages import, that lies under the root module's
// internal/ (design.md, ruling 61; task 2.1): a nested module is versioned apart
// from the root module, and minimal version selection can pair it with a newer or
// older root module than the one whose internal packages it was written against.
func CheckInternalImports(module, rootModule string, imports []string) []Finding {
	var out []Finding
	seen := map[string]bool{}
	prefix := rootModule + "/internal/"
	for _, p := range imports {
		p = strings.TrimSpace(p)
		if strings.HasPrefix(p, prefix) && !seen[p] {
			seen[p] = true
			out = append(out, finding(Dependencies, module, "imports %s, a package under the root module's internal/", p))
		}
	}
	return sortFindings(out)
}

// ModulePath returns the module path a go.mod declares.
func ModulePath(gomod []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(gomod))
	for sc.Scan() {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "module "); ok {
			return strings.Trim(strings.TrimSpace(rest), `"`)
		}
	}
	return ""
}

// GoListImports runs `go list` in dir and returns the import paths the packages of
// the module there, and their tests, name directly. env adds to the environment.
func GoListImports(dir string, env ...string) ([]string, error) {
	const format = `{{range .Imports}}{{.}}{{"\n"}}{{end}}{{range .TestImports}}{{.}}{{"\n"}}{{end}}{{range .XTestImports}}{{.}}{{"\n"}}{{end}}`
	cmd := exec.Command("go", "list", "-f", format, "./...")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go list in %s: %v: %s", dir, err, strings.TrimSpace(errb.String()))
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
	rootMod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return nil, err
	}
	rootPath := ModulePath(rootMod)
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
		if m != "." {
			direct, err := GoListImports(dir, env...)
			if err != nil {
				return nil, err
			}
			all = append(all, CheckInternalImports(m, rootPath, direct)...)
		}
	}
	return sortFindings(all), nil
}
