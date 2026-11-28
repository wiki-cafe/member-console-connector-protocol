// SPDX-License-Identifier: Apache-2.0

package checks_test

import (
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

var commands = []string{
	"go tool -modfile=tools.mod buf lint",
	"membcons-check generated",
	"membcons-vectors -check",
	"membcons-check -against \"$tag\" all",
	"membcons-check -against \"$tag\" breaking",
}

// stepProblems reports a line of a step that could let a check fail without
// failing the build: a check followed by anything on its line (`|| true`, `;`,
// `&`), and `set +e` or `exit 0` anywhere. The `tag=$(... || true)` lines that
// find the last published tag are not checks and stay allowed.
func stepProblems(run string, checks []string) []string {
	var out []string
	for _, line := range strings.Split(run, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "set +e") || strings.Contains(line, "exit 0") {
			out = append(out, "a step ignores a failure: "+line)
		}
		for _, c := range checks {
			if i := strings.Index(line, c); i >= 0 && strings.TrimSpace(line[i+len(c):]) != "" {
				out = append(out, "a check is followed by more on its line: "+line)
			}
		}
	}
	return out
}

// A step that can never fail is found.
func TestStepProblemsFindsAStepThatCannotFail(t *testing.T) {
	for _, bad := range []string{
		"go run ./cmd/membcons-check generated || true",
		"go run ./cmd/membcons-check -against \"$tag\" all; true",
		"go run ./cmd/membcons-check generated &",
		"set +e",
		"exit 0",
	} {
		if len(stepProblems(bad, commands)) == 0 {
			t.Errorf("%q passes", bad)
		}
	}
	ok := "tag=$(git describe --tags --abbrev=0 2>/dev/null || true)\ngo run ./cmd/membcons-check -against \"$tag\" all"
	if p := stepProblems(ok, commands); len(p) != 0 {
		t.Errorf("a sound step is refused: %v", p)
	}
}

// The workflow runs the commands of task 3.6 and fails the build on each: every
// step is a plain command, none is allowed to fail, and none is conditional.
func TestWorkflowRunsEveryCheck(t *testing.T) {
	var wf struct {
		Steps map[string]struct {
			Commands    []string          `yaml:"commands"`
			Environment map[string]string `yaml:"environment"`
			Failure     string            `yaml:"failure"`
			When        any               `yaml:"when"`
		} `yaml:"steps"`
	}
	if err := yaml.Unmarshal(realFile(t, ".woodpecker/ci.yaml"), &wf); err != nil {
		t.Fatal(err)
	}
	var runs []string
	var tests []string
	rootAlone := false
	for name, s := range wf.Steps {
		if s.Failure != "" || s.When != nil {
			t.Errorf("step %q can pass without running", name)
		}
		dir := ""
		for _, c := range s.Commands {
			runs = append(runs, c)
			if d, ok := strings.CutPrefix(c, "cd "); ok {
				dir = strings.TrimSpace(d)
			}
			if strings.Contains(c, "go test ./...") {
				tests = append(tests, dir)
				if dir == "" && s.Environment["GOWORK"] == "off" {
					rootAlone = true
				}
			}
		}
	}
	all := strings.Join(runs, "\n")
	for _, want := range commands {
		if !strings.Contains(all, want) {
			t.Errorf("the workflow does not run %q", want)
		}
	}
	for _, p := range stepProblems(all, commands) {
		t.Error(p)
	}
	if len(tests) != 4 {
		t.Errorf("go test ./... runs in %v, want the four modules", tests)
	}
	// The root module's tests build on its own requirements, the ones a connector
	// that imports it gets.
	if !rootAlone {
		t.Error("go test ./... runs in the root module without GOWORK off")
	}
	have := map[string]bool{}
	for _, d := range tests {
		have[d] = true
	}
	for _, d := range []string{"", "conformance", "sidecar", "cmd/membcons-check"} {
		if !have[d] {
			t.Errorf("go test ./... does not run in module %q", d)
		}
	}
}
