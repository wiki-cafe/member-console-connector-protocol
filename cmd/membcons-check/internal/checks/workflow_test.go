// SPDX-License-Identifier: Apache-2.0

package checks_test

import (
	"bytes"
	"fmt"
	"reflect"
	"slices"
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

// The workflows ci.yaml and sidecar.yaml run the repository's checks and fail
// the build on each: every step is a plain command, none is allowed to fail, and
// none is conditional. The sidecar's tests are a workflow of their own only to
// stay inside the forge's time limit, so that workflow runs on the same events. The
// conformance suite's own tests run in three parts for the same reason, and the third
// part skips exactly what the first two run, so that every test is in one of them.
func TestWorkflowRunsEveryCheck(t *testing.T) {
	type workflow struct {
		When  any `yaml:"when"`
		Steps map[string]struct {
			Commands    []string          `yaml:"commands"`
			Environment map[string]string `yaml:"environment"`
			Failure     string            `yaml:"failure"`
			When        any               `yaml:"when"`
		} `yaml:"steps"`
	}
	var ci, sidecar workflow
	if err := yaml.Unmarshal(realFile(t, ".woodpecker/ci.yaml"), &ci); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(realFile(t, ".woodpecker/sidecar.yaml"), &sidecar); err != nil {
		t.Fatal(err)
	}
	if ci.When == nil || !reflect.DeepEqual(sidecar.When, ci.When) {
		t.Errorf("sidecar.yaml runs on %v, ci.yaml on %v, want the same events", sidecar.When, ci.When)
	}
	var runs []string
	var tests []string
	rootAlone := false
	for file, wf := range map[string]workflow{"ci.yaml": ci, "sidecar.yaml": sidecar} {
		for name, s := range wf.Steps {
			if s.Failure != "" || s.When != nil {
				t.Errorf("step %q of %s can pass without running", name, file)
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
	if len(tests) != 3 {
		t.Errorf("go test ./... runs in %v, want the three modules without conformance", tests)
	}
	for _, want := range []string{
		"go test $(go list ./... | grep -v '/suite$')",
		"go test -c -o ../dist/suite.test ./suite",
		"../../dist/suite.test -test.timeout=110m -test.run='^TestA'",
		"../../dist/suite.test -test.timeout=110m -test.run='^TestEachMutant'",
		"../../dist/suite.test -test.timeout=110m -test.skip='^Test(A|EachMutant)'",
	} {
		if !slices.Contains(runs, want) {
			t.Errorf("no step of the workflows runs %q alone", want)
		}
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
	for _, d := range []string{"", "sidecar", "cmd/membcons-check"} {
		if !have[d] {
			t.Errorf("go test ./... does not run in module %q", d)
		}
	}
}

// signoffWorkflowProblems reports what differs in a copy of .woodpecker/signoff.yaml
// from the workflow as it is meant to be: it runs on pull requests only, with no
// further condition, clones the target branch and the tags, and has one step that
// runs the check in the image ci.yaml uses, with no environment and so no secret. A
// key the structs below do not name is a problem, so that nothing else (failure, when
// on the step, entrypoint, skip_clone, depends_on, runs_on) can change what the step
// does.
func signoffWorkflowProblems(src []byte) []string {
	var wf struct {
		When  any `yaml:"when"`
		Clone struct {
			Git struct {
				Image    string         `yaml:"image"`
				Settings map[string]any `yaml:"settings"`
			} `yaml:"git"`
		} `yaml:"clone"`
		Steps map[string]struct {
			Image       string         `yaml:"image"`
			Commands    []string       `yaml:"commands"`
			Environment map[string]any `yaml:"environment"`
		} `yaml:"steps"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(src))
	dec.KnownFields(true)
	if err := dec.Decode(&wf); err != nil {
		return []string{err.Error()}
	}
	var out []string
	if !reflect.DeepEqual(wf.When, []any{map[string]any{"event": "pull_request"}}) {
		out = append(out, fmt.Sprintf("the workflow's when is %v, not [{event: pull_request}]", wf.When))
	}
	if wf.Clone.Git.Image != "woodpeckerci/plugin-git" ||
		!reflect.DeepEqual(wf.Clone.Git.Settings, map[string]any{"tags": true, "fetch-target-branch": true}) {
		out = append(out, fmt.Sprintf("the clone is %v, not plugin-git with tags and fetch-target-branch", wf.Clone.Git))
	}
	if len(wf.Steps) != 1 {
		out = append(out, fmt.Sprintf("the workflow has %d steps, not one", len(wf.Steps)))
	}
	for name, s := range wf.Steps {
		if s.Image != "golang:1.27.1" {
			out = append(out, fmt.Sprintf("step %q runs in %q, not golang:1.27.1", name, s.Image))
		}
		if !reflect.DeepEqual(s.Commands, []string{"go run ./cmd/membcons-check signoff"}) {
			out = append(out, fmt.Sprintf("step %q runs %q, not the sign-off check alone", name, s.Commands))
		}
		if len(s.Environment) != 0 {
			out = append(out, fmt.Sprintf("step %q has the environment %v, not none", name, s.Environment))
		}
	}
	return out
}

func TestSignoffWorkflowHoldsNoSecret(t *testing.T) {
	good := realFile(t, ".woodpecker/signoff.yaml")
	if p := signoffWorkflowProblems(good); len(p) != 0 {
		t.Fatalf("%v", p)
	}
	// A copy that differs is refused.
	text := string(good)
	for name, bad := range map[string]string{
		"a broader when":    strings.Replace(text, "  - event: pull_request\n", "  - event: pull_request\n    path: spec/**\n", 1),
		"a push too":        strings.Replace(text, "event: pull_request", "event: [push, pull_request]", 1),
		"no target fetch":   strings.Replace(text, "      fetch-target-branch: true\n", "", 1),
		"no tags":           strings.Replace(text, "      tags: true\n", "", 1),
		"a second command":  text + "      - git fetch origin\n",
		"a secret":          strings.Replace(text, "    commands:\n", "    environment:\n      TOKEN:\n        from_secret: forge_token\n    commands:\n", 1),
		"failure ignored":   text + "    failure: ignore\n",
		"a step-level when": text + "    when:\n      - event: push\n",
		"another image":     strings.Replace(text, "image: golang:1.27.1", "image: golang:1.26", 1),
		"an entrypoint":     text + "    entrypoint: [\"true\"]\n",
		"skip_clone":        text + "skip_clone: true\n",
		"depends_on":        text + "depends_on: [ci]\n",
		"a second step":     text + "  other:\n    image: golang:1.27.1\n    commands:\n      - go run ./cmd/membcons-check signoff\n",
	} {
		if bad == text {
			t.Fatalf("%s: the copy is not changed", name)
		}
		if len(signoffWorkflowProblems([]byte(bad))) == 0 {
			t.Errorf("%s: passes", name)
		}
	}
}
