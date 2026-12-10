// SPDX-License-Identifier: Apache-2.0

package checks_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"membcons.dev/connector/cmd/membcons-check/internal/checks"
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

// signoffWorkflowProblems reports what differs in a copy of .woodpecker/signoff.yaml
// from the one workflow that may hold the maintainer's secret: it runs on pull
// requests only, with no further condition, clones the target branch and the tags,
// and has one step that runs the check in the image ci.yaml uses, whose environment
// is the secret and nothing else. A key the structs below do not name is a problem,
// so that nothing else (failure, when on the step, entrypoint, skip_clone,
// depends_on, runs_on) can change what the step does.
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
		want := map[string]any{"MEMBCONS_MAINTAINER_EMAILS": map[string]any{"from_secret": "maintainer_emails"}}
		if !reflect.DeepEqual(s.Environment, want) {
			out = append(out, fmt.Sprintf("step %q has the environment %v, not the maintainer's secret alone", name, s.Environment))
		}
	}
	return out
}

func TestSignoffWorkflowHoldsTheSecretAlone(t *testing.T) {
	good := realFile(t, ".woodpecker/signoff.yaml")
	if p := signoffWorkflowProblems(good); len(p) != 0 {
		t.Fatalf("%v", p)
	}
	// No other file of the repository's pipelines names the secret or its variable.
	files, err := filepath.Glob(filepath.Join(repoRoot(t), ".woodpecker", "*.yaml"))
	if err != nil || len(files) < 2 {
		t.Fatalf("%v %v", files, err)
	}
	for _, f := range files {
		if filepath.Base(f) == "signoff.yaml" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "maintainer_emails") || strings.Contains(string(b), checks.MaintainerEmailsEnv) {
			t.Errorf("%s names the maintainer's secret", filepath.Base(f))
		}
	}
	// A copy that differs is refused.
	text := string(good)
	for name, bad := range map[string]string{
		"a broader when":        strings.Replace(text, "  - event: pull_request\n", "  - event: pull_request\n    path: spec/**\n", 1),
		"a push too":            strings.Replace(text, "event: pull_request", "event: [push, pull_request]", 1),
		"no target fetch":       strings.Replace(text, "      fetch-target-branch: true\n", "", 1),
		"no tags":               strings.Replace(text, "      tags: true\n", "", 1),
		"a second command":      text + "      - git fetch origin\n",
		"a second secret":       strings.Replace(text, "        from_secret: maintainer_emails\n", "        from_secret: maintainer_emails\n      TOKEN:\n        from_secret: forge_token\n", 1),
		"another secret's name": strings.Replace(text, "from_secret: maintainer_emails", "from_secret: forge_token", 1),
		"failure ignored":       text + "    failure: ignore\n",
		"a step-level when":     text + "    when:\n      - event: push\n",
		"another image":         strings.Replace(text, "image: golang:1.27.1", "image: golang:1.26", 1),
		"an entrypoint":         text + "    entrypoint: [\"true\"]\n",
		"skip_clone":            text + "skip_clone: true\n",
		"depends_on":            text + "depends_on: [ci]\n",
		"a second step":         text + "  other:\n    image: golang:1.27.1\n    environment:\n      MEMBCONS_MAINTAINER_EMAILS:\n        from_secret: maintainer_emails\n    commands:\n      - go run ./cmd/membcons-check signoff\n",
	} {
		if bad == text {
			t.Fatalf("%s: the copy is not changed", name)
		}
		if len(signoffWorkflowProblems([]byte(bad))) == 0 {
			t.Errorf("%s: passes", name)
		}
	}
}
