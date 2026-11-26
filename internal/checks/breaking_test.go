// SPDX-License-Identifier: Apache-2.0

package checks_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// breakingConfig is the repository's own `breaking` section of buf.yaml.
func breakingConfig(t *testing.T) []byte {
	t.Helper()
	var cfg map[string]any
	if err := yaml.Unmarshal(realFile(t, "buf.yaml"), &cfg); err != nil {
		t.Fatal(err)
	}
	b, err := yaml.Marshal(map[string]any{"version": "v2", "breaking": cfg["breaking"]})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeModule(t *testing.T, field string) string {
	t.Helper()
	dir := t.TempDir()
	proto := "syntax = \"proto3\";\npackage membcons.connector.v1;\nmessage M {\n  " + field + "\n}\n"
	for name, content := range map[string][]byte{"buf.yaml": breakingConfig(t), "m.proto": []byte(proto)} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func bufBreaking(t *testing.T, current, against string) (string, error) {
	t.Helper()
	cmd := exec.Command("go", "tool", "-modfile=tools.mod", "buf", "breaking", current, "--against", against)
	cmd.Env = append(os.Environ(), "GOWORK=off")
	cmd.Dir = repoRoot(t)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// The repository's buf.yaml enables WIRE_JSON and FIELD_SAME_CARDINALITY, and a
// field that gains or loses `optional` fails against the published version.
func TestBreakingCardinality(t *testing.T) {
	if testing.Short() {
		t.Skip("runs buf")
	}
	cfg := string(breakingConfig(t))
	for _, want := range []string{"WIRE_JSON", "FIELD_SAME_CARDINALITY"} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("buf.yaml's breaking section lacks %s:\n%s", want, cfg)
		}
	}
	plain := writeModule(t, "string name = 1;")
	opt := writeModule(t, "optional string name = 1;")

	if out, err := bufBreaking(t, plain, plain); err != nil {
		t.Errorf("an unchanged definition fails: %v\n%s", err, out)
	}
	if out, err := bufBreaking(t, opt, plain); err == nil || !strings.Contains(out, "changed cardinality") {
		t.Errorf("a field that gained optional passes: %v\n%s", err, out)
	}
	if out, err := bufBreaking(t, plain, opt); err == nil || !strings.Contains(out, "changed cardinality") {
		t.Errorf("a field that lost optional passes: %v\n%s", err, out)
	}
}
