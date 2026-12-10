// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func gitIn(t *testing.T, root string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Ann Author", "GIT_AUTHOR_EMAIL=ann@example.test",
		"GIT_COMMITTER_NAME=Ann Author", "GIT_COMMITTER_EMAIL=ann@example.test")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// The signoff command reads the target's name from CI_COMMIT_TARGET_BRANCH and
// compares HEAD with origin/<target>.
func TestSignoffTakesTheTargetFromThePipelineVariable(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	root := t.TempDir()
	gitIn(t, root, "init", "-q", "-b", "main")
	gitIn(t, root, "commit", "-q", "--allow-empty", "-m", "Root\n\nSigned-off-by: Ann Author <ann@example.test>\n")
	gitIn(t, root, "update-ref", "refs/remotes/origin/trunk", "HEAD")
	gitIn(t, root, "commit", "-q", "--allow-empty", "-m", "Work\n\nSigned-off-by: Ann Author <ann@example.test>\n")

	t.Setenv("CI_COMMIT_TARGET_BRANCH", "")
	if err := run(root, "signoff", "", "", false); err == nil || !strings.Contains(err.Error(), "CI_COMMIT_TARGET_BRANCH") {
		t.Fatalf("without a base or the variable: %v", err)
	}
	t.Setenv("CI_COMMIT_TARGET_BRANCH", "trunk")
	if err := run(root, "signoff", "", "", false); err != nil {
		t.Fatalf("with origin/trunk behind HEAD: %v", err)
	}
	// The target is HEAD itself: no commit is outside it.
	gitIn(t, root, "update-ref", "refs/remotes/origin/trunk", "HEAD")
	if err := run(root, "signoff", "", "", false); err == nil || !strings.Contains(err.Error(), "origin/trunk") {
		t.Fatalf("with an empty range: %v", err)
	}
	// An unsigned commit is a finding, not an error of the command.
	gitIn(t, root, "commit", "-q", "--allow-empty", "-m", "Unsigned")
	if err := run(root, "signoff", "", "", false); err == nil || !strings.Contains(err.Error(), "finding") {
		t.Fatalf("with an unsigned commit: %v", err)
	}
}
