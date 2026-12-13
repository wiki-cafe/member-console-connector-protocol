// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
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

// approval-notice needs -tag, and a tag that changes neither proto/ nor spec/ since
// the earlier root-module tag passes without reading the forge.
func TestApprovalNoticeWithoutTextChange(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	root := t.TempDir()
	gitIn(t, root, "init", "-q", "-b", "main")
	if err := os.MkdirAll(root+"/spec", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root+"/spec/a.md", []byte("text\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, root, "add", "spec/a.md")
	gitIn(t, root, "commit", "-q", "-m", "Text")
	gitIn(t, root, "tag", "v0.1.0")
	gitIn(t, root, "commit", "-q", "--allow-empty", "-m", "Code")

	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	if err := approvalNotice(root, "", "http://127.0.0.1:1", now); err == nil || !strings.Contains(err.Error(), "-tag") {
		t.Fatalf("without -tag: %v", err)
	}
	// The forge address cannot be reached, so a pass shows the forge was not read.
	if err := approvalNotice(root, "v0.1.1", "http://127.0.0.1:1", now); err != nil {
		t.Fatalf("with no text change: %v", err)
	}
	if err := approvalNotice(root, "v0.2.0", "http://127.0.0.1:1", now); err != nil {
		t.Fatalf("v0.2.0 with no text change: %v", err)
	}
}
