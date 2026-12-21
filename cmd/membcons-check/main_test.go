// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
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
	if err := approvalNotice(root, "", "http://127.0.0.1:1", nil, "", now); err == nil || !strings.Contains(err.Error(), "-tag") {
		t.Fatalf("without -tag: %v", err)
	}
	// The forge address cannot be reached, so a pass shows the forge was not read.
	msg := filepath.Join(t.TempDir(), "message")
	if err := approvalNotice(root, "v0.1.1", "http://127.0.0.1:1", nil, msg, now); err != nil {
		t.Fatalf("with no text change: %v", err)
	}
	if b, err := os.ReadFile(msg); err != nil || !strings.HasPrefix(string(b), "v0.1.1\n") || !strings.Contains(string(b), "unchanged since v0.1.0") {
		t.Fatalf("the message of a tag that approves no text is %q, %v", b, err)
	}
	if err := approvalNotice(root, "v0.2.0", "http://127.0.0.1:1", nil, "", now); err != nil {
		t.Fatalf("v0.2.0 with no text change: %v", err)
	}
}

// commitAt commits the files with the committer's time at when, so that a test
// places a commit before or after a notice. The author's time is authored, or when
// when it is zero.
func commitAt(t *testing.T, root string, when time.Time, subject string, files map[string]string) string {
	return commitAs(t, root, time.Time{}, when, subject, files)
}

func commitAs(t *testing.T, root string, authored, when time.Time, subject string, files map[string]string) string {
	t.Helper()
	for p, body := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, p), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		gitIn(t, root, "add", p)
	}
	if authored.IsZero() {
		authored = when
	}
	t.Setenv("GIT_AUTHOR_DATE", authored.UTC().Format(time.RFC3339))
	t.Setenv("GIT_COMMITTER_DATE", when.UTC().Format(time.RFC3339))
	gitIn(t, root, "commit", "-q", "--allow-empty", "-m", subject)
	return gitIn(t, root, "rev-parse", "HEAD")
}

// captured runs fn and returns what it wrote to the standard output and error.
func captured(t *testing.T, fn func()) (stdout, stderr string) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()
	var got [2]string
	var done [2]chan struct{}
	var w [2]*os.File
	for i := range w {
		r, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		w[i], done[i] = pw, make(chan struct{})
		go func() {
			b, _ := io.ReadAll(r)
			got[i] = string(b)
			close(done[i])
		}()
	}
	os.Stdout, os.Stderr = w[0], w[1]
	fn()
	w[0].Close()
	w[1].Close()
	<-done[0]
	<-done[1]
	return got[0], got[1]
}

// notice is an issue the stubbed forge serves.
type notice struct {
	number int
	opened time.Time
}

// forgeWith serves open issues that name v0.2.0.
func forgeWith(t *testing.T, issues ...notice) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var out []map[string]any
		if r.URL.Query().Get("page") == "1" {
			for _, is := range issues {
				out = append(out, map[string]any{
					"number": is.number, "title": "v0.2.0: version 0.2 will be approved", "state": "open",
					"created_at": is.opened.UTC().Format(time.RFC3339),
					"html_url":   "https://forge.example.test/o/r/issues/" + strconv.Itoa(is.number),
				})
			}
		}
		_ = json.NewEncoder(w).Encode(append([]map[string]any{}, out...))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func day(d int) time.Time { return time.Date(2026, 12, d, 12, 0, 0, 0, time.UTC) }

// newTextRepo is a repository whose root commit holds spec/a.md, tagged v0.1.0, with
// the git settings that keep the host's out of the test.
func newTextRepo(t *testing.T) string {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	root := t.TempDir()
	gitIn(t, root, "init", "-q", "-b", "main")
	commitAt(t, root, day(1), "Text of the earlier tag", map[string]string{"spec/a.md": "one\n"})
	gitIn(t, root, "tag", "v0.1.0")
	return root
}

// checkTag runs the check for v0.2.0 on HEAD, twenty days into December, and
// returns what it printed and its error.
func checkTag(t *testing.T, root, forge string, accept []string, message string) (string, string, error) {
	t.Helper()
	var err error
	out, errOut := captured(t, func() { err = approvalNotice(root, "v0.2.0", forge, accept, message, day(20)) })
	return out, errOut, err
}

// A tag's check fails for a commit that changes proto/ or spec/ after the notice,
// lists it, and passes once the maintainer names it as a clarification.
func TestApprovalNoticeFailsOnATextChangeAfterTheNotice(t *testing.T) {
	forge := forgeWith(t, notice{26, day(2)})
	root := newTextRepo(t)
	before := gitIn(t, root, "rev-parse", "HEAD")
	// A commit older than the notice, and one that touches only conformance/.
	commitAt(t, root, day(1), "Text older than the notice", map[string]string{"spec/a.md": "two\n"})
	conf := commitAt(t, root, day(3), "Suite only", map[string]string{"conformance/c.go": "package c\n"})

	msg := filepath.Join(t.TempDir(), "message")
	if out, errOut, err := checkTag(t, root, forge, nil, msg); err != nil {
		t.Fatalf("no text after the notice: %v\n%s%s", err, out, errOut)
	}
	b, err := os.ReadFile(msg)
	if err != nil || !strings.Contains(string(b), "v0.2.0") || !strings.Contains(string(b), "No commit since it") ||
		!strings.Contains(string(b), `#26, "v0.2.0: version 0.2 will be approved"`) || !strings.Contains(string(b), "https://forge.example.test/o/r/issues/26") {
		t.Fatalf("tag message %q, %v", b, err)
	}

	// A text change after the notice fails, and is listed.
	late := commitAt(t, root, day(5), "Change what a connector must do", map[string]string{"spec/a.md": "three\n"})
	os.Remove(msg)
	out, errOut, err := checkTag(t, root, forge, nil, msg)
	if err == nil || !strings.Contains(err.Error(), "finding") {
		t.Fatalf("a text change after the notice: err=%v\n%s%s", err, out, errOut)
	}
	short := gitIn(t, root, "rev-parse", "--short", late)
	for _, want := range []string{short, "2026-12-05 12:00 UTC", "Change what a connector must do", "#26", "-accept"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("the findings lack %q:\n%s", want, errOut)
		}
	}
	for _, h := range []string{before, conf} {
		if s := gitIn(t, root, "rev-parse", "--short", h); strings.Contains(errOut, s) {
			t.Errorf("the findings list %s, which is not a late text change:\n%s", s, errOut)
		}
	}
	if _, err := os.Stat(msg); err == nil {
		t.Error("a failed check wrote the tag message")
	}

	// Accepted by name, in full or short, it passes and is printed with its subject.
	for _, name := range []string{late, short} {
		out, errOut, err = checkTag(t, root, forge, []string{name}, msg)
		if err != nil {
			t.Fatalf("accepting %s: %v\n%s%s", name, err, out, errOut)
		}
		if !strings.Contains(out, "accepted as a clarification: "+short) || !strings.Contains(out, "Change what a connector must do") {
			t.Errorf("accepting %s printed %q", name, out)
		}
	}
	if b, err := os.ReadFile(msg); err != nil || !strings.Contains(string(b), "- clarification: "+late+" ") {
		t.Fatalf("tag message %q, %v", b, err)
	}

	// The notice's two weeks still count when a commit is accepted.
	var tooEarly error
	captured(t, func() { tooEarly = approvalNotice(root, "v0.2.0", forge, []string{late}, "", day(10)) })
	if tooEarly == nil {
		t.Fatal("an accepted commit let the tag pass before the two weeks")
	}

	// A name outside the range, one that touches neither folder, and one that is no
	// commit are refused.
	for name, want := range map[string]string{
		before:    "not on the first-parent history",
		conf:      "touches neither",
		"no-such": "names no commit",
		"--all":   "not a commit",
	} {
		if _, _, err := checkTag(t, root, forge, []string{name}, ""); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("-accept %s: want %q, got %v", name, want, err)
		}
	}
}

// A committer's time can be set to anything, so a text commit made after a late one
// counts at the late one's time, and one whose author's time is old counts at its
// committer's time.
func TestApprovalNoticeIgnoresBackdatedCommits(t *testing.T) {
	forge := forgeWith(t, notice{26, day(2)})

	root := newTextRepo(t)
	commitAt(t, root, day(5), "Late text", map[string]string{"spec/a.md": "two\n"})
	backdated := commitAt(t, root, day(1), "Text with an old committer time", map[string]string{"spec/a.md": "three\n"})
	_, errOut, err := checkTag(t, root, forge, nil, "")
	if err == nil || !strings.Contains(errOut, "Text with an old committer time") || !strings.Contains(errOut, "Late text") {
		t.Fatalf("a backdated commit on a late one: %v\n%s", err, errOut)
	}
	if !strings.Contains(errOut, "committer time 2026-12-01 12:00 UTC") {
		t.Errorf("the listing does not show the commit's own time:\n%s", errOut)
	}
	if _, _, err := checkTag(t, root, forge, []string{backdated}, ""); err == nil {
		t.Fatal("accepting the backdated commit alone passed with the late one unaccepted")
	}
	// Accepted, the message shows its effective time and not its own.
	msg := filepath.Join(t.TempDir(), "message")
	if out, errOut, err := checkTag(t, root, forge, []string{backdated, "HEAD~1"}, msg); err != nil {
		t.Fatalf("accepting both: %v\n%s%s", err, out, errOut)
	}
	if b, _ := os.ReadFile(msg); !strings.Contains(string(b), "- clarification: "+backdated+" 2026-12-05 12:00 UTC Text with an old committer time") {
		t.Fatalf("tag message:\n%s", b)
	}

	// An old author's time with a committer's time after the notice.
	root = newTextRepo(t)
	commitAs(t, root, day(1), day(5), "Rebased text", map[string]string{"spec/a.md": "two\n"})
	if _, errOut, err = checkTag(t, root, forge, nil, ""); err == nil || !strings.Contains(errOut, "Rebased text") {
		t.Fatalf("a commit authored before the notice and committed after it: %v\n%s", err, errOut)
	}
}

// A late change under proto/ fails like one under spec/.
func TestApprovalNoticeFailsOnALateProtoChange(t *testing.T) {
	forge := forgeWith(t, notice{26, day(2)})
	root := newTextRepo(t)
	commitAt(t, root, day(4), "Rename a field", map[string]string{"proto/x.proto": "syntax = \"proto3\";\n"})
	if _, errOut, err := checkTag(t, root, forge, nil, ""); err == nil || !strings.Contains(errOut, "Rename a field") {
		t.Fatalf("a late change under proto/: %v\n%s", err, errOut)
	}
}

// With two open notices for the tag the check fails and names both and the one that
// counts, and a change between them is late for the oldest and is not offered as
// something to accept.
func TestApprovalNoticeNamesTheOldNoticeWhenTwoAreOpen(t *testing.T) {
	forge := forgeWith(t, notice{10, day(2)}, notice{26, day(8)})
	root := newTextRepo(t)
	commitAt(t, root, day(5), "Change between the notices", map[string]string{"spec/a.md": "two\n"})
	_, errOut, err := checkTag(t, root, forge, nil, "")
	if err == nil {
		t.Fatal("two open notices and a change between them passed")
	}
	for _, want := range []string{"#10", "#26", "the oldest, #10, counts", "Change between the notices", "newer than issue #10", "close it"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("the findings lack %q:\n%s", want, errOut)
		}
	}
	if strings.Contains(errOut, "-accept") {
		t.Errorf("the findings offer -accept with two notices open:\n%s", errOut)
	}
	// Two open notices fail by themselves, with no change between them.
	root = newTextRepo(t)
	commitAt(t, root, day(1), "More older text", map[string]string{"spec/b.md": "b\n"})
	if _, errOut, err = checkTag(t, root, forge, nil, ""); err == nil || !strings.Contains(errOut, "2 open issues name v0.2.0") {
		t.Fatalf("two open notices: %v\n%s", err, errOut)
	}
}

// A change after the notice and its revert leave the text as the notice announced
// it, so the check does not fail on them.
func TestApprovalNoticePassesAChangeAndItsRevert(t *testing.T) {
	forge := forgeWith(t, notice{26, day(2)})
	root := newTextRepo(t)
	commitAt(t, root, day(1), "More older text", map[string]string{"spec/b.md": "b\n"})
	commitAt(t, root, day(5), "Change", map[string]string{"spec/a.md": "two\n"})
	if _, errOut, err := checkTag(t, root, forge, nil, ""); err == nil {
		t.Fatalf("the change alone passed:\n%s", errOut)
	}
	base := gitIn(t, root, "rev-parse", "HEAD~1")
	commitAt(t, root, day(6), "Revert the change", map[string]string{"spec/a.md": "one\n"})
	msg := filepath.Join(t.TempDir(), "message")
	if out, errOut, err := checkTag(t, root, forge, nil, msg); err != nil {
		t.Fatalf("a change and its revert: %v\n%s%s", err, out, errOut)
	}
	// The message still lists both, as changes, and says the text is unchanged.
	if b, _ := os.ReadFile(msg); strings.Count(string(b), "- change: ") != 2 ||
		!strings.Contains(string(b), "The text at the tag equals the text at "+base+", the newest commit before the notice.") {
		t.Fatalf("tag message:\n%s", b)
	}
	// A later change that is not reverted fails again.
	commitAt(t, root, day(7), "Change again", map[string]string{"spec/a.md": "four\n"})
	if _, _, err := checkTag(t, root, forge, nil, ""); err == nil {
		t.Fatal("a change after the revert passed")
	}
}
