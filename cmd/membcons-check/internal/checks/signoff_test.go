// SPDX-License-Identifier: Apache-2.0

package checks_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"membcons.dev/connector/cmd/membcons-check/internal/checks"
)

// gitRepo is a throwaway git repository whose commits are made under the author and
// committer the test names.
type gitRepo struct {
	t    *testing.T
	root string
}

func newGitRepo(t *testing.T) *gitRepo {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	r := &gitRepo{t: t, root: t.TempDir()}
	r.git(nil, "init", "-q", "-b", "main")
	return r
}

func (r *gitRepo) git(env []string, args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", r.root}, args...)...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func identity(name, email string) []string {
	return []string{
		"GIT_AUTHOR_NAME=" + name, "GIT_AUTHOR_EMAIL=" + email,
		"GIT_COMMITTER_NAME=" + name, "GIT_COMMITTER_EMAIL=" + email,
	}
}

// stage writes the files (an empty body removes the file) and stages them.
func (r *gitRepo) stage(files map[string]string) {
	r.t.Helper()
	for p, body := range files {
		full := filepath.Join(r.root, p)
		if body == "" {
			r.git(nil, "rm", "-q", "--", p)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			r.t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			r.t.Fatal(err)
		}
		r.git(nil, "add", "--", p)
	}
}

// commitMessage commits what is staged, with the message as it is, under the
// identity.
func (r *gitRepo) commitMessage(env []string, msg string, extra ...string) {
	r.t.Helper()
	r.git(env, append([]string{"commit", "-q", "--allow-empty", "-m", msg}, extra...)...)
}

// commit stages the files, then commits them under the identity. A sign-off line
// is appended to the message when signedAs is not empty.
func (r *gitRepo) commit(name, email, subject, signedAs string, files map[string]string) {
	r.t.Helper()
	r.stage(files)
	msg := subject + "\n\nBody.\n"
	if signedAs != "" {
		msg += "\nSigned-off-by: " + signedAs + "\n"
	}
	r.commitMessage(identity(name, email), msg)
}

// signed is the sign-off the commits of other make.
const signed = other + " <" + otherMail + ">"

const (
	maintainer = "maint@example.test"
	other      = "Other Person"
	otherMail  = "other@example.test"
)

func TestSignoffCheck(t *testing.T) {
	cases := []struct {
		name    string
		build   func(r *gitRepo)
		checked int
		// refused are the substrings each refusal contains, one entry per refused commit.
		refused [][]string
	}{
		{
			name: "all signed",
			build: func(r *gitRepo) {
				r.commit(other, otherMail, "One", other+" <"+otherMail+">", map[string]string{"a.go": "a"})
				r.commit(other, otherMail, "Two", other+" <"+otherMail+">", map[string]string{"b.go": "b"})
			},
			checked: 2,
		},
		{
			name: "missing trailer",
			build: func(r *gitRepo) {
				r.commit(other, otherMail, "Unsigned", "", map[string]string{"a.go": "a"})
			},
			checked: 1,
			refused: [][]string{{"Unsigned", "expected Signed-off-by: " + other + " <" + otherMail + ">", "found no Signed-off-by"}},
		},
		{
			name: "trailer naming someone else",
			build: func(r *gitRepo) {
				r.commit(other, otherMail, "Wrong person", "Someone Else <else@example.test>", map[string]string{"a.go": "a"})
			},
			checked: 1,
			refused: [][]string{{"Wrong person", "found Signed-off-by: Someone Else <else@example.test>"}},
		},
		{
			name: "right email under another name",
			build: func(r *gitRepo) {
				r.commit(other, otherMail, "Wrong name", "Someone Else <"+otherMail+">", map[string]string{"a.go": "a"})
			},
			checked: 1,
			refused: [][]string{{"Wrong name"}},
		},
		{
			name: "email case difference passes",
			build: func(r *gitRepo) {
				r.commit(other, otherMail, "Case", other+" <OTHER@Example.Test>", map[string]string{"a.go": "a"})
			},
			checked: 1,
		},
		{
			name: "another author's change to proto, spec and vectors passes when signed",
			build: func(r *gitRepo) {
				r.commit(other, otherMail, "Definitions", signed, map[string]string{"proto/x.proto": "x", "spec/a.md": "a", "vectors/0.1/y.json": "y"})
			},
			checked: 1,
		},
		{
			name: "merge commit exempt from the sign-off",
			build: func(r *gitRepo) {
				r.git(nil, "checkout", "-q", "main")
				r.commit(other, otherMail, "Target moves on", other+" <"+otherMail+">", map[string]string{"t.go": "t"})
				r.git(nil, "checkout", "-q", "feature")
				r.commit(other, otherMail, "Feature work", other+" <"+otherMail+">", map[string]string{"f.go": "f"})
				// The merge commit has no sign-off, and its second parent's commit is
				// the target's, which is not the pull request's own.
				r.git(identity(other, otherMail), "merge", "-q", "--no-ff", "-m", "Merge target", "main")
			},
			checked: 2,
		},
		{
			name: "author's sign-off after another's passes",
			build: func(r *gitRepo) {
				r.commitMessage(identity(other, otherMail), "Two\n\nBody.\n\nSigned-off-by: First Person <first@example.test>\nSigned-off-by: "+signed+"\n")
			},
			checked: 1,
		},
		{
			name: "lowercase key and extra spaces pass",
			build: func(r *gitRepo) {
				r.commitMessage(identity(other, otherMail), "Odd\n\nBody.\n\nsigned-off-by:    "+other+"   <"+otherMail+">\n")
			},
			checked: 1,
		},
		{
			name: "sign-off in a paragraph that is not the last refused",
			build: func(r *gitRepo) {
				r.commitMessage(identity(other, otherMail), "Early\n\nSigned-off-by: "+signed+"\n\nMore of the body.\n")
			},
			checked: 1,
			refused: [][]string{{"Early", "found no Signed-off-by"}},
		},
		{
			name: "sign-off as the title refused",
			build: func(r *gitRepo) {
				r.commitMessage(identity(other, otherMail), "Signed-off-by: "+signed+"\n\nBody.\n")
			},
			checked: 1,
			refused: [][]string{{"found no Signed-off-by"}},
		},
		{
			name: "author is not the committer who signs off refused",
			build: func(r *gitRepo) {
				r.stage(map[string]string{"a.go": "a"})
				env := append(identity("Committer Person", "committer@example.test"),
					"GIT_AUTHOR_NAME="+other, "GIT_AUTHOR_EMAIL="+otherMail)
				r.commitMessage(env, "Taken over\n\nBody.\n", "-s")
			},
			checked: 1,
			refused: [][]string{{"Taken over", "Signed-off-by: Committer Person <committer@example.test>"}},
		},
		{
			name: "empty commit passes when signed",
			build: func(r *gitRepo) {
				r.commit(other, otherMail, "Nothing", signed, nil)
			},
			checked: 1,
		},
		{
			name: "sign-off folded onto the next line passes",
			build: func(r *gitRepo) {
				r.commitMessage(identity(other, otherMail), "Folded\n\nBody.\n\nSigned-off-by: "+other+"\n <"+otherMail+">\n")
			},
			checked: 1,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newGitRepo(t)
			r.commit("Maint", maintainer, "Root", "Maint <"+maintainer+">", map[string]string{"README.md": "r"})
			r.git(nil, "checkout", "-q", "-b", "feature")
			c.build(r)
			n, got, err := checks.CheckSignoff(r.root, "main", "HEAD")
			if err != nil {
				t.Fatal(err)
			}
			if n != c.checked {
				t.Errorf("checked %d commits, want %d", n, c.checked)
			}
			if len(got) != len(c.refused) {
				t.Fatalf("got %d findings, want %d: %v", len(got), len(c.refused), got)
			}
			for i, want := range c.refused {
				for _, s := range want {
					if !strings.Contains(got[i].String(), s) {
						t.Errorf("finding %d, %q lacks %q", i, got[i], s)
					}
				}
			}
		})
	}
}

func TestSignoffCheckNeedsTheMergeBase(t *testing.T) {
	r := newGitRepo(t)
	r.commit("Maint", maintainer, "Root", "Maint <"+maintainer+">", nil)
	if _, _, err := checks.CheckSignoff(r.root, "origin/main", "HEAD"); err == nil {
		t.Fatal("a base that does not exist is not an error")
	}
}

func TestSignoffCheckRefusesARangeOfNoCommits(t *testing.T) {
	r := newGitRepo(t)
	r.commit("Maint", maintainer, "Root", "Maint <"+maintainer+">", nil)
	n, _, err := checks.CheckSignoff(r.root, "HEAD", "HEAD")
	if err == nil || n != 0 || !strings.Contains(err.Error(), "HEAD") {
		t.Fatalf("checked %d, err %v", n, err)
	}
}

// A clone cut to one commit has no merge base with the target's tip: the check says
// so and does not judge the commits it cannot reach.
func TestSignoffCheckRefusesAShallowClone(t *testing.T) {
	origin := newGitRepo(t)
	origin.commit("Maint", maintainer, "Root", "Maint <"+maintainer+">", nil)
	origin.commit("Maint", maintainer, "Second", "Maint <"+maintainer+">", nil)
	origin.git(nil, "checkout", "-q", "-b", "feature")
	origin.commit(other, otherMail, "Work", signed, nil)
	origin.git(nil, "checkout", "-q", "main")

	clone := t.TempDir()
	out, err := exec.Command("git", "clone", "-q", "--depth", "1", "--branch", "feature", "file://"+origin.root, clone).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	c := &gitRepo{t: t, root: clone}
	c.git(nil, "fetch", "-q", "--depth", "1", "origin", "+refs/heads/main:refs/remotes/origin/main")
	n, _, err := checks.CheckSignoff(clone, "origin/main", "HEAD")
	if err == nil || n != 0 || !strings.Contains(err.Error(), "too shallow") {
		t.Fatalf("checked %d, err %v", n, err)
	}
}
