// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
)

// Signoff is the name of the check of a pull request's commits (CONTRIBUTING.md,
// "The sign-off" and "Changes to the definitions, the text and the vectors").
// Rule 1: every commit but a merge commit carries a Signed-off-by trailer that
// names the commit's author. Rule 2: until the repository adopts a standard
// patent commitment, a commit, a merge commit included, that changes a file under
// SignoffProtected is refused unless its author's email is one of the maintainer's.
// The author's email is what the commit claims, so the check sorts pull requests
// for review and does not replace it.
const Signoff = "signoff"

// MaintainerEmailsEnv names the environment variable that lists the maintainer's
// email addresses, separated by commas. The addresses are kept out of the
// repository: the pipeline sets the variable from a secret.
const MaintainerEmailsEnv = "MEMBCONS_MAINTAINER_EMAILS"

// SignoffProtected are the directories whose files only the maintainer changes
// until a patent commitment is adopted.
var SignoffProtected = []string{"proto/", "spec/", "vectors/"}

// ParseEmails splits a comma-separated list of email addresses, dropping blank
// entries and the white space around each.
func ParseEmails(list string) []string {
	var out []string
	for _, e := range strings.Split(list, ",") {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, e)
		}
	}
	return out
}

// CheckSignoff checks every commit reachable from head and not from base, and
// returns the number of commits it checked and a finding for each commit it
// refuses. A merge commit is exempt from rule 1 only. A commit refused by both rules
// is one finding. An empty maintainers list refuses every commit that changes a
// protected file. A range of no commits is an error: a pull request has at least
// one, so an empty range means base names the wrong commit.
//
// Commits that are on head and not on base are the pull request's own: a merge of
// the target branch into the source branch brings none of the target's commits
// with it. The merge base must be in the history that was cloned, and an error
// says so when it is not.
func CheckSignoff(root, base, head string, maintainers []string) (int, []Finding, error) {
	if _, err := gitOut(root, "merge-base", base, head); err != nil {
		return 0, nil, fmt.Errorf("no merge base of %s and %s, the clone may be too shallow: %w", base, head, err)
	}
	// One record per commit, ended by a NUL: the hash, the abbreviated hash, the
	// parents, the author's name and email, the subject and then the values of the
	// Signed-off-by trailers, one to a line. %an and %ae are not changed by a mailmap.
	const format = "%H%x1f%h%x1f%P%x1f%an%x1f%ae%x1f%s%x1f%(trailers:key=Signed-off-by,valueonly,unfold)"
	out, err := gitOut(root, "log", "--reverse", "-z", "--format="+format, base+".."+head)
	if err != nil {
		return 0, nil, err
	}
	var fs []Finding
	n := 0
	for _, rec := range strings.Split(string(out), "\x00") {
		if strings.TrimSpace(rec) == "" {
			continue
		}
		f := strings.SplitN(rec, "\x1f", 7)
		if len(f) != 7 {
			return n, nil, fmt.Errorf("unreadable log record %q", rec)
		}
		hash, short, parents, name, email, subject, trailers := f[0], f[1], f[2], f[3], f[4], f[5], f[6]
		n++
		var problems []string
		if len(strings.Fields(parents)) <= 1 {
			if p := signedOffProblem(name, email, trailers); p != "" {
				problems = append(problems, p)
			}
		}
		protected, err := changedProtected(root, hash)
		if err != nil {
			return n, nil, err
		}
		if len(protected) > 0 && !isMaintainer(email, maintainers) {
			problems = append(problems, protectedProblem(email, protected, maintainers))
		}
		if len(problems) > 0 {
			fs = append(fs, finding(Signoff, short+" "+subject, "%s", strings.Join(problems, "; ")))
		}
	}
	if n == 0 {
		return 0, nil, fmt.Errorf("no commit of %s is outside %s, so none was checked; base names the wrong commit", head, base)
	}
	return n, fs, nil
}

// signedOffProblem returns what is wrong with a commit's sign-offs under rule 1,
// or "" when one of them names the author: the name equal after trimming and the
// email equal without regard to case.
func signedOffProblem(name, email, trailers string) string {
	name = strings.TrimSpace(name)
	var found []string
	for _, v := range strings.Split(trailers, "\n") {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		found = append(found, v)
		i := strings.LastIndex(v, "<")
		if i < 0 || !strings.HasSuffix(v, ">") {
			continue
		}
		if strings.TrimSpace(v[:i]) == name && strings.EqualFold(strings.TrimSpace(v[i+1:len(v)-1]), email) {
			return ""
		}
	}
	got := "no Signed-off-by"
	if len(found) > 0 {
		got = "Signed-off-by: " + strings.Join(found, ", ")
	}
	return fmt.Sprintf("rule 1 (sign-off): expected Signed-off-by: %s <%s>, found %s", name, email, got)
}

// protectedProblem says why a commit that changes protected files is refused.
func protectedProblem(email string, files, maintainers []string) string {
	const shown = 3
	list := strings.Join(files, ", ")
	if len(files) > shown {
		list = strings.Join(files[:shown], ", ") + fmt.Sprintf(" and %d more", len(files)-shown)
	}
	if len(maintainers) == 0 {
		return fmt.Sprintf("rule 2 (protected directories): %s is unset or empty, so no author may change %s", MaintainerEmailsEnv, list)
	}
	return fmt.Sprintf("rule 2 (protected directories): expected the author to be the maintainer to change %s, found author %s", list, email)
}

func isMaintainer(email string, maintainers []string) bool {
	for _, m := range maintainers {
		if strings.EqualFold(m, strings.TrimSpace(email)) {
			return true
		}
	}
	return false
}

// changedProtected returns the files under SignoffProtected that a commit
// changes. Renames are not detected, so that both the old and the new path of a
// moved file are listed and a move out of a directory counts as a deletion in it.
// For a merge commit the combined diff (-c) lists the paths that differ from every
// parent: a clean merge of a target that changed spec/ lists nothing, and an edit
// or a deletion the merge made by hand lists the path.
func changedProtected(root, hash string) ([]string, error) {
	out, err := gitOut(root, "diff-tree", "-c", "--root", "--no-commit-id", "--name-only", "-r", "--no-renames", "-z", hash)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, p := range strings.Split(string(out), "\x00") {
		for _, d := range SignoffProtected {
			if strings.HasPrefix(p, d) {
				files = append(files, p)
				break
			}
		}
	}
	return files, nil
}

func gitOut(root string, args ...string) ([]byte, error) {
	cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}
