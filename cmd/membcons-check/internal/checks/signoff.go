// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
)

// Signoff is the name of the check of a pull request's commits (CONTRIBUTING.md,
// "The sign-off"): every commit but a merge commit carries a Signed-off-by trailer
// that names the commit's author. The author's email is what the commit claims, so
// the check sorts pull requests for review and does not replace it.
const Signoff = "signoff"

// CheckSignoff checks every commit reachable from head and not from base, and
// returns the number of commits it checked and a finding for each commit it
// refuses. A merge commit is exempt. A range of no commits is an error: a pull
// request has at least one, so an empty range means base names the wrong commit.
//
// Commits that are on head and not on base are the pull request's own: a merge of
// the target branch into the source branch brings none of the target's commits
// with it. The merge base must be in the history that was cloned, and an error
// says so when it is not.
func CheckSignoff(root, base, head string) (int, []Finding, error) {
	if _, err := gitOut(root, "merge-base", base, head); err != nil {
		return 0, nil, fmt.Errorf("no merge base of %s and %s, the clone may be too shallow: %w", base, head, err)
	}
	// One record per commit, ended by a NUL: the abbreviated hash, the parents, the
	// author's name and email, the subject and then the values of the Signed-off-by
	// trailers, one to a line. %an and %ae are not changed by a mailmap.
	const format = "%h%x1f%P%x1f%an%x1f%ae%x1f%s%x1f%(trailers:key=Signed-off-by,valueonly,unfold)"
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
		f := strings.SplitN(rec, "\x1f", 6)
		if len(f) != 6 {
			return n, nil, fmt.Errorf("unreadable log record %q", rec)
		}
		short, parents, name, email, subject, trailers := f[0], f[1], f[2], f[3], f[4], f[5]
		n++
		if len(strings.Fields(parents)) > 1 {
			continue
		}
		if p := signedOffProblem(name, email, trailers); p != "" {
			fs = append(fs, finding(Signoff, short+" "+subject, "%s", p))
		}
	}
	if n == 0 {
		return 0, nil, fmt.Errorf("no commit of %s is outside %s, so none was checked; base names the wrong commit", head, base)
	}
	return n, fs, nil
}

// signedOffProblem returns what is wrong with a commit's sign-offs, or "" when one
// of them names the author: the name equal after trimming and the email equal
// without regard to case.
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
	return fmt.Sprintf("expected Signed-off-by: %s <%s>, found %s", name, email, got)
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
