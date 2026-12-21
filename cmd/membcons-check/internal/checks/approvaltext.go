// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// TextCommit is a first-parent commit that touches a folder of SpecPaths.
type TextCommit struct {
	Hash    string
	Short   string
	Time    time.Time // the committer's time, as the commit records it
	Eff     time.Time // the commit's effective time, see ListTextRange
	Subject string
}

func (c TextCommit) String() string {
	s := fmt.Sprintf("%s %s %s", c.Short, stamp(c.Eff), c.Subject)
	if !c.Time.Equal(c.Eff) {
		s += " (committer time " + stamp(c.Time) + ", after an earlier commit's)"
	}
	return s
}

// chained is a first-parent commit and its effective time.
type chained struct {
	Hash string
	Eff  time.Time
}

// TextRange is the first-parent history that a root-module tag on commit approves:
// from commit back to the earlier root-module tag prev, or to the root when prev is
// "". In holds the hash of every commit of it; Touching lists, newest first, those
// of them that touch a folder of SpecPaths. A merge touches a folder when the
// merged branch changed it, since a merge is compared with its first parent.
//
// A committer's time is whatever the committer's clock or GIT_COMMITTER_DATE says,
// so a commit can carry a time older than the commit under it. The time that counts
// is the effective time: the latest committer time along the first-parent history
// from the root to the commit, which no commit made after a later one can lower.
type TextRange struct {
	In       map[string]bool
	Touching []TextCommit
	chain    []chained // the whole first-parent history, oldest first
}

// ListTextRange reads the TextRange of commit after prev.
func ListTextRange(root, prev, commit string) (TextRange, error) {
	rng := commit
	if prev != "" {
		rng = prev + ".." + commit
	}
	r := TextRange{In: map[string]bool{}}
	all, err := gitOut(root, "rev-list", "--first-parent", rng, "--")
	if err != nil {
		return TextRange{}, err
	}
	for _, h := range strings.Fields(string(all)) {
		r.In[h] = true
	}
	hist, err := gitOut(root, "log", "--first-parent", "--reverse", "--format=%H%x1f%ct", commit, "--")
	if err != nil {
		return TextRange{}, err
	}
	eff := map[string]time.Time{}
	var max time.Time
	for _, line := range strings.Split(strings.TrimSpace(string(hist)), "\n") {
		if line == "" {
			continue
		}
		f := strings.SplitN(line, "\x1f", 2)
		sec, err := strconv.ParseInt(f[len(f)-1], 10, 64)
		if len(f) != 2 || err != nil {
			return TextRange{}, fmt.Errorf("git log: unexpected line %q", line)
		}
		if t := time.Unix(sec, 0).UTC(); t.After(max) {
			max = t
		}
		eff[f[0]] = max
		r.chain = append(r.chain, chained{f[0], max})
	}
	out, err := gitOut(root, append([]string{"log", "--first-parent", "--format=%H%x1f%h%x1f%ct%x1f%s", rng, "--"}, SpecPaths...)...)
	if err != nil {
		return TextRange{}, err
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" {
			continue
		}
		f := strings.SplitN(line, "\x1f", 4)
		if len(f) != 4 {
			return TextRange{}, fmt.Errorf("git log: unexpected line %q", line)
		}
		sec, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil {
			return TextRange{}, fmt.Errorf("git log: committer time %q: %v", f[2], err)
		}
		e, ok := eff[f[0]]
		if !ok {
			return TextRange{}, fmt.Errorf("git log: %s is not on the first-parent history", f[0])
		}
		r.Touching = append(r.Touching, TextCommit{Hash: f[0], Short: f[1], Time: time.Unix(sec, 0).UTC(), Eff: e, Subject: f[3]})
	}
	return r, nil
}

// ResolveAccepted turns the commits the maintainer names, as any git revision, into
// the commits of r.Touching they stand for. It refuses a name that is no commit, a
// commit outside r and a commit of r that touches neither folder of SpecPaths, so
// that a mistyped name accepts nothing.
func ResolveAccepted(root string, r TextRange, names []string) ([]TextCommit, error) {
	var got []TextCommit
	seen := map[string]bool{}
	for _, n := range names {
		if n == "" || strings.HasPrefix(n, "-") {
			return nil, fmt.Errorf("-accept %q: not a commit", n)
		}
		out, err := gitOut(root, "rev-parse", "--verify", "--quiet", n+"^{commit}")
		if err != nil {
			return nil, fmt.Errorf("-accept %q: names no commit", n)
		}
		hash := strings.TrimSpace(string(out))
		if !r.In[hash] {
			return nil, fmt.Errorf("-accept %s: not on the first-parent history that the tag approves", n)
		}
		var found *TextCommit
		for i := range r.Touching {
			if r.Touching[i].Hash == hash {
				found = &r.Touching[i]
			}
		}
		if found == nil {
			return nil, fmt.Errorf("-accept %s: touches neither %s", n, strings.Join(SpecPaths, "/ nor ")+"/")
		}
		if !seen[hash] {
			seen[hash] = true
			got = append(got, *found)
		}
	}
	return got, nil
}

// CheckTextAfterNotice returns a finding that lists the commits of r that touch a
// folder of SpecPaths, have an effective time later than notice and are not among
// accepted. A notice announces the text as it was when the notice was opened, so a
// later change to it has not had the notice's two weeks, unless the maintainer
// accepts it as a clarification. It returns no finding when the text at commit equals
// the text at the newest commit that is not later than notice, as after a change and
// its revert. several is true when more than one open issue names the tag: then the
// finding asks for the replaced notice to be closed and does not offer -accept.
func CheckTextAfterNotice(root, commit, tag string, r TextRange, accepted []TextCommit, notice *Issue, several bool) ([]Finding, error) {
	var late []string
	for _, c := range newerThan(r.Touching, notice.Created) {
		if !containsCommit(accepted, c) {
			late = append(late, "\n\t"+c.String())
		}
	}
	if len(late) == 0 {
		return nil, nil
	}
	if _, same, err := textUnchanged(root, commit, r, notice); err != nil {
		return nil, err
	} else if same {
		return nil, nil
	}
	remedy := "open a notice after them, or accept one that only clarifies with -accept <commit>"
	if several {
		remedy = "close it if a later notice replaced it, so that the later one counts"
	}
	return []Finding{finding(ApprovalNotice, tag, "%d commit(s) touching %s are newer than issue #%d, opened %s; %s:%s",
		len(late), strings.Join(SpecPaths, "/ or ")+"/", notice.Number, stamp(notice.Created), remedy, strings.Join(late, ""))}, nil
}

// textUnchanged reports whether the text at commit equals the text at the newest
// first-parent commit that is not later than notice, and returns that commit. It
// reports false when there is no such commit.
func textUnchanged(root, commit string, r TextRange, notice *Issue) (base string, same bool, err error) {
	for _, c := range r.chain {
		if c.Eff.After(notice.Created) {
			break
		}
		base = c.Hash
	}
	if base == "" {
		return "", false, nil
	}
	diff, err := gitOut(root, append([]string{"diff", "--name-only", base, commit, "--"}, SpecPaths...)...)
	if err != nil {
		return "", false, err
	}
	return base, strings.TrimSpace(string(diff)) == "", nil
}

// TagMessage is the message of the annotated tag: the notice that counted, by number,
// title and address, and the commits since it that touch a folder of SpecPaths, each
// as a clarification when accepted by name and as a change otherwise, so that the
// record outlives the forge's issues. Where commits since the notice left the text as
// it was at the newest commit before the notice, as a change and its revert do, the
// message says so.
func TagMessage(root, commit, tag string, r TextRange, accepted []TextCommit, notice *Issue) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\nNotice that counted: #%d, %q, opened %s", tag, notice.Number, notice.Title, stamp(notice.Created))
	if notice.URL != "" {
		fmt.Fprintf(&b, ", %s", notice.URL)
	}
	b.WriteString("\n")
	since := newerThan(r.Touching, notice.Created)
	if len(since) == 0 {
		b.WriteString("No commit since it touched proto/ or spec/.\n")
		return b.String(), nil
	}
	b.WriteString("Commits since it that touched proto/ or spec/:\n")
	for _, c := range since {
		class := "change"
		if containsCommit(accepted, c) {
			class = "clarification"
		}
		fmt.Fprintf(&b, "- %s: %s %s %s\n", class, c.Hash, stamp(c.Eff), c.Subject)
	}
	base, same, err := textUnchanged(root, commit, r, notice)
	if err != nil {
		return "", err
	}
	if same {
		fmt.Fprintf(&b, "The text at the tag equals the text at %s, the newest commit before the notice.\n", base)
	}
	return b.String(), nil
}

func newerThan(cs []TextCommit, t time.Time) []TextCommit {
	var out []TextCommit
	for _, c := range cs {
		if c.Eff.After(t) {
			out = append(out, c)
		}
	}
	return out
}

func containsCommit(cs []TextCommit, c TextCommit) bool {
	for _, x := range cs {
		if x.Hash == c.Hash {
			return true
		}
	}
	return false
}
