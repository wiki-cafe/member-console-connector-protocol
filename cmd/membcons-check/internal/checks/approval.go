// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ApprovalNotice is the name of the check run before a root-module tag is pushed
// (GOVERNANCE.md, "When a version is a Draft Specification and when it is
// Approved"; docs/maintainers.md, "Releases"). Pushing a root-module tag approves
// the text under the Community Specification License that its release holds, and an
// issue announces that approval NoticePeriod or more before the push, so that a
// contributor can exclude a patent first (section 3.2 of the licence).
const ApprovalNotice = "approval-notice"

// NoticeLabel is the label of the issue that announces a root-module tag.
const NoticeLabel = "approval-notice"

// NoticePeriod is the least time between the announcing issue and the tag.
const NoticePeriod = 14 * 24 * time.Hour

// SpecPaths are the folders whose text is under the Community Specification License
// (README.md, "Licence"): a root-module tag approves what they hold.
var SpecPaths = []string{"proto", "spec"}

// rootTag matches a root-module tag. The conformance suite's and the sidecar's tags
// carry a folder before the version and never match.
var rootTag = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// Issue is the part of a forge issue the check reads.
type Issue struct {
	Number  int
	Title   string
	Open    bool
	Created time.Time
	URL     string // the issue's page on the forge
}

// NeedsNotice reports whether pushing tag on commit approves text: when no earlier
// root-module tag exists, or when a file under SpecPaths differs between the latest
// earlier root-module tag and commit. It also returns that earlier tag, or "" when
// there is none. Earlier means lower by version, whatever the history.
func NeedsNotice(root, tag, commit string) (bool, string, error) {
	want, ok := parseRootTag(tag)
	if !ok {
		return false, "", fmt.Errorf("%q is not a root-module tag vX.Y.Z", tag)
	}
	out, err := gitOut(root, "tag", "--list", "v*")
	if err != nil {
		return false, "", err
	}
	prev, prevV := "", [3]int{-1, -1, -1}
	for _, t := range strings.Fields(string(out)) {
		v, ok := parseRootTag(t)
		if !ok || !less(v, want) || !less(prevV, v) {
			continue
		}
		prev, prevV = t, v
	}
	if prev == "" {
		return true, "", nil
	}
	diff, err := gitOut(root, append([]string{"diff", "--name-only", prev, commit, "--"}, SpecPaths...)...)
	if err != nil {
		return false, "", err
	}
	return strings.TrimSpace(string(diff)) != "", prev, nil
}

// OpenNotices returns the open issues among issues that name tag in their title,
// the oldest first.
func OpenNotices(tag string, issues []Issue) []Issue {
	// The tag as a word: v0.1.0 names v0.1.0, also before a full stop, and not
	// v0.1.01, v0.1.0.1 or v0.1.0-rc.1.
	names := regexp.MustCompile(`(^|[^0-9A-Za-z.\-])` + regexp.QuoteMeta(tag) + `($|[^0-9A-Za-z.\-]|\.($|[^0-9]))`)
	var open []Issue
	for _, is := range issues {
		if is.Open && names.MatchString(is.Title) {
			open = append(open, is)
		}
	}
	sort.SliceStable(open, func(i, j int) bool {
		if !open[i].Created.Equal(open[j].Created) {
			return open[i].Created.Before(open[j].Created)
		}
		return open[i].Number < open[j].Number
	})
	return open
}

// CheckApprovalNotice returns a finding unless an open issue among issues names tag
// in its title and was opened NoticePeriod or more before now. Of several such
// issues the oldest counts. It also returns the issue that counts, or nil.
func CheckApprovalNotice(tag string, issues []Issue, now time.Time) (*Issue, []Finding) {
	open := OpenNotices(tag, issues)
	if len(open) == 0 {
		return nil, []Finding{finding(ApprovalNotice, tag, "no open issue labelled %s names %s in its title; open one, and push %s %d days or more after it",
			NoticeLabel, tag, tag, int(NoticePeriod/(24*time.Hour)))}
	}
	oldest := &open[0]
	if from := oldest.Created.Add(NoticePeriod); now.Before(from) {
		return oldest, []Finding{finding(ApprovalNotice, tag, "issue #%d announcing it was opened %s; %s can be pushed from %s",
			oldest.Number, stamp(oldest.Created), tag, stamp(from))}
	}
	return oldest, nil
}

// CheckOneNotice returns a finding when more than one open issue names tag: the
// oldest counts, and a notice that a later one replaced is closed before the tag, so
// that no notice left open by mistake counts for it.
func CheckOneNotice(tag string, issues []Issue) []Finding {
	open := OpenNotices(tag, issues)
	if len(open) < 2 {
		return nil
	}
	var list []string
	for _, is := range open {
		list = append(list, fmt.Sprintf("#%d (opened %s)", is.Number, stamp(is.Created)))
	}
	return []Finding{finding(ApprovalNotice, tag, "%d open issues name %s: %s; the oldest, #%d, counts; close each that a later one replaced",
		len(open), tag, strings.Join(list, ", "), open[0].Number)}
}

// ListNoticeIssues reads every issue labelled NoticeLabel, open or closed, from a
// Forgejo or Gitea repository whose API address is repoAPI, as
// https://git.wiki.cafe/api/v1/repos/wiki-cafe/member-console-connector-protocol.
// The repository is public, so no token is sent.
func ListNoticeIssues(ctx context.Context, client *http.Client, repoAPI string) ([]Issue, error) {
	var all []Issue
	for page := 1; ; page++ {
		q := url.Values{
			"type": {"issues"}, "state": {"all"}, "labels": {NoticeLabel},
			"limit": {"50"}, "page": {strconv.Itoa(page)},
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(repoAPI, "/")+"/issues?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		var got []struct {
			Number  int       `json:"number"`
			Title   string    `json:"title"`
			State   string    `json:"state"`
			Created time.Time `json:"created_at"`
			URL     string    `json:"html_url"`
		}
		err = func() error {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("listing the issues labelled %s: %s", NoticeLabel, resp.Status)
			}
			return json.NewDecoder(resp.Body).Decode(&got)
		}()
		if err != nil {
			return nil, err
		}
		if len(got) == 0 {
			return all, nil
		}
		for _, g := range got {
			all = append(all, Issue{Number: g.Number, Title: g.Title, Open: g.State == "open", Created: g.Created, URL: g.URL})
		}
	}
}

func parseRootTag(tag string) ([3]int, bool) {
	m := rootTag.FindStringSubmatch(tag)
	if m == nil {
		return [3]int{}, false
	}
	var v [3]int
	for i := range v {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return [3]int{}, false
		}
		v[i] = n
	}
	return v, true
}

func less(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }
