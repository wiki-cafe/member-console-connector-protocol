// SPDX-License-Identifier: Apache-2.0

package checks_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"membcons.dev/connector/cmd/membcons-check/internal/checks"
)

func TestNeedsNotice(t *testing.T) {
	r := newGitRepo(t)
	me := identity(other, otherMail)
	r.stage(map[string]string{"spec/a.md": "one\n", "retry/r.go": "package retry\n"})
	r.commitMessage(me, "First")

	need, prev, err := checks.NeedsNotice(r.root, "v0.1.0", "HEAD")
	if err != nil || !need || prev != "" {
		t.Fatalf("first tag: need=%v prev=%q err=%v, want a notice and no earlier tag", need, prev, err)
	}
	r.git(nil, "tag", "v0.1.0")
	// Tags of the other series and malformed ones are not root-module tags.
	r.git(nil, "tag", "conformance/v0.9.0")
	r.git(nil, "tag", "v0.2")

	r.stage(map[string]string{"retry/r.go": "package retry // changed\n"})
	r.commitMessage(me, "Code only")
	need, prev, err = checks.NeedsNotice(r.root, "v0.1.1", "HEAD")
	if err != nil || need || prev != "v0.1.0" {
		t.Fatalf("code only: need=%v prev=%q err=%v, want no notice after v0.1.0", need, prev, err)
	}
	r.git(nil, "tag", "v0.1.1")

	r.stage(map[string]string{"proto/x.proto": "syntax = \"proto3\";\n"})
	r.commitMessage(me, "Definitions")
	need, prev, err = checks.NeedsNotice(r.root, "v0.2.0", "HEAD")
	if err != nil || !need || prev != "v0.1.1" {
		t.Fatalf("definitions changed: need=%v prev=%q err=%v, want a notice after v0.1.1", need, prev, err)
	}
	// The earlier tag is the highest lower version, not the latest one made.
	r.git(nil, "tag", "v0.10.0")
	if _, prev, err = checks.NeedsNotice(r.root, "v0.2.0", "HEAD"); err != nil || prev != "v0.1.1" {
		t.Fatalf("with v0.10.0 present: prev=%q err=%v, want v0.1.1", prev, err)
	}

	if _, _, err := checks.NeedsNotice(r.root, "conformance/v0.2.0", "HEAD"); err == nil {
		t.Fatal("a conformance tag was taken for a root-module tag")
	}
}

func TestCheckApprovalNotice(t *testing.T) {
	opened := time.Date(2026, 12, 13, 5, 0, 0, 0, time.UTC)
	notice := checks.Issue{Number: 4, Title: "v0.1.0: version 0.1 will be approved on or after 27 December 2026", Open: true, Created: opened}
	cases := []struct {
		name    string
		issues  []checks.Issue
		now     time.Time
		pass    bool
		finding string
	}{
		{"no issue", nil, opened.Add(30 * 24 * time.Hour), false, "no open issue"},
		{"too early", []checks.Issue{notice}, opened.Add(13 * 24 * time.Hour), false, "can be pushed from 2026-12-27 05:00 UTC"},
		{"one minute early", []checks.Issue{notice}, opened.Add(checks.NoticePeriod - time.Minute), false, "#4"},
		{"exactly two weeks", []checks.Issue{notice}, opened.Add(checks.NoticePeriod), true, ""},
		{"closed issue", []checks.Issue{{Number: 4, Title: notice.Title, Created: opened}}, opened.Add(30 * 24 * time.Hour), false, "no open issue"},
		{"other version", []checks.Issue{{Number: 5, Title: "v0.1.01 soon", Open: true, Created: opened}, {Number: 6, Title: "v0.1.0-rc.1 soon", Open: true, Created: opened}, {Number: 7, Title: "Tag v0.1.0.1", Open: true, Created: opened}}, opened.Add(30 * 24 * time.Hour), false, "no open issue"},
		{"tag ends a sentence", []checks.Issue{{Number: 8, Title: "Approve `v0.1.0`.", Open: true, Created: opened}}, opened.Add(15 * 24 * time.Hour), true, ""},
		{"oldest counts", []checks.Issue{{Number: 9, Title: "v0.1.0 again", Open: true, Created: opened.Add(10 * 24 * time.Hour)}, notice}, opened.Add(15 * 24 * time.Hour), true, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, fs := checks.CheckApprovalNotice("v0.1.0", c.issues, c.now)
			if c.pass {
				if len(fs) != 0 || got == nil {
					t.Fatalf("want a pass, got %v", fs)
				}
				return
			}
			if len(fs) != 1 || !strings.Contains(fs[0].Msg, c.finding) {
				t.Fatalf("want one finding with %q, got %v", c.finding, fs)
			}
		})
	}
}

func TestListNoticeIssues(t *testing.T) {
	pages := [][]map[string]any{
		{{"number": 4, "title": "v0.1.0 notice", "state": "open", "created_at": "2026-12-13T05:00:00Z", "html_url": "https://forge.example.test/o/r/issues/4"}},
		{{"number": 2, "title": "v0.0.9 notice", "state": "closed", "created_at": "2026-11-01T00:00:00Z"}},
		{},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path != "/api/v1/repos/o/r/issues" || q.Get("labels") != checks.NoticeLabel || q.Get("state") != "all" || q.Get("type") != "issues" {
			http.Error(w, "unexpected query "+r.URL.String(), http.StatusBadRequest)
			return
		}
		if r.Header.Get("Authorization") != "" {
			http.Error(w, "a token was sent", http.StatusBadRequest)
			return
		}
		p := q.Get("page")
		i := -1
		if len(p) == 1 {
			i = int(p[0] - '1')
		}
		if i < 0 || i >= len(pages) {
			http.Error(w, "bad page "+p, http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(pages[i])
	}))
	defer srv.Close()

	got, err := checks.ListNoticeIssues(context.Background(), srv.Client(), srv.URL+"/api/v1/repos/o/r/")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Number != 4 || !got[0].Open || got[1].Open || !got[0].Created.Equal(time.Date(2026, 12, 13, 5, 0, 0, 0, time.UTC)) || got[0].URL != "https://forge.example.test/o/r/issues/4" {
		t.Fatalf("got %+v", got)
	}

	fail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "gone", http.StatusNotFound)
	}))
	defer fail.Close()
	if _, err := checks.ListNoticeIssues(context.Background(), fail.Client(), fail.URL); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("want the forge's refusal, got %v", err)
	}
}

// The history a tag approves is the first parent's: a merged branch counts as the
// merge, at the merge's time, and the branch's own commits do not count.
func TestListTextRangeFollowsTheFirstParent(t *testing.T) {
	r := newGitRepo(t)
	at := func(day int) []string {
		d := time.Date(2026, 12, day, 9, 0, 0, 0, time.UTC).Format(time.RFC3339)
		return append(identity(other, otherMail), "GIT_AUTHOR_DATE="+d, "GIT_COMMITTER_DATE="+d)
	}
	r.stage(map[string]string{"spec/a.md": "one\n"})
	r.commitMessage(at(1), "Root text")
	r.git(nil, "tag", "v0.1.0")
	r.git(nil, "switch", "-q", "-c", "topic")
	r.stage(map[string]string{"spec/a.md": "two\n"})
	r.commitMessage(at(3), "Branch text")
	r.git(nil, "switch", "-q", "main")
	r.stage(map[string]string{"retry/r.go": "package retry\n"})
	r.commitMessage(at(4), "Code")
	r.git(at(10), "merge", "-q", "--no-ff", "-m", "Merge the topic", "topic")

	_, prev, err := checks.NeedsNotice(r.root, "v0.2.0", "HEAD")
	if err != nil || prev != "v0.1.0" {
		t.Fatalf("prev=%q err=%v", prev, err)
	}
	rng, err := checks.ListTextRange(r.root, prev, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if len(rng.Touching) != 1 || rng.Touching[0].Subject != "Merge the topic" || !rng.Touching[0].Time.Equal(time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)) {
		t.Fatalf("touching %+v, want the merge alone", rng.Touching)
	}
	if len(rng.In) != 2 {
		t.Fatalf("%d commits in the range, want the code commit and the merge", len(rng.In))
	}

	// With no earlier tag the range reaches the root.
	rng, err = checks.ListTextRange(r.root, "", "HEAD")
	if err != nil || len(rng.Touching) != 2 || rng.Touching[1].Subject != "Root text" {
		t.Fatalf("touching %+v, err %v, want the merge and the root", rng.Touching, err)
	}

	// The tag message calls an accepted commit a clarification and another a change.
	notice := &checks.Issue{Number: 3, Open: true, Created: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}
	msg, err := checks.TagMessage(r.root, "HEAD", "v0.2.0", rng, nil, notice)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "- change: ") || !strings.Contains(msg, "Merge the topic") || strings.Contains(msg, "Root text") {
		t.Fatalf("message:\n%s", msg)
	}
	acc, err := checks.ResolveAccepted(r.root, rng, []string{"HEAD"})
	if err != nil {
		t.Fatal(err)
	}
	if msg, err = checks.TagMessage(r.root, "HEAD", "v0.2.0", rng, acc, notice); err != nil || !strings.Contains(msg, "- clarification: ") {
		t.Fatalf("message:\n%s", msg)
	}
	// The branch's own commit is not on the first-parent history.
	if _, err := checks.ResolveAccepted(r.root, rng, []string{"topic"}); err == nil {
		t.Fatal("a commit of the merged branch was accepted")
	}
}
