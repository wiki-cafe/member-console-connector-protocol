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
		{{"number": 4, "title": "v0.1.0 notice", "state": "open", "created_at": "2026-12-13T05:00:00Z"}},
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
	if len(got) != 2 || got[0].Number != 4 || !got[0].Open || got[1].Open || !got[0].Created.Equal(time.Date(2026, 12, 13, 5, 0, 0, 0, time.UTC)) {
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
