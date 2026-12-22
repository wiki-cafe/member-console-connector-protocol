// SPDX-License-Identifier: Apache-2.0

package apply_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/applyloop"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sidecar/internal/apply"
	"membcons.dev/connector/sidecar/internal/connector"
	"membcons.dev/connector/sidecar/internal/store"
	"membcons.dev/connector/sign"
)

const conn = "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"

const manifestJSON = `{
  "protocol_version": "0.1", "provider": "refapp", "display_name": "Reference application",
  "classes": [], "max_read_back_page": 2, "identity": ["email"],
  "keys": [
    {"key": "refapp_editing", "display_name": "Editing", "recipient": "person", "kind": "switch", "while_off": "Read-only."},
    {"key": "refapp_comments", "display_name": "Comments", "recipient": "person", "kind": "switch", "while_off": "Closed."},
    {"key": "refapp_hosting", "display_name": "Hosting", "recipient": "workspace", "kind": "switch", "while_off": "Offline."},
    {"key": "refapp_sites", "display_name": "Sites", "recipient": "workspace", "kind": "limit", "unit": "sites", "enforced_by": "application", "order": "least_recently_used",
     "steps": [{"id": "read_only", "does": "restrict", "sentence": "A site stays online."}]}
  ],
  "on_forget": {"value": "detach", "sentence": "The account stays."}
}`

func manifest(t *testing.T, identity string) *v0_1.Manifest {
	t.Helper()
	m, err := decode.Manifest([]byte(strings.Replace(manifestJSON, `"identity": ["email"]`, `"identity": `+identity, 1)))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// code is a connector's code under test: it records each body it is posted and answers
// as the test sets it.
type code struct {
	srv *httptest.Server
	mu  sync.Mutex
	// records, counts and forgets are the raw bodies posted to each path.
	records, counts, forgets []string
	// connections are the values of the connection header, one for each call.
	connections []string
	// records answers /records with the JSON the function returns.
	onRecord func(n int) string
	onCounts string
	onForget string
	// status, when not 0, is the HTTP status /records answers with, and delay is how
	// long it waits first.
	status int
	delay  time.Duration
}

func newCode(t *testing.T) *code {
	t.Helper()
	c := &code{onRecord: func(int) string { return `{"outcome":"applied"}` }, onCounts: `{}`, onForget: `{"outcome":"forgotten"}`}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.connections = append(c.connections, r.Header.Get(connector.ConnectionHeader))
		var answer string
		switch r.URL.Path {
		case "/records":
			c.records = append(c.records, string(raw))
			answer = c.onRecord(len(c.records))
			time.Sleep(c.delay)
			if c.status != 0 {
				c.mu.Unlock()
				w.WriteHeader(c.status)
				return
			}
		case "/counts":
			c.counts = append(c.counts, string(raw))
			answer = c.onCounts
		case "/forget":
			c.forgets = append(c.forgets, string(raw))
			answer = c.onForget
		default:
			c.mu.Unlock()
			http.NotFound(w, r)
			return
		}
		c.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(c.srv.Close)
	return c
}

func (c *code) posted() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.records...)
}

type rig struct {
	t     *testing.T
	code  *code
	store *store.Store
	path  string
	m     *v0_1.Manifest
}

func newRig(t *testing.T) *rig {
	t.Helper()
	path := filepath.Join(t.TempDir(), "store.json")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return &rig{t: t, code: newCode(t), store: s, path: path, m: manifest(t, `["email"]`)}
}

func (r *rig) applier(connection string) *apply.Applier {
	return apply.New(apply.Config{
		Ledger:       r.store.Recipients(connection),
		Connector:    &connector.Client{Base: r.code.srv.URL},
		ConnectionID: connection,
		Manifest:     func() *v0_1.Manifest { return r.m },
	})
}

func person(id string, gen int64, entries ...*v0_1.Entry) *v0_1.Record {
	return &v0_1.Record{
		Recipient: &v0_1.Recipient{Kind: "person", Id: id}, Generation: gen, ContentHash: "aa",
		Entitlements: entries, Email: id + "@example.org",
		OidcSubject: &v0_1.OidcSubject{Iss: "https://issuer.example", Sub: "sub-" + id},
	}
}

func sw(key string, on bool) *v0_1.Entry { return &v0_1.Entry{Kind: "switch", Key: key, Granted: &on} }

func lim(key string, n int64) *v0_1.Entry {
	return &v0_1.Entry{Kind: "limit", Key: key, Limit: &n, OverLimit: "keep"}
}

func (r *rig) apply(a *apply.Applier, rec *v0_1.Record) applyloop.Answer {
	r.t.Helper()
	ans, err := a.Apply(context.Background(), rec)
	if err != nil {
		r.t.Fatalf("apply: %v", err)
	}
	return ans
}

func TestANewerGenerationIsPostedAndStoredAsAppliedOnlyAfterTheCodeAnswersApplied(t *testing.T) {
	r := newRig(t)
	a := r.applier(conn)
	r.code.onRecord = func(int) string {
		return `{"outcome":"applied","entitlements":[{"key":"refapp_editing","granted":true}]}`
	}
	if ans := r.apply(a, person("p1", 4, sw("refapp_editing", true))); ans.Outcome != decode.OutcomeApplied || ans.AppliedGeneration != 4 || ans.BegunGeneration != 4 {
		t.Fatalf("4: %+v", ans)
	}
	ans := r.apply(a, person("p1", 5, sw("refapp_editing", true)))
	if ans.Outcome != decode.OutcomeApplied || ans.AppliedGeneration != 5 {
		t.Fatalf("5: %+v", ans)
	}
	if got := r.code.posted(); len(got) != 2 || !strings.Contains(got[1], `"generation":"5"`) {
		t.Errorf("%v", got)
	}
	st, _ := r.store.Recipients(conn).Load(context.Background(), applyloop.Key{Kind: "person", ID: "p1"})
	if st.Whole != 5 || st.Begun != 5 {
		t.Errorf("%+v", st)
	}
}

func TestAnOlderGenerationIsAnsweredStaleNamingTheBegunOneAndPostsNothing(t *testing.T) {
	r := newRig(t)
	a := r.applier(conn)
	r.apply(a, person("p1", 4, sw("refapp_editing", true)))
	ans := r.apply(a, person("p1", 3, sw("refapp_editing", true)))
	if ans.Outcome != decode.OutcomeStale || ans.BegunGeneration != 4 || ans.AppliedGeneration != 4 {
		t.Fatalf("%+v", ans)
	}
	if n := len(r.code.posted()); n != 1 {
		t.Errorf("the connector's code was posted %d records", n)
	}
}

func TestAFailedApplyIsStoredAsNotAppliedAndAHalfDoneGenerationOrdersTheNext(t *testing.T) {
	r := newRig(t)
	a := r.applier(conn)
	r.apply(a, person("p1", 16, sw("refapp_editing", true)))
	r.code.onRecord = func(int) string { return `{"outcome":"failed"}` }
	ans := r.apply(a, person("p1", 18, sw("refapp_editing", true)))
	if ans.Outcome != decode.OutcomeFailed || ans.AppliedGeneration != 16 || ans.BegunGeneration != 18 {
		t.Fatalf("failed: %+v", ans)
	}
	st, _ := r.store.Recipients(conn).Load(context.Background(), applyloop.Key{Kind: "person", ID: "p1"})
	if st.Whole != 16 || st.Begun != 18 {
		t.Errorf("the stored generations: %+v", st)
	}
	before := len(r.code.posted())
	ans = r.apply(a, person("p1", 17, sw("refapp_editing", true)))
	if ans.Outcome != decode.OutcomeStale || ans.BegunGeneration != 18 {
		t.Fatalf("17: %+v", ans)
	}
	if len(r.code.posted()) != before {
		t.Error("a stale record reached the connector's code")
	}
}

func TestARecordForAReservedRecipientIsCarriedOutInTheStoreAndReachesNoCode(t *testing.T) {
	r := newRig(t)
	a := r.applier(conn)
	ans := r.apply(a, person(applyloop.ReservedPerson, 1, sw("refapp_editing", true)))
	if ans.Outcome != decode.OutcomeApplied || len(ans.Entries) != 1 || ans.Entries[0].Granted == nil || !*ans.Entries[0].Granted {
		t.Fatalf("%+v", ans)
	}
	ws := &v0_1.Record{Recipient: &v0_1.Recipient{Kind: "workspace", Id: applyloop.ReservedWorkspace, OrganizationId: applyloop.ReservedOrganization}, Generation: 1, Entitlements: []*v0_1.Entry{sw("refapp_hosting", true)}}
	if ans := r.apply(a, ws); ans.Outcome != decode.OutcomeApplied {
		t.Fatalf("%+v", ans)
	}
	items, _, err := a.Loop().ReadBack(context.Background(), "", 10)
	if err != nil || len(items) != 2 || !*items[0].Entitlements[0].Granted {
		t.Fatalf("%v %v", items, err)
	}
	if len(r.code.posted()) != 0 || len(r.code.counts) != 0 {
		t.Errorf("the connector's code was posted %v %v", r.code.posted(), r.code.counts)
	}
}

// only keeps of a person's record the identity items it names: "email", "oidc_subject".
func only(rec *v0_1.Record, items ...string) *v0_1.Record {
	if !slices.Contains(items, "email") {
		rec.Email = ""
	}
	if !slices.Contains(items, "oidc_subject") {
		rec.OidcSubject = nil
	}
	return rec
}

func TestAPersonsRecordReachesTheCodeWithTheIdentityItemsItCarriesAndNoOthers(t *testing.T) {
	r := newRig(t)
	r.apply(r.applier(conn), only(person("p1", 1, sw("refapp_editing", true)), "email"))
	body := r.code.posted()[0]
	if !strings.Contains(body, `"email":"p1@example.org"`) {
		t.Errorf("the email is missing: %s", body)
	}
	if strings.Contains(body, "oidc_subject") || strings.Contains(body, "sub-p1") {
		t.Errorf("an identity item the record does not carry reached the code: %s", body)
	}
	for _, name := range []string{"protocol_version", "connection_id", `"op"`, "in_reply_to", "content_hash"} {
		if strings.Contains(body, name) {
			t.Errorf("%s reached the connector's code: %s", name, body)
		}
	}
	r.apply(r.applier(conn), person("p2", 1, sw("refapp_editing", true)))
	body = r.code.posted()[1]
	if !strings.Contains(body, `"iss":"https://issuer.example"`) || !strings.Contains(body, `"sub":"sub-p2"`) {
		t.Errorf("the subject is missing: %s", body)
	}
	r.apply(r.applier(conn), only(person("p3", 1, sw("refapp_editing", true))))
	if body = r.code.posted()[2]; strings.Contains(body, "p3@example.org") || strings.Contains(body, "sub-p3") {
		t.Errorf("an identity the record does not carry reached the code: %s", body)
	}
}

// The console sends the identity items its approved manifest declares. While the file
// is changed and staged or refused, the items the file no longer declares still come.
func TestAChangedManifestFileDoesNotStripTheIdentityItemsOfTheApprovedOne(t *testing.T) {
	r := newRig(t)
	r.m = manifest(t, `[]`)
	r.apply(r.applier(conn), person("p1", 1, sw("refapp_editing", true)))
	body := r.code.posted()[0]
	if !strings.Contains(body, `"email":"p1@example.org"`) || !strings.Contains(body, "sub-p1") {
		t.Errorf("an item the record carried was stripped by the file: %s", body)
	}
}

// A record names a step of the approved manifest, and the file may have renamed it.
func TestAStepOfTheApprovedManifestIsReadWhileTheFileNamesAnother(t *testing.T) {
	r := newRig(t)
	r.m, _ = decode.Manifest([]byte(strings.Replace(manifestJSON, `"id": "read_only"`, `"id": "frozen"`, 1)))
	step := func(id string) *v0_1.Entry {
		n := int64(2)
		return &v0_1.Entry{Kind: "limit", Key: "refapp_sites", Limit: &n, OverLimit: "step", Step: id}
	}
	ws := func(gen int64, e *v0_1.Entry) *v0_1.Record {
		return &v0_1.Record{Recipient: &v0_1.Recipient{Kind: "workspace", Id: "w1", OrganizationId: "o"}, Generation: gen, ContentHash: "aa", Entitlements: []*v0_1.Entry{e}}
	}
	// Before the console approved any manifest, only the file's step is declared.
	r.apply(r.applier(conn), ws(1, step("read_only")))
	if body := r.code.posted()[0]; !strings.Contains(body, `"over_limit":"keep"`) || strings.Contains(body, `"step":"read_only"`) {
		t.Errorf("an undeclared step reached the code as a step: %s", body)
	}
	a := apply.New(apply.Config{
		Ledger:    r.store.Recipients(conn),
		Connector: &connector.Client{Base: r.code.srv.URL},
		Manifest:  func() *v0_1.Manifest { return r.m },
		Approved:  func() decode.Declared { return decode.DeclaredSteps(manifest(t, `[]`)) },
	})
	r.apply(a, ws(2, step("read_only")))
	if body := r.code.posted()[1]; !strings.Contains(body, `"over_limit":"step"`) || !strings.Contains(body, `"step":"read_only"`) {
		t.Errorf("a step of the approved manifest was read as undeclared: %s", body)
	}
	r.apply(a, ws(3, step("frozen")))
	if body := r.code.posted()[2]; !strings.Contains(body, `"step":"frozen"`) {
		t.Errorf("a step of the file was read as undeclared: %s", body)
	}
}

func TestAWorkspacesRecordCarriesItsOrganizationAndNoIdentity(t *testing.T) {
	r := newRig(t)
	rec := &v0_1.Record{
		Recipient: &v0_1.Recipient{Kind: "workspace", Id: "w1", OrganizationId: "org-9"}, Generation: 2,
		Email: "leak@example.org", Entitlements: []*v0_1.Entry{lim("refapp_sites", 3)},
	}
	r.apply(r.applier(conn), rec)
	body := r.code.posted()[0]
	if !strings.Contains(body, `"organization_id":"org-9"`) || strings.Contains(body, "leak@example.org") {
		t.Errorf("%s", body)
	}
}

func TestEveryKeyAnEarlierRecordListedIsListedAndOffWhenTheRecordOmitsIt(t *testing.T) {
	r := newRig(t)
	a := r.applier(conn)
	r.apply(a, person("p1", 1, sw("refapp_editing", true), sw("refapp_comments", true)))
	r.apply(a, person("p2", 1, sw("refapp_editing", true)))
	var posted struct {
		Entitlements []struct {
			Key     string `json:"key"`
			Granted *bool  `json:"granted"`
		} `json:"entitlements"`
	}
	if err := json.Unmarshal([]byte(r.code.posted()[1]), &posted); err != nil {
		t.Fatal(err)
	}
	if len(posted.Entitlements) != 2 || posted.Entitlements[1].Key != "refapp_comments" || posted.Entitlements[1].Granted == nil || *posted.Entitlements[1].Granted {
		t.Errorf("%s", r.code.posted()[1])
	}
	// A key no record for the kind has listed is left alone.
	if strings.Contains(r.code.posted()[0], "refapp_hosting") {
		t.Errorf("%s", r.code.posted()[0])
	}
}

func TestACountTheCodeLeftOutIsAbsentAndOneItGaveAsZeroIsZero(t *testing.T) {
	r := newRig(t)
	a := r.applier(conn)
	r.code.onRecord = func(int) string {
		return `{"outcome":"applied","entitlements":[{"key":"refapp_sites","limit":"3","held":"0","moved":"0"}]}`
	}
	rec := &v0_1.Record{Recipient: &v0_1.Recipient{Kind: "workspace", Id: "w1", OrganizationId: "o"}, Generation: 1, Entitlements: []*v0_1.Entry{lim("refapp_sites", 3)}}
	ans := r.apply(a, rec)
	e := ans.Entries[0]
	if e.Held == nil || *e.Held != 0 || e.Limit == nil || *e.Limit != 3 || e.Restricted != nil || e.Locked != nil || e.BeforeDelete != nil || e.Moved == nil {
		t.Errorf("%+v", e)
	}
	// A switch the code does not report has no `granted`, not false.
	r.code.onRecord = func(int) string { return `{"outcome":"applied"}` }
	ans = r.apply(a, person("p1", 1, sw("refapp_editing", true)))
	if ans.Outcome != decode.OutcomeApplied || ans.Entries[0].Granted != nil {
		t.Errorf("%+v", ans.Entries)
	}
}

func TestAnUnlinkedAndALinkedElsewhereAnswerAreCarriedToTheConsole(t *testing.T) {
	r := newRig(t)
	a := r.applier(conn)
	r.code.onRecord = func(int) string { return `{"outcome":"unlinked","next_action":"sign_in"}` }
	ans := r.apply(a, person("p1", 1, sw("refapp_editing", true)))
	if ans.Outcome != decode.OutcomeUnlinked || ans.NextAction != "sign_in" || ans.AppliedGeneration != 0 {
		t.Errorf("%+v", ans)
	}
	r.code.onRecord = func(int) string { return `{"outcome":"linked_elsewhere"}` }
	if ans := r.apply(a, person("p2", 1, sw("refapp_editing", true))); ans.Outcome != decode.OutcomeLinkedElsewhere {
		t.Errorf("%+v", ans)
	}
}

func TestACodeThatDoesNotAnswerAppliedAfterTheRecordWasSentLeavesTheGenerationBegun(t *testing.T) {
	for name, fault := range map[string]func(r *rig){
		"an outcome it may not give": func(r *rig) { r.code.onRecord = func(int) string { return `{"outcome":"stale"}` } },
		"HTTP 500":                   func(r *rig) { r.code.status = http.StatusInternalServerError },
		"a body that is not JSON":    func(r *rig) { r.code.onRecord = func(int) string { return `not json` } },
		"a count that is a number": func(r *rig) {
			r.code.onRecord = func(int) string {
				return `{"outcome":"applied","entitlements":[{"key":"refapp_editing","granted":true,"moved":1}]}`
			}
		},
		"no answer in time": func(r *rig) { r.code.delay = 300 * time.Millisecond },
		"a closed port":     func(r *rig) { r.code.srv.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			a := apply.New(apply.Config{
				Ledger:    r.store.Recipients(conn),
				Connector: &connector.Client{Base: r.code.srv.URL, HTTP: &http.Client{Timeout: 100 * time.Millisecond}},
				Manifest:  func() *v0_1.Manifest { return r.m },
			})
			if ans := r.apply(a, person("p1", 3, sw("refapp_editing", true))); ans.Outcome != decode.OutcomeApplied {
				t.Fatalf("3: %+v", ans)
			}
			fault(r)
			ans := r.apply(a, person("p1", 5, sw("refapp_editing", false)))
			if ans.Outcome != decode.OutcomeFailed || ans.BegunGeneration != 5 || ans.AppliedGeneration != 3 {
				t.Fatalf("5: %+v", ans)
			}
			time.Sleep(350 * time.Millisecond)
			before := len(r.code.posted())
			ans = r.apply(a, person("p1", 4, sw("refapp_editing", true)))
			if ans.Outcome != decode.OutcomeStale || ans.BegunGeneration != 5 {
				t.Fatalf("4: %+v", ans)
			}
			if n := len(r.code.posted()); n != before {
				t.Errorf("the older generation was posted: %d records after %d", n, before)
			}
		})
	}
}

func TestACodeThatAnswersFailedToARecordWithNoEntriesIsNotAppliedWhole(t *testing.T) {
	r := newRig(t)
	a := r.applier(conn)
	r.code.onRecord = func(int) string { return `{"outcome":"failed"}` }
	ans := r.apply(a, person("p1", 3))
	if ans.Outcome != decode.OutcomeFailed || ans.BegunGeneration != 3 || ans.AppliedGeneration != 0 {
		t.Fatalf("%+v", ans)
	}
	st, _ := r.store.Recipients(conn).Load(context.Background(), applyloop.Key{Kind: "person", ID: "p1"})
	if st.Whole != 0 || st.Begun != 3 {
		t.Errorf("%+v", st)
	}
	// The same record, answered applied, is carried out whole.
	r.code.onRecord = func(int) string { return `{"outcome":"applied"}` }
	if ans := r.apply(a, person("p1", 3)); ans.Outcome != decode.OutcomeApplied || ans.AppliedGeneration != 3 {
		t.Fatalf("%+v", ans)
	}
}

func TestARestartKeepsTheGenerations(t *testing.T) {
	r := newRig(t)
	r.apply(r.applier(conn), person("p1", 4, sw("refapp_editing", true)))
	if err := r.store.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(r.path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r.store = s
	before := len(r.code.posted())
	if ans := r.apply(r.applier(conn), person("p1", 3, sw("refapp_editing", true))); ans.Outcome != decode.OutcomeStale || ans.BegunGeneration != 4 {
		t.Errorf("%+v", ans)
	}
	if len(r.code.posted()) != before {
		t.Error("a stale record reached the code after a restart")
	}
}

func TestALostStoreAsksTheCodeForTheHeldCountsAndTakesNothingOut(t *testing.T) {
	r := newRig(t)
	r.code.onRecord = func(int) string {
		return `{"outcome":"applied","entitlements":[{"key":"refapp_editing","granted":true}]}`
	}
	r.code.onCounts = `{"entitlements":[{"key":"refapp_editing","granted":true},{"key":"refapp_comments","granted":true}]}`
	a := r.applier(conn)
	r.apply(a, person("p1", 4, sw("refapp_editing", true), sw("refapp_comments", true)))

	// The store is deleted and the sidecar paired again onto the same connection.
	_ = r.store.Close()
	if err := os.Remove(r.path); err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(r.path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r.store = s
	a = r.applier(conn)
	// The first record of the full read lists one key; nothing is taken out for the
	// key an earlier record listed, since the store no longer knows of it.
	r.apply(a, person("p1", 4, sw("refapp_editing", true)))
	body := r.code.posted()[1]
	if strings.Contains(body, "refapp_comments") {
		t.Errorf("a key was taken out before the full read ended: %s", body)
	}
	// The next read-back reports the counts the code holds, kept in the application.
	items, _, err := a.Loop().ReadBack(context.Background(), "", 10)
	if err != nil || len(items) != 1 || len(r.code.counts) != 1 {
		t.Fatalf("%v %v %v", items, err, r.code.counts)
	}
	if !strings.Contains(r.code.counts[0], `"id":"p1"`) || !strings.Contains(r.code.counts[0], "refapp_editing") {
		t.Errorf("the counts request: %s", r.code.counts[0])
	}
	if g := items[0].Entitlements[0].Granted; g == nil || !*g {
		t.Errorf("%+v", items[0])
	}
}

func TestASecondConnectionAppliesNothingFromTheFirst(t *testing.T) {
	r := newRig(t)
	const other = "1c9d8b25-6e4f-4071-8b2c-3d5e7f901b23"
	r.apply(r.applier(conn), person("p1", 9, sw("refapp_editing", true)))
	// Under the second connection the same recipient starts from nothing: generation 2 is
	// not stale there, and the first connection's key is not listed in its records.
	ans := r.apply(r.applier(other), person("p1", 2, sw("refapp_comments", true)))
	if ans.Outcome != decode.OutcomeApplied || ans.AppliedGeneration != 2 {
		t.Fatalf("%+v", ans)
	}
	if body := r.code.posted()[1]; strings.Contains(body, "refapp_editing") {
		t.Errorf("a key of the first connection reached the second's record: %s", body)
	}
	st, _ := r.store.Recipients(conn).Load(context.Background(), applyloop.Key{Kind: "person", ID: "p1"})
	if st.Begun != 9 {
		t.Errorf("the first connection's generation changed: %+v", st)
	}
}

// A read-back page whose items would make a body longer than 1 MiB is sent in fewer
// items, with a next cursor, and the next pages hold every recipient once.
func TestAReadBackPageThatWouldPassTheBoundIsSentInFewerItems(t *testing.T) {
	r := newRig(t)
	var keys []string
	var decl []string
	for i := 0; i < 60; i++ {
		k := fmt.Sprintf("refapp_k%02d", i)
		k += strings.Repeat("x", decode.MaxKey-len(k))
		keys = append(keys, k)
		decl = append(decl, fmt.Sprintf(`{"key": %q, "display_name": "K", "recipient": "person", "kind": "switch", "while_off": "Off."}`, k))
	}
	m, err := decode.Manifest([]byte(`{"protocol_version": "0.1", "provider": "refapp", "display_name": "Reference application",
		"classes": [], "max_read_back_page": 200, "identity": ["email"], "keys": [` + strings.Join(decl, ",") + `],
		"on_forget": {"value": "detach", "sentence": "The account stays."}}`))
	if err != nil {
		t.Fatal(err)
	}
	r.m = m
	a := r.applier(conn)
	for i := 0; i < 200; i++ {
		var entries []*v0_1.Entry
		for _, k := range keys {
			entries = append(entries, sw(k, true))
		}
		r.apply(a, person(fmt.Sprintf("p%03d", i), 1, entries...))
	}
	items, next, err := a.ReadBack(context.Background(), "", 200, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) == 0 || len(items) >= 200 || next == "" {
		t.Fatalf("a page of %d items and the next cursor %q, for 200 items that pass 1 MiB", len(items), next)
	}
	body, err := decode.Marshal(&v0_1.ReadBackResult{
		ProtocolVersion: v0_1.Version, ConnectionId: conn, Op: decode.OpReadBackResult, InReplyTo: strings.Repeat("i", 256),
		Items: items, NextCursor: next,
	})
	if err != nil || len(body) > sign.MaxBodyBytes {
		t.Fatalf("the page's body is %d bytes: %v", len(body), err)
	}
	seen := len(items)
	for pages := 1; next != "" && pages < 10; pages++ {
		if items, next, err = a.ReadBack(context.Background(), next, 200, nil); err != nil {
			t.Fatal(err)
		}
		seen += len(items)
	}
	if seen != 200 || next != "" {
		t.Fatalf("read back %d recipients, not 200, and the next cursor %q", seen, next)
	}
}

// Every call to the connector's code names the connection in a header: a record, a count of a
// read-back and a forget.
func TestEveryCallToTheCodeNamesTheConnection(t *testing.T) {
	r := newRig(t)
	a := r.applier(conn)
	r.apply(a, person("p1", 1, sw("refapp_editing", true)))
	if _, _, err := a.Loop().ReadBack(context.Background(), "", 10); err != nil {
		t.Fatal(err)
	}
	if err := a.Loop().Forget(context.Background(), &v0_1.Recipient{Kind: "person", Id: "p1"}); err != nil {
		t.Fatal(err)
	}
	r.code.mu.Lock()
	defer r.code.mu.Unlock()
	if len(r.code.records) == 0 || len(r.code.counts) == 0 || len(r.code.forgets) == 0 {
		t.Fatalf("the three calls were not all made: %d, %d, %d", len(r.code.records), len(r.code.counts), len(r.code.forgets))
	}
	for _, got := range r.code.connections {
		if got != conn {
			t.Errorf("a call named the connection %q, not %q", got, conn)
		}
	}
}
