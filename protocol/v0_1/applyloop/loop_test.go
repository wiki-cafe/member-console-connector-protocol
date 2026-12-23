// SPDX-License-Identifier: Apache-2.0

package applyloop_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/applyloop"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sign"
)

// app is a connector's code over a pretend application. It holds what was carried
// out per recipient and reports it back.
type app struct {
	mu       sync.Mutex
	link     map[string]applyloop.LinkResult
	linkErr  error
	failKeys map[string]bool
	carried  []string
	linked   []string
	reads    int
	forgets  []string
	forgetFn func() error
	holds    map[string]map[string]decode.Entry
	// gate blocks a Carry of this key until it is closed, to hold a record open.
	gate    map[string]chan struct{}
	entered chan string
	moved   int64
	// unread are the keys Read leaves out.
	unread map[string]bool
}

func newApp() *app {
	return &app{
		link:     map[string]applyloop.LinkResult{},
		failKeys: map[string]bool{},
		holds:    map[string]map[string]decode.Entry{},
		gate:     map[string]chan struct{}{},
	}
}

func (a *app) Link(_ context.Context, r *v0_1.Recipient, _ applyloop.Identity, _ []decode.Entry) (applyloop.LinkResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.linked = append(a.linked, r.GetId())
	if a.linkErr != nil {
		return applyloop.LinkResult{}, a.linkErr
	}
	if l, ok := a.link[r.GetId()]; ok {
		return l, nil
	}
	return applyloop.LinkResult{Link: applyloop.Linked}, nil
}

func (a *app) Carry(_ context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	a.mu.Lock()
	gate := a.gate[e.Key]
	entered := a.entered
	a.mu.Unlock()
	if entered != nil {
		entered <- e.Key
	}
	if gate != nil {
		<-gate
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.carried = append(a.carried, r.GetId()+"/"+e.Key)
	if a.failKeys[e.Key] {
		return 0, errors.New("the application refuses")
	}
	if a.holds[r.GetId()] == nil {
		a.holds[r.GetId()] = map[string]decode.Entry{}
	}
	a.holds[r.GetId()][e.Key] = e
	return a.moved, nil
}

func (a *app) Read(_ context.Context, r *v0_1.Recipient, keys []applyloop.KeyRef) ([]applyloop.EntryCounts, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.reads++
	var out []applyloop.EntryCounts
	for _, k := range keys {
		if a.unread[k.Key] {
			continue
		}
		e := a.holds[r.GetId()][k.Key]
		out = append(out, applyloop.EntryCounts{Key: k.Key, Kind: k.Kind, Granted: e.Granted, Limit: e.Limit})
	}
	return out, nil
}

func (a *app) Forget(_ context.Context, r *v0_1.Recipient) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.forgets = append(a.forgets, r.GetId())
	if a.forgetFn != nil {
		return a.forgetFn()
	}
	delete(a.holds, r.GetId())
	return nil
}

func (a *app) calls() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.carried) + len(a.linked) + a.reads + len(a.forgets)
}

var declared = func() decode.Declared {
	return decode.Declared{"sites": {"read_only": "restrict"}}
}

func newLoop(a *app, st applyloop.Store) *applyloop.Loop {
	return applyloop.New(applyloop.Config{Store: st, App: a, Declared: declared, MaxPage: 2})
}

func person(id string) *v0_1.Recipient {
	return &v0_1.Recipient{Kind: "person", Id: id}
}

func on(key string) *v0_1.Entry {
	g := true
	return &v0_1.Entry{Kind: "switch", Key: key, Granted: &g}
}

func limit(key string, n int64) *v0_1.Entry {
	return &v0_1.Entry{Kind: "limit", Key: key, Limit: &n, OverLimit: "keep"}
}

func record(r *v0_1.Recipient, gen int64, hash string, entries ...*v0_1.Entry) *v0_1.Record {
	return &v0_1.Record{Recipient: r, Generation: gen, ContentHash: hash, Entitlements: entries, Email: "member@example.org"}
}

func mustApply(t *testing.T, l *applyloop.Loop, rec *v0_1.Record) applyloop.Answer {
	t.Helper()
	a, err := l.Apply(context.Background(), rec)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// applyInGoroutine is mustApply for a goroutine, where a test may not stop itself.
func applyInGoroutine(t *testing.T, l *applyloop.Loop, rec *v0_1.Record) applyloop.Answer {
	t.Helper()
	a, err := l.Apply(context.Background(), rec)
	if err != nil {
		t.Error(err)
	}
	return a
}

func TestAnAppliedRecordNamesItsGenerationHashAndEveryCountEvenAtZero(t *testing.T) {
	a := newApp()
	l := newLoop(a, applyloop.NewMemoryStore())
	got := mustApply(t, l, record(person("p1"), 18, "h18", on("editing"), limit("sites", 3)))
	if got.Outcome != "applied" || got.AppliedGeneration != 18 || got.AppliedContentHash != "h18" {
		t.Fatalf("%+v", got)
	}
	sw, lim := got.Entries[0], got.Entries[1]
	if sw.Granted == nil || !*sw.Granted {
		t.Error("the switch carries no granted")
	}
	for name, c := range map[string]*int64{"limit": lim.Limit, "held": lim.Held, "restricted": lim.Restricted, "locked": lim.Locked, "before_delete": lim.BeforeDelete, "moved": lim.Moved} {
		if c == nil {
			t.Errorf("the limit entry's %s is absent; a count of 0 is written", name)
		}
	}
	if *lim.Limit != 3 {
		t.Errorf("limit %d", *lim.Limit)
	}
}

func TestAnOffSwitchIsReportedOffAndNotAbsent(t *testing.T) {
	a := newApp()
	l := newLoop(a, applyloop.NewMemoryStore())
	off := false
	got := mustApply(t, l, record(person("p1"), 1, "h", &v0_1.Entry{Kind: "switch", Key: "editing", Granted: &off}))
	if g := got.Entries[0].Granted; g == nil || *g {
		t.Fatal("an off switch is not reported as granted false")
	}
}

func TestTheCountsOfAnAnswerAndOfAReadBackItemComeFromOneFunction(t *testing.T) {
	counts := []applyloop.EntryCounts{{Key: "sites", Kind: "limit", Limit: 3, Held: 2, Moved: 1}}
	ans := applyloop.BuildCounts(counts, true)[0]
	item := applyloop.BuildCounts(counts, false)[0]
	if ans.Moved == nil || *ans.Moved != 1 || item.Moved != nil {
		t.Fatal("moved is on an answer and on no read-back item")
	}
	for _, c := range []*int64{item.Limit, item.Held, item.Restricted, item.Locked, item.BeforeDelete} {
		if c == nil {
			t.Fatal("a count is absent from a read-back item")
		}
	}
	if *ans.Held != *item.Held || *ans.Limit != *item.Limit {
		t.Fatal("the answer and the item disagree")
	}
}

func TestACountTheApplicationLeftOutStaysOutOfTheAnswerAndTheReadBackItem(t *testing.T) {
	zero := int64(0)
	counts := []applyloop.EntryCounts{{Key: "sites", Kind: "limit", Held: 9, Reported: &v0_1.ReportedEntry{Key: "x", Held: &zero, Moved: &zero}}}
	ans := applyloop.BuildCounts(counts, true)[0]
	item := applyloop.BuildCounts(counts, false)[0]
	if ans.Key != "sites" || ans.Held == nil || *ans.Held != 0 || ans.Restricted != nil || ans.Limit != nil || ans.Moved == nil {
		t.Errorf("answer %+v", ans)
	}
	if item.Held == nil || item.Restricted != nil || item.Moved != nil {
		t.Errorf("item %+v", item)
	}
}

// A key the application cannot read is reported with no count: never a 0 or a false.
func TestAKeyTheApplicationDidNotReportCarriesNoCount(t *testing.T) {
	a := newApp()
	a.unread = map[string]bool{"a": true, "sites": true}
	l := newLoop(a, applyloop.NewMemoryStore())
	got := mustApply(t, l, record(person("p1"), 1, "h", on("a"), limit("sites", 1), on("b")))
	items, _, err := l.ReadBack(context.Background(), "", 10)
	if err != nil || len(items) != 1 || got.Outcome != "applied" {
		t.Fatalf("%+v %v", got, err)
	}
	for where, entries := range map[string][]*v0_1.ReportedEntry{"answer": got.Entries, "item": items[0].Entitlements} {
		if len(entries) != 3 {
			t.Fatalf("%s: %+v", where, entries)
		}
		for _, e := range entries {
			if e.Key == "b" {
				if e.Granted == nil || !*e.Granted {
					t.Errorf("%s: %+v", where, e)
				}
				continue
			}
			if e.Granted != nil || e.Limit != nil || e.Held != nil || e.Restricted != nil || e.Locked != nil || e.BeforeDelete != nil || e.Moved != nil {
				t.Errorf("%s: a key that was not read carries a value: %+v", where, e)
			}
		}
	}
}

func TestAMovedCountIsCarriedIntoTheAnswer(t *testing.T) {
	a := newApp()
	a.moved = 2
	l := newLoop(a, applyloop.NewMemoryStore())
	got := mustApply(t, l, record(person("p1"), 1, "h", limit("sites", 1)))
	if m := got.Entries[0].Moved; m == nil || *m != 2 {
		t.Fatalf("moved %v", m)
	}
}

func TestAnEntryTheApplicationRefusesDoesNotStopTheOthersAndTheAnswerIsFailed(t *testing.T) {
	a := newApp()
	a.failKeys["b"] = true
	l := newLoop(a, applyloop.NewMemoryStore())
	got := mustApply(t, l, record(person("p1"), 18, "h", on("a"), on("b"), on("c")))
	if got.Outcome != "failed" {
		t.Fatalf("outcome %s", got.Outcome)
	}
	if len(a.carried) != 3 {
		t.Fatalf("carried %v: every entry is attempted", a.carried)
	}
	if got.AppliedGeneration >= 18 {
		t.Fatalf("a failed answer names generation %d as applied", got.AppliedGeneration)
	}
	// The counts are the application's: the entries carried out are held, the refused one is not.
	if len(got.Entries) != 3 || !*got.Entries[0].Granted || *got.Entries[1].Granted || !*got.Entries[2].Granted {
		t.Fatalf("a failed answer carries the counts of every entry: %+v", got.Entries)
	}
	if _, ok := a.holds["p1"]["a"]; !ok {
		t.Fatal("the first entry was undone")
	}
	if _, ok := a.holds["p1"]["c"]; !ok {
		t.Fatal("the third entry was undone")
	}
}

func TestAFailedAnswerNeverNamesThePushedGenerationEvenWhenItWasCarriedOutBefore(t *testing.T) {
	a := newApp()
	l := newLoop(a, applyloop.NewMemoryStore())
	rec := record(person("p1"), 18, "h", on("a"))
	if got := mustApply(t, l, rec); got.Outcome != "applied" {
		t.Fatal(got.Outcome)
	}
	a.failKeys["a"] = true
	got := mustApply(t, l, rec)
	if got.Outcome != "failed" || got.AppliedGeneration >= 18 {
		t.Fatalf("%+v", got)
	}
	// The record then carries out whole again, and is applied.
	// The store agrees with the answer: the read-back no longer names 18 as applied.
	items, _, err := l.ReadBack(context.Background(), "", 10)
	if err != nil || len(items) != 1 || items[0].AppliedGeneration != 0 || items[0].AppliedContentHash != "" {
		t.Fatalf("%v %v", items, err)
	}
	delete(a.failKeys, "a")
	if got := mustApply(t, l, rec); got.Outcome != "applied" || got.AppliedGeneration != 18 {
		t.Fatalf("%+v", got)
	}
}

// A record carried out whole and sent again, of which nothing is carried out this time,
// is not applied any more: the answer and the read-back both say so, and what was begun
// stays.
func TestALinkErrorOnARepeatLowersWhatIsApplied(t *testing.T) {
	a := newApp()
	st := applyloop.NewMemoryStore()
	l := newLoop(a, st)
	rec := record(person("p1"), 6, "h6", on("a"))
	mustApply(t, l, rec)
	a.linkErr = errors.New("down")
	got := mustApply(t, l, rec)
	if got.Outcome != "failed" || got.AppliedGeneration != 0 || got.AppliedContentHash != "" || got.BegunGeneration != 6 {
		t.Fatalf("%+v", got)
	}
	a.linkErr = nil
	items, _, err := l.ReadBack(context.Background(), "", 10)
	if err != nil || len(items) != 1 || items[0].AppliedGeneration != 0 || items[0].AppliedContentHash != "" || items[0].BegunGeneration != 6 {
		t.Fatalf("the read-back disagrees with the answer: %v %v", items, err)
	}
	// A higher generation that cannot be looked up takes nothing from the one carried out.
	a.linkErr = nil
	mustApply(t, l, rec)
	a.linkErr = errors.New("down")
	mustApply(t, l, record(person("p1"), 7, "h7", on("a")))
	if s, _ := st.Load(context.Background(), applyloop.Key{Kind: "person", ID: "p1"}); s.Whole != 6 || s.WholeHash != "h6" {
		t.Fatalf("a record that was never carried out lowered the one before it: %+v", s)
	}
}

func TestAnAccountThatWentAwayAfterAGenerationIsAnsweredBelowThePushedGeneration(t *testing.T) {
	for name, link := range map[string]applyloop.Link{"unlinked": applyloop.Unlinked, "linked_elsewhere": applyloop.LinkedElsewhere} {
		t.Run(name, func(t *testing.T) {
			a := newApp()
			l := newLoop(a, applyloop.NewMemoryStore())
			rec := record(person("p1"), 6, "h6", on("a"))
			if got := mustApply(t, l, rec); got.Outcome != "applied" {
				t.Fatal(got.Outcome)
			}
			a.link["p1"] = applyloop.LinkResult{Link: link}
			got := mustApply(t, l, rec) // the same generation, pushed again
			if got.Outcome != name || got.AppliedGeneration >= 6 || got.AppliedContentHash != "" {
				t.Fatalf("%+v", got)
			}
			items, _, err := l.ReadBack(context.Background(), "", 10)
			if err != nil || len(items) != 1 || items[0].AppliedGeneration != 0 {
				t.Fatalf("the read-back disagrees with the answer: %v %v", items, err)
			}
		})
	}
}

func TestALinkedElsewhereAnswerCarriesNoEntry(t *testing.T) {
	a := newApp()
	a.link["p2"] = applyloop.LinkResult{Link: applyloop.LinkedElsewhere}
	l := newLoop(a, applyloop.NewMemoryStore())
	got := mustApply(t, l, record(person("p2"), 3, "h", on("a"), limit("sites", 2)))
	if len(got.Entries) != 0 {
		t.Fatalf("%+v", got.Entries)
	}
	if a.reads != 0 {
		t.Fatal("an account linked to another recipient was read")
	}
}

func TestAKeyALaterRecordOmitsIsNotHeldAndReadsBackGrantedFalse(t *testing.T) {
	for name, id := range map[string]string{"an ordinary recipient": "p1", "the reserved recipient": applyloop.ReservedPerson} {
		t.Run(name, func(t *testing.T) {
			a := newApp()
			l := newLoop(a, applyloop.NewMemoryStore())
			mustApply(t, l, record(person(id), 4, "h4", on("editing"), on("other"), limit("sites", 3)))
			got := mustApply(t, l, record(person(id), 5, "h5", on("other")))
			if got.Outcome != "applied" || len(got.Entries) != 3 {
				t.Fatalf("%+v", got)
			}
			byKey := func(es []*v0_1.ReportedEntry) map[string]*v0_1.ReportedEntry {
				m := map[string]*v0_1.ReportedEntry{}
				for _, e := range es {
					m[e.Key] = e
				}
				return m
			}
			check := func(where string, es []*v0_1.ReportedEntry) {
				m := byKey(es)
				if e := m["editing"]; e == nil || e.Granted == nil || *e.Granted {
					t.Errorf("%s: editing is not reported granted false: %+v", where, e)
				}
				if e := m["other"]; e == nil || e.Granted == nil || !*e.Granted {
					t.Errorf("%s: a listed key changed: %+v", where, e)
				}
				if e := m["sites"]; e == nil || e.Limit == nil || *e.Limit != 0 {
					t.Errorf("%s: sites is not reported with a limit of 0: %+v", where, e)
				}
			}
			check("the answer", got.Entries)
			items, _, err := l.ReadBack(context.Background(), "", 10)
			if err != nil || len(items) != 1 {
				t.Fatalf("%v %v", items, err)
			}
			check("the read-back", items[0].Entitlements)
			if id == "p1" {
				if e := a.holds["p1"]["editing"]; e.Granted {
					t.Fatal("the application still holds what generation 4 gave")
				}
				if e := a.holds["p1"]["sites"]; e.Limit != 0 || e.Step != "" {
					t.Fatalf("sites: %+v", e)
				}
			}
		})
	}
}

func TestAKeyAnotherRecipientOfTheKindListedIsNotHeldByARecipientThatOmitsIt(t *testing.T) {
	a := newApp()
	l := newLoop(a, applyloop.NewMemoryStore())
	mustApply(t, l, record(person("a"), 1, "h1", on("editing"), limit("sites", 3)))
	got := mustApply(t, l, record(person("b"), 1, "h2", on("other")))
	if got.Outcome != "applied" {
		t.Fatalf("%+v", got)
	}
	if e := a.holds["b"]["editing"]; e.Granted {
		t.Fatalf("b holds the application's default for a declared switch: %+v", e)
	}
	if _, ok := a.holds["b"]["sites"]; !ok {
		t.Fatal("the declared limit was not carried out for b")
	}
	check := func(where string, es []*v0_1.ReportedEntry) {
		for _, e := range es {
			switch e.Key {
			case "editing":
				if e.Granted == nil || *e.Granted {
					t.Errorf("%s: editing is not granted false: %+v", where, e)
				}
			case "sites":
				if e.Limit == nil || *e.Limit != 0 {
					t.Errorf("%s: sites is not limit 0: %+v", where, e)
				}
			}
		}
		if len(es) != 3 {
			t.Errorf("%s: %d entries", where, len(es))
		}
	}
	check("the answer", got.Entries)
	items, _, err := l.ReadBack(context.Background(), "", 10)
	if err != nil || len(items) != 2 {
		t.Fatalf("%v %v", items, err)
	}
	check("the read-back", items[1].Entitlements)
}

func TestAKeyOfOneKindOfHolderIsNotDeclaredForTheOther(t *testing.T) {
	a := newApp()
	l := newLoop(a, applyloop.NewMemoryStore())
	mustApply(t, l, record(person("a"), 1, "h1", on("editing")))
	mustApply(t, l, record(&v0_1.Recipient{Kind: "workspace", Id: "w", OrganizationId: "o"}, 1, "h2", on("other")))
	if _, ok := a.holds["w"]["editing"]; ok {
		t.Fatal("a workspace was given a person's key")
	}
}

func TestAKeyNoRecordHasListedIsLeftAlone(t *testing.T) {
	a := newApp()
	l := newLoop(a, applyloop.NewMemoryStore())
	mustApply(t, l, record(person("p1"), 1, "h", on("a")))
	if len(a.carried) != 1 {
		t.Fatalf("carried %v", a.carried)
	}
}

func TestAnApplicationFailureOnLinkIsFailedWithNothingCarriedOut(t *testing.T) {
	a := newApp()
	a.linkErr = errors.New("down")
	l := newLoop(a, applyloop.NewMemoryStore())
	got := mustApply(t, l, record(person("p1"), 3, "h", on("a")))
	if got.Outcome != "failed" || len(a.carried) != 0 {
		t.Fatalf("%+v %v", got, a.carried)
	}
}

func TestAnOlderGenerationThanTheHighestBegunIsStaleAndCarriesNothingOut(t *testing.T) {
	a := newApp()
	l := newLoop(a, applyloop.NewMemoryStore())
	mustApply(t, l, record(person("p1"), 18, "h18", on("a")))
	before := a.calls()
	got := mustApply(t, l, record(person("p1"), 17, "h17", on("a")))
	if got.Outcome != "stale" || got.AppliedGeneration != 18 || got.AppliedContentHash != "h18" {
		t.Fatalf("%+v", got)
	}
	if a.calls() != before {
		t.Fatal("the application was called for a stale record")
	}
}

func TestAStaleRecordIsStaleWhenTheHigherGenerationFailedToo(t *testing.T) {
	a := newApp()
	a.failKeys["a"] = true
	l := newLoop(a, applyloop.NewMemoryStore())
	if got := mustApply(t, l, record(person("p1"), 18, "h", on("a"))); got.Outcome != "failed" {
		t.Fatal(got.Outcome)
	}
	before := a.calls()
	if got := mustApply(t, l, record(person("p1"), 17, "h", on("a"))); got.Outcome != "stale" || a.calls() != before {
		t.Fatalf("%+v", got)
	}
}

func TestARepeatedPushIsCarriedOutAgainAndNeverAnsweredFromAStoredResult(t *testing.T) {
	a := newApp()
	l := newLoop(a, applyloop.NewMemoryStore())
	rec := record(person("p1"), 5, "h5", on("a"))
	mustApply(t, l, rec)
	// Someone changes the application directly, and the same record is pushed again.
	delete(a.holds["p1"], "a")
	got := mustApply(t, l, rec)
	if got.Outcome != "applied" || len(a.carried) != 2 {
		t.Fatalf("carried %v", a.carried)
	}
	if _, ok := a.holds["p1"]["a"]; !ok {
		t.Fatal("the repeat did not put the entry back")
	}
	if g := got.Entries[0].Granted; g == nil || !*g {
		t.Fatal("the answer reports a stored result and not the application")
	}
}

func TestAGenerationHeldUnderAnotherHashIsAConflict(t *testing.T) {
	a := newApp()
	l := newLoop(a, applyloop.NewMemoryStore())
	mustApply(t, l, record(person("p1"), 5, "hash-a", on("a")))
	before := a.calls()
	got := mustApply(t, l, record(person("p1"), 5, "hash-b", on("a")))
	if got.Outcome != "conflict" || got.AppliedGeneration != 5 || got.AppliedContentHash != "hash-a" {
		t.Fatalf("%+v", got)
	}
	if a.calls() != before {
		t.Fatal("a conflicting record was carried out")
	}
}

func TestUnlinkedAndLinkedElsewhereCarryNothingOutAndNeitherIsFailed(t *testing.T) {
	a := newApp()
	a.link["p1"] = applyloop.LinkResult{Link: applyloop.Unlinked, NextAction: "sign_in"}
	a.link["p2"] = applyloop.LinkResult{Link: applyloop.LinkedElsewhere, NextAction: "sign_in"}
	a.link["p3"] = applyloop.LinkResult{Link: applyloop.Unlinked, NextAction: "reserved_value"}
	l := newLoop(a, applyloop.NewMemoryStore())
	un := mustApply(t, l, record(person("p1"), 3, "h", on("a")))
	if un.Outcome != "unlinked" || un.NextAction != "sign_in" || un.AppliedGeneration != 0 {
		t.Fatalf("%+v", un)
	}
	le := mustApply(t, l, record(person("p2"), 3, "h", on("a")))
	if le.Outcome != "linked_elsewhere" || le.NextAction != "" {
		t.Fatalf("%+v", le)
	}
	if none := mustApply(t, l, record(person("p3"), 3, "h", on("a"))); none.NextAction != "" {
		t.Fatalf("an unlisted next action was carried: %+v", none)
	}
	if len(a.carried) != 0 {
		t.Fatalf("carried %v", a.carried)
	}
}

func TestAnUnlinkedAnswerNamesTheGenerationTheConnectorKeeps(t *testing.T) {
	a := newApp()
	l := newLoop(a, applyloop.NewMemoryStore())
	mustApply(t, l, record(person("p1"), 4, "h4", on("a")))
	a.link["p1"] = applyloop.LinkResult{Link: applyloop.Unlinked}
	got := mustApply(t, l, record(person("p1"), 6, "h6", on("a")))
	if got.Outcome != "unlinked" || got.AppliedGeneration != 4 || got.AppliedContentHash != "h4" {
		t.Fatalf("%+v", got)
	}
}

func TestARecordTheConnectorRefusesCarriesNothingOut(t *testing.T) {
	a := newApp()
	l := newLoop(a, applyloop.NewMemoryStore())
	for name, rec := range map[string]*v0_1.Record{
		"no generation":      record(person("p1"), 0, "h", on("a")),
		"an unknown entry":   record(person("p1"), 1, "h", &v0_1.Entry{Kind: "allowance", Key: "a"}),
		"an unknown kind":    record(&v0_1.Recipient{Kind: "organization", Id: "o"}, 1, "h", on("a")),
		"a recipient absent": record(nil, 1, "h", on("a")),
	} {
		_, err := l.Apply(context.Background(), rec)
		var ref *decode.Refusal
		if !errors.As(err, &ref) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if a.calls() != 0 {
		t.Fatal("the application was called")
	}
}

func TestAMissingLimitIsCarriedOutAsALimitOfZeroWithNoStep(t *testing.T) {
	a := newApp()
	l := newLoop(a, applyloop.NewMemoryStore())
	mustApply(t, l, record(person("p1"), 1, "h", &v0_1.Entry{Kind: "limit", Key: "sites", OverLimit: "step", Step: "read_only"}))
	if e := a.holds["p1"]["sites"]; e.Limit != 0 || e.Step != "" {
		t.Fatalf("%+v", e)
	}
}

func TestAForgottenIdentifierIsAnsweredForgottenWithNothingPassedToTheConnector(t *testing.T) {
	a := newApp()
	st := applyloop.NewMemoryStore()
	l := newLoop(a, st)
	mustApply(t, l, record(person("p1"), 4, "h", on("a")))
	if err := l.Forget(context.Background(), person("p1")); err != nil {
		t.Fatal(err)
	}
	before := a.calls()
	got := mustApply(t, l, record(person("p1"), 9, "h9", on("a")))
	if got.Outcome != "forgotten" || a.calls() != before {
		t.Fatalf("%+v, calls %d to %d", got, before, a.calls())
	}
	items, _, err := l.ReadBack(context.Background(), "", 10)
	if err != nil || len(items) != 0 {
		t.Fatalf("a forgotten recipient is listed: %v %v", items, err)
	}
	s, _ := st.Load(context.Background(), applyloop.Key{Kind: "person", ID: "p1"})
	if !s.Forgotten || s.Whole != 0 || s.Begun != 0 || len(s.Keys) != 0 || len(s.Reserved) != 0 || s.WholeHash != "" {
		t.Fatalf("the store keeps more than the identifier: %+v", s)
	}
}

func TestAForgetIsCarriedOutAgainForEveryRepeatAndForAnIdentifierNeverHeld(t *testing.T) {
	a := newApp()
	l := newLoop(a, applyloop.NewMemoryStore())
	for i := 0; i < 2; i++ {
		if err := l.Forget(context.Background(), person("never")); err != nil {
			t.Fatal(err)
		}
	}
	if len(a.forgets) != 2 {
		t.Fatalf("forgets %v: each is carried out again", a.forgets)
	}
}

func TestAForgetTheApplicationCannotFinishGivesNoAnswerButStopsLaterRecords(t *testing.T) {
	a := newApp()
	a.forgetFn = func() error { return errors.New("a person has to remove the member") }
	l := newLoop(a, applyloop.NewMemoryStore())
	if err := l.Forget(context.Background(), person("p1")); err == nil {
		t.Fatal("answered before what on_forget requires was done")
	}
	if got := mustApply(t, l, record(person("p1"), 2, "h", on("a"))); got.Outcome != "forgotten" {
		t.Fatalf("%+v", got)
	}
	a.forgetFn = nil
	if err := l.Forget(context.Background(), person("p1")); err != nil {
		t.Fatal(err)
	}
}

func TestAForgetNamingNoRecipientIsRefused(t *testing.T) {
	l := newLoop(newApp(), applyloop.NewMemoryStore())
	var ref *decode.Refusal
	if err := l.Forget(context.Background(), &v0_1.Recipient{Kind: "person"}); !errors.As(err, &ref) {
		t.Fatalf("%v", err)
	}
}

func TestAReservedRecipientIsCarriedOutInTheStoreAndCallsNoWriteFunction(t *testing.T) {
	a := newApp()
	l := newLoop(a, applyloop.NewMemoryStore())
	reserved := person(applyloop.ReservedPerson)
	got := mustApply(t, l, record(reserved, 1, "h", on("editing"), limit("sites", 3)))
	if got.Outcome != "applied" || got.AppliedGeneration != 1 {
		t.Fatalf("%+v", got)
	}
	if a.calls() != 0 {
		t.Fatalf("the connector's code was called: carried %v linked %v reads %d", a.carried, a.linked, a.reads)
	}
	items, _, err := l.ReadBack(context.Background(), "", 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("%v %v", items, err)
	}
	if a.calls() != 0 {
		t.Fatal("the read-back read the application for a reserved recipient")
	}
	if g := items[0].Entitlements[0].Granted; g == nil || !*g {
		t.Fatal("the switch does not read back held")
	}
	// An older generation is stale for a reserved recipient too: it is read like any.
	if got := mustApply(t, l, record(reserved, 1, "h", on("editing"))); got.Outcome != "applied" {
		t.Fatalf("a repeat of generation 1: %+v", got)
	}
	mustApply(t, l, record(reserved, 5, "h5", on("editing")))
	if got := mustApply(t, l, record(reserved, 4, "h4", on("editing"))); got.Outcome != "stale" {
		t.Fatalf("%+v", got)
	}
	if got := mustApply(t, l, record(reserved, 5, "other", on("editing"))); got.Outcome != "conflict" {
		t.Fatalf("%+v", got)
	}
}

func TestTheReservedRecipientAndAnOrdinaryOneReadBackTheSame(t *testing.T) {
	a := newApp()
	l := newLoop(a, applyloop.NewMemoryStore())
	entries := func() []*v0_1.Entry { return []*v0_1.Entry{on("editing"), limit("sites", 3)} }
	mustApply(t, l, record(person(applyloop.ReservedPerson), 7, "h", entries()...))
	mustApply(t, l, record(person("p1"), 7, "h", entries()...))
	items, _, err := l.ReadBack(context.Background(), "", 10)
	if err != nil || len(items) != 2 {
		t.Fatalf("%v %v", items, err)
	}
	norm := func(it *v0_1.ReadBackItem) string {
		it.Recipient = nil
		b, _ := json.Marshal(it)
		return string(b)
	}
	if norm(items[0]) != norm(items[1]) {
		t.Fatalf("the reserved person reads back %s and an ordinary recipient %s", norm(items[0]), norm(items[1]))
	}
}

func TestAReservedWorkspaceKeepsItsOrganizationInTheReadBack(t *testing.T) {
	l := newLoop(newApp(), applyloop.NewMemoryStore())
	ws := &v0_1.Recipient{Kind: "workspace", Id: applyloop.ReservedWorkspace, OrganizationId: applyloop.ReservedOrganization}
	mustApply(t, l, record(ws, 1, "h", limit("sites", 1)))
	items, _, _ := l.ReadBack(context.Background(), "", 10)
	if len(items) != 1 || items[0].Recipient.GetOrganizationId() != applyloop.ReservedOrganization {
		t.Fatalf("%v", items)
	}
}

func TestTheReservedIdentifiersAreTheSpecificationsOwn(t *testing.T) {
	b, err := os.ReadFile("../../../spec/reservations.json")
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		PersonID       string `json:"person_id"`
		WorkspaceID    string `json:"workspace_id"`
		OrganizationID string `json:"organization_id"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	if r.PersonID != applyloop.ReservedPerson || r.WorkspaceID != applyloop.ReservedWorkspace || r.OrganizationID != applyloop.ReservedOrganization {
		t.Fatalf("%+v", r)
	}
}

func TestOneRecipientIsCarriedOutOneAtATimeAcrossProcessesThatShareAStore(t *testing.T) {
	st := applyloop.NewMemoryStore()
	a1, a2 := newApp(), newApp()
	a1.entered = make(chan string, 1)
	a1.gate["a"] = make(chan struct{})
	first, second := newLoop(a1, st), newLoop(a2, st) // two processes, one store

	done := make(chan applyloop.Answer, 1)
	go func() { done <- applyInGoroutine(t, first, record(person("p1"), 18, "h18", on("a"))) }()
	<-a1.entered // generation 18 is begun and held open

	older := make(chan applyloop.Answer, 1)
	go func() { older <- applyInGoroutine(t, second, record(person("p1"), 17, "h17", on("a"))) }()
	select {
	case got := <-older:
		t.Fatalf("generation 17 ran beside 18: %+v", got)
	case <-time.After(50 * time.Millisecond):
	}
	close(a1.gate["a"])
	if got := <-done; got.Outcome != "applied" {
		t.Fatalf("%+v", got)
	}
	got := <-older
	if got.Outcome != "stale" || got.AppliedGeneration != 18 {
		t.Fatalf("%+v", got)
	}
	if a2.calls() != 0 {
		t.Fatal("the second process carried out part of generation 17")
	}
}

func TestDifferentRecipientsAreNotHeldUpByEachOther(t *testing.T) {
	st := applyloop.NewMemoryStore()
	a := newApp()
	a.entered = make(chan string, 2)
	a.gate["slow"] = make(chan struct{})
	l := newLoop(a, st)
	go func() { _, _ = l.Apply(context.Background(), record(person("p1"), 1, "h", on("slow"))) }()
	<-a.entered
	finished := make(chan struct{})
	go func() {
		// Another kind of holder: a person's key would be carried out for a person too.
		applyInGoroutine(t, l, record(&v0_1.Recipient{Kind: "workspace", Id: "w2", OrganizationId: "o"}, 1, "h", on("fast")))
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("another recipient waited")
	}
	close(a.gate["slow"])
}

func TestReadBackPagesAreBoundedAndCursorsFitTheirAlphabet(t *testing.T) {
	a := newApp()
	l := newLoop(a, applyloop.NewMemoryStore()) // MaxPage 2
	for _, id := range []string{"p1", "p2", "p3", "p4", "p5"} {
		mustApply(t, l, record(person(id), 1, "h", on("a")))
	}
	seen := 0
	cursor := ""
	for pages := 0; pages < 10; pages++ {
		items, next, err := l.ReadBack(context.Background(), cursor, 100)
		if err != nil {
			t.Fatal(err)
		}
		if len(items) > 2 {
			t.Fatalf("a page of %d items under a MaxPage of 2", len(items))
		}
		seen += len(items)
		if r := decode.CheckToken("next_cursor", next, decode.MaxReadBackCursor); r != nil {
			t.Fatal(r)
		}
		if next == "" {
			break
		}
		cursor = next
	}
	if seen != 5 {
		t.Fatalf("read back %d recipients, not 5", seen)
	}
}

// manyKeys is a record that grants n switches whose keys are 100 characters long.
func manyKeys(r *v0_1.Recipient, n int) *v0_1.Record {
	var entries []*v0_1.Entry
	for i := 0; i < n; i++ {
		key := fmt.Sprintf("k%03d", i)
		entries = append(entries, on(key+strings.Repeat("x", 100-len(key))))
	}
	return record(r, 1, "h", entries...)
}

// A read-back page whose limit items would make a body longer than 1 MiB holds as many
// as fit, with a next cursor, and the pages that follow hold every recipient once.
func TestAReadBackPageThatWouldPassTheBoundHoldsFewerItemsWithANextCursor(t *testing.T) {
	a := newApp()
	l := applyloop.New(applyloop.Config{Store: applyloop.NewMemoryStore(), App: a, Declared: declared, MaxPage: 200})
	for i := 0; i < 200; i++ {
		mustApply(t, l, manyKeys(person(fmt.Sprintf("p%03d", i)), 60))
	}
	items, next, err := l.ReadBack(context.Background(), "", 200)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) == 0 || len(items) >= 200 || next == "" {
		t.Fatalf("a page of %d items and the next cursor %q, for 200 items that pass 1 MiB", len(items), next)
	}
	// The longest body that carries a page: a feed answer with an identifier of 256
	// characters, with the page's own next cursor. Every cursor here is as long as the
	// first page's, since every identifier is.
	longest := func(items []*v0_1.ReadBackItem) int {
		body, err := decode.Marshal(&v0_1.FeedAnswer{
			ProtocolVersion: v0_1.Version, ConnectionId: "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12", Op: decode.OpFeedAnswer,
			InReplyTo: strings.Repeat("i", 256), Items: items, NextCursor: next,
		})
		if err != nil {
			t.Fatal(err)
		}
		return len(body)
	}
	if n := longest(items); n > sign.MaxBodyBytes {
		t.Fatalf("the page's body is %d bytes", n)
	}
	seen := map[string]bool{}
	for _, it := range items {
		seen[it.GetRecipient().GetId()] = true
	}
	for pages := 1; next != ""; pages++ {
		if pages > 10 {
			t.Fatal("the read-back does not end")
		}
		var page []*v0_1.ReadBackItem
		if page, next, err = l.ReadBack(context.Background(), next, 200); err != nil {
			t.Fatal(err)
		}
		if pages == 1 && len(page) > 0 {
			// The first page ended where the next item would have passed the bound.
			if n := longest(append(items[:len(items):len(items)], page[0])); n <= sign.MaxBodyBytes {
				t.Fatalf("the first page of %d items had room for the next, %d bytes", len(items), n)
			}
		}
		for _, it := range page {
			if seen[it.GetRecipient().GetId()] {
				t.Fatalf("%s is read back twice", it.GetRecipient().GetId())
			}
			seen[it.GetRecipient().GetId()] = true
		}
	}
	if len(seen) != 200 {
		t.Fatalf("read back %d recipients, not 200", len(seen))
	}
	// A page whose items fit holds as many as it was asked for.
	if items, _, err := l.ReadBack(context.Background(), "", 10); err != nil || len(items) != 10 {
		t.Fatalf("a page of 10 that fits: %d items, %v", len(items), err)
	}
}

// A page is sized with the answer it travels in and its own next cursor, and not with
// the longest: an item that leaves the body under 1 MiB in an answer whose `in_reply_to`
// is five characters, on the last page, is read back, though it would pass the bound with
// an `in_reply_to` of 256 characters and a cursor of 4,096.
func TestAReadBackPageIsSizedByItsOwnAnswerAndCursor(t *testing.T) {
	conn := "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"
	answer := func(inReplyTo string) applyloop.PageAnswer {
		return func(items []*v0_1.ReadBackItem, next string) proto.Message {
			return &v0_1.FeedAnswer{
				ProtocolVersion: v0_1.Version, ConnectionId: conn, Op: decode.OpFeedAnswer,
				InReplyTo: inReplyTo, NextCursor: next, Items: items,
			}
		}
	}
	size := func(m proto.Message) int {
		b, err := decode.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return len(b)
	}
	// An item of n keys takes base + n*each bytes.
	itemOf := func(n int) *v0_1.ReadBackItem {
		l := applyloop.New(applyloop.Config{Store: applyloop.NewMemoryStore(), App: newApp(), Declared: declared, MaxPage: 200})
		mustApply(t, l, manyKeys(person("p1"), n))
		items, _, err := l.ReadBack(context.Background(), "", 1)
		if err != nil || len(items) != 1 {
			t.Fatalf("%d keys: %d items, %v", n, len(items), err)
		}
		return items[0]
	}
	one, two := size(itemOf(1)), size(itemOf(2))
	each, base := two-one, 2*one-two
	empty := size(&v0_1.ReadBackItem{})
	short := size(answer("msg_1")([]*v0_1.ReadBackItem{{}}, "")) - empty
	long := size(answer(strings.Repeat("i", 256))([]*v0_1.ReadBackItem{{}}, strings.Repeat("c", decode.MaxReadBackCursor))) - empty
	n := (sign.MaxBodyBytes - short - base) / each
	item := base + n*each
	if item+short > sign.MaxBodyBytes || item+long <= sign.MaxBodyBytes || item+size(answer(strings.Repeat("i", 256))([]*v0_1.ReadBackItem{{}}, ""))-empty <= sign.MaxBodyBytes {
		t.Fatalf("an item of %d bytes does not fall between the answers", item)
	}
	l := applyloop.New(applyloop.Config{Store: applyloop.NewMemoryStore(), App: newApp(), Declared: declared, MaxPage: 200})
	mustApply(t, l, manyKeys(person("p1"), n))
	items, next, err := l.ReadBackIn(context.Background(), "", 200, answer("msg_1"))
	if err != nil || len(items) != 1 || next != "" {
		t.Fatalf("the last page of one item of %d bytes: %d items, next %q, %v", item, len(items), next, err)
	}
	if got := size(answer("msg_1")(items, next)); got > sign.MaxBodyBytes {
		t.Fatalf("the page's body is %d bytes", got)
	}
	// In the longest answer, an `in_reply_to` of 256 characters, the same item passes.
	if _, _, err := l.ReadBack(context.Background(), "", 200); !errors.Is(err, applyloop.ErrItemTooLarge) {
		t.Fatalf("the same item in the longest answer: %v", err)
	}
}

// One item that alone would make a body longer than 1 MiB is no page at all.
func TestAReadBackItemThatAlonePassesTheBoundIsAnError(t *testing.T) {
	l := applyloop.New(applyloop.Config{Store: applyloop.NewMemoryStore(), App: newApp(), Declared: declared, MaxPage: 200})
	mustApply(t, l, manyKeys(person("p1"), 9000))
	if _, _, err := l.ReadBack(context.Background(), "", 200); !errors.Is(err, applyloop.ErrItemTooLarge) {
		t.Fatalf("got %v", err)
	}
}

func TestACursorTheConnectorDidNotMakeIsRefused(t *testing.T) {
	l := newLoop(newApp(), applyloop.NewMemoryStore())
	for _, c := range []string{"a=", "a b", "!!!", "Zm9v"} {
		_, _, err := l.ReadBack(context.Background(), c, 1)
		var ref *decode.Refusal
		if !errors.As(err, &ref) {
			t.Errorf("cursor %q: %v", c, err)
		}
	}
}

func TestTheServiceAnswersWithTheLoopsOutcomes(t *testing.T) {
	a := newApp()
	svc := newLoop(a, applyloop.NewMemoryStore()).Service()
	res, err := svc.Apply(context.Background(), connect.NewRequest(&v0_1.Apply{Record: record(person("p1"), 3, "h", on("a"))}))
	if err != nil || res.Msg.GetOutcome() != "applied" || res.Msg.GetAppliedGeneration() != 3 || res.Msg.GetRecipient().GetId() != "p1" {
		t.Fatalf("%v %v", res, err)
	}
	_, err = svc.Apply(context.Background(), connect.NewRequest(&v0_1.Apply{Record: record(person("p1"), 0, "h", on("a"))}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("a refused record: %v", err)
	}
	f, err := svc.Forget(context.Background(), connect.NewRequest(&v0_1.Forget{Recipient: person("p1")}))
	if err != nil || f.Msg.GetOutcome() != "forgotten" {
		t.Fatalf("%v %v", f, err)
	}
	a.forgetFn = func() error { return errors.New("not yet") }
	if _, err := svc.Forget(context.Background(), connect.NewRequest(&v0_1.Forget{Recipient: person("p2")})); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("a forget not done is answered %v, not 503", connect.CodeOf(err))
	}
	rb, err := svc.ReadBack(context.Background(), connect.NewRequest(&v0_1.ReadBack{}))
	if err != nil || rb.Msg == nil {
		t.Fatal(err)
	}
}

func TestAnAppliedAnswerNamesTheHighestBegunAtOrAboveTheHighestCarriedOutWhole(t *testing.T) {
	l := newLoop(newApp(), applyloop.NewMemoryStore())
	got := mustApply(t, l, record(person("p1"), 18, "h18", on("a")))
	if got.AppliedGeneration != 18 || got.BegunGeneration != 18 {
		t.Fatalf("%+v", got)
	}
}

func TestAStaleAnswerNamesTheHighestBegunAboveThePushedGenerationWhenItFailedPartway(t *testing.T) {
	a := newApp()
	l := newLoop(a, applyloop.NewMemoryStore())
	mustApply(t, l, record(person("p1"), 8, "h8", on("a")))
	a.failKeys["a"] = true
	failed := mustApply(t, l, record(person("p1"), 12, "h12", on("a")))
	if failed.Outcome != "failed" || failed.AppliedGeneration != 8 || failed.BegunGeneration != 12 {
		t.Fatalf("%+v", failed)
	}
	// 9 is below the highest begun, 12: stale, and the answer names 12, which is
	// above the pushed 9, though only 8 was carried out whole.
	got := mustApply(t, l, record(person("p1"), 9, "h9", on("a")))
	if got.Outcome != "stale" || got.AppliedGeneration != 8 || got.BegunGeneration != 12 || got.BegunGeneration <= 9 {
		t.Fatalf("%+v", got)
	}
}

func TestEveryOutcomeNamesABegunGenerationAtOrAboveItsAppliedGeneration(t *testing.T) {
	a := newApp()
	l := newLoop(a, applyloop.NewMemoryStore())
	answers := map[string]applyloop.Answer{}
	answers["applied"] = mustApply(t, l, record(person("p1"), 5, "h5", on("a")))
	answers["conflict"] = mustApply(t, l, record(person("p1"), 5, "other", on("a")))
	answers["stale"] = mustApply(t, l, record(person("p1"), 4, "h4", on("a")))
	a.failKeys["a"] = true
	answers["failed"] = mustApply(t, l, record(person("p1"), 6, "h6", on("a")))
	a.failKeys["a"] = false
	a.link["p2"] = applyloop.LinkResult{Link: applyloop.Unlinked, NextAction: "sign_in"}
	answers["unlinked"] = mustApply(t, l, record(person("p2"), 3, "h", on("a")))
	a.link["p3"] = applyloop.LinkResult{Link: applyloop.LinkedElsewhere}
	answers["linked_elsewhere"] = mustApply(t, l, record(person("p3"), 3, "h", on("a")))
	if err := l.Forget(context.Background(), person("p4")); err != nil {
		t.Fatal(err)
	}
	answers["forgotten"] = mustApply(t, l, record(person("p4"), 3, "h", on("a")))
	for outcome, got := range answers {
		if got.Outcome != outcome {
			t.Errorf("%s: answered %s", outcome, got.Outcome)
		}
		if got.BegunGeneration < got.AppliedGeneration {
			t.Errorf("%s: begun %d below applied %d", outcome, got.BegunGeneration, got.AppliedGeneration)
		}
	}
	if got := answers["stale"]; got.BegunGeneration <= 4 {
		t.Errorf("stale: begun %d, not above the pushed 4", got.BegunGeneration)
	}
	if got := answers["unlinked"]; got.BegunGeneration != 3 {
		t.Errorf("unlinked: begun %d, not the 3 it answered", got.BegunGeneration)
	}
}

func TestAReadBackItemNamesTheHighestBegunWhateverWasCarriedOutWhole(t *testing.T) {
	a := newApp()
	l := newLoop(a, applyloop.NewMemoryStore())
	mustApply(t, l, record(person("p1"), 8, "h8", on("a")))
	a.failKeys["a"] = true
	mustApply(t, l, record(person("p1"), 12, "h12", on("a")))
	items, _, err := l.ReadBack(context.Background(), "", 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("%v %v", items, err)
	}
	if items[0].GetAppliedGeneration() != 8 || items[0].GetBegunGeneration() != 12 {
		t.Fatalf("applied %d, begun %d", items[0].GetAppliedGeneration(), items[0].GetBegunGeneration())
	}
}

func TestAReservedRecipientsAnswerAndItemNameTheHighestBegun(t *testing.T) {
	l := newLoop(newApp(), applyloop.NewMemoryStore())
	got := mustApply(t, l, record(person(applyloop.ReservedPerson), 7, "h7", on("a")))
	if got.BegunGeneration != 7 {
		t.Fatalf("%+v", got)
	}
	items, _, err := l.ReadBack(context.Background(), "", 10)
	if err != nil || len(items) != 1 || items[0].GetBegunGeneration() != 7 {
		t.Fatalf("%v %v", items, err)
	}
}

func TestTheServiceWritesTheBegunGenerationOnTheAnswer(t *testing.T) {
	svc := newLoop(newApp(), applyloop.NewMemoryStore()).Service()
	res, err := svc.Apply(context.Background(), connect.NewRequest(&v0_1.Apply{Record: record(person("p1"), 3, "h", on("a"))}))
	if err != nil || res.Msg.GetBegunGeneration() != 3 {
		t.Fatalf("%v %v", res, err)
	}
}

// A value the application refused leaves every entry carried out and the record failed.
func TestAnUnwrittenIdentityCarriesTheEntriesOutAndAnswersFailed(t *testing.T) {
	a := newApp()
	a.link["p1"] = applyloop.LinkResult{Link: applyloop.Linked, Unwritten: true}
	l := newLoop(a, applyloop.NewMemoryStore())
	got := mustApply(t, l, record(person("p1"), 3, "h", on("a")))
	if got.Outcome != "failed" || got.AppliedGeneration != 0 || got.BegunGeneration != 3 || len(a.carried) != 1 {
		t.Fatalf("%+v %v", got, a.carried)
	}
}

// A key the connector does not know fails the record that lists it, and no later one.
func TestAnUnknownKeyIsNotCountedAsDeclared(t *testing.T) {
	a := newApp()
	a.failKeys["unknown"] = true
	l := applyloop.New(applyloop.Config{Store: applyloop.NewMemoryStore(), App: a,
		Known: func(_, key string) bool { return key != "unknown" }})
	if got := mustApply(t, l, record(person("p1"), 1, "h", on("a"), on("unknown"))); got.Outcome != "failed" {
		t.Fatalf("%+v", got)
	}
	if got := mustApply(t, l, record(person("p2"), 1, "h", on("a"))); got.Outcome != "applied" || len(got.Entries) != 1 {
		t.Fatalf("%+v", got)
	}
}

func TestTheReadBackListsARecipientWithNoLinkedAccount(t *testing.T) {
	a := newApp()
	l := newLoop(a, applyloop.NewMemoryStore())
	a.link["p1"] = applyloop.LinkResult{Link: applyloop.Unlinked}
	a.link["p2"] = applyloop.LinkResult{Link: applyloop.LinkedElsewhere}
	mustApply(t, l, record(person("p1"), 1, "h1", on("a")))
	mustApply(t, l, record(person("p2"), 1, "h2", on("a")))
	items, _, err := l.ReadBack(context.Background(), "", 0)
	if err != nil || len(items) != 2 {
		t.Fatalf("%v %v", items, err)
	}
	for _, it := range items {
		if it.BegunGeneration != 1 || it.AppliedGeneration != 0 || len(it.Entitlements) != 1 || it.Entitlements[0].Key != "a" {
			t.Errorf("%v", it)
		}
	}
}

// group is an application where two switch keys give membership of one group.
type group struct {
	*app
	member bool
}

func (g *group) Carry(_ context.Context, _ *v0_1.Recipient, e decode.Entry) (int64, error) {
	if e.Granted || !e.Omitted || !slices.ContainsFunc(e.On, func(k string) bool { return k != e.Key }) {
		g.member = e.Granted
	}
	return 0, nil
}

func (g *group) Read(_ context.Context, _ *v0_1.Recipient, keys []applyloop.KeyRef) ([]applyloop.EntryCounts, error) {
	out := make([]applyloop.EntryCounts, len(keys))
	for i, k := range keys {
		out[i] = applyloop.EntryCounts{Key: k.Key, Kind: k.Kind, Granted: g.member && k.On}
	}
	return out, nil
}

func TestAnOmittedKeyLeavesWhatAnotherKeyThatIsOnGivesAndReadsOff(t *testing.T) {
	g := &group{app: newApp()}
	l := applyloop.New(applyloop.Config{Store: applyloop.NewMemoryStore(), App: g})
	mustApply(t, l, record(person("p1"), 1, "h1", on("old")))
	got := mustApply(t, l, record(person("p1"), 2, "h2", on("new")))
	if got.Outcome != "applied" || !g.member {
		t.Fatalf("%+v, member %v", got, g.member)
	}
	items, _, err := l.ReadBack(context.Background(), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, entries := range [][]*v0_1.ReportedEntry{got.Entries, items[0].Entitlements} {
		for _, e := range entries {
			if e.GetGranted() != (e.Key == "new") {
				t.Errorf("%v", e)
			}
		}
	}
}
