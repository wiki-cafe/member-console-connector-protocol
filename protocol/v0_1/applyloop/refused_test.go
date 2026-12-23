// SPDX-License-Identifier: Apache-2.0

package applyloop_test

import (
	"context"
	"errors"
	"testing"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/applyloop"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// linker links an account only for a record that holds something, as the text says.
type linker struct {
	linked map[string]bool
	on     map[string]bool
	down   bool
}

func (a *linker) Link(_ context.Context, r *v0_1.Recipient, _ applyloop.Identity, es []decode.Entry) (applyloop.LinkResult, error) {
	if a.down {
		return applyloop.LinkResult{}, errors.New("down")
	}
	for _, e := range es {
		if e.Granted {
			a.linked[r.GetId()] = true
		}
	}
	if !a.linked[r.GetId()] {
		return applyloop.LinkResult{Link: applyloop.Unlinked}, nil
	}
	return applyloop.LinkResult{}, nil
}
func (a *linker) Carry(_ context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	a.on[r.GetId()+e.Key] = e.Granted
	return 0, nil
}
func (a *linker) Read(_ context.Context, r *v0_1.Recipient, ks []applyloop.KeyRef) (out []applyloop.EntryCounts, _ error) {
	for _, k := range ks {
		out = append(out, applyloop.EntryCounts{Key: k.Key, Kind: k.Kind, Granted: a.on[r.GetId()+k.Key]})
	}
	return
}
func (a *linker) Forget(context.Context, *v0_1.Recipient) error { return nil }

func TestARecordOlderThanAnUnlinkedOneIsStale(t *testing.T) {
	a := &linker{linked: map[string]bool{}, on: map[string]bool{}}
	l := applyloop.New(applyloop.Config{Store: applyloop.NewMemoryStore(), App: a})
	off := false
	got := mustApply(t, l, record(person("p1"), 18, "h18", &v0_1.Entry{Kind: "switch", Key: "a", Granted: &off}))
	t.Logf("18 off: %s begun %d", got.Outcome, got.BegunGeneration)
	got = mustApply(t, l, record(person("p1"), 17, "h17", on("a")))
	if got.Outcome != "stale" || a.on["p1a"] {
		t.Errorf("17 on after 18 off: %s, access %v", got.Outcome, a.on["p1a"])
	}
}

func TestARecordOlderThanOneWhoseAccountCouldNotBeLookedUpIsStale(t *testing.T) {
	a := &linker{linked: map[string]bool{"p1": true}, on: map[string]bool{"p1a": true}, down: true}
	l := applyloop.New(applyloop.Config{Store: applyloop.NewMemoryStore(), App: a})
	off := false
	got := mustApply(t, l, record(person("p1"), 18, "h18", &v0_1.Entry{Kind: "switch", Key: "a", Granted: &off}))
	t.Logf("18 off: %s begun %d", got.Outcome, got.BegunGeneration)
	a.down = false
	got = mustApply(t, l, record(person("p1"), 17, "h17", on("a")))
	if got.Outcome != "stale" {
		t.Errorf("17 on after 18 off failed: %s, access %v", got.Outcome, a.on["p1a"])
	}
}

func TestAReservedRecipientsUnknownKeyIsFailedAsAnyOther(t *testing.T) {
	a := newApp()
	a.failKeys["unknown"] = true
	l := applyloop.New(applyloop.Config{Store: applyloop.NewMemoryStore(), App: a,
		Known: func(_, key string) bool { return key != "unknown" }})
	o := mustApply(t, l, record(person("p1"), 1, "h", on("a"), on("unknown")))
	r := mustApply(t, l, record(person(applyloop.ReservedPerson), 1, "h", on("a"), on("unknown")))
	if o.Outcome != r.Outcome || len(o.Entries) != len(r.Entries) {
		t.Errorf("ordinary %s %v, reserved %s %v", o.Outcome, o.Entries, r.Outcome, r.Entries)
	}
}

// still is an application where another source keeps giving the switch.
type still struct{ *linker }

func (a *still) Read(_ context.Context, r *v0_1.Recipient, ks []applyloop.KeyRef) (out []applyloop.EntryCounts, _ error) {
	for _, k := range ks {
		out = append(out, applyloop.EntryCounts{Key: k.Key, Kind: k.Kind, Granted: true})
	}
	return
}

func TestARecordIsNotAppliedWhileTheApplicationStillReadsASwitchItTurnsOffOn(t *testing.T) {
	a := &still{&linker{linked: map[string]bool{"p1": true}, on: map[string]bool{}}}
	l := applyloop.New(applyloop.Config{Store: applyloop.NewMemoryStore(), App: a})
	off := false
	got := mustApply(t, l, record(person("p1"), 2, "h", &v0_1.Entry{Kind: "switch", Key: "a", Granted: &off}))
	if got.Outcome != "failed" {
		t.Errorf("off, and the application reads it on: %s %v", got.Outcome, got.Entries)
	}
}
