// SPDX-License-Identifier: Apache-2.0

package sidecar_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sidecar/internal/flags"
	"membcons.dev/connector/sidecar/internal/sidecar"
)

// pullWith pairs a pull sidecar with the console and gives it a connector's code.
func (r *rig) pullWith(cd *code, more ...string) *sidecar.Sidecar {
	r.t.Helper()
	r.console.SetConnectorKey(r.sidecarKey())
	sc, _ := r.pullStart(append([]string{"--connector", cd.address()}, more...)...)
	return sc
}

func applyItem(id string, rec *v0_1.Record) *v0_1.FeedItem {
	return &v0_1.FeedItem{Id: id, Op: decode.OpApply, Record: rec}
}

func (r *rig) answered(id string) *v0_1.FeedAnswer {
	for _, a := range r.console.FeedAnswers() {
		if a.InReplyTo == id {
			return a
		}
	}
	return nil
}

func TestAPullSidecarAnswersEachKindOfFeedItem(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	r.console.SetFeed(
		applyItem("R1-1", switchRecord("p1", 1)),
		&v0_1.FeedItem{Id: "rb1", Op: decode.OpReadBack, Limit: 10},
		&v0_1.FeedItem{Id: "f1", Op: decode.OpForget, Recipient: &v0_1.Recipient{Kind: "person", Id: "p1"}},
		&v0_1.FeedItem{Id: "odd", Op: "targets"},
	)
	r.pullWith(cd)
	eventually(t, "the three answers", func() bool { return r.answered("f1") != nil })

	if a := r.answered("R1-1"); a == nil || a.Outcome != decode.OutcomeApplied || a.AppliedGeneration != 1 || a.BegunGeneration != 1 || a.Recipient.GetId() != "p1" {
		t.Errorf("apply: %+v", a)
	}
	if a := r.answered("rb1"); a == nil || len(a.Items) != 1 || a.Items[0].Recipient.GetId() != "p1" || a.Outcome != "" {
		t.Errorf("read-back: %+v", a)
	}
	if a := r.answered("f1"); a.Outcome != decode.OutcomeForgotten {
		t.Errorf("forget: %+v", a)
	}
	if r.answered("odd") != nil {
		t.Error("an item whose operation is not defined was answered")
	}
	eventually(t, "the item to be shown", func() bool { return strings.Contains(r.shown.all(), "odd") })
	if r.console.Unverified() != 0 {
		t.Error("a request did not verify")
	}
}

func TestAPullSidecarReadsEveryRecordAfterPairingAndTheFeedWhileItReads(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	r.console.SetPages("p1",
		[]*v0_1.Record{switchRecord("p1", 1)},
		[]*v0_1.Record{switchRecord("p2", 1)},
	)
	// The feed holds an item before the position the first page gives, and one after.
	r.console.SetFeed(applyItem("old", switchRecord("p9", 1)), applyItem("new", switchRecord("p3", 1)))
	r.console.DelayRecords(500 * time.Millisecond)
	r.pullWith(cd)

	// The feed item after the position is answered before the last page is served.
	eventually(t, "the feed item", func() bool { return r.answered("new") != nil })
	ev := r.console.Events()
	if i, j := slices.Index(ev, "answer:new"), slices.Index(ev, "records:c1"); i < 0 || (j >= 0 && j < i) {
		t.Errorf("the feed was not read while the pages were: %v", ev)
	}
	if !slices.Contains(ev, "feed:p1") || slices.Contains(ev, "feed:") {
		t.Errorf("the feed was not read from the first page's position: %v", ev)
	}
	// A record of a recipient the store never heard of waits for the last page.
	if got := cd.count("/records"); got != 1 {
		t.Errorf("%d records reached the code before the last page", got)
	}
	eventually(t, "both records", func() bool { return cd.count("/records") == 3 })
	if r.answered("old") != nil {
		t.Error("an item before the position was read")
	}
}

func TestAPositionLostFromTheFeedReadsEveryRecordAgainFromTheFirstPage(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	r.console.SetPages("p0", []*v0_1.Record{switchRecord("p1", 1)})
	r.pullWith(cd)
	eventually(t, "the first read", func() bool { return slices.Contains(r.console.Events(), "records:") })
	// The first read is done once its record reached the code; a position lost before
	// that would cancel the read that holds it.
	eventually(t, "the first record", func() bool { return cd.count("/records") == 1 })
	r.console.SetPages("p0", []*v0_1.Record{switchRecord("p1", 2)}, []*v0_1.Record{switchRecord("p2", 1)})
	r.console.LoseFeedPosition()
	eventually(t, "the second read", func() bool { return slices.Contains(r.console.Events(), "records:c1") })
	eventually(t, "the records", func() bool { return cd.count("/records") == 3 })
}

func TestAPositionLostFromTheFullReadBeginsTheReadAgain(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	r.console.SetPages("p0", []*v0_1.Record{switchRecord("p1", 1)})
	r.console.LoseCursor()
	r.pullWith(cd)
	eventually(t, "the record", func() bool { return cd.count("/records") == 1 })
	n := 0
	for _, e := range r.console.Events() {
		if e == "records:" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("the read began %d times: %v", n, r.console.Events())
	}
}

func TestAnUnansweredRequestIsSentAgainUnderItsFirstIdentifier(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	r.console.SetFeed(applyItem("R1-1", switchRecord("p1", 1)))
	r.console.RefuseWith("0", 429, 503)
	r.pullWith(cd)
	eventually(t, "the answer", func() bool { return r.answered("R1-1") != nil })
	var refused []string
	for _, e := range r.console.Events() {
		if strings.HasPrefix(e, "refused:") {
			refused = append(refused, e)
		}
	}
	if len(refused) != 2 {
		t.Fatalf("%v", refused)
	}
	// The same request went again: the first request that was served has the identifier of
	// the one refused last.
	ids := r.console.RequestIDs()
	last := strings.Fields(ids[1])
	next := strings.Fields(ids[2])
	if len(ids) < 3 || last[0] != next[0] || last[1] != next[1] {
		t.Errorf("a refused request was not sent again under its identifier: %v", ids)
	}
	if ids0 := strings.Fields(ids[0]); ids0[1] != last[1] {
		t.Errorf("%v", ids)
	}
}

func TestAPullSidecarSendsNoRequestToAConsoleWhoseCertificateDoesNotVerify(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	code, err := r.console.PullCode(r.secret)
	if err != nil {
		t.Fatal(err)
	}
	opts := r.options(append(r.args(flags.Pull, "--connector", cd.address()), code))
	opts.Console = nil // the client Go's system pool backs, which does not trust the test console
	sc, err := sidecar.Start(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	time.Sleep(300 * time.Millisecond)
	if n := r.console.Requests(); n != 0 {
		t.Errorf("%d requests reached a console whose certificate does not verify", n)
	}
	if got := r.shown.all(); !strings.Contains(got, "certificate does not verify") || !strings.Contains(got, "SSL_CERT_FILE") {
		t.Errorf("the operator was not told why nothing pairs: %q", got)
	}
}
