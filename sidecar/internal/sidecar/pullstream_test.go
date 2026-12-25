// SPDX-License-Identifier: Apache-2.0

package sidecar_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sidecar/internal/flags"
	"membcons.dev/connector/sidecar/internal/sidecar"
	"membcons.dev/connector/sidecar/internal/store"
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
	// The same request went again: the full read's request was refused twice and served on
	// the third attempt, each under one identifier. The feed's polls that begin after the
	// second refusal are other requests.
	eventually(t, "the full read served after the refusals", func() bool { return slices.Contains(r.console.Events(), "records:") })
	var reads []string
	for _, id := range r.console.RequestIDs() {
		if f := strings.Fields(id); f[0] == v0_1.PathRecords {
			reads = append(reads, f[1])
		}
	}
	if len(reads) != 3 || reads[0] != reads[1] || reads[1] != reads[2] {
		t.Errorf("a refused request was not sent again under its identifier: %v", reads)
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

// feedPollsAfter lists the positions of the feed polls the console received after its
// first n events.
func feedPollsAfter(events []string, n int) []string {
	var out []string
	for _, e := range events[min(n, len(events)):] {
		if p, ok := strings.CutPrefix(e, "feed:"); ok {
			out = append(out, "feed:"+p)
		}
	}
	return out
}

func TestAPullSidecarKeepsItsFeedPositionAcrossARestartAndItsFirstPollNamesIt(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	r.console.SetPages("p0", []*v0_1.Record{switchRecord("p1", 1)})
	r.console.SetFeed(applyItem("R1-1", switchRecord("p2", 1)), applyItem("R2-1", switchRecord("p3", 1)))
	sc := r.pullWith(cd)
	// The sidecar polls from the position after the second item once both are answered.
	eventually(t, "the poll after the answers", func() bool {
		return r.answered("R2-1") != nil && slices.Contains(r.console.Events(), "feed:p2")
	})
	sc.Close()

	n := len(r.console.Events())
	r.start(r.args(flags.Pull, "--connector", cd.address())...)
	eventually(t, "a poll after the restart", func() bool { return len(feedPollsAfter(r.console.Events(), n)) > 0 })
	if got := feedPollsAfter(r.console.Events(), n)[0]; got != "feed:p2" {
		t.Errorf("the first poll after the restart was %q, not from the position after the answered items", got)
	}
	if got := len(r.console.FeedAnswers()); got != 2 {
		t.Errorf("%d answers: an item answered before the restart was served again", got)
	}
}

func TestAPullSidecarSavesNoFeedPositionPastAnItemItHasNotAnswered(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	r.console.SetPages("p0")
	r.console.SetFeed(applyItem("R1-1", switchRecord("p1", 1)))
	// The first page of the full read and the first poll are served; every answer after
	// that is met with 503, which the sidecar sends again until it is stopped.
	refusals := []int{0, 0}
	for range 300 {
		refusals = append(refusals, http.StatusServiceUnavailable)
	}
	r.console.RefuseWith("", refusals...)
	sc := r.pullWith(cd)
	eventually(t, "the refused answer", func() bool {
		for _, e := range r.console.Events() {
			if strings.HasPrefix(e, "refused:503:") && strings.Contains(e, v0_1.PathFeedAnswers) {
				return true
			}
		}
		return false
	})
	sc.Close()

	r.console.RefuseWith("")
	n := len(r.console.Events())
	r.start(r.args(flags.Pull, "--connector", cd.address())...)
	eventually(t, "a poll after the restart", func() bool { return len(feedPollsAfter(r.console.Events(), n)) > 0 })
	if got := feedPollsAfter(r.console.Events(), n)[0]; got != "feed:p0" {
		t.Errorf("the first poll after the restart was %q, not from the position before the item it had not answered", got)
	}
	eventually(t, "the item answered after the restart", func() bool { return r.answered("R1-1") != nil })
}

// stored is the connection as the sidecar's store holds it.
func (r *rig) stored() store.Connection {
	r.t.Helper()
	c, _ := r.storeOpen().Connection(connID)
	return c
}

// readsBegun counts the full-read requests that began a read, from the first page.
func (r *rig) readsBegun() int {
	n := 0
	for _, e := range r.console.Events() {
		if e == "records:" {
			n++
		}
	}
	return n
}

func TestAPullSidecarStoppedDuringItsFirstReadReadsEveryRecordAgainAfterARestart(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	r.console.SetPages("p0", []*v0_1.Record{switchRecord("p1", 1)})
	cd.hold()
	sc := r.pullWith(cd)
	eventually(t, "the record held in the code", func() bool { return cd.count("/records") == 1 })
	stopping := time.Now()
	sc.Close()
	// A stop ends the call, and does not wait for the client's time to be up.
	if took := time.Since(stopping); took > 5*time.Second {
		t.Errorf("the stop took %v", took)
	}
	cd.release()
	if c := r.stored(); c.Read || c.FeedPosition != "" {
		t.Fatalf("a read that was stopped is kept as finished: read %v, feed position %q", c.Read, c.FeedPosition)
	}

	r.start(r.args(flags.Pull, "--connector", cd.address())...)
	eventually(t, "the records read again", func() bool { return r.readsBegun() == 2 })
	eventually(t, "the read kept as finished", func() bool { return r.stored().Read })
	if got := r.stored().FeedPosition; got != "p0" {
		t.Errorf("the feed position kept after the read is %q, not the one its first page gave", got)
	}
}

func TestAPositionLostThenAStopDuringTheReReadReadsEveryRecordAgainAfterARestart(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	r.console.SetPages("p0", []*v0_1.Record{switchRecord("p1", 1)})
	sc := r.pullWith(cd)
	eventually(t, "the first read kept", func() bool { return r.stored().Read && r.stored().FeedPosition == "p0" })

	cd.hold()
	r.console.LoseFeedPosition()
	eventually(t, "the second read", func() bool { return r.readsBegun() == 2 })
	eventually(t, "the record of the second read held in the code", func() bool { return cd.count("/records") == 2 })
	if c := r.stored(); c.Read || c.FeedPosition != "" {
		t.Fatalf("while the read is under way the store keeps read %v and the feed position %q", c.Read, c.FeedPosition)
	}
	sc.Close()
	cd.release()
	if c := r.stored(); c.Read || c.FeedPosition != "" {
		t.Fatalf("a re-read that was stopped is kept as finished: read %v, feed position %q", c.Read, c.FeedPosition)
	}

	r.start(r.args(flags.Pull, "--connector", cd.address())...)
	eventually(t, "every record read again", func() bool { return r.readsBegun() == 3 })
	eventually(t, "the read kept as finished", func() bool { return r.stored().Read })
}

func TestAReadThatPositionLostEndedWritesNothingToTheStore(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	r.console.SetPages("pA", []*v0_1.Record{switchRecord("p1", 1)})
	cd.hold()
	r.pullWith(cd)
	eventually(t, "the first read held in the code", func() bool { return cd.count("/records") == 1 })

	// The feed answers position_lost while the first read is still carrying out its
	// records: that read is ended and a new one begins.
	r.console.SetPages("pB", []*v0_1.Record{switchRecord("p1", 1)})
	r.console.LoseFeedPosition()
	eventually(t, "the second read", func() bool { return r.readsBegun() == 2 })
	// The code may still carry out the record of the ended read, so that the recipient stays
	// locked: the second read posts its record only once that call is answered.
	time.Sleep(200 * time.Millisecond)
	if n := cd.count("/records"); n != 1 {
		t.Errorf("%d records posted while the code holds the first", n)
	}
	if c := r.stored(); c.Read || c.FeedPosition != "" {
		t.Fatalf("the read that was ended wrote to the store: read %v, feed position %q", c.Read, c.FeedPosition)
	}
	cd.release()
	eventually(t, "the second read's record", func() bool { return cd.count("/records") == 2 })
	eventually(t, "the second read kept", func() bool { return r.stored().Read })
}

// firstPollAfterARestart stops the sidecar, starts one on the same store and returns the
// position its first poll names. The restarted sidecar announces its manifest before any
// other request, so its first poll is the first one the console took after that
// announcement, once the console has served what the stopped sidecar had sent.
func (r *rig) firstPollAfterARestart(sc *sidecar.Sidecar, cd *code) string {
	r.t.Helper()
	sc.Close()
	if !r.console.Drain(5 * time.Second) {
		r.t.Fatal("the console still holds a connection of the stopped sidecar")
	}
	announced := len(r.console.AnnouncedAt())
	r.start(r.args(flags.Pull, "--connector", cd.address())...)
	eventually(r.t, "the announcement after the restart", func() bool { return len(r.console.AnnouncedAt()) > announced })
	n := r.console.AnnouncedAt()[announced]
	eventually(r.t, "a poll after the restart", func() bool { return len(feedPollsAfter(r.console.Events(), n)) > 0 })
	return feedPollsAfter(r.console.Events(), n)[0]
}

func TestAnItemTheSidecarDidNotAnswerHoldsItsPositionAcrossLaterPollsItAnsweredEveryItemOf(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	cd.set(`{}`, "") // the code answers 500 to a forget: it is not done
	r.console.SetPages("p0")
	r.console.SetFeed(&v0_1.FeedItem{Id: "f1", Op: decode.OpForget, Recipient: &v0_1.Recipient{Kind: "person", Id: "p1"}})
	sc := r.pullWith(cd)
	eventually(t, "the forget item served", func() bool { return cd.count("/forget") == 1 })

	// Two later polls hold an item of another record, and each is answered.
	r.console.AddFeed(applyItem("R2-1", switchRecord("p2", 1)))
	eventually(t, "the item of another record answered", func() bool { return r.answered("R2-1") != nil })
	r.console.AddFeed(applyItem("R3-1", switchRecord("p3", 1)))
	eventually(t, "the next item answered", func() bool { return r.answered("R3-1") != nil })
	eventually(t, "a poll after both", func() bool { return slices.Contains(r.console.Events(), "feed:p3") })
	if r.answered("f1") != nil {
		t.Fatal("the forget the code could not do was answered")
	}
	if got := r.stored().FeedPosition; got != "p0" {
		t.Errorf("the position saved is %q, past an item the sidecar did not answer", got)
	}

	cd.set(`{}`, `{"outcome":"forgotten"}`)
	if got := r.firstPollAfterARestart(sc, cd); got != "feed:p0" {
		t.Errorf("the first poll after the restart was %q, not from the position before the item it had not answered", got)
	}
	eventually(t, "the forget answered after the restart", func() bool { return r.answered("f1") != nil })
}

// The feed is polled from the position the first page of the first read gave while the
// pages are read. A page that answers position_lost begins the read again, and the new
// first page gives a later position, past an item the feed served in between and the code
// could not carry out: the end of the read saves the position the feed began from.
func TestAFullReadBegunAgainAfterPositionLostSavesNoPositionPastAnItemThatIsOwed(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	cd.set(`{}`, "") // the code answers 500 to a forget: it is not done
	r.console.SetPages("p0", []*v0_1.Record{switchRecord("p1", 1)}, []*v0_1.Record{switchRecord("p2", 1)})
	r.console.SetFeed(&v0_1.FeedItem{Id: "f1", Op: decode.OpForget, Recipient: &v0_1.Recipient{Kind: "person", Id: "p9"}})
	r.console.DelayRecords(700 * time.Millisecond)
	sc := r.pullWith(cd)
	eventually(t, "the first page", func() bool { return slices.Contains(r.console.Events(), "records:") })
	// The second page answers position_lost, and the read begun again gives p1, which is
	// after the forget item.
	r.console.LoseCursor()
	r.console.SetPages("p1", []*v0_1.Record{switchRecord("p1", 1)}, []*v0_1.Record{switchRecord("p2", 1)})
	eventually(t, "the forget item served", func() bool { return cd.count("/forget") >= 1 })
	eventually(t, "the read kept", func() bool { return r.stored().Read })
	if r.answered("f1") != nil {
		t.Fatal("the forget the code could not do was answered")
	}
	if got := r.stored().FeedPosition; got != "p0" {
		t.Errorf("the position saved when the read ended is %q, past an item the sidecar did not answer", got)
	}
	if got := r.firstPollAfterARestart(sc, cd); got != "feed:p0" {
		t.Errorf("the first poll after the restart was %q, not from the position before the item it had not answered", got)
	}
}

func TestALaterAnsweredApplyOfTheSameRecordSettlesAnApplyItemThatWasNotAnswered(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	r.console.SetPages("p0")
	// A record whose generation is below 1 is refused: the item gets no answer. An item
	// whose operation is outside the list follows it and is never owed.
	r.console.SetFeed(applyItem("R1-0", switchRecord("p1", 0)), &v0_1.FeedItem{Id: "odd", Op: "targets"})
	sc := r.pullWith(cd)
	eventually(t, "the refusal shown", func() bool { return strings.Contains(r.shown.all(), "R1-0") })
	eventually(t, "a poll after it", func() bool { return slices.Contains(r.console.Events(), "feed:p2") })
	if got := r.stored().FeedPosition; got != "p0" {
		t.Fatalf("the position saved is %q, past an apply item the sidecar refused", got)
	}

	r.console.AddFeed(applyItem("R1-1", switchRecord("p1", 1)))
	eventually(t, "the later item of the record answered", func() bool { return r.answered("R1-1") != nil })
	eventually(t, "the position after it saved", func() bool { return r.stored().FeedPosition == "p3" })
	if r.answered("R1-0") != nil {
		t.Error("the refused item was answered")
	}
	if got := r.firstPollAfterARestart(sc, cd); got != "feed:p3" {
		t.Errorf("the first poll after the restart was %q, not from the position after the settled item", got)
	}
}

func TestAnAnswerTheConsoleRefusedStaysOwedAndHoldsThePosition(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	r.console.SetPages("p0")
	r.console.SetFeed(applyItem("R1-1", switchRecord("p1", 1)))
	// The first page of the full read and the first poll are served; the answer to the
	// item is refused with 400, which the sidecar does not send again.
	r.console.RefuseWith("", 0, 0, http.StatusBadRequest)
	sc := r.pullWith(cd)
	eventually(t, "the refusal", func() bool {
		for _, e := range r.console.Events() {
			if strings.HasPrefix(e, "refused:400:") {
				return true
			}
		}
		return false
	})
	r.console.AddFeed(applyItem("R2-1", switchRecord("p2", 1)))
	eventually(t, "the next item answered", func() bool { return r.answered("R2-1") != nil })
	eventually(t, "a poll after both", func() bool { return slices.Contains(r.console.Events(), "feed:p2") })
	if r.answered("R1-1") != nil {
		t.Fatal("the answer the console refused was taken")
	}
	if got := r.stored().FeedPosition; got != "p0" {
		t.Errorf("the position saved is %q, past an item whose answer the console refused", got)
	}
	if got := r.firstPollAfterARestart(sc, cd); got != "feed:p0" {
		t.Errorf("the first poll after the restart was %q, not from the position before the item", got)
	}
	eventually(t, "the item answered after the restart", func() bool { return r.answered("R1-1") != nil })
}

func TestAFullReadAfterPositionLostSettlesWhatWasOwed(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	cd.set(`{}`, "") // the code answers 500 to a forget: it is not done
	r.console.SetPages("p0")
	r.console.SetFeed(&v0_1.FeedItem{Id: "f1", Op: decode.OpForget, Recipient: &v0_1.Recipient{Kind: "person", Id: "p1"}})
	r.pullWith(cd)
	eventually(t, "the forget item served", func() bool { return cd.count("/forget") == 1 })

	// The console's read covers the item: its first page gives the position after it.
	r.console.SetPages("p1")
	r.console.LoseFeedPosition()
	eventually(t, "the read kept", func() bool { c := r.stored(); return c.Read && c.FeedPosition == "p1" })
	r.console.AddFeed(applyItem("R2-1", switchRecord("p2", 1)))
	eventually(t, "the item answered", func() bool { return r.answered("R2-1") != nil })
	eventually(t, "the position after it saved", func() bool { return r.stored().FeedPosition == "p2" })
}

// A console that has not been approved by its operator answers the first request of the
// full read with 503, and the approval's probe reaches the sidecar through the feed: the
// sidecar reads the feed from no position while the read is refused.
func TestAPullSidecarAnswersAFeedItemWhileTheConsoleRefusesItsFirstFullRead(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	r.console.SetPages("p0", []*v0_1.Record{switchRecord("p1", 1)})
	r.console.SetFeed(applyItem("R1-1", switchRecord("p2", 1)))
	r.console.RefuseRecords(true)
	r.pullWith(cd)

	eventually(t, "the feed item answered while the full read is refused", func() bool { return r.answered("R1-1") != nil })
	ev := r.console.Events()
	if slices.Contains(ev, "records:") {
		t.Errorf("a page of the full read was served before the item was answered: %v", ev)
	}
	if !slices.Contains(ev, "feed:") {
		t.Errorf("the feed was not read from no position while the full read was refused: %v", ev)
	}
	refused := false
	for _, e := range ev {
		refused = refused || strings.HasPrefix(e, "refused:503:"+v0_1.PathRecords)
	}
	if !refused {
		t.Errorf("the console did not refuse the full read: %v", ev)
	}

	// The console lets the read through: it is read to its end and kept as finished.
	r.console.RefuseRecords(false)
	eventually(t, "the read kept as finished", func() bool { return r.stored().Read })
}

// When the first page arrives after a 503, the sidecar goes on from the position the feed
// last gave it, not from the position the first page names, which here is before the
// item the sidecar already answered.
func TestAPullSidecarKeepsTheFeedsOwnPositionWhenTheFirstPageArrivesAfterA503(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	// The console took the feed position p0 before the item R1-1 was offered.
	r.console.SetPages("p0", []*v0_1.Record{switchRecord("p1", 1)})
	r.console.SetFeed(applyItem("R1-1", switchRecord("p2", 1)))
	r.console.RefuseRecords(true)
	sc := r.pullWith(cd)
	eventually(t, "the feed item answered while the full read is refused", func() bool { return r.answered("R1-1") != nil })
	eventually(t, "a poll from the position after the item", func() bool { return slices.Contains(r.console.Events(), "feed:p1") })

	r.console.RefuseRecords(false)
	eventually(t, "the first page served", func() bool { return slices.Contains(r.console.Events(), "records:") })
	eventually(t, "the read kept as finished", func() bool { return r.stored().Read })
	eventually(t, "the feed's own position kept", func() bool { return r.stored().FeedPosition == "p1" })
	// Polls go on from p1 for a while after the first page: one from p0 would read the item again.
	n := len(r.console.Events())
	eventually(t, "polls after the first page", func() bool { return len(feedPollsAfter(r.console.Events(), n)) >= 3 })
	if slices.Contains(r.console.Events(), "feed:p0") {
		t.Errorf("the feed was polled from the position the first page gave, which is before the item it had answered: %v", r.console.Events())
	}
	if got := len(r.console.FeedAnswers()); got != 1 {
		t.Errorf("%d answers: the item was served again", got)
	}
	if got := r.firstPollAfterARestart(sc, cd); got != "feed:p1" {
		t.Errorf("the first poll after the restart was %q, not from the feed's own position", got)
	}
}

// The feed was read from no position before the first page arrived, so it may have served
// an item before the position that page gives. When the read ends while that item is owed,
// the position saved is none, the position the feed began from, and not the first page's.
func TestAReadRefusedBeforeItsFirstPageSavesNoPositionPastAnItemThatIsOwed(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	cd.set(`{}`, "") // the code answers 500 to a forget: it is not done
	r.console.SetPages("p1", []*v0_1.Record{switchRecord("p1", 1)})
	r.console.SetFeed(&v0_1.FeedItem{Id: "f1", Op: decode.OpForget, Recipient: &v0_1.Recipient{Kind: "person", Id: "p9"}})
	r.console.RefuseRecords(true)
	sc := r.pullWith(cd)
	eventually(t, "the forget item served while the full read is refused", func() bool { return cd.count("/forget") >= 1 })
	// A poll from the position after the item follows once the sidecar has noted that the
	// item is owed.
	eventually(t, "a poll after the item", func() bool { return slices.Contains(r.console.Events(), "feed:p1") })

	r.console.RefuseRecords(false)
	eventually(t, "the read kept as finished", func() bool { return r.stored().Read })
	if r.answered("f1") != nil {
		t.Fatal("the forget the code could not do was answered")
	}
	if got := r.stored().FeedPosition; got != "" {
		t.Errorf("the position saved when the read ended is %q, past an item the sidecar did not answer", got)
	}
	if got := r.firstPollAfterARestart(sc, cd); got != "feed:" {
		t.Errorf("the first poll after the restart was %q, not from no position", got)
	}
}

// The feed began from no position, so when the first page arrives the position it gives
// may be one the feed has not reached: the feed has been served a page whose first item
// the code is still carrying out, and its second item, which the code could not do, has
// not been tried. The read ends with nothing owed, and the position it saves must not be
// the first page's, which a restart would poll from and skip the item the code fails.
func TestAReadRefusedBeforeItsFirstPageSavesNoPositionTheFeedHasNotReachedWithEveryItemBeforeItSettled(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	cd.set(`{}`, "") // the code answers 500 to a forget: it is not done
	r.console.SetPages("p2")
	r.console.SetFeed(applyItem("R1-1", switchRecord("p1", 1)), &v0_1.FeedItem{Id: "f2", Op: decode.OpForget, Recipient: &v0_1.Recipient{Kind: "person", Id: "p9"}})
	r.console.RefuseRecords(true)
	cd.hold()
	sc := r.pullWith(cd)
	// Both items were served, and the first is held in the code: the second is not tried.
	eventually(t, "the first item held in the code", func() bool { return cd.count("/records") == 1 })
	if !slices.Contains(r.console.Events(), "feed:") {
		t.Fatalf("the feed was not read from no position while the full read was refused: %v", r.console.Events())
	}

	// The first page gives the position after both items and no record: the read ends.
	r.console.RefuseRecords(false)
	eventually(t, "the read kept as finished", func() bool { return r.stored().Read })
	if got := r.stored().FeedPosition; got != "" {
		t.Errorf("the position saved when the read ended is %q, one the feed had not reached with every item before it settled", got)
	}

	// The held item is answered and the second item fails: it is owed, and the position
	// saved stays none.
	cd.release()
	eventually(t, "the first item answered", func() bool { return r.answered("R1-1") != nil })
	eventually(t, "the second item tried", func() bool { return cd.count("/forget") >= 1 })
	if got := r.firstPollAfterARestart(sc, cd); got != "feed:" {
		t.Errorf("the first poll after the restart was %q, which skips an item the sidecar did not answer", got)
	}
}

// A sidecar restarted while its first full read is under way reads every record again from
// the first page and polls the feed from the position that page gives, at once and not
// after the read: an item offered after the restart is answered while the read's second
// page is still being served.
func TestAPullSidecarRestartedDuringItsFirstReadAnswersAnItemOfferedAfterTheRestartBeforeTheReadEnds(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	r.console.SetPages("p0", []*v0_1.Record{switchRecord("p1", 1)}, []*v0_1.Record{switchRecord("p2", 1)})
	r.console.DelayRecords(3 * time.Second)
	sc := r.pullWith(cd)
	eventually(t, "the first read under way", func() bool { return slices.Contains(r.console.Events(), "records:") })
	sc.Close()
	if c := r.stored(); c.Read || c.FeedPosition != "" {
		t.Fatalf("a read that was stopped is kept as finished: read %v, feed position %q", c.Read, c.FeedPosition)
	}

	announced := len(r.console.AnnouncedAt())
	r.start(r.args(flags.Pull, "--connector", cd.address())...)
	eventually(t, "the announcement after the restart", func() bool { return len(r.console.AnnouncedAt()) > announced })
	eventually(t, "every record read again", func() bool { return r.readsBegun() == 2 })
	offered := time.Now()
	r.console.AddFeed(applyItem("R1-1", switchRecord("p9", 1)))
	eventually(t, "the item answered", func() bool { return r.answered("R1-1") != nil })
	if d := time.Since(offered); d > 2*time.Second {
		t.Errorf("the item offered after the restart was answered after %v, with the read's second page still to come", d)
	}
	eventually(t, "the read kept as finished", func() bool { return r.stored().Read })
}

// A sidecar that is paired again starts a new read while the old one's record may be with
// the code: the recipient stays locked until that call is answered, so that the newer
// record is not passed by the older one.
func TestAPairingAgainKeepsTheRecipientLockedWhileTheCodeHasARecord(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	args := r.args(flags.Push, "--connector", cd.address())
	// Refused, the first read is not kept as finished, however long the sidecar runs, so
	// that the one started again reads.
	r.console.RefuseRecords(true)
	sc := r.start(args...)
	r.pairPush(sc)
	sc.Close()

	r.console.SetPages("pA", []*v0_1.Record{switchRecord("p1", 1)})
	r.console.RefuseRecords(false)
	cd.hold()
	sc = r.start(append(args, "--repair")...)
	eventually(t, "the record held in the code", func() bool { return cd.count("/records") == 1 })
	r.console.SetPages("pB", []*v0_1.Record{switchRecord("p1", 2)})
	reads := r.readsBegun()
	r.pairPush(sc)
	eventually(t, "the new read", func() bool { return r.readsBegun() > reads })
	time.Sleep(200 * time.Millisecond)
	if n := cd.count("/records"); n != 1 {
		t.Errorf("%d records posted while the code holds the first", n)
	}
	cd.release()
	eventually(t, "the newer record", func() bool { return cd.count("/records") == 2 })
}
