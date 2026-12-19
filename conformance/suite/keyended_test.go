// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"

	"membcons.dev/connector/protocol/v0_1"
)

// A request that began before the answer was delivered and was read whole after it, as a
// long upload is, is no activity after the answer; one that began after it is.
func TestARequestThatBeganBeforeTheAnswerWasDeliveredIsNoLaterActivity(t *testing.T) {
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	inFlight := Event{Path: "/connectors/records", Began: at.Add(-300 * time.Millisecond), At: at.Add(200 * time.Millisecond)}
	if e, ok := firstBegunAfter([]Event{inFlight}, at); ok {
		t.Fatalf("a request that began 300 ms before the delivery and ended 200 ms after it was counted: %+v", e)
	}
	later := Event{Path: "/connectors/feed", Began: at.Add(time.Millisecond), At: at.Add(2 * time.Millisecond)}
	if e, ok := firstBegunAfter([]Event{inFlight, later}, at); !ok || e.Path != later.Path {
		t.Fatalf("a request that began after the delivery was not found: %+v, %v", e, ok)
	}
}

// The console lets the exchanges in flight end before it answers: a request being
// handled holds it, the feed's long poll does not, and a quiet that is broken starts again.
func TestTheConsoleWaitsForExchangesInFlightToEndButNotForTheFeed(t *testing.T) {
	c := &Console{wake: make(chan struct{})}
	const feed, records = "/connectors/feed", "/connectors/records"
	c.begin(feed)
	if !c.AwaitQuiet(context.Background(), time.Second, 50*time.Millisecond, feed) {
		t.Fatal("the feed's poll held the console")
	}
	c.begin(records)
	start := time.Now()
	go func() {
		time.Sleep(300 * time.Millisecond)
		c.end(records)
	}()
	if c.AwaitQuiet(context.Background(), 100*time.Millisecond, 50*time.Millisecond, feed) {
		t.Fatal("the console was quiet while a request was in flight")
	}
	if !c.AwaitQuiet(context.Background(), 5*time.Second, 200*time.Millisecond, feed) {
		t.Fatal("the console never became quiet")
	}
	if got := time.Since(start); got < 500*time.Millisecond {
		t.Fatalf("the console was quiet %v after a request began, 200 ms short of the request's end and its quiet", got)
	}
}

// The cases of a key ended by key_replaced, beside the one that answers a pull connector's poll of
// the feed.
const (
	keyEndedFeedCase         = "protocol-signatures/key-replaced-ends-the-key-on-every-endpoint"
	keyEndedAnnouncementCase = "protocol-signatures/key-replaced-on-the-announcement-ends-the-key"
	keyEndedFullReadCase     = "protocol-signatures/key-replaced-on-a-page-of-the-full-read-ends-the-key"
	keyEndedFeedAnswerCase   = "protocol-signatures/key-replaced-on-an-answer-to-a-feed-item-ends-the-key"
	keyEndedRestartCase      = "protocol-signatures/key-replaced-ends-the-key-across-a-restart"
	keyEndedPushCallCase     = "protocol-signatures/key-replaced-push-connector-answers-503-until-paired-again"
)

// newKeyCase checks that a new code is proved under a key the connection never had.
const newKeyCase = "connector-pairing/each-new-code-proved-under-a-new-key"

// waitingItemsCase checks a connector answers a read-back item and a forget item that
// waited in the feed before its full read.
const waitingItemsCase = "protocol-transports/pull-first-page-position-serves-a-read-back-and-a-forget-item-that-wait"

// An announcement that began before the refusal was delivered, or carried the refused
// request's identifier, is no sign that the connector read the refusal: only one of another
// identifier that began after the delivery is.
func TestOnlyAnAnnouncementOfANewIdentifierAfterTheDeliveryIsAReaction(t *testing.T) {
	at := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	announce := func(id string, began time.Duration) Event {
		return Event{Path: "/connectors/manifest", ID: id, Began: at.Add(began), At: at.Add(began + time.Millisecond)}
	}
	c := &Console{wake: make(chan struct{})}
	T := &T{Console: c}
	c.events = []Event{
		announce("stale", -2*time.Second), announce("refused", -time.Second),
		announce("stale", time.Millisecond*-1), announce("refused", 2*time.Second),
	}
	if others, again := announcedAfter(T, 0, "refused", at); len(others) != 0 || again != 1 {
		t.Fatalf("others %v, again %d, want none and the first identifier sent again once", others, again)
	}
	c.events = append(c.events, announce("reaction", 3*time.Second), announce("reaction", 4*time.Second))
	if others, _ := announcedAfter(T, 0, "refused", at); len(others) != 1 || others[0] != "reaction" {
		t.Fatalf("others %v, want the one reaction", others)
	}
}

// The connector can read an answer once the console began to write it, and send its next
// announcement before the console's goroutine runs again to take the time it finished: the
// refusal is dated from the beginning of the write, so that announcement is a reaction.
func TestARefusalIsDatedFromTheBeginningOfItsWrite(t *testing.T) {
	writing := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	note := newRefusalNote()
	note.id = "refused"
	note.delivered("/connectors/manifest", &Answer{RequestID: "refused", Writing: writing})
	if id, at, ok := note.await(&T{Ctx: context.Background()}); !ok || id != "refused" || !at.Equal(writing) {
		t.Fatalf("id %q at %v ok %v, want the refusal dated %v", id, at, ok, writing)
	}
}

// A full read that has served its first page and not its last is not over, however long
// the connector takes between pages: the console waits for the last page and not for a
// stretch with nothing in flight.
func TestTheConsoleWaitsForTheLastPageOfTheFullReadAndNotForQuiet(t *testing.T) {
	c := &Console{wake: make(chan struct{}), book: map[string]*v0_1.Record{}, PageSize: 1}
	for _, id := range []string{"a", "b", "c"} {
		c.Book(&v0_1.Record{Recipient: &v0_1.Recipient{Kind: "person", Id: id}})
	}
	if !c.AwaitFullReadEnd(context.Background(), 50*time.Millisecond) {
		t.Fatal("the console waited for a read that never began")
	}
	svc := consoleService{c: c}
	page := func(cursor string) *v0_1.FullReadPage {
		t.Helper()
		res, err := svc.FullRead(context.Background(), connect.NewRequest(&v0_1.FullRead{Cursor: cursor}))
		if err != nil {
			t.Fatal(err)
		}
		return res.Msg
	}
	first := page("")
	if c.AwaitFullReadEnd(context.Background(), 100*time.Millisecond) {
		t.Fatal("the console took a read with pages to come as over")
	}
	// The connector carries out the page's record for longer than any quiet the console
	// could wait for, and asks for the next page.
	go func() {
		time.Sleep(700 * time.Millisecond)
		second := page(first.NextCursor)
		page(second.NextCursor)
	}()
	start := time.Now()
	if !c.AwaitFullReadEnd(context.Background(), 10*time.Second) {
		t.Fatal("the console never saw the last page")
	}
	if got := time.Since(start); got < 600*time.Millisecond {
		t.Fatalf("the console took the read as over after %v, before its last page", got)
	}
}
