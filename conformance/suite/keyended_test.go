// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"testing"
	"time"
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
