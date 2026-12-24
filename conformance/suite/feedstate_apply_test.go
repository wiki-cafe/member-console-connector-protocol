// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"testing"
	"time"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// An `apply` item no poll was served yet is offered again behind the feed_position of a first
// page: the book the full read serves does not hold its record, so that a connector that reads
// the feed from the position would never be served it.
func TestAnApplyItemNobodyWasServedIsOfferedAgainBehindTheFirstPagesPosition(t *testing.T) {
	served := &feedEntry{seq: 1, id: "served", item: &v0_1.FeedItem{Op: decode.OpApply}, servedAt: time.Now()}
	waiting := &feedEntry{seq: 2, id: "waiting", item: &v0_1.FeedItem{Op: decode.OpApply}}
	f := &feedState{seq: 2, entries: []*feedEntry{served, waiting}}
	position := f.positionBeforeTheRead()
	f.offerAgainUnserved(position)
	if waiting.seq <= position || f.seq != waiting.seq {
		t.Errorf("the item nobody was served is at %d with the head at %d, not behind the position %d", waiting.seq, f.seq, position)
	}
	if served.seq != 1 {
		t.Errorf("the item that was served moved to %d", served.seq)
	}
}

// Where a request that still waits holds the position back, the items after it move behind the
// ones offered again: an older record of a recipient never follows a newer one.
func TestTheItemsOfferedAgainKeepTheOrderOfTheFeed(t *testing.T) {
	older := &feedEntry{seq: 1, id: "older", item: &v0_1.FeedItem{Op: decode.OpApply}}
	readBack := &feedEntry{seq: 2, id: "read-back", item: &v0_1.FeedItem{Op: decode.OpReadBack}}
	newer := &feedEntry{seq: 3, id: "newer", item: &v0_1.FeedItem{Op: decode.OpApply}}
	f := &feedState{seq: 3, entries: []*feedEntry{older, readBack, newer}}
	position := f.positionBeforeTheRead()
	f.offerAgainUnserved(position)
	last := position
	for i, want := range []*feedEntry{older, readBack, newer} {
		if f.entries[i] != want || want.seq <= last {
			t.Errorf("item %d of the feed is %s at %d, after position %d; want %s", i, f.entries[i].id, f.entries[i].seq, last, want.id)
		}
		last = want.seq
	}
}

// With no item missed, the feed stays as it is: a request that waits keeps its number.
func TestAFeedThatMissedNoItemStaysAsItIs(t *testing.T) {
	answered := &feedEntry{seq: 1, id: "answered", item: &v0_1.FeedItem{Op: decode.OpApply}, servedAt: time.Now(), answered: true}
	readBack := &feedEntry{seq: 2, id: "read-back", item: &v0_1.FeedItem{Op: decode.OpReadBack}}
	newer := &feedEntry{seq: 3, id: "newer", item: &v0_1.FeedItem{Op: decode.OpApply}}
	f := &feedState{seq: 3, entries: []*feedEntry{answered, readBack, newer}}
	f.offerAgainUnserved(f.positionBeforeTheRead())
	if f.seq != 3 || readBack.seq != 2 || newer.seq != 3 {
		t.Errorf("the feed moved: head %d, read-back %d, newer %d", f.seq, readBack.seq, newer.seq)
	}
}
