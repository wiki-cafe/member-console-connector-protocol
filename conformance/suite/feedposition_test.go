// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"testing"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// The first page of a full read gives the feed's head, or the position before the first item
// of another operation than `apply` that still waits for its answer (spec/transports.md,
// "The paged full read"): the read carries records, and a record item is no reason to hold
// the position back.
func TestTheFirstPageGivesAPositionBeforeAnItemOfAnotherOperationThatWaits(t *testing.T) {
	var f feedState
	add := func(id, op string) {
		f.seq++
		f.entries = append(f.entries, &feedEntry{seq: f.seq, id: id, item: &v0_1.FeedItem{Id: id, Op: op}})
	}
	answer := func(id string) {
		for _, e := range f.entries {
			if e.id == id {
				e.answered = true
			}
		}
	}
	if got := f.positionBeforeTheRead(); got != 0 {
		t.Fatalf("an empty feed gives %d, want 0", got)
	}
	add("a1", decode.OpApply)
	add("a2", decode.OpApply)
	if got := f.positionBeforeTheRead(); got != 2 {
		t.Fatalf("two record items that wait give %d, want the head, 2", got)
	}
	add("r1", decode.OpReadBack)
	add("a3", decode.OpApply)
	add("f1", decode.OpForget)
	if got := f.positionBeforeTheRead(); got != 2 {
		t.Fatalf("a read-back item at 3 that waits gives %d, want 2, the position before it", got)
	}
	answer("r1")
	if got := f.positionBeforeTheRead(); got != 4 {
		t.Fatalf("a forget item at 5 that waits, the read-back answered, gives %d, want 4", got)
	}
	answer("f1")
	add("x1", "an operation no version defines")
	if got := f.positionBeforeTheRead(); got != f.seq {
		t.Fatalf("an answered feed and an item of an undefined operation give %d, want the head, %d", got, f.seq)
	}
}
