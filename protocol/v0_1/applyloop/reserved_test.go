// SPDX-License-Identifier: Apache-2.0

package applyloop_test

import (
	"context"
	"testing"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/applyloop"
)

// A reserved recipient's record lists a key for nobody else: a member's record that
// leaves the key out, sent after it, changes nothing under that key, while the reserved
// recipient's own later record that leaves it out reads it as not held.
func TestAReservedRecipientsRecordListsAKeyForNobodyElse(t *testing.T) {
	a := newApp()
	l := newLoop(a, applyloop.NewMemoryStore())
	member := &v0_1.Recipient{Kind: "workspace", Id: "ws-member"}
	reserved := &v0_1.Recipient{Kind: "workspace", Id: applyloop.ReservedWorkspace, OrganizationId: applyloop.ReservedOrganization}
	mustApply(t, l, record(member, 7, "h", on("hosting")))
	mustApply(t, l, record(reserved, 1, "r", on("hosting"), limit("sites", 3), on("other")))
	mustApply(t, l, record(member, 7, "h", on("hosting")))
	for _, key := range []string{"sites", "other"} {
		if e, carried := a.holds["ws-member"][key]; carried {
			t.Errorf("%s was carried out for the member as %+v, though only a reserved recipient's record had listed it", key, e)
		}
	}
	mustApply(t, l, record(reserved, 2, "r2", on("hosting")))
	mustApply(t, l, record(reserved, 3, "r3", on("hosting")))
	items, _, err := l.ReadBack(context.Background(), "", 10)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, it := range items {
		if it.Recipient.GetId() != applyloop.ReservedWorkspace {
			continue
		}
		for _, e := range it.Entitlements {
			switch {
			case e.Key == "sites" && e.GetLimit() == 0 && e.Limit != nil:
				seen++
			case e.Key == "other" && !e.GetGranted() && e.Granted != nil:
				seen++
			}
		}
	}
	if seen != 2 {
		t.Errorf("the reserved recipient reads the two keys it listed before as not held %d times, not 2: %v", seen, items)
	}
}
