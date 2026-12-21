// SPDX-License-Identifier: Apache-2.0

package fixture

import (
	"context"
	"testing"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/applyloop"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// A connector finds an account by an address only in a field its holder cannot set without proof.
// A stranger who set a username and an unconfirmed address to a member's address is found by
// neither, the application refuses the connector a second account under the username, and the
// answer is `unlinked` with nothing changed; where the application lets a second account take the
// username, the member gets an account of their own.
func TestAStrangerWhoClaimedAMembersAddressIsNotLinkedAndTheMemberIsAnsweredUnlinked(t *testing.T) {
	ctx := context.Background()
	on := decode.Entry{Kind: decode.KindSwitch, Key: PersonSwitch, Granted: true}
	for name, tc := range map[string]struct {
		rules identityRules
		want  applyloop.Link
	}{
		"usernames are unique":     {identityRules{}, applyloop.Unlinked},
		"usernames are not unique": {identityRules{usernamesNotUnique: true}, applyloop.Linked},
		"it matches the username":  {identityRules{matchesUsername: true}, applyloop.Linked},
		"it matches the pending":   {identityRules{matchesPending: true}, applyloop.Linked},
	} {
		t.Run(name, func(t *testing.T) {
			a := NewApplication()
			a.rules = tc.rules
			stranger := &v0_1.Recipient{Kind: decode.RecipientPerson, Id: "s1"}
			member := &v0_1.Recipient{Kind: decode.RecipientPerson, Id: "m1"}
			if _, _, _, err := a.ClaimIdentity("c", stranger, "m1@x.invalid", PersonSwitch); err != nil {
				t.Fatal(err)
			}
			app := a.forConnection("c", false, false, false)
			res, err := app.Link(ctx, member, applyloop.Identity{Email: "m1@x.invalid"}, []decode.Entry{on})
			if err != nil || res.Link != tc.want {
				t.Fatalf("Link = %v, %v, want %v", res, err, tc.want)
			}
			if tc.want == applyloop.Unlinked && a.Accounts("c") != 0 {
				t.Errorf("the connector made %d accounts for a record it answered unlinked", a.Accounts("c"))
			}
		})
	}
}

// A record that carries no identity item links no account and makes none, unless the recipient is
// linked already; the faults fail or make an account.
func TestARecordWithoutAnEmailIsAnsweredUnlinkedAndLinksNoAccountUnlessTheRecipientIsLinked(t *testing.T) {
	ctx := context.Background()
	on := decode.Entry{Kind: decode.KindSwitch, Key: PersonSwitch, Granted: true}
	r := &v0_1.Recipient{Kind: decode.RecipientPerson, Id: "p1"}
	a := NewApplication()
	app := a.forConnection("c", false, false, false)
	if res, err := app.Link(ctx, r, applyloop.Identity{}, []decode.Entry{on}); err != nil || res.Link != applyloop.Unlinked || a.Accounts("c") != 0 {
		t.Errorf("a fresh person without an email: %v, %v, %d accounts", res, err, a.Accounts("c"))
	}
	if res, err := app.Link(ctx, r, applyloop.Identity{Email: "p1@x.invalid"}, []decode.Entry{on}); err != nil || res.Link != applyloop.Linked {
		t.Fatalf("with an email: %v, %v", res, err)
	}
	if res, err := app.Link(ctx, r, applyloop.Identity{}, []decode.Entry{on}); err != nil || res.Link != applyloop.Linked {
		t.Errorf("a linked person, a record without an email: %v, %v", res, err)
	}
	a2 := NewApplication()
	a2.rules = identityRules{failsWithoutEmail: true}
	if _, err := a2.forConnection("c", false, false, false).Link(ctx, r, applyloop.Identity{}, []decode.Entry{on}); err == nil {
		t.Error("a connector that fails a record without an email did not")
	}
	a3 := NewApplication()
	a3.rules = identityRules{makesWithoutEmail: true}
	if res, err := a3.forConnection("c", false, false, false).Link(ctx, r, applyloop.Identity{}, []decode.Entry{on}); err != nil || res.Link != applyloop.Linked {
		t.Errorf("a connector that makes an account for a record without an email: %v, %v", res, err)
	}
}
