// SPDX-License-Identifier: Apache-2.0

package fixture

import (
	"context"
	"testing"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/applyloop"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// The application the reference connector stands in front of issues an application
// password and a session for a switch that is on. A connector that turns the switch off
// ends the session and the password, and one that turns it on again lets the person sign
// in again with the password that was kept and not with the session that was ended. The
// held count is the account the key made, and shows neither state; a key that made nothing
// counts nothing.
func TestASwitchGoingOffEndsTheSessionAndThePasswordAndOnAgainLetsThePasswordWork(t *testing.T) {
	ctx := context.Background()
	a := NewApplication()
	r := &v0_1.Recipient{Kind: decode.RecipientPerson, Id: "p1"}
	on := decode.Entry{Kind: decode.KindSwitch, Key: PersonSwitch, Granted: true}
	off := decode.Entry{Kind: decode.KindSwitch, Key: PersonSwitch}
	app := a.forConnection("c", false, false, false)
	if _, err := app.Link(ctx, r, applyloop.Identity{Email: "p1@x.invalid"}, []decode.Entry{on}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.OpenAccess("c", r, "p1@x.invalid", PersonSwitch); err == nil {
		t.Error("access was opened for a switch that was never carried out")
	}
	if _, err := app.Carry(ctx, r, on); err != nil {
		t.Fatal(err)
	}
	secret, session, err := a.OpenAccess("c", r, "p1@x.invalid", PersonSwitch)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Act("c", r, "p1@x.invalid", PersonSwitch, session) {
		t.Error("the session does not work while the switch is on")
	}
	if fresh, ok := a.SignIn("c", r, "p1@x.invalid", PersonSwitch, secret); !ok || !a.Act("c", r, "p1@x.invalid", PersonSwitch, fresh) {
		t.Error("a fresh sign-in does not work while the switch is on")
	}
	held := func() int64 { return a.Held("c", r, "p1@x.invalid", PersonSwitch) }
	if held() != 1 {
		t.Errorf("the account counts %d with the switch on", held())
	}
	if n := a.Held("c", r, "p1@x.invalid", WorkspaceLimit); n != 0 {
		t.Errorf("a key the account holds nothing for counts %d", n)
	}
	if _, err := app.Carry(ctx, r, off); err != nil {
		t.Fatal(err)
	}
	if held() != 1 {
		t.Errorf("the account counts %d with the switch off", held())
	}
	if a.Act("c", r, "p1@x.invalid", PersonSwitch, session) {
		t.Error("the session still works with the switch off")
	}
	if _, ok := a.SignIn("c", r, "p1@x.invalid", PersonSwitch, secret); ok {
		t.Error("a fresh sign-in still works with the switch off")
	}
	if _, err := app.Carry(ctx, r, on); err != nil {
		t.Fatal(err)
	}
	if a.Act("c", r, "p1@x.invalid", PersonSwitch, session) {
		t.Error("an ended session works again with the switch back on")
	}
	if fresh, ok := a.SignIn("c", r, "p1@x.invalid", PersonSwitch, secret); !ok || !a.Act("c", r, "p1@x.invalid", PersonSwitch, fresh) {
		t.Error("a fresh sign-in does not work with the switch back on")
	}
	if _, ok := a.SignIn("c", r, "p1@x.invalid", PersonSwitch, "not-the-secret"); ok {
		t.Error("a wrong secret signs in")
	}
}

// A connector that keeps a marker, or ends only half of the access, leaves the other half
// working with the switch off.
func TestAConnectorThatEndsHalfTheAccessLeavesTheOtherHalfWorking(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name                         string
		keepsSessions, keepsPassword bool
	}{{"marker", true, true}, {"only the sessions", false, true}, {"only the password", true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			a := NewApplication()
			r := &v0_1.Recipient{Kind: decode.RecipientPerson, Id: "p1"}
			on := decode.Entry{Kind: decode.KindSwitch, Key: PersonSwitch, Granted: true}
			app := a.forConnection("c", tc.keepsSessions, tc.keepsPassword, false)
			if _, err := app.Link(ctx, r, applyloop.Identity{}, []decode.Entry{on}); err != nil {
				t.Fatal(err)
			}
			if _, err := app.Carry(ctx, r, on); err != nil {
				t.Fatal(err)
			}
			secret, session, err := a.OpenAccess("c", r, "", PersonSwitch)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := app.Carry(ctx, r, decode.Entry{Kind: decode.KindSwitch, Key: PersonSwitch}); err != nil {
				t.Fatal(err)
			}
			if got := a.Act("c", r, "", PersonSwitch, session); got != tc.keepsSessions {
				t.Errorf("the session works = %v, want %v", got, tc.keepsSessions)
			}
			_, signedIn := a.SignIn("c", r, "", PersonSwitch, secret)
			if signedIn != tc.keepsPassword {
				t.Errorf("a fresh sign-in with the password works = %v, want %v", signedIn, tc.keepsPassword)
			}
		})
	}
}

// A person with access finds the account by the email the record carried, and, where the
// connector linked the account without the identity, so that no account carries the email,
// by the recipient.
func TestAnAccountLinkedWithoutItsIdentityIsFoundByTheRecipient(t *testing.T) {
	ctx := context.Background()
	a := NewApplication()
	app := a.forConnection("c", false, false, false)
	on := decode.Entry{Kind: decode.KindSwitch, Key: PersonSwitch, Granted: true}
	r1 := &v0_1.Recipient{Kind: decode.RecipientPerson, Id: "p1"}
	r2 := &v0_1.Recipient{Kind: decode.RecipientPerson, Id: "p2"}
	if _, err := app.Link(ctx, r1, applyloop.Identity{Email: "p1@x.invalid"}, []decode.Entry{on}); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Link(ctx, r2, applyloop.Identity{}, []decode.Entry{on}); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Carry(ctx, r2, on); err != nil {
		t.Fatal(err)
	}
	if n := a.Held("c", r2, "p2@x.invalid", PersonSwitch); n != 1 {
		t.Errorf("the account linked without its identity counts %d for its recipient", n)
	}
}
