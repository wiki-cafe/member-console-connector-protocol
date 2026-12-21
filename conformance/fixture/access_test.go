// SPDX-License-Identifier: Apache-2.0

package fixture

import (
	"context"
	"strings"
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
	id, err := a.AccountID("c", r, "p1@x.invalid")
	if err != nil {
		t.Fatal(err)
	}
	if !a.Act(id, PersonSwitch, session) {
		t.Error("the session does not work while the switch is on")
	}
	if fresh, ok := a.SignIn(id, PersonSwitch, secret); !ok || !a.Act(id, PersonSwitch, fresh) {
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
	if a.Act(id, PersonSwitch, session) {
		t.Error("the session still works with the switch off")
	}
	if _, ok := a.SignIn(id, PersonSwitch, secret); ok {
		t.Error("a fresh sign-in still works with the switch off")
	}
	if _, err := app.Carry(ctx, r, on); err != nil {
		t.Fatal(err)
	}
	if a.Act(id, PersonSwitch, session) {
		t.Error("an ended session works again with the switch back on")
	}
	if fresh, ok := a.SignIn(id, PersonSwitch, secret); !ok || !a.Act(id, PersonSwitch, fresh) {
		t.Error("a fresh sign-in does not work with the switch back on")
	}
	if _, ok := a.SignIn(id, PersonSwitch, "not-the-secret"); ok {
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
			if _, err := app.Link(ctx, r, applyloop.Identity{Email: "p1@x.invalid"}, []decode.Entry{on}); err != nil {
				t.Fatal(err)
			}
			if _, err := app.Carry(ctx, r, on); err != nil {
				t.Fatal(err)
			}
			secret, session, err := a.OpenAccess("c", r, "", PersonSwitch)
			if err != nil {
				t.Fatal(err)
			}
			id, err := a.AccountID("c", r, "")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := app.Carry(ctx, r, decode.Entry{Kind: decode.KindSwitch, Key: PersonSwitch}); err != nil {
				t.Fatal(err)
			}
			if got := a.Act(id, PersonSwitch, session); got != tc.keepsSessions {
				t.Errorf("the session works = %v, want %v", got, tc.keepsSessions)
			}
			_, signedIn := a.SignIn(id, PersonSwitch, secret)
			if signedIn != tc.keepsPassword {
				t.Errorf("a fresh sign-in with the password works = %v, want %v", signedIn, tc.keepsPassword)
			}
		})
	}
}

// A person with access finds the account by the email the record carried, and, for a workspace,
// whose record carries no identity, by the recipient. A record for a person that carries no
// identity item links no account and makes none.
func TestAnAccountLinkedWithoutItsIdentityIsFoundByTheRecipient(t *testing.T) {
	ctx := context.Background()
	a := NewApplication()
	app := a.forConnection("c", false, false, false)
	on := decode.Entry{Kind: decode.KindSwitch, Key: WorkspaceSwitch, Granted: true}
	r1 := &v0_1.Recipient{Kind: decode.RecipientPerson, Id: "p1"}
	r2 := &v0_1.Recipient{Kind: decode.RecipientWorkspace, Id: "w2"}
	r3 := &v0_1.Recipient{Kind: decode.RecipientPerson, Id: "p3"}
	if _, err := app.Link(ctx, r1, applyloop.Identity{Email: "p1@x.invalid"}, []decode.Entry{on}); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Link(ctx, r2, applyloop.Identity{}, []decode.Entry{on}); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Carry(ctx, r2, on); err != nil {
		t.Fatal(err)
	}
	if n := a.Held("c", r2, "", WorkspaceSwitch); n != 1 {
		t.Errorf("the workspace's account counts %d for its recipient", n)
	}
	res, err := app.Link(ctx, r3, applyloop.Identity{}, []decode.Entry{on})
	if err != nil || res.Link != applyloop.Unlinked || a.Accounts("c") != 2 {
		t.Errorf("a record for a person with no identity item: %v, %v, %d accounts", res, err, a.Accounts("c"))
	}
}

// A switch that goes off locks the password by marking its own field, and the mark names the
// connection, the recipient's identifier and whether the connection made the account; coming
// back on takes off the connection's own mark and nothing else, so that a lock an
// administrator put there, or another connection's mark, stays.
func TestAPasswordIsLockedByAMarkInItsOwnFieldAndOnlyTheConnectionsOwnMarkIsLifted(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name        string
		withoutMade bool
		wantInMark  string
	}{
		{"with whether it made the account", false, markMade},
		{"without it", true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := NewApplication()
			r := &v0_1.Recipient{Kind: decode.RecipientPerson, Id: "p1"}
			on := decode.Entry{Kind: decode.KindSwitch, Key: PersonSwitch, Granted: true}
			off := decode.Entry{Kind: decode.KindSwitch, Key: PersonSwitch}
			app := a.forMarkingConnection("c", false, false, false, tc.withoutMade, false, false, false)
			if _, err := app.Link(ctx, r, applyloop.Identity{Email: "p1@x.invalid"}, []decode.Entry{on}); err != nil {
				t.Fatal(err)
			}
			if _, err := app.Carry(ctx, r, on); err != nil {
				t.Fatal(err)
			}
			secret, _, err := a.OpenAccess("c", r, "p1@x.invalid", PersonSwitch)
			if err != nil {
				t.Fatal(err)
			}
			field := func() string { return a.accounts[accountKey("c", r)].access[PersonSwitch].secret }
			if _, err := app.Carry(ctx, r, off); err != nil {
				t.Fatal(err)
			}
			prefix := markPrefix("c", r)
			if !strings.HasPrefix(field(), prefix) || !strings.HasSuffix(field(), secret) {
				t.Fatalf("the field is %q, want the connection's mark in front of the password", field())
			}
			if strings.HasPrefix(field()[len(prefix):], markMade) != (tc.wantInMark != "") {
				t.Errorf("the mark %q: whether the connection made the account is %q", field(), tc.wantInMark)
			}
			// A repeat of the record marks nothing twice.
			if _, err := app.Carry(ctx, r, off); err != nil {
				t.Fatal(err)
			}
			if strings.Count(field(), "!mc-") != 1 {
				t.Errorf("a repeat marked the field again: %q", field())
			}
			// Another connection's mark and an administrator's lock stay when this connection
			// turns the switch on.
			other := markPrefix("other", r)
			a.accounts[accountKey("c", r)].access[PersonSwitch].secret = other + field()
			if _, err := app.Carry(ctx, r, on); err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(field(), other) {
				t.Errorf("another connection's mark was taken off: %q", field())
			}
			a.accounts[accountKey("c", r)].access[PersonSwitch].secret = "!" + secret
			if _, err := app.Carry(ctx, r, off); err != nil {
				t.Fatal(err)
			}
			if _, err := app.Carry(ctx, r, on); err != nil {
				t.Fatal(err)
			}
			if field() != "!"+secret {
				t.Errorf("an administrator's lock did not stay: %q", field())
			}
		})
	}
}

// An account is found again by the application's own identifier once a forget has taken the
// email address off and moved the account out of the connector's link.
func TestAnAccountIsFoundByItsIdentifierAfterAForget(t *testing.T) {
	ctx := context.Background()
	a := NewApplication()
	a.onForget = decode.OnForgetDetach
	r := &v0_1.Recipient{Kind: decode.RecipientPerson, Id: "p1"}
	on := decode.Entry{Kind: decode.KindSwitch, Key: PersonSwitch, Granted: true}
	app := a.forConnection("c", false, false, false)
	if _, err := app.Link(ctx, r, applyloop.Identity{Email: "p1@x.invalid"}, []decode.Entry{on}); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Carry(ctx, r, on); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.OpenAccess("c", r, "p1@x.invalid", PersonSwitch); err != nil {
		t.Fatal(err)
	}
	id, err := a.AccountID("c", r, "p1@x.invalid")
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Forget(ctx, r); err != nil {
		t.Fatal(err)
	}
	if got := a.AccountState(id); got != AccountAnonymous {
		t.Errorf("the account after a forget under detach is %s", got)
	}
	if a.byID(id) == nil || a.byID("account-nobody") != nil || a.byID("") != nil {
		t.Error("the account is not found by its identifier, or one is found that does not exist")
	}
}
