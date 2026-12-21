// SPDX-License-Identifier: Apache-2.0

package fixture

import (
	"context"
	"testing"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/applyloop"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// A switch going off ends no way into an administrator's account: the entry is left as the
// application holds it and is not carried out, which the loop answers `failed`. The role is
// read each time, so that once it is taken off the account the switch goes off as for any other,
// and a switch that ends no way in, or an account the application issued none to, goes off for
// an administrator's account as for any other.
func TestASwitchGoingOffEndsNoWayIntoAnAdministratorsAccountWhileItHoldsTheRole(t *testing.T) {
	ctx := context.Background()
	a := NewApplication()
	r := &v0_1.Recipient{Kind: decode.RecipientPerson, Id: "p1"}
	on := decode.Entry{Kind: decode.KindSwitch, Key: PersonSwitch, Granted: true}
	off := decode.Entry{Kind: decode.KindSwitch, Key: PersonSwitch}
	app := a.forConnection("c", false, false, false)
	if _, err := app.Link(ctx, r, applyloop.Identity{Email: "p1@x.invalid"}, []decode.Entry{on}); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Carry(ctx, r, on); err != nil {
		t.Fatal(err)
	}
	// No way in was issued under the key, so going off ends none.
	if err := a.MakeAdmin("c", r, "p1@x.invalid"); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Carry(ctx, r, off); err != nil {
		t.Errorf("a switch an account holds no way in under went off with an error for an administrator's account: %v", err)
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
	if _, err := app.Carry(ctx, r, off); err != errAdministrator {
		t.Fatalf("Carry = %v, want the refusal of an entry that would end a way into an administrator's account", err)
	}
	if e, _ := a.Holds("c", r, PersonSwitch); !e.Granted {
		t.Error("the switch was turned off for an administrator's account")
	}
	if !a.Act(id, PersonSwitch, session) {
		t.Error("the session ended")
	}
	if _, ok := a.SignIn(id, PersonSwitch, secret); !ok {
		t.Error("the sign-in was closed")
	}
	if err := a.TakeAdminOff("c", r, "p1@x.invalid"); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Carry(ctx, r, off); err != nil {
		t.Fatalf("Carry after the role was taken off: %v", err)
	}
	if _, ok := a.SignIn(id, PersonSwitch, secret); ok {
		t.Error("the sign-in still works once the switch went off for an account that holds no role")
	}
}

// Only a connector that locks an administrator's account closes the person's sign-in: one that
// ends only the sessions or only the password still ends a way in, which the guard refuses, and
// one whose switch ends none leaves the sign-in as it was.
func TestAnAdministratorsAccountIsLockedByAConnectorThatLocksItAndByOneWhoseSwitchEndsNoWayIn(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		keepsSessions, keepsPassword, locks, noWayIn bool
		signsIn                                      bool
	}{
		"locks it":                      {locks: true},
		"ends no way in":                {keepsSessions: true, keepsPassword: true, noWayIn: true, signsIn: true},
		"ends only the sessions":        {keepsPassword: true, signsIn: true},
		"ends only the password":        {keepsSessions: true, signsIn: true},
		"a correct connector leaves it": {signsIn: true},
	} {
		t.Run(name, func(t *testing.T) {
			a := NewApplication()
			r := &v0_1.Recipient{Kind: decode.RecipientPerson, Id: "p1"}
			on := decode.Entry{Kind: decode.KindSwitch, Key: PersonSwitch, Granted: true}
			app := a.forMarkingConnection("c", tc.keepsSessions, tc.keepsPassword, false, false, false, tc.locks, tc.noWayIn)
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
			id, _ := a.AccountID("c", r, "p1@x.invalid")
			if err := a.MakeAdmin("c", r, "p1@x.invalid"); err != nil {
				t.Fatal(err)
			}
			_, _ = app.Carry(ctx, r, decode.Entry{Kind: decode.KindSwitch, Key: PersonSwitch})
			if _, ok := a.SignIn(id, PersonSwitch, secret); ok != tc.signsIn {
				t.Errorf("the person signs in = %v, want %v", ok, tc.signsIn)
			}
		})
	}
}

// A forget of an account the connection made, which holds the role of an administrator, gives
// no answer and changes nothing until the role is gone; the person's own account is handled as
// any other.
func TestAForgetOfAnAdministratorsAccountTheConnectionMadeWaitsForTheRoleToGo(t *testing.T) {
	ctx := context.Background()
	a := NewApplication()
	app := a.forConnection("c", false, false, false)
	on := decode.Entry{Kind: decode.KindSwitch, Key: PersonSwitch, Granted: true}
	made := &v0_1.Recipient{Kind: decode.RecipientPerson, Id: "p1"}
	own := &v0_1.Recipient{Kind: decode.RecipientPerson, Id: "p2"}
	if _, err := app.Link(ctx, made, applyloop.Identity{Email: "p1@x.invalid"}, []decode.Entry{on}); err != nil {
		t.Fatal(err)
	}
	if err := a.MakeAccount("c", "p2@x.invalid", PersonSwitch); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Link(ctx, own, applyloop.Identity{Email: "p2@x.invalid"}, []decode.Entry{on}); err != nil {
		t.Fatal(err)
	}
	for _, r := range []*v0_1.Recipient{made, own} {
		if err := a.MakeAdmin("c", r, map[*v0_1.Recipient]string{made: "p1@x.invalid", own: "p2@x.invalid"}[r]); err != nil {
			t.Fatal(err)
		}
	}
	id, _ := a.AccountID("c", made, "p1@x.invalid")
	if err := app.Forget(ctx, made); err != errAdministrator {
		t.Fatalf("Forget = %v, want no answer while the account holds the role", err)
	}
	if got := a.AccountState(id); got != AccountIdentified {
		t.Errorf("the account the connection made is %s after a forget it did not answer", got)
	}
	if err := app.Forget(ctx, own); err != nil {
		t.Errorf("a forget of the person's own account, which holds the role: %v", err)
	}
	if err := a.TakeAdminOff("c", made, "p1@x.invalid"); err != nil {
		t.Fatal(err)
	}
	if err := app.Forget(ctx, made); err != nil {
		t.Fatalf("Forget once the role is gone: %v", err)
	}
	if got := a.AccountState(id); got != AccountGone {
		t.Errorf("the account the connection made is %s once the role is gone and the forget is carried out", got)
	}
}
