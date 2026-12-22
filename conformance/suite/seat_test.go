// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"membcons.dev/connector/conformance/fixture"
	"membcons.dev/connector/protocol/v0_1"
)

const (
	givesBackCase = "connector-obligations/forget-gives-back-an-account-the-connection-did-not-make"
	unprovedCase  = "connector-obligations/unproved-identity-links-nothing"
)

// seat makes the reference connector one whose switch is a seat that sign-in requires, which
// going off takes and does nothing besides.
func seat(o *fixture.Options) { o.SwitchEndsNoWayIn, o.SignInRequiresTheSeat = true, true }

// seatAndMark is a seat that sign-in requires beside the mark on the password.
func seatAndMark(o *fixture.Options) { o.SignInRequiresTheSeat = true }

// seated is the driver of a connector whose sign-in requires the seat: it answers none to
// try-sign-in where the secret is good and only the seat refuses.
type seated struct{ *fixture.Connector }

func (d seated) TrySignIn(ctx context.Context, r *v0_1.Recipient, email, key string) (bool, error) {
	ok, err := d.Connector.TrySignIn(ctx, r, email, key)
	if err == nil && !ok && d.OnlyTheSeatRefuses(r, key) {
		return false, ErrSignInNeedsTheSwitch
	}
	return ok, err
}

func seatedDriver(c *fixture.Connector) Driver { return seated{c} }

// noTrySignIn is a driver that leaves try-sign-in out.
type noTrySignIn struct{ *fixture.Connector }

func (noTrySignIn) TrySignIn(context.Context, *v0_1.Recipient, string, string) (bool, error) {
	return false, ErrNoSignInCheck
}

// A seat or a role that sign-in requires leaves the person refused after a forget, which takes
// back what the connection gave: the driver answers none to try-sign-in and the case leaves the
// sign-in out, with a note. Such an application lets no stranger without the switch sign in, so
// that the driver answers none to claim-identity and that case is skipped.
func TestASeatThatSignInRequiresIsHeldToNoSignInItDoesNotGiveBack(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		for name, edit := range map[string]func(*fixture.Options){"seat": seat, "seat and mark": seatAndMark} {
			t.Run(tr+" "+name, func(t *testing.T) {
				t.Parallel()
				res := runCaseWith(t, tr, givesBackCase, fixture.Faults{}, seatedDriver, edit)
				if res.Outcome != Passed || !strings.Contains(res.Note, "sign-in was not checked after the forget") {
					t.Errorf("%s: %q: %s", res.Outcome, res.Note, res.Message)
				}
				res = runCaseWith(t, tr, unprovedCase, fixture.Faults{}, seatedDriver, edit)
				if res.Outcome != Skipped || !strings.Contains(res.Message, "cannot sign in") {
					t.Errorf("claim-identity: %s: %s", res.Outcome, res.Message)
				}
				group := func(id string) bool { return strings.HasPrefix(id, "connector-obligations/") && !longCases[id] }
				cfg, o, conn := startReference(t, tr, group, fixture.Faults{}, edit)
				o.Driver = seated{conn}
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
				defer cancel()
				rep, err := Run(ctx, cfg, o)
				if err != nil {
					t.Fatal(err)
				}
				for _, r := range rep.Results {
					if r.Outcome == Failed {
						t.Errorf("%s: %s", r.ID, r.Message)
					}
				}
			})
		}
	}
}

// A lock left in place is a no and never a none, so that a connector that leaves its mark on
// after a forget fails beside a seat too. A driver without try-sign-in is judged by try-access,
// which has no none, and fails the case for such a switch.
func TestAnswerNoneToTrySignInIsNoWayPastALockLeftOn(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			locks := fixture.Faults{KeepsTheLockOfAnAccountItDidNotMakeOnForget: true}
			if res := runCaseWith(t, tr, givesBackCase, locks, seatedDriver, seatAndMark); res.Outcome != Failed || !strings.Contains(res.Message, "no longer worked") {
				t.Errorf("a lock left on: %s: %q: %s", res.Outcome, res.Note, res.Message)
			}
			res := runCaseWith(t, tr, givesBackCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return noTrySignIn{c} }, seat)
			if res.Outcome != Failed || !strings.Contains(res.Message, "no longer worked") {
				t.Errorf("no try-sign-in: %s: %s", res.Outcome, res.Message)
			}
		})
	}
}

// The request's answer none is read from a driver program and from a person at the keyboard.
func TestTrySignInReadsNoneAsTheSeatAlone(t *testing.T) {
	d := NewStdinDriver(strings.NewReader("none\n"), &strings.Builder{}, "group/case").(SignInChecker)
	if _, err := d.TrySignIn(context.Background(), &v0_1.Recipient{Kind: "person", Id: "p"}, "e", "k"); !errors.Is(err, ErrSignInNeedsTheSwitch) {
		t.Errorf("at the keyboard: %v", err)
	}
}
