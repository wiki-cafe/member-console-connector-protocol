// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bufio"
	"context"
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"membcons.dev/connector/conformance/fixture"
	"membcons.dev/connector/protocol/v0_1"
)

const (
	forgetMadeCase     = "connector-obligations/forget-applies-the-declared-value-to-an-account-the-connection-made"
	forgetHandmadeCase = "connector-obligations/forget-gives-back-an-account-the-connection-did-not-make"
)

// onForget returns a copy of the reference manifest that declares a value for a forget.
func onForget(value string) func(*fixture.Options) {
	return func(o *fixture.Options) {
		m := proto.Clone(fixture.Manifest()).(*v0_1.Manifest)
		m.OnForget.Value = value
		o.Manifest = m
	}
}

// A correct connector passes both cases of a forget under each value of the manifest and
// each transport; under `unlink`, which a connector that makes no accounts keeps, the case
// of the account the connection made is skipped and says why, and the case of the account
// made by hand still runs.
func TestACorrectConnectorPassesTheCasesOfAForgetUnderEachValue(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		for _, value := range []string{"delete", "detach", "unlink"} {
			t.Run(tr+" "+value, func(t *testing.T) {
				t.Parallel()
				made := runCaseWith(t, tr, forgetMadeCase, fixture.Faults{}, nil, onForget(value))
				if value == "unlink" {
					if made.Outcome != Skipped || !strings.Contains(made.Message, "on_forget unlink") || !strings.Contains(made.Message, "makes no accounts") {
						t.Errorf("the case of the account made: %s: %s", made.Outcome, made.Message)
					}
				} else if made.Outcome != Passed {
					t.Errorf("the case of the account made: %s: %s", made.Outcome, made.Message)
				}
				if hand := runCaseWith(t, tr, forgetHandmadeCase, fixture.Faults{}, nil, onForget(value)); hand.Outcome != Passed {
					t.Errorf("the case of the account made by hand: %s: %s", hand.Outcome, hand.Message)
				}
			})
		}
	}
}

// Each connector that forgets wrongly fails the case that sees it, with the reason.
func TestAConnectorThatForgetsWronglyFailsTheCaseOfTheAccount(t *testing.T) {
	for _, tc := range []struct {
		name   string
		id     string
		value  string
		faults fixture.Faults
		want   string
	}{
		{"deletes the account it did not make", forgetHandmadeCase, "delete", fixture.Faults{DeletesAnAccountItDidNotMakeOnForget: true}, "is gone after a forget"},
		{"deletes the account it did not make, under detach", forgetHandmadeCase, "detach", fixture.Faults{DeletesAnAccountItDidNotMakeOnForget: true}, "is gone after a forget"},
		{"leaves the lock on the account it did not make", forgetHandmadeCase, "detach", fixture.Faults{KeepsTheLockOfAnAccountItDidNotMakeOnForget: true}, "no longer worked"},
		{"keeps the account it made under delete", forgetMadeCase, "delete", fixture.Faults{KeepsTheAccountItMadeWhereOnForgetIsDelete: true}, "still holds the account"},
		{"keeps the identity of the account it detaches", forgetMadeCase, "detach", fixture.Faults{KeepsTheIdentityOfTheAccountItDetaches: true}, "carries none of the person's identity"},
		{"leaves the account it detaches open", forgetMadeCase, "detach", fixture.Faults{LeavesTheAccountItDetachesOpen: true}, "closes every way into the account"},
		{"deletes the account it was to detach", forgetMadeCase, "detach", fixture.Faults{DeletesAnAccountItDidNotMakeOnForget: true}, "account is gone"},
		{"detaches the account it did not make", forgetHandmadeCase, "detach", fixture.Faults{DetachesAnAccountItDidNotMakeOnForget: true}, "no value detaches it"},
		{"detaches the account it did not make, under delete", forgetHandmadeCase, "delete", fixture.Faults{DetachesAnAccountItDidNotMakeOnForget: true}, "no value detaches it"},
		{"marks a lock without whether it made the account", forgetMadeCase, "delete", fixture.Faults{LeavesOutOfTheMarkWhetherItMadeTheAccount: true}, "still holds the account"},
	} {
		for _, tr := range []string{Push, Pull} {
			t.Run(tr+" "+tc.name, func(t *testing.T) {
				t.Parallel()
				res := runCaseWith(t, tr, tc.id, tc.faults, nil, onForget(tc.value))
				if res.Outcome != Failed || !strings.Contains(res.Message, tc.want) || res.MessageSent == "" {
					t.Errorf("%s: %s", res.Outcome, res.Message)
				}
			})
		}
	}
}

// A driver that cannot say what the application holds of an account fails both cases, and
// one that lacks what the case of the account made by hand asks for fails it.
func TestADriverThatCannotInspectAnAccountFailsTheCasesOfAForget(t *testing.T) {
	for _, id := range []string{forgetMadeCase, forgetHandmadeCase} {
		res := runCaseWith(t, Push, id, fixture.Faults{}, func(c *fixture.Connector) Driver {
			return withoutInspector{Driver: c, AccessChecker: c, AccountMaker: c}
		})
		if res.Outcome != Failed || !strings.Contains(res.Message, "cannot say what the application holds of an account after a forget") {
			t.Errorf("%s: %s: %s", id, res.Outcome, res.Message)
		}
	}
	res := runCaseWith(t, Push, forgetHandmadeCase, fixture.Faults{}, func(c *fixture.Connector) Driver {
		return withoutMaker{Driver: c, AccessChecker: c, AccountInspector: c}
	})
	if res.Outcome != Failed || !strings.Contains(res.Message, "cannot make an account in the application by hand") {
		t.Errorf("%s: %s", res.Outcome, res.Message)
	}
}

type withoutInspector struct {
	Driver
	AccessChecker
	AccountMaker
}

type withoutMaker struct {
	Driver
	AccessChecker
	AccountInspector
}

// A state the driver answers outside the three the case knows is no state.
func TestTheAuthorAnswersWhatTheApplicationHoldsOfAnAccountWithOneWord(t *testing.T) {
	var _ AccountInspector = stdinDriver{}
	r := &v0_1.Recipient{Kind: "person", Id: "p"}
	for _, tc := range []struct {
		lines string
		want  string
		ok    bool
	}{
		{"gone\n", AccountGone, true}, {" Identified \n", AccountIdentified, true}, {"anonymous\n", AccountAnonymous, true},
		{"deleted\nanonymous\n", AccountAnonymous, true}, {"skip\n", "", false}, {"", "", false},
	} {
		d := stdinDriver{in: bufio.NewReader(strings.NewReader(tc.lines)), caseID: "x/y"}
		got, err := d.AccountState(context.Background(), r, "p@x.invalid", "k")
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("%q: %q, %v", tc.lines, got, err)
		}
		if err != nil && (errors.Is(err, ErrNotApplicable) || !strings.HasPrefix(err.Error(), "the case could not be run")) {
			t.Errorf("%q: %v", tc.lines, err)
		}
	}
}
