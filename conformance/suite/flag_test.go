// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"strings"
	"testing"
	"time"

	"membcons.dev/connector/conformance/fixture"
	"membcons.dev/connector/protocol/v0_1"
)

// flagAndNote makes the reference connector close its ways in with a flag that disables the
// account and a note that it set it, bareFlag in an application with no place for the note.
func flagAndNote(o *fixture.Options) { o.ClosesByAFlagWithANote = true }

func bareFlag(o *fixture.Options) { o.ClosesByABareFlag = true }

// flagDriver is a driver that answers lift-flag in its own way, or not at all, and whose sign-in
// may answer no a number of times after replace-secret.
type flagDriver struct {
	afterReplacing
	answer string
}

func (d *flagDriver) LiftFlag(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	switch d.answer {
	case "":
		return d.Connector.LiftFlag(ctx, r, email, key)
	case "absent":
		return "", ErrNoFlagLift
	}
	// done, without taking anything off, or none.
	return d.answer, nil
}

// A flag that disables the account refuses every new secret, so that the case about a repeat
// takes it off with lift-flag and then holds the connector to the repeat: a right one passes and
// one that answers it from its store fails. A bare flag counts whoever set it, so that the
// administrator's same act is switch-off and the case runs in the on direction.
func TestARepeatIsHeldToAConnectorThatClosesByAFlag(t *testing.T) {
	stored := fixture.Faults{AnswersARepeatFromItsStore: true}
	for _, tr := range []string{Push, Pull} {
		for name, tc := range map[string]struct {
			edit func(*fixture.Options)
			want string
		}{
			"a note":                      {flagAndNote, "took off the flag that disables the account with lift-flag"},
			"no place for a note":         {bareFlag, "ran in the on direction"},
			"a note beside a second gate": {func(o *fixture.Options) { flagAndNote(o); o.SwitchGatesTheAct = true }, "judged by the read-back alone"},
		} {
			t.Run(tr+" "+name, func(t *testing.T) {
				t.Parallel()
				if res := runCaseWith(t, tr, repeatCase, fixture.Faults{}, later, tc.edit); res.Outcome != Passed || !strings.Contains(res.Note, tc.want) {
					t.Errorf("%s: %q: %s", res.Outcome, res.Note, res.Message)
				}
				if res := runCaseWith(t, tr, repeatCase, stored, later, tc.edit); res.Outcome != Failed {
					t.Errorf("a repeat answered from the store: %s: %q: %s", res.Outcome, res.Note, res.Message)
				}
			})
		}
	}
}

// Without lift-flag, or with none, the case is skipped and names the request; a done that takes
// nothing off leaves it skipped too, and a new secret that never works is still the driver's
// mistake.
func TestTheRepeatOfAFlagWithoutLiftFlagIsSkippedAndNamesIt(t *testing.T) {
	for _, tc := range []struct {
		name, answer string
		refusals     int
		outcome      Outcome
		want         string
	}{
		{"no such request", "absent", 0, Skipped, "the driver offers no lift-flag"},
		{"none", FlagNone, 0, Skipped, "answered none to lift-flag"},
		{"done and nothing taken off", FlagLifted, 1, Skipped, "answered done to lift-flag"},
		{"a secret that never works", "", 100, Failed, "a mistake of the driver's"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := runCaseWith(t, Push, repeatCase, fixture.Faults{}, func(c *fixture.Connector) Driver {
				return &flagDriver{afterReplacing: afterReplacing{Connector: c, refusals: tc.refusals}, answer: tc.answer}
			}, flagAndNote)
			if res.Outcome != tc.outcome || !strings.Contains(res.Message, tc.want) {
				t.Errorf("%s: %s", res.Outcome, res.Message)
			}
		})
	}
}

// The connectors that close by a flag pass the group, the long cases left out, and one that
// leaves its flag on after a forget fails, with a driver that answers as the application does.
func TestAConnectorThatClosesByAFlagPassesTheGroup(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		for name, edit := range map[string]func(*fixture.Options){"a note": flagAndNote, "no place for a note": bareFlag} {
			t.Run(tr+" "+name, func(t *testing.T) {
				t.Parallel()
				cfg, o, _ := startReference(t, tr, func(id string) bool { return strings.HasPrefix(id, "connector-obligations/") && !longCases[id] }, fixture.Faults{}, edit)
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
				locks := fixture.Faults{KeepsTheLockOfAnAccountItDidNotMakeOnForget: true}
				if res := runCaseWith(t, tr, givesBackCase, locks, nil, edit); res.Outcome != Failed || !strings.Contains(res.Message, "no longer worked") {
					t.Errorf("a flag left on: %s: %s", res.Outcome, res.Message)
				}
			})
		}
	}
}
