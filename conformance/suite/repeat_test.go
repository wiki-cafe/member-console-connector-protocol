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

const repeatCase = "connector-obligations/repeat-carried-out-again-restores-the-record"

// membership makes the reference connector one whose switch closes no way in and gates the act,
// as a group's membership does: the administrator's same act is switch-off.
func membership(o *fixture.Options) { o.SwitchEndsNoWayIn, o.SwitchGatesTheAct = true, true }

// switchesOffLater is a driver that waits before it turns a switch off. A case run alone starts
// while the connector still reads every record after pairing, and that read, met later, would
// turn the switch on again before the case reads it back.
type switchesOffLater struct{ *fixture.Connector }

func (d switchesOffLater) SwitchOffDirectly(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	time.Sleep(time.Second)
	return d.Connector.SwitchOffDirectly(ctx, r, email, key)
}

func later(c *fixture.Connector) Driver { return switchesOffLater{c} }

// The reference connector and the one that locks both passwords by its marks read their switch
// from what closes the ways in: no act by hand reads as the switch being off, so the case about a
// repeat runs in the off direction, and the report says so. One whose switch closes no way in
// runs it in the on direction, and fails it where it answers the repeat from what it stored.
func TestAConnectorThatLocksByItsMarksRunsTheOffDirection(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			group := func(id string) bool { return strings.HasPrefix(id, "connector-obligations/") && !longCases[id] }
			for _, r := range runWith(t, tr, group, fixture.Faults{}, locksByItsMarks).Results {
				if r.Outcome == Failed {
					t.Errorf("%s: %s", r.ID, r.Message)
				}
			}
			for _, edits := range [][]func(*fixture.Options){nil, {locksByItsMarks}} {
				res := runCaseWith(t, tr, repeatCase, fixture.Faults{}, nil, edits...)
				if res.Outcome != Passed || !strings.Contains(res.Note, "ran in the off direction") {
					t.Errorf("%s: %q %s", res.Outcome, res.Note, res.Message)
				}
			}
			res := runCaseWith(t, tr, repeatCase, fixture.Faults{}, later, membership)
			if res.Outcome != Passed || !strings.Contains(res.Note, "ran in the on direction") {
				t.Errorf("a switch that closes no way in: %s: %q %s", res.Outcome, res.Note, res.Message)
			}
			if res = runCaseWith(t, tr, repeatCase, fixture.Faults{AnswersARepeatFromItsStore: true}, later, membership); res.Outcome != Failed {
				t.Errorf("a repeat answered from the store in the on direction: %s: %s", res.Outcome, res.Message)
			}
		})
	}
}

// afterReplacing is a driver whose sign-in answers no a number of times after replace-secret,
// and which may answer none to it.
type afterReplacing struct {
	*fixture.Connector
	none     bool
	refusals int
	replaced bool
}

func (d *afterReplacing) ReplaceSecret(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	if d.none {
		return SecretNone, nil
	}
	d.replaced = true
	return d.Connector.ReplaceSecret(ctx, r, email, key)
}

func (d *afterReplacing) TryAccess(ctx context.Context, r *v0_1.Recipient, email, key string, fresh bool) (bool, error) {
	if d.replaced && d.refusals > 0 {
		d.refusals--
		return false, nil
	}
	return d.Connector.TryAccess(ctx, r, email, key, fresh)
}

// In the off direction a new secret that is refused is not held against the connector without
// more. Where the read-back says on, the case goes on to the repeat. Where it says off and the
// secret works once the switch is on, something other than the secret refused it and the case is
// left out; where it still does not work, the driver fails it. A driver that answers none to
// replace-secret leaves the case out.
func TestTheOffDirectionOfARepeatTellsAGateFromADriversMistake(t *testing.T) {
	readsOff := fixture.Faults{ReadsOffWhileOneOfTwoWaysIsClosed: true}
	for _, tc := range []struct {
		name    string
		faults  fixture.Faults
		driver  afterReplacing
		outcome Outcome
		want    string
	}{
		{"something else refuses it", readsOff, afterReplacing{refusals: 1}, Skipped, "something other than the secret refused it"},
		{"a secret that never works", readsOff, afterReplacing{refusals: 100}, Failed, "a mistake of the driver's"},
		{"a secret refused and a switch read on", fixture.Faults{}, afterReplacing{refusals: 100}, Passed, ""},
		{"no secret to replace", fixture.Faults{}, afterReplacing{none: true}, Skipped, "to replace-secret"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := runCaseWith(t, Push, repeatCase, tc.faults, func(c *fixture.Connector) Driver {
				d := tc.driver
				d.Connector = c
				return &d
			}, locksByItsMarks)
			if res.Outcome != tc.outcome || !strings.Contains(res.Message, tc.want) {
				t.Errorf("%s: %s", res.Outcome, res.Message)
			}
		})
	}
}

// A connector that locks by its mark in an application that also gates the act by a field of its
// own: an administrator's new password takes the mark, so that the switch reads on, and the other
// gate still refuses the sign-in. The case passes it, and fails it where it answers the repeat
// from what it stored.
func TestAMarkBesideASecondGateIsHeldToTheRepeat(t *testing.T) {
	both := func(o *fixture.Options) { o.LocksByItsMarks, o.SwitchGatesTheAct = true, true }
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			if res := runCaseWith(t, tr, repeatCase, fixture.Faults{}, nil, both); res.Outcome != Passed || !strings.Contains(res.Note, "ran in the off direction") || !strings.Contains(res.Note, "judged by the read-back alone") {
				t.Errorf("%s: %q: %s", res.Outcome, res.Note, res.Message)
			}
			if res := runCaseWith(t, tr, repeatCase, fixture.Faults{AnswersARepeatFromItsStore: true}, nil, both); res.Outcome != Failed {
				t.Errorf("a repeat answered from the store: %s: %s", res.Outcome, res.Message)
			}
		})
	}
}
