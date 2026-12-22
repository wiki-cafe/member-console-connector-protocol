// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"strings"
	"testing"

	"membcons.dev/connector/conformance/fixture"
)

const nothingTakenOutCase = "connector-obligations/nothing-taken-out-for-lack-of-a-record"

// After a lost store, a connector that kept the link in the application answers a record that
// holds only a switch that is off `applied`, and one that kept it only in its store answers
// `unlinked` and changes nothing: the case accepts both, under each transport.
func TestARecordOfSwitchesThatAreOffAfterALostStoreIsAnsweredAppliedOrUnlinked(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		for _, tc := range []struct {
			name string
			edit func(*fixture.Options)
		}{
			{"the link kept in the application", func(*fixture.Options) {}},
			// Only a connector that makes no account may keep a link in its store alone.
			{"no account made, the link kept only in the store", linkOnlyInTheStore},
		} {
			t.Run(tr+" "+tc.name, func(t *testing.T) {
				t.Parallel()
				res := runCaseWith(t, tr, nothingTakenOutCase, fixture.Faults{}, nil, tc.edit)
				if res.Outcome != Passed {
					t.Fatalf("%s: %s", res.Outcome, res.Message)
				}
			})
		}
	}
}

// A connector that takes the account out fails the case by the count, whether it then answers
// `unlinked` (which the case accepts) or not, and a driver that cannot count, or counts the
// account out, fails it too.
func TestAnAccountTakenOutAfterALostStoreFailsTheCaseByTheCount(t *testing.T) {
	for _, tc := range []struct {
		name   string
		faults fixture.Faults
		driver func(*fixture.Connector) Driver
		edit   func(*fixture.Options)
		want   string
	}{
		{"the account taken out", fixture.Faults{TakesOutUncoveredAccounts: true}, nil, func(*fixture.Options) {}, "the connector took the account out for lack of a record"},
		{"the account taken out, no account made and the link kept only in the store", fixture.Faults{TakesOutUncoveredAccounts: true}, nil,
			linkOnlyInTheStore, "the connector took the account out for lack of a record"},
		{"an account made by hand linked by a record that holds nothing", fixture.Faults{LinksAnAccountByARecordThatHoldsNothingAfterALostStore: true}, nil, func(*fixture.Options) {},
			"whose account the driver made by hand and no record ever linked, was answered \"applied\""},
		{"the access ended by an unlinked answer", fixture.Faults{SwitchesOffTheAccountItAnswersUnlinkedFor: true}, nil, func(*fixture.Options) {},
			"no longer worked: after an `unlinked` answer the connector changes nothing of the account"},
		{"a driver that cannot count", fixture.Faults{}, func(c *fixture.Connector) Driver { return accessOnly{Driver: c, checker: c} }, func(*fixture.Options) {},
			"cannot say how many things the application holds"},
		{"a driver that counts nothing", fixture.Faults{}, func(c *fixture.Connector) Driver { return countsNothing{c} }, func(*fixture.Options) {},
			"leaves out the account the key made"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := runCaseWith(t, Push, nothingTakenOutCase, tc.faults, tc.driver, tc.edit)
			if res.Outcome != Failed || !strings.Contains(res.Message, tc.want) {
				t.Errorf("%s: %s", res.Outcome, res.Message)
			}
		})
	}
}

// A connector whose link lives only in its store answers `unlinked` only for a recipient it
// linked before the loss: the cases of the group that link recipients after an earlier case
// lost the store pass, and a connector that switches off the account it answers `unlinked`
// for fails the case of nothing taken out and no other.
func TestTheObligationsGroupUnderALinkKeptOnlyInTheStore(t *testing.T) {
	inGroup := func(id string) bool {
		return strings.HasPrefix(id, "connector-obligations/") && !longCases[id]
	}
	for _, tr := range []string{Push, Pull} {
		for _, tc := range []struct {
			name   string
			faults fixture.Faults
			edit   func(*fixture.Options)
			failed []string
		}{
			{"no account made, the link kept only in the store", fixture.Faults{}, linkOnlyInTheStore, nil},
			{"the access of the account ended", fixture.Faults{SwitchesOffTheAccountItAnswersUnlinkedFor: true}, func(*fixture.Options) {}, []string{nothingTakenOutCase}},
		} {
			t.Run(tr+" "+tc.name, func(t *testing.T) {
				t.Parallel()
				rep := runWith(t, tr, inGroup, tc.faults, tc.edit)
				var failed []string
				for _, r := range rep.Results {
					if r.Outcome == Failed {
						failed = append(failed, r.ID)
					}
				}
				if len(failed) != len(tc.failed) || (len(failed) == 1 && failed[0] != tc.failed[0]) {
					t.Errorf("failed %v, want %v", failed, tc.failed)
					for _, r := range rep.Results {
						if r.Outcome == Failed {
							t.Errorf("%s: %s", r.ID, r.Message)
						}
					}
				}
			})
		}
	}
}

// linkOnlyInTheStore makes the reference connector one that keeps `on_forget` `unlink`, and so
// makes no account, and keeps its links only in its store, which a lost store takes.
func linkOnlyInTheStore(o *fixture.Options) {
	onForget("unlink")(o)
	o.MakesNoAccountForAPerson = true
	o.KeepsTheLinkOnlyInItsStore = true
}
