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
			{"the link kept only in the store", func(o *fixture.Options) { o.KeepsTheLinkOnlyInItsStore = true }},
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
		{"the account taken out, the link kept only in the store", fixture.Faults{TakesOutUncoveredAccounts: true}, nil,
			func(o *fixture.Options) { o.KeepsTheLinkOnlyInItsStore = true }, "the connector took the account out for lack of a record"},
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
