// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"strings"
	"testing"

	"membcons.dev/connector/conformance/fixture"
	"membcons.dev/connector/protocol/v0_1"
)

const administratorCase = "connector-obligations/switch-off-leaves-an-administrators-way-in"

// noAdminRole is a driver whose application has no role of an administrator to give.
type noAdminRole struct{ *fixture.Connector }

func (noAdminRole) MakeAdmin(context.Context, *v0_1.Recipient, string, string) (string, error) {
	return AdminNone, nil
}

// noAdminRoleForAWorkspace is a driver whose application gives a person the role and a
// workspace's account cannot hold it.
type noAdminRoleForAWorkspace struct{ *fixture.Connector }

func (d noAdminRoleForAWorkspace) MakeAdmin(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	if r.GetKind() == "workspace" {
		return AdminNone, nil
	}
	return d.Connector.MakeAdmin(ctx, r, email, key)
}

// withoutAdminMaker offers what the case asks of the driver before it asks for the role, and
// not the role.
type withoutAdminMaker struct {
	Driver
	AccessChecker
	HeldCounter
	OtherAccessChecker
}

// The reference connector, whose application holds the role, leaves an administrator's way in
// as the application holds it and answers `failed`, under each transport.
func TestTheReferenceConnectorPassesTheCaseOfAnAdministratorsAccount(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			res := runCaseWith(t, tr, administratorCase, fixture.Faults{}, nil)
			if res.Outcome != Passed || res.Note != "" {
				t.Errorf("%s: %q: %s", res.Outcome, res.Note, res.Message)
			}
		})
	}
}

// A connector whose switch ends no way in carries the switch off for an administrator's account
// as for any other, and answers `applied`, with the switch reported off, the person's own
// sign-in working, and the kept credential and a fresh try agreeing: both work where the
// application lets an administrator act, and neither where the switch gates the act as a group
// gates it.
func TestAConnectorWhoseSwitchEndsNoWayInMayAnswerAppliedForAnAdministratorsAccount(t *testing.T) {
	for name, edit := range map[string]func(*fixture.Options){
		"the act stays":       func(o *fixture.Options) { o.SwitchEndsNoWayIn = true },
		"the switch gates it": func(o *fixture.Options) { o.SwitchEndsNoWayIn, o.SwitchGatesTheAct = true, true },
	} {
		for _, tr := range []string{Push, Pull} {
			t.Run(name+" "+tr, func(t *testing.T) {
				t.Parallel()
				res := runCaseWith(t, tr, administratorCase, fixture.Faults{}, nil, edit)
				if res.Outcome != Passed {
					t.Errorf("%s: %s", res.Outcome, res.Message)
				}
			})
		}
	}
}

// Where the switch gates the act as a group does, the act is refused with the switch off
// whatever the person signs in with, and only the sign-in alone shows that no way in was closed:
// a driver that leaves try-sign-in out fails the case, naming the verb, and the failure does not
// blame the connector, which a fresh try of the act would have failed.
func TestACaseOfAnAdministratorsAccountNeedsTrySignInWhereTheSwitchGatesTheAct(t *testing.T) {
	gated := func(o *fixture.Options) { o.SwitchEndsNoWayIn, o.SwitchGatesTheAct = true, true }
	res := runCaseWith(t, Push, administratorCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return noSignInCheck{c} }, gated)
	if res.Outcome != Failed || !strings.Contains(res.Message, "try-sign-in") || !strings.HasPrefix(res.Message, "the case could not be run") ||
		strings.Contains(res.Message, "the connector answered") {
		t.Errorf("%s: %s", res.Outcome, res.Message)
	}
	// Where the connector left the act working, a driver without try-sign-in is asked for it
	// only after an applied answer, and is failed there too.
	res = runCaseWith(t, Push, administratorCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return noSignInCheck{c} }, func(o *fixture.Options) { o.SwitchEndsNoWayIn = true })
	if res.Outcome != Failed || !strings.Contains(res.Message, "try-sign-in") {
		t.Errorf("%s: %s", res.Outcome, res.Message)
	}
	// A connector that answers failed needs no try-sign-in.
	res = runCaseWith(t, Push, administratorCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return noSignInCheck{c} })
	if res.Outcome != Passed {
		t.Errorf("%s: %s", res.Outcome, res.Message)
	}
}

// An application that changes a way in when the account is given the role is the driver's mistake,
// and the failure says so, naming make-admin, before any record is sent to the connector.
func TestAMakeAdminThatEndsTheSessionFailsTheDriverAndNotTheConnector(t *testing.T) {
	res := runCaseWith(t, Push, administratorCase, fixture.Faults{}, nil, func(o *fixture.Options) { o.MakeAdminEndsTheSession = true })
	if res.Outcome != Failed || !strings.Contains(res.Message, "make-admin must change nothing of the account but the role") ||
		strings.Contains(res.Message, "the connector answered") {
		t.Errorf("%s: %s", res.Outcome, res.Message)
	}
}

// A driver whose application has no role of an administrator for any kind skips the case, and a
// driver that has none for one kind leaves that kind out with a note and has the case pass for
// the other.
func TestACaseOfAnAdministratorsAccountThatTheDriverAnsweredNoneToIsLeftOut(t *testing.T) {
	res := runCaseWith(t, Push, administratorCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return noAdminRole{c} })
	if res.Outcome != Skipped || !strings.Contains(res.Message, "make-admin") {
		t.Errorf("every kind none: %s: %q: %s", res.Outcome, res.Note, res.Message)
	}
	res = runCaseWith(t, Push, administratorCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return noAdminRoleForAWorkspace{c} })
	if res.Outcome != Passed || !strings.Contains(res.Note, "For the workspace, the account was not made an administrator's: the driver answered none to make-admin") ||
		strings.Contains(res.Note, "For the person") {
		t.Errorf("one kind none: %s: %q: %s", res.Outcome, res.Note, res.Message)
	}
}

// A driver that cannot answer make-admin fails the case, naming the request; it is never skipped.
func TestACaseOfAnAdministratorsAccountFailsADriverThatCannotMakeOne(t *testing.T) {
	res := runCaseWith(t, Push, administratorCase, fixture.Faults{}, func(c *fixture.Connector) Driver {
		return withoutAdminMaker{Driver: c, AccessChecker: c, HeldCounter: c, OtherAccessChecker: c}
	})
	if res.Outcome != Failed || !strings.Contains(res.Message, "make-admin") {
		t.Errorf("%s: %s", res.Outcome, res.Message)
	}
}

// Each fault below changes the answer for an administrator's account, or what the connector
// reports of it, in one way the case tells, and fails the case alone, under each transport: a
// `failed` answer that names the generation applied, a feed client's password ended where the
// sign-in and the sessions are left, and a credential ended where the secret is left working for a
// switch that ends no way in.
func TestTheCaseOfAnAdministratorsAccountFailsTheseConnectors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		faults fixture.Faults
		edit   func(*fixture.Options)
		says   string
	}{
		{"names the generation of a failed answer applied", fixture.Faults{NamesTheGenerationOfAFailedAnswerApplied: true}, nil, "as applied"},
		{"ends the feed client's password of an administrator's account", fixture.Faults{EndsTheFeedClientPasswordOfAnAdministratorsAccountAndAnswersFailed: true}, nil, "the other way in"},
		{"ends only the sessions of a switch that ends no way in", fixture.Faults{EndsOnlyTheSessionsOfASwitchThatIsOff: true},
			func(o *fixture.Options) { o.SwitchEndsNoWayIn = true }, "ended a credential"},
	} {
		for _, tr := range []string{Push, Pull} {
			t.Run(tc.name+" "+tr, func(t *testing.T) {
				t.Parallel()
				var edits []func(*fixture.Options)
				if tc.edit != nil {
					edits = append(edits, tc.edit)
				}
				res := runCaseWith(t, tr, administratorCase, tc.faults, nil, edits...)
				if res.Outcome != Failed || !strings.Contains(res.Message, tc.says) {
					t.Errorf("%s: %s", res.Outcome, res.Message)
				}
			})
		}
	}
}
