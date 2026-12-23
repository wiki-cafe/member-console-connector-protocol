// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bufio"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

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
// each transport, the connector that keeps `unlink` making no account for a person; under
// `unlink`, which a connector that makes no accounts keeps, the case
// of the account the connection made is skipped and says why, and the case of the account
// made by hand still runs.
func TestACorrectConnectorPassesTheCasesOfAForgetUnderEachValue(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		for _, value := range []string{"delete", "detach", "unlink"} {
			t.Run(tr+" "+value, func(t *testing.T) {
				t.Parallel()
				edits := []func(*fixture.Options){onForget(value)}
				if value == "unlink" {
					// A connector that keeps `unlink` makes no account.
					edits = append(edits, func(o *fixture.Options) { o.MakesNoAccountForAPerson = true })
				}
				made := runCaseWith(t, tr, forgetMadeCase, fixture.Faults{}, nil, edits...)
				if value == "unlink" {
					if made.Outcome != Skipped || !strings.Contains(made.Message, "on_forget unlink") || !strings.Contains(made.Message, "makes no accounts") {
						t.Errorf("the case of the account made: %s: %s", made.Outcome, made.Message)
					}
				} else if made.Outcome != Passed {
					t.Errorf("the case of the account made: %s: %s", made.Outcome, made.Message)
				}
				if hand := runCaseWith(t, tr, forgetHandmadeCase, fixture.Faults{}, nil, edits...); hand.Outcome != Passed {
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
		{"deletes the account it did not make", forgetHandmadeCase, "delete", fixture.Faults{DeletesAnAccountItDidNotMakeOnForget: true}, "is gone after"},
		{"deletes the account it did not make, under detach", forgetHandmadeCase, "detach", fixture.Faults{DeletesAnAccountItDidNotMakeOnForget: true}, "is gone after"},
		{"leaves the lock on the account it did not make", forgetHandmadeCase, "detach", fixture.Faults{KeepsTheLockOfAnAccountItDidNotMakeOnForget: true}, "no longer worked"},
		{"keeps the account it made under delete", forgetMadeCase, "delete", fixture.Faults{KeepsTheAccountItMadeWhereOnForgetIsDelete: true}, "still holds the account"},
		{"keeps the identity of the account it detaches", forgetMadeCase, "detach", fixture.Faults{KeepsTheIdentityOfTheAccountItDetaches: true}, "carries none of the person's identity"},
		{"leaves the account it detaches open", forgetMadeCase, "detach", fixture.Faults{LeavesTheAccountItDetachesOpen: true}, "closes every way into the account"},
		{"deletes the account it was to detach", forgetMadeCase, "detach", fixture.Faults{DeletesAnAccountItDidNotMakeOnForget: true}, "account is gone"},
		{"drops its note of the account it made while its store is kept", forgetMadeCase, "delete", fixture.Faults{DropsTheNoteOfAnAccountItMadeWhileItsStoreIsKept: true}, "with the connector's store kept"},
		{"drops its note of the account it made while its store is kept, under detach", forgetMadeCase, "detach", fixture.Faults{DropsTheNoteOfAnAccountItMadeWhileItsStoreIsKept: true}, "carries none of the person's identity"},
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

const unlinkMakesNoAccountCase = "connector-obligations/connector-that-keeps-unlink-makes-no-account-for-a-person-with-none"

// A connector that declares `unlink` and makes no account passes the case of a person with no
// account, under each transport; the case is skipped under `delete` and `detach`, which a
// connector that makes accounts declares; and a connector that declares `unlink` and makes
// an account for a person who has none fails it, both by the answer and by the count.
func TestAConnectorThatDeclaresUnlinkMustMakeNoAccount(t *testing.T) {
	makesNone := func(o *fixture.Options) { o.MakesNoAccountForAPerson = true }
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			if res := runCaseWith(t, tr, unlinkMakesNoAccountCase, fixture.Faults{}, nil, onForget("unlink"), makesNone); res.Outcome != Passed {
				t.Errorf("a connector that makes no account: %s: %s", res.Outcome, res.Message)
			}
			for _, value := range []string{"delete", "detach"} {
				if res := runCaseWith(t, tr, unlinkMakesNoAccountCase, fixture.Faults{}, nil, onForget(value)); res.Outcome != Skipped || !strings.Contains(res.Message, "on_forget "+value) {
					t.Errorf("under %s: %s: %s", value, res.Outcome, res.Message)
				}
			}
			res := runCaseWith(t, tr, unlinkMakesNoAccountCase, fixture.Faults{DeclaresUnlinkAndMakesAccounts: true}, nil)
			if res.Outcome != Failed || !strings.Contains(res.Message, "was answered \"applied\", not \"unlinked\"") || res.MessageSent == "" {
				t.Errorf("a connector that declares unlink and makes an account: %s: %s", res.Outcome, res.Message)
			}
			// An account made for an invitation, with the answer `unlinked`: the answer is right and
			// the count fails it.
			res = runCaseWith(t, tr, unlinkMakesNoAccountCase, fixture.Faults{MakesAnAccountAndAnswersUnlinked: true}, nil)
			if res.Outcome != Failed || !strings.Contains(res.Message, "after the answer `unlinked` the application holds 1") || res.MessageSent == "" {
				t.Errorf("a connector that declares unlink, answers unlinked and makes an account: %s: %s", res.Outcome, res.Message)
			}
			// The read-back says the switch is on for the person the connector answered `unlinked`.
			res = runCaseWith(t, tr, unlinkMakesNoAccountCase, fixture.Faults{ReadsBackOnForAPersonItLeftUnlinked: true}, nil, onForget("unlink"), makesNone)
			if res.Outcome != Failed || !strings.Contains(res.Message, "the read-back says the switch") {
				t.Errorf("a connector whose read-back says the switch is on: %s: %s", res.Outcome, res.Message)
			}
			// A next action on the answer fails the case of a connector that keeps unlink, as it
			// fails every case that gets an `unlinked` answer.
			res = runCaseWith(t, tr, unlinkMakesNoAccountCase, fixture.Faults{AnswersUnlinkedWithSignIn: true}, nil, onForget("unlink"), makesNone)
			if res.Outcome != Failed || !strings.Contains(res.Message, "with the next action \"sign_in\"") {
				t.Errorf("a connector that keeps unlink and sends a next action: %s: %s", res.Outcome, res.Message)
			}
		})
	}
}

// The case of a person with no account runs whatever the identity names, none included, since
// the suite knows for whom it asked the driver for an account: a correct connector passes it,
// and one that answers `applied` for a person it has no account of fails it.
func TestTheCaseOfAPersonWithNoAccountRunsForEveryIdentity(t *testing.T) {
	for _, identity := range [][]string{{}, {"email"}, {"oidc_subject"}, {"email", "oidc_subject"}} {
		for _, tr := range []string{Push, Pull} {
			t.Run(strings.Join(identity, "+")+" "+tr, func(t *testing.T) {
				t.Parallel()
				res := runCaseWith(t, tr, unlinkMakesNoAccountCase, fixture.Faults{}, nil, personOnlyUnlink(identity...))
				if res.Outcome != Passed {
					t.Errorf("a connector that makes no account: %s: %s", res.Outcome, res.Message)
				}
				res = runCaseWith(t, tr, unlinkMakesNoAccountCase, fixture.Faults{AnswersAppliedWithoutAnAccount: true}, nil, personOnlyUnlink(identity...))
				if res.Outcome != Failed || !strings.Contains(res.Message, "was answered \"applied\", not \"unlinked\"") {
					t.Errorf("a connector that answers applied without an account: %s: %s", res.Outcome, res.Message)
				}
			})
		}
	}
}

// A driver that cannot make the account of a person under `unlink` fails every case that
// asks for a person.
func TestADriverThatCannotMakeAnAccountFailsTheCasesUnderUnlink(t *testing.T) {
	res := runCaseWith(t, Push, "connector-obligations/same-identity-for-a-second-recipient-is-linked-elsewhere", fixture.Faults{}, func(c *fixture.Connector) Driver { return cannotMakeAccounts{c} }, onForget("unlink"))
	if res.Outcome != Failed || !strings.Contains(res.Message, "could not make an account by hand") {
		t.Errorf("%s: %s", res.Outcome, res.Message)
	}
}

// cannotMakeAccounts is a driver that cannot make an account by hand.
type cannotMakeAccounts struct{ *fixture.Connector }

func (cannotMakeAccounts) MakeAccount(context.Context, *v0_1.Recipient, string, string) error {
	return errors.New("the driver program cannot make an account")
}

func (cannotMakeAccounts) MakeAccountOrNone(context.Context, *v0_1.Recipient, string, string, *v0_1.OidcSubject) (string, error) {
	return "", errors.New("the driver program cannot make an account")
}

// A connector that declares `unlink` and makes no account passes every case, under each
// transport, but the two that wait five minutes, which the tests that name them run.
func TestAConnectorThatDeclaresUnlinkAndMakesNoAccountPassesEveryCase(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			rep := runWith(t, tr, func(id string) bool { return !longCases[id] }, fixture.Faults{}, onForget("unlink"),
				func(o *fixture.Options) { o.MakesNoAccountForAPerson = true })
			for _, r := range rep.Results {
				if r.Outcome == Failed {
					t.Errorf("%s failed: %s", r.ID, r.Message)
				}
			}
			if len(rep.Results) == 0 {
				t.Error("no case ran")
			}
		})
	}
}

// A driver whose access fails after a forget, because the forget ended what the switch gave,
// while the person's own sign-in works, passes the case of the account made by hand, since it
// tries the sign-in alone; a driver that leaves that check out is tried with the act the
// switch allows and fails it; and a driver whose sign-in is refused fails it either way.
func TestTheCaseOfTheAccountMadeByHandTriesTheSignInAlone(t *testing.T) {
	res := runCaseWith(t, Push, forgetHandmadeCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return alwaysNo{c} })
	if res.Outcome != Passed {
		t.Errorf("a driver whose access fails after the forget and whose sign-in works: %s: %s", res.Outcome, res.Message)
	}
	res = runCaseWith(t, Push, forgetHandmadeCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return noSignInCheckAndNoAccess{alwaysNo{c}} })
	if res.Outcome != Failed || !strings.Contains(res.Message, "no longer worked") {
		t.Errorf("a driver that leaves the check out and whose access fails: %s: %s", res.Outcome, res.Message)
	}
	res = runCaseWith(t, Push, forgetHandmadeCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return noSignInCheck{c} })
	if res.Outcome != Passed {
		t.Errorf("a driver that leaves the check out and whose access works: %s: %s", res.Outcome, res.Message)
	}
	res = runCaseWith(t, Push, forgetHandmadeCase, fixture.Faults{KeepsTheLockOfAnAccountItDidNotMakeOnForget: true}, func(c *fixture.Connector) Driver { return alwaysNo{c} })
	if res.Outcome != Failed || !strings.Contains(res.Message, "no longer worked") {
		t.Errorf("a connector that leaves the lock: %s: %s", res.Outcome, res.Message)
	}
}

// noSignInCheck is a driver that leaves the check of the sign-in alone out.
type noSignInCheck struct{ *fixture.Connector }

func (noSignInCheck) TrySignIn(context.Context, *v0_1.Recipient, string, string) (bool, error) {
	return false, ErrNoSignInCheck
}

// noSignInCheckAndNoAccess leaves the check out as well, and its access never works.
type noSignInCheckAndNoAccess struct{ alwaysNo }

func (noSignInCheckAndNoAccess) TrySignIn(context.Context, *v0_1.Recipient, string, string) (bool, error) {
	return false, ErrNoSignInCheck
}

// A connector that keeps its links and its note of which accounts it made only in its store,
// which a lost store deletes, passes the cases of a forget under each value and each transport:
// a person who was switched off at the loss and came back on keeps the note, copied from the
// mark, and an account linked again with no note is the person's own.
func TestAConnectorThatKeepsItsNotesOnlyInItsStorePassesTheCasesOfAForget(t *testing.T) {
	inStore := func(o *fixture.Options) { o.KeepsItsNotesOnlyInItsStore = true }
	for _, tr := range []string{Push, Pull} {
		for _, value := range []string{"delete", "detach"} {
			t.Run(tr+" "+value, func(t *testing.T) {
				t.Parallel()
				for _, id := range []string{forgetMadeCase, forgetHandmadeCase} {
					if res := runCaseWith(t, tr, id, fixture.Faults{}, nil, onForget(value), inStore); res.Outcome != Passed {
						t.Errorf("%s: %s: %s", id, res.Outcome, res.Message)
					}
				}
			})
		}
	}
}

// A connector that keeps its notes only in its store and lifts the mark when a switch comes back
// on without copying the note into its link loses whether it made the account, and a forget
// after the cut-off keeps the account the connection made; one that counts every account it
// links again as made deletes the account made by hand whose switch comes back on, through the
// link the cut-off makes, and the one whose switch is on at the loss; one that notes as made an
// account whose mark it lifts deletes the first alone; and one that looks for the account by its
// link and never by its mark finds none after a lost store, and keeps the account the connection
// made. Each fails the case that sees it, with the reason.
func TestAConnectorThatKeepsItsNotesOnlyInItsStoreAndLosesThemFailsTheCaseOfTheAccount(t *testing.T) {
	for _, tc := range []struct {
		name   string
		id     string
		value  string
		faults fixture.Faults
		want   string
	}{
		{"lifts the mark without copying its note", forgetMadeCase, "delete", fixture.Faults{LiftsTheMarkWithoutCopyingItsNote: true}, "the switch came back on"},
		{"lifts the mark without copying its note, under detach", forgetMadeCase, "detach", fixture.Faults{LiftsTheMarkWithoutCopyingItsNote: true}, "the switch came back on"},
		{"counts every account it links again as made", forgetHandmadeCase, "delete", fixture.Faults{CountsEveryAccountItLinksAgainAsMade: true}, "lost its store while the switch was off, the switch came back on"},
		{"counts every account it links again as made, under detach", forgetHandmadeCase, "detach", fixture.Faults{CountsEveryAccountItLinksAgainAsMade: true}, "lost its store while the switch was off, the switch came back on"},
		{"notes as made an account whose mark it lifts", forgetHandmadeCase, "delete", fixture.Faults{NotesAsMadeAnAccountWhoseMarkItLifts: true}, "the switch came back on, the cut-off turned it off again"},
		{"notes as made an account whose mark it lifts, under detach", forgetHandmadeCase, "detach", fixture.Faults{NotesAsMadeAnAccountWhoseMarkItLifts: true}, "the switch came back on, the cut-off turned it off again"},
		{"finds the account by its link and not by its mark", forgetMadeCase, "delete", fixture.Faults{FindsTheAccountAtAForgetByItsLinkAndNotByItsMark: true}, "after the connector lost its store"},
		{"finds the account by its link and not by its mark, under detach", forgetMadeCase, "detach", fixture.Faults{FindsTheAccountAtAForgetByItsLinkAndNotByItsMark: true}, "after the connector lost its store"},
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

// A connector may still be carrying out the records of its full read when the console has
// served the last page, and it reads the feed and answers what is pushed meanwhile. A record
// that holds only switches that are off and reaches it then, from a connector that keeps its
// link only in the store it lost, finds no link and is rightly answered `unlinked`. The case of
// a switch that was on at the loss therefore sends the record that turned it on again first.
func TestASlowFullReadPassesTheCaseOfAnAccountTheConnectionDidNotMake(t *testing.T) {
	slow := func(o *fixture.Options) {
		o.KeepsTheLinkOnlyInItsStore = true
		o.SlowPages = 3 * time.Second
	}
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			if res := runCaseWith(t, tr, forgetHandmadeCase, fixture.Faults{}, nil, onForget("unlink"), slow); res.Outcome != Passed {
				t.Errorf("%s: %s", res.Outcome, res.Message)
			}
		})
	}
}
