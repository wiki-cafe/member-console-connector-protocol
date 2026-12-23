// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode"

	"membcons.dev/connector/conformance/fixture"
	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// The cases of what a connector does to accounts, records and what it sends, which wait no
// five minutes.
var accountAndRecordCases = []string{
	"connector-obligations/forget-leaves-an-account-an-operator-gave",
	"connector-obligations/forget-deletes-nothing-that-others-share",
	"connector-obligations/held-link-comes-before-the-identity",
	"connector-obligations/addresses-are-the-same-whatever-the-case-of-their-ascii-letters",
	"connector-obligations/changed-address-reaches-the-account-the-connection-made",
	"connector-obligations/no-sign-up-gives-an-account-beside-a-sign-in-switch",
	"connector-obligations/notices-stop-with-the-switch",
	"connector-obligations/read-back-lists-a-recipient-switched-off",
	"connector-obligations/identifiers-of-64-characters-are-kept-whole",
	"connector-obligations/repeat-not-carried-out-reads-as-not-applied",
	"connector-obligations/unknown-key-answered-failed-with-the-others-carried-out",
	"protocol-transports/content-type-is-application-json",
	"connector-pairing/pairing-again-ends-the-consoles-old-key",
	olderCase,
	"connector-obligations/recipient-with-no-account-is-listed-and-reached-once-one-is-given",
}

// Connectors that take other paths the specification allows pass these cases, or have one
// skipped that does not reach them.
func TestConnectorsThatTakeAllowedPathsPassTheCasesOfAccountsAndRecords(t *testing.T) {
	in := map[string]bool{}
	for _, id := range accountAndRecordCases {
		in[id] = true
	}
	noAddress := func(o *fixture.Options) { o.FindsNoAccountByIdentity = true }
	for name, edits := range map[string][]func(*fixture.Options){
		"the reference connector": nil,
		"one that detaches":       {onForget(decode.OnForgetDetach)},
		"one that makes no account": {onForget(decode.OnForgetUnlink), func(o *fixture.Options) {
			o.MakesNoAccountForAPerson = true
		}},
		"one that makes no account and finds none by the address": {onForget(decode.OnForgetUnlink), noAddress, func(o *fixture.Options) {
			o.MakesNoAccountForAPerson = true
		}},
		"one that closes with a flag and no note":    {func(o *fixture.Options) { o.ClosesByABareFlag = true }},
		"one that closes with a flag and a note":     {func(o *fixture.Options) { o.ClosesByAFlagWithANote = true }},
		"one whose application stops while refusing": {func(o *fixture.Options) { o.StoppedWhileRefusing = true }},
		"one that leaves what is held alone":         {func(o *fixture.Options) { o.LeavesWhatIsHeldAlone = true }},
		"one with no way to give an account":         {func(o *fixture.Options) { o.CannotBeGivenAnAccount = true }},
		"one whose shared things a person hands over": {func(o *fixture.Options) {
			o.HandsSharedThingsOverByAPerson = true
		}},
		"one that finds an account by the address or the provider identity": {personOnly(decode.OnForgetDelete, "email", "oidc_subject")},
		"one whose switch is a group's membership": {func(o *fixture.Options) {
			o.SwitchEndsNoWayIn, o.SwitchGatesTheAct = true, true
		}},
	} {
		for _, tr := range []string{Push, Pull} {
			t.Run(name+" under "+tr, func(t *testing.T) {
				t.Parallel()
				rep := runReference(t, tr, func(id string) bool { return in[id] }, edits...)
				if len(rep.Results) != len(accountAndRecordCases) {
					t.Fatalf("%d results for %d cases", len(rep.Results), len(accountAndRecordCases))
				}
				for _, r := range rep.Results {
					switch r.Outcome {
					case Passed:
					case Skipped:
						t.Logf("%s skipped: %s", r.ID, r.Message)
					default:
						t.Errorf("%s: %s: %s", r.ID, r.Outcome, r.Message)
					}
				}
			})
		}
	}
}

// countsTwice is an application where a key makes two things, the account and a space.
type countsTwice struct{ *fixture.Connector }

func (d countsTwice) CountHeld(ctx context.Context, r *v0_1.Recipient, email, key string) (int64, error) {
	n, err := d.Connector.CountHeld(ctx, r, email, key)
	return 2 * n, err
}

// asciiOnly is an application that refuses an address with a letter outside ASCII, for
// which its driver prints none.
type asciiOnly struct{ *fixture.Connector }

func (d asciiOnly) MakeAccountOrNone(ctx context.Context, r *v0_1.Recipient, email, key string, oidc *v0_1.OidcSubject) (string, error) {
	for _, c := range email {
		if c > unicode.MaxASCII {
			return AccountNone, nil
		}
	}
	return d.Connector.MakeAccountOrNone(ctx, r, email, key, oidc)
}

// An application that counts two things under a key, or refuses an accented address, passes
// the case of addresses.
func TestAnotherApplicationPassesTheCaseOfAddresses(t *testing.T) {
	for name, driver := range map[string]func(*fixture.Connector) Driver{
		"two things under a key": func(c *fixture.Connector) Driver { return countsTwice{c} },
		"ASCII addresses alone":  func(c *fixture.Connector) Driver { return asciiOnly{c} },
	} {
		for _, tr := range []string{Push, Pull} {
			t.Run(name+" under "+tr, func(t *testing.T) {
				t.Parallel()
				if res := runCaseWith(t, tr, addressCase, fixture.Faults{}, driver); res.Outcome != Passed {
					t.Errorf("%s: %s", res.Outcome, res.Message)
				}
			})
		}
	}
}

// The cases that ask share-things, look-at-things, sign-up and try-notice pass through a
// driver program, which prints what each verb asks for.
func TestTheProgramSendsTheRequestsAboutThingsSignUpAndNoticesToTheDriver(t *testing.T) {
	cases := map[string]bool{sharedForgetCase: true, signUpCase: true, noticesCase: true, givenForgetCase: true}
	cfg, o, conn := startReference(t, Push, func(id string) bool { return cases[id] }, fixture.Faults{})
	ctl := &controlled{conn: conn}
	srv := httptest.NewServer(ctl)
	t.Cleanup(srv.Close)
	var stdout, stderr bytes.Buffer
	o.Stdout, o.Stderr, o.Driver = &stdout, &stderr, nil
	o.Stdin = failingReader{t}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	args := []string{"-transport", Push, "-public-url", cfg.PublicURL, "-per-run-authority", "-ca-out", cfg.CAOut,
		"-pair-timeout", "20s", "-driver", helperScript(t, srv.URL), "-driver-timeout", "2m",
		"-address", cfg.Address, "-code", cfg.Code}
	if status := runMain(ctx, args, o); status != 0 {
		t.Fatalf("exit status %d:\n%s\n%s", status, stdout.String(), stderr.String())
	}
	for _, verb := range []string{"share-things", "look-at-things", "sign-up", "try-notice"} {
		if len(ctl.calls(verb)) == 0 {
			t.Errorf("the driver was never sent %s", verb)
		}
	}
}

// A correct connector passes the case of a request answered with another status, which waits
// five minutes and more, and so does one that reads the pages of its first full read and the
// feed on one worker.
func TestACorrectConnectorPassesTheCaseOfAnotherStatus(t *testing.T) {
	for name, tc := range map[string]struct {
		transport string
		edits     []func(*fixture.Options)
	}{
		"under push": {transport: Push},
		"under pull": {transport: Pull},
		"under push, announcing only after a restart": {Push, []func(*fixture.Options){func(o *fixture.Options) { o.AnnouncesOnlyAfterARestart = true }}},
		"under push, announcing beside the read":      {Push, []func(*fixture.Options){func(o *fixture.Options) { o.AnnouncesBesideItsRead = true }}},
		"under push, announcing two seconds after its read began": {Push, []func(*fixture.Options){func(o *fixture.Options) {
			o.AnnouncesBesideItsRead, o.AnnouncementDelay = true, 2*time.Second
		}}},
		// The restart of the case finds the first full read unfinished, so that the restarted
		// process reads every record again before the console says it lost the feed position.
		"under pull, restarted before its first full read has ended": {Pull, []func(*fixture.Options){func(o *fixture.Options) { o.SlowPages = 20 * time.Second }}},
		"under pull with one worker":                                 {Pull, []func(*fixture.Options){func(o *fixture.Options) { o.OneWorker = true }}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if res := runCaseWith(t, tc.transport, otherStatusCase, fixture.Faults{}, nil, tc.edits...); res.Outcome != Passed {
				t.Errorf("%s: %s", res.Outcome, res.Message)
			}
		})
	}
}

// A connector that stores the recipients of a page before it links them lists them with
// nothing applied meanwhile, and passes the cases of a lost store.
func TestAConnectorThatListsAPageBeforeItLinksItPassesTheCasesOfALostStore(t *testing.T) {
	listsFirst := func(o *fixture.Options) { o.ListsAPageBeforeItLinksIt = true }
	for _, id := range []string{
		"connector-pairing/store-lost-paired-again-same-counts",
		"connector-obligations/lost-store-reads-every-record-and-makes-nothing-twice",
	} {
		for _, tr := range []string{Push, Pull} {
			t.Run(id+" under "+tr, func(t *testing.T) {
				t.Parallel()
				if res := runCaseWith(t, tr, id, fixture.Faults{}, nil, listsFirst); res.Outcome != Passed {
					t.Errorf("%s: %s", res.Outcome, res.Message)
				}
			})
		}
	}
}

// A connector that makes no account and counts nothing begun for a record that linked none
// answers the older record `unlinked` again, which carries nothing out and is not `stale`.
func TestAnOlderRecordAnsweredUnlinkedAgainFailsItsCase(t *testing.T) {
	makesNone := func(o *fixture.Options) { o.MakesNoAccountForAPerson = true }
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			res := runCaseWith(t, tr, olderCase, fixture.Faults{BeginsNothingForARecipientWithNoAccount: true}, nil,
				onForget(decode.OnForgetUnlink), makesNone)
			if res.Outcome != Failed || !strings.Contains(res.Message, "not `stale`") {
				t.Errorf("%s: %s", res.Outcome, res.Message)
			}
		})
	}
}

// Under push only a 503 says a forget cannot be done yet: a 500 fails the case that skips it.
func TestAForgetAnsweredWithStatus500IsNotSkipped(t *testing.T) {
	res := runCaseWith(t, Push, sharedForgetCase, fixture.Faults{}, nil, func(o *fixture.Options) {
		o.HandsSharedThingsOverByAPerson, o.FailsWithStatus500 = true, true
	})
	if res.Outcome != Failed {
		t.Errorf("%s: %s", res.Outcome, res.Message)
	}
}
