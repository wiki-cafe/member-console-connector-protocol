// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bufio"
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"membcons.dev/connector/conformance/fixture"
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

const accessCase = "connector-obligations/switch-off-ends-the-recipients-access"

// repeatedOffCase pushes the record that turns a switch off twice before the one that turns it on.
const repeatedOffCase = "connector-obligations/repeated-off-record-leaves-the-own-sign-in-working"

// The drivers below are the author's mistakes, which the case catches: it checks an author's
// mistake and not a driver that lies.
type (
	// alwaysNo opens a way to act that never works.
	alwaysNo struct{ *fixture.Connector }
	// alwaysYes says the act worked whatever the application answered.
	alwaysYes struct{ *fixture.Connector }
	// cannotTry cannot try the act.
	cannotTry struct{ *fixture.Connector }
	// onlyKept tries the credential kept and answers a fresh sign-in as no.
	onlyKept struct{ *fixture.Connector }
	// countsNothing counts 0 whatever the application holds.
	countsNothing struct{ *fixture.Connector }
	// cannotReplaceSecrets cannot replace the account's own secret.
	cannotReplaceSecrets struct{ *fixture.Connector }
)

func (cannotReplaceSecrets) ReplaceSecret(context.Context, *v0_1.Recipient, string, string) (string, error) {
	return "", errors.New("the case could not be run: the driver program cannot replace the secret")
}

func (alwaysNo) TryAccess(context.Context, *v0_1.Recipient, string, string, bool) (bool, error) {
	return false, nil
}
func (alwaysYes) TryAccess(context.Context, *v0_1.Recipient, string, string, bool) (bool, error) {
	return true, nil
}
func (cannotTry) TryAccess(context.Context, *v0_1.Recipient, string, string, bool) (bool, error) {
	return false, errors.New("the case could not be run: the driver program cannot try the act")
}
func (d onlyKept) TryAccess(ctx context.Context, r *v0_1.Recipient, email, key string, fresh bool) (bool, error) {
	if fresh {
		return false, nil
	}
	return d.Connector.TryAccess(ctx, r, email, key, false)
}
func (countsNothing) CountHeld(context.Context, *v0_1.Recipient, string, string) (int64, error) {
	return 0, nil
}

func runCaseWith(t *testing.T, transport, id string, faults fixture.Faults, driver func(*fixture.Connector) Driver, edits ...func(*fixture.Options)) Result {
	t.Helper()
	cfg, o, conn := startReference(t, transport, func(got string) bool { return got == id }, faults, edits...)
	if driver != nil {
		o.Driver = driver(conn)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	rep, err := Run(ctx, cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != 1 {
		t.Fatalf("%d results: %+v", len(rep.Results), rep.Results)
	}
	return rep.Results[0]
}

// A correct connector passes the case, under each transport, and the connector that keeps a
// marker, ends only the sessions, or ends only the sign-in fails it, and fails it with the
// way that still worked.
func TestASwitchThatWentOffMustEndTheAccessItGave(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		for _, tc := range []struct {
			name   string
			faults fixture.Faults
			want   string
		}{
			{"a correct connector", fixture.Faults{}, ""},
			{"a marker", fixture.Faults{KeepsAMarkerForASwitchThatIsOff: true}, "with the credential it kept"},
			{"only the sessions ended", fixture.Faults{EndsOnlyTheSessionsOfASwitchThatIsOff: true}, "by a fresh sign-in with the secret it kept"},
			{"only the password ended", fixture.Faults{EndsOnlyThePasswordOfASwitchThatIsOff: true}, "with the credential it kept"},
		} {
			t.Run(tr+" "+tc.name, func(t *testing.T) {
				t.Parallel()
				res := runCaseWith(t, tr, accessCase, tc.faults, nil)
				if tc.want == "" {
					if res.Outcome != Passed {
						t.Fatalf("%s: %s", res.Outcome, res.Message)
					}
					return
				}
				if res.Outcome != Failed || !strings.Contains(res.Message, tc.want) || !strings.Contains(res.Message, "still worked") {
					t.Errorf("%s: %s", res.Outcome, res.Message)
				}
				if res.MessageSent == "" {
					t.Error("the failure holds no exchange")
				}
			})
		}
	}
}

// A driver whose own tries do not work while the switch is on fails the case at once,
// naming the driver, since a no after the switch goes off would prove nothing; a driver that
// cannot try fails it; a driver that says yes to everything fails it at the try that must
// say no.
func TestTheCaseHoldsTheDriverToItsOwnTries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		driver func(*fixture.Connector) Driver
		want   string
	}{
		{"never works", func(c *fixture.Connector) Driver { return alwaysNo{c} }, "the driver's try with the credential it kept answered no"},
		{"fresh sign-in never works", func(c *fixture.Connector) Driver { return onlyKept{c} }, "the driver's try by a fresh sign-in with the secret it kept answered no"},
		{"cannot try", func(c *fixture.Connector) Driver { return cannotTry{c} }, "cannot try the act"},
		{"always works", func(c *fixture.Connector) Driver { return alwaysYes{c} }, "still worked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := runCaseWith(t, Push, accessCase, fixture.Faults{}, tc.driver)
			if res.Outcome != Failed || !strings.Contains(res.Message, tc.want) {
				t.Errorf("%s: %s", res.Outcome, res.Message)
			}
			if res.MessageSent == "" {
				t.Error("the failure holds no exchange")
			}
		})
	}
}

// A driver that counts 0 for an account the application holds fails the lost-store case
// before the loss, where it would otherwise pass every check after it.
func TestACountThatIsNotTheAccountFailsTheLostStoreCaseBeforeTheLoss(t *testing.T) {
	const id = "connector-obligations/lost-store-reads-every-record-and-makes-nothing-twice"
	res := runCaseWith(t, Push, id, fixture.Faults{}, func(c *fixture.Connector) Driver { return countsNothing{c} })
	if res.Outcome != Failed || !strings.Contains(res.Message, "which leaves out the account the key made") ||
		!strings.Contains(res.Message, "whether the switch is on or off") {
		t.Errorf("%s: %s", res.Outcome, res.Message)
	}
}

// A manifest that declares no switch gives a case that does not apply, whatever the driver
// offers, and a manifest with one gives a failure for a driver that cannot open and try
// access, never a skip.
func TestTheAccessCaseAppliesOnlyToAManifestWithASwitch(t *testing.T) {
	c, ok := Default.Lookup(accessCase)
	if !ok {
		t.Fatalf("%s is not registered", accessCase)
	}
	none, err := decode.Manifest([]byte(`{"protocol_version":"0.1","provider":"limitapp","display_name":"Limits","classes":[],
		"max_read_back_page":50,"identity":["email"],
		"keys":[{"key":"limitapp_sites","display_name":"Sites","recipient":"workspace","kind":"limit","unit":"sites",
		"enforced_by":"application","order":"least_recently_used",
		"steps":[{"id":"read_only","does":"restrict","sentence":"A site stays online and can no longer be edited."}]}],
		"on_forget":{"value":"detach","sentence":"The account stays."}}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Run(&T{Driver: plainDriver{}, Console: &Console{manifest: none}}); !errors.Is(err, ErrNotApplicable) {
		t.Errorf("a manifest with no switch: %v, want the case skipped as not applicable", err)
	}
	err = c.Run(&T{Driver: plainDriver{}, Console: &Console{manifest: fixture.Manifest()}})
	if !errors.Is(err, errNoAccessChecker) || errors.Is(err, ErrNotApplicable) {
		t.Errorf("a driver that cannot try access: %v, want a failure that is no skip", err)
	}
}

// The author answers whether the act worked with yes or no; any other line asks again, and
// "refused", which a request for a code reads as the connector's refusal, is one of them. A
// line that starts with skip fails the case and never skips it, and so does an input that
// ends before an answer.
func TestTheAuthorAnswersWhetherTheActWorkedWithYesOrNo(t *testing.T) {
	r := &v0_1.Recipient{Kind: "person", Id: "p"}
	for _, tc := range []struct {
		lines string
		want  bool
		ok    bool
		asked int
	}{
		{"yes\n", true, true, 1}, {" No \n", false, true, 1}, {"YES\n", true, true, 1},
		{"maybe\nyes\n", true, true, 2}, {"refused\nno\n", false, true, 2}, {"\n\nyes\n", true, true, 3}, {"yes please\nno\n", false, true, 2},
		{"skip\n", false, false, 1}, {"maybe\nskip it\n", false, false, 2}, {"maybe\n", false, false, 2}, {"", false, false, 1},
	} {
		var out strings.Builder
		d := stdinDriver{in: bufio.NewReader(strings.NewReader(tc.lines)), out: &out, caseID: "x/y"}
		got, err := d.TryAccess(context.Background(), r, "p@x.invalid", "k", true)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("%q: %v, %v", tc.lines, got, err)
		}
		if err != nil && (errors.Is(err, ErrNotApplicable) || !strings.HasPrefix(err.Error(), "the case could not be run")) {
			t.Errorf("%q: %v", tc.lines, err)
		}
		if n := strings.Count(out.String(), "membcons-conformance: "); n != tc.asked {
			t.Errorf("%q: asked %d times, want %d:\n%s", tc.lines, n, tc.asked, out.String())
		}
		if !strings.Contains(out.String(), "signing in anew with the secret you kept") {
			t.Errorf("the prompt does not say which try is asked: %q", out.String())
		}
	}
	d := stdinDriver{in: bufio.NewReader(strings.NewReader("\n")), caseID: "x/y"}
	if err := d.OpenAccess(context.Background(), r, "p@x.invalid", "k"); err != nil {
		t.Errorf("OpenAccess after the author did it: %v", err)
	}
	d = stdinDriver{in: bufio.NewReader(strings.NewReader("skip\n")), caseID: "x/y"}
	if err := d.OpenAccess(context.Background(), r, "p@x.invalid", "k"); err == nil || errors.Is(err, ErrNotApplicable) {
		t.Errorf("OpenAccess after a skip: %v", err)
	}
}

// onTooWhileTheTestedSwitchGoesOff is a driver that looks, at each try, whether the other
// switch the manifest declares for the person is on in the application.
type onTooWhileTheTestedSwitchGoesOff struct {
	*fixture.Connector
	t     *testing.T
	other string
	tries int
}

func (d *onTooWhileTheTestedSwitchGoesOff) TryAccess(ctx context.Context, r *v0_1.Recipient, email, key string, fresh bool) (bool, error) {
	d.tries++
	if e, ok := d.Application().Holds(d.ConnectionID(), r, d.other); !ok || !e.Granted {
		d.t.Errorf("try %d: the other switch %s is not on in the application: %+v, %v", d.tries, d.other, e, ok)
	}
	return d.Connector.TryAccess(ctx, r, email, key, fresh)
}

// A kind whose first switch cannot be used alone, as a posting switch that needs the
// access switch declared after it, gets records that carry every other switch of the kind
// on, in all three: only the first switch goes off.
func TestTheAccessCaseKeepsTheOtherSwitchesOfTheKindOn(t *testing.T) {
	m, err := decode.Manifest([]byte(`{"protocol_version":"0.1","provider":"twoapp","display_name":"Two","classes":[],
		"max_read_back_page":50,"identity":["email"],
		"keys":[{"key":"twoapp_posting","display_name":"Posting","recipient":"person","kind":"switch","while_off":"Read only."},
		{"key":"twoapp_access","display_name":"Access","recipient":"person","kind":"switch","while_off":"Nothing."}],
		"on_forget":{"value":"detach","sentence":"The account stays."}}`))
	if err != nil {
		t.Fatal(err)
	}
	var watch *onTooWhileTheTestedSwitchGoesOff
	res := runCaseWith(t, Push, accessCase, fixture.Faults{}, func(c *fixture.Connector) Driver {
		watch = &onTooWhileTheTestedSwitchGoesOff{Connector: c, t: t, other: "twoapp_access"}
		return watch
	}, func(o *fixture.Options) { o.Manifest = m })
	if res.Outcome != Passed {
		t.Fatalf("%s: %s", res.Outcome, res.Message)
	}
	if watch.tries != 8 {
		t.Errorf("%d tries, want 8", watch.tries)
	}
}

// The driver counts what the key made while the switch is on and once the record that turns
// it off is answered, and a lower count fails the case with the cause: a connector that
// deletes the account when the switch goes off ends every way in, which the tries reward.
func TestACountThatFallsWhenTheSwitchGoesOffFailsTheAccessCase(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			res := runCaseWith(t, tr, accessCase, fixture.Faults{DeletesTheAccountWhenItsSwitchGoesOff: true}, nil)
			if res.Outcome != Failed || !strings.Contains(res.Message, "going off destroyed something the key made") ||
				!strings.Contains(res.Message, "held 1 under the key with the switch on and holds 0") || res.MessageSent == "" {
				t.Errorf("%s: %s", res.Outcome, res.Message)
			}
		})
	}
}

// accessOnly offers the driver's access requests and nothing to count with.
type accessOnly struct {
	Driver
	checker AccessChecker
}

func (d accessOnly) OpenAccess(ctx context.Context, r *v0_1.Recipient, email, key string) error {
	return d.checker.OpenAccess(ctx, r, email, key)
}

func (d accessOnly) TryAccess(ctx context.Context, r *v0_1.Recipient, email, key string, fresh bool) (bool, error) {
	return d.checker.TryAccess(ctx, r, email, key, fresh)
}

// A driver that can open and try access but cannot count fails the case, never skips it.
func TestADriverThatCannotCountFailsTheAccessCase(t *testing.T) {
	res := runCaseWith(t, Push, accessCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return accessOnly{Driver: c, checker: c} })
	if res.Outcome != Failed || !strings.Contains(res.Message, "cannot say how many things the application holds") {
		t.Errorf("%s: %s", res.Outcome, res.Message)
	}
}

// A connector that replaces the person's own secret when the switch goes off ends every way in,
// which the tries after the record show, and answers every record as a correct one does; the
// record that turns the switch on again leaves the recipient unable to sign in, and the case
// fails it there, under each transport.
func TestASwitchThatComesBackOnMustLetTheRecipientSignInAgain(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			res := runCaseWith(t, tr, accessCase, fixture.Faults{ReplacesTheSecretOfASwitchThatGoesOff: true}, nil)
			if res.Outcome != Failed || !strings.Contains(res.Message, "that turns the switch") || !strings.Contains(res.Message, "on again") ||
				!strings.Contains(res.Message, "no longer worked") || res.MessageSent == "" {
				t.Errorf("%s: %s", res.Outcome, res.Message)
			}
		})
	}
}

// A connector that holds the person's sign-in shut by a lock it keeps in its own store ends
// the access while the switch is off and lets it come back, and answers every record as a
// correct one does; the loss of its store between going off and coming back on takes the lock
// with it, and the person signs in with the switch off. The case fails it there, under each
// transport.
func TestALockKeptOnlyInTheConnectorsStoreFailsTheAccessCaseAfterALostStore(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			res := runCaseWith(t, tr, accessCase, fixture.Faults{KeepsTheLockOfASwitchThatIsOffInItsStore: true}, nil)
			if res.Outcome != Failed || !strings.Contains(res.Message, "lost its store while the switch") ||
				!strings.Contains(res.Message, "worked") || res.MessageSent == "" {
				t.Errorf("%s: %s", res.Outcome, res.Message)
			}
		})
	}
}

// A connector that writes back, when the switch comes on, the password it saved in the
// application's row when the switch went off passes the round with the lost store and fails
// the one in which the driver replaced the account's secret meanwhile, with the reason.
func TestASecretWrittenBackOverTheOneTheDriverReplacedFailsTheAccessCase(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			res := runCaseWith(t, tr, accessCase, fixture.Faults{RestoresThePasswordItSavedWhenASwitchComesBackOn: true}, nil)
			if res.Outcome != Failed || !strings.Contains(res.Message, "replaced the account's own secret") ||
				!strings.Contains(res.Message, "no longer worked") || res.MessageSent == "" {
				t.Errorf("%s: %s", res.Outcome, res.Message)
			}
		})
	}
}

// A connector that answers applied to the second record that turns a switch off and closes
// nothing fails the try with the old secret that comes before the replacement, and fails it
// there and not after the replacement.
func TestASwitchThatGoesOffASecondTimeAndClosesNothingFailsTheTryBeforeTheReplacement(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			cfg, o, conn := startReference(t, tr, func(got string) bool { return got == accessCase }, fixture.Faults{ClosesNothingTheSecondTimeASwitchGoesOff: true})
			driver := &replacementSpy{Connector: conn}
			o.Driver = driver
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			rep, err := Run(ctx, cfg, o)
			if err != nil {
				t.Fatal(err)
			}
			res := rep.Results[0]
			if res.Outcome != Failed || !strings.Contains(res.Message, "a second time, and the driver's try by a fresh sign-in with the secret it kept still worked") || res.MessageSent == "" {
				t.Errorf("%s: %s", res.Outcome, res.Message)
			}
			// The failing try came before the replacement: the first kind to go through the second
			// round never reached it.
			if driver.replaced != 0 {
				t.Errorf("the secret was replaced %d times after a try that failed the case", driver.replaced)
			}
		})
	}
}

// replacementSpy counts the replacements the case asks for.
type replacementSpy struct {
	*fixture.Connector
	replaced int
}

func (d *replacementSpy) ReplaceSecret(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	d.replaced++
	return d.Connector.ReplaceSecret(ctx, r, email, key)
}

// A connector that replaces the password when a switch goes off and keeps the old one in a
// copy in its own store, which it writes back when the switch comes on, passes while the copy
// is there and fails the round that comes back on after the connector lost its store, with
// the sign-in that no longer worked.
func TestAPasswordCopiedIntoTheConnectorsStoreFailsTheRoundAfterALostStore(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			res := runCaseWith(t, tr, accessCase, fixture.Faults{KeepsACopyOfThePasswordInItsStore: true}, nil)
			if res.Outcome != Failed || !strings.Contains(res.Message, "that turns the switch") ||
				!strings.Contains(res.Message, "on again for the person") || !strings.Contains(res.Message, "after it lost its store while the switch was off") ||
				!strings.Contains(res.Message, "no longer worked") || res.MessageSent == "" {
				t.Errorf("%s: %s", res.Outcome, res.Message)
			}
		})
	}
}

// A driver that cannot replace the account's secret fails the case, as one that lacks the
// request does, with a message that names it; neither is skipped.
func TestADriverThatCannotReplaceTheSecretFailsTheAccessCase(t *testing.T) {
	res := runCaseWith(t, Push, accessCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return cannotReplaceSecrets{c} })
	if res.Outcome != Failed || !strings.Contains(res.Message, "cannot replace the secret") {
		t.Errorf("%s: %s", res.Outcome, res.Message)
	}
	res = runCaseWith(t, Push, accessCase, fixture.Faults{}, func(c *fixture.Connector) Driver {
		return withoutSecretReplacer{Driver: c, AccessChecker: c, HeldCounter: c}
	})
	if res.Outcome != Failed || !strings.Contains(res.Message, "replace-secret") {
		t.Errorf("a driver with no such request: %s: %s", res.Outcome, res.Message)
	}
}

// noSecretToReplace is a driver for which no act of the administrator or the person gives the
// account a secret the application accepts, as for an account bound to the person's provider
// identity.
type noSecretToReplace struct{ *fixture.Connector }

func (noSecretToReplace) ReplaceSecret(context.Context, *v0_1.Recipient, string, string) (string, error) {
	return SecretNone, nil
}

// A driver that answers none still has the second round's tries made with the old secret, and
// the report notes, in the suite's own words, that the secret was not replaced; the case passes
// and the core is not affected. A driver that answers done passes with no note about it.
func TestADriverThatReplacesNoSecretPassesTheAccessCaseWithANote(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			for _, faults := range []fixture.Faults{{}, {RestoresThePasswordItSavedWhenASwitchComesBackOn: true}} {
				res := runCaseWith(t, tr, accessCase, faults, func(c *fixture.Connector) Driver { return noSecretToReplace{c} })
				if res.Outcome != Passed {
					t.Fatalf("%+v: %s: %s", faults, res.Outcome, res.Message)
				}
				if !strings.Contains(res.Note, "the secret was not replaced: the driver answered none to replace-secret") ||
					strings.Contains(res.Note, "secret-") {
					t.Errorf("%+v: the note is %q", faults, res.Note)
				}
			}
			if res := runCaseWith(t, tr, accessCase, fixture.Faults{}, nil); res.Outcome != Passed || strings.Contains(res.Note, "secret was not") {
				t.Errorf("a driver that replaces the secret: %s: %q: %s", res.Outcome, res.Note, res.Message)
			}
		})
	}
}

// A driver that answers none to try-other-access leaves the other way in out, and the report
// notes it.
func TestAnAccessCaseThatLeftTheOtherWayInOutSaysSo(t *testing.T) {
	res := runCaseWith(t, Push, accessCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return otherNone{c} })
	if res.Outcome != Passed || !strings.Contains(res.Note, "the other way in was not tried: the driver answered none to try-other-access") {
		t.Errorf("%s: %q: %s", res.Outcome, res.Note, res.Message)
	}
}

// withoutSecretReplacer offers what the case asks of the driver before it asks for the
// replacement of the secret, and not the replacement.
type withoutSecretReplacer struct {
	Driver
	AccessChecker
	HeldCounter
}

// A connector that ends the sign-in and the sessions of a switch that goes off and leaves a
// feed client's password working answers every record as a correct one does, and the driver's
// try with the other way in it opened shows it, under each transport.
func TestAFeedClientPasswordThatWorksWithTheSwitchOffFailsTheAccessCase(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			res := runCaseWith(t, tr, accessCase, fixture.Faults{KeepsTheFeedClientPasswordOfASwitchThatIsOff: true}, nil)
			if res.Outcome != Failed || !strings.Contains(res.Message, "with the other way in it kept") ||
				!strings.Contains(res.Message, "still worked") || res.MessageSent == "" {
				t.Errorf("%s: %s", res.Outcome, res.Message)
			}
		})
	}
}

// otherNone is a driver whose application issues no way in beside the sign-in and the
// sessions, and otherNeverWorks one whose own other way in does not work while the switch
// is on.
type (
	otherNone       struct{ *fixture.Connector }
	otherNeverWorks struct{ *fixture.Connector }
	otherGoesNone   struct {
		*fixture.Connector
		tries int
	}
)

func (otherNone) TryOtherAccess(context.Context, *v0_1.Recipient, string, string) (map[string]bool, error) {
	return nil, nil
}
func (otherNeverWorks) TryOtherAccess(context.Context, *v0_1.Recipient, string, string) (map[string]bool, error) {
	return map[string]bool{"": false}, nil
}

// TryOtherAccess works once and then says the application issues none, which is no answer
// to a way in that was opened.
func (d *otherGoesNone) TryOtherAccess(ctx context.Context, r *v0_1.Recipient, email, key string) (map[string]bool, error) {
	d.tries++
	if d.tries == 1 {
		return d.Connector.TryOtherAccess(ctx, r, email, key)
	}
	return nil, nil
}

// A driver whose application issues no other way in leaves that try out, and passes a
// connector that would fail it; a driver whose own way in does not work while the switch is
// on, or that says none after it opened one, fails the case; a driver that cannot try it
// fails the case and is never skipped.
func TestTheOtherWaysInAreHeldToTheDriversOwnAnswers(t *testing.T) {
	res := runCaseWith(t, Push, accessCase, fixture.Faults{KeepsTheFeedClientPasswordOfASwitchThatIsOff: true}, func(c *fixture.Connector) Driver { return otherNone{c} })
	if res.Outcome != Passed {
		t.Errorf("a driver whose application issues no other way in: %s: %s", res.Outcome, res.Message)
	}
	for _, tc := range []struct {
		name   string
		driver func(*fixture.Connector) Driver
		want   string
	}{
		{"never works", func(c *fixture.Connector) Driver { return otherNeverWorks{c} }, "the driver's try with the other way in it kept"},
		{"says none after opening one", func(c *fixture.Connector) Driver { return &otherGoesNone{Connector: c} }, "answered none"},
		{"cannot try", func(c *fixture.Connector) Driver {
			return withoutOtherAccess{Driver: c, AccessChecker: c, HeldCounter: c, SecretReplacer: c}
		}, "cannot try the other ways in"},
	} {
		res := runCaseWith(t, Push, accessCase, fixture.Faults{}, tc.driver)
		if res.Outcome != Failed || !strings.Contains(res.Message, tc.want) {
			t.Errorf("%s: %s: %s", tc.name, res.Outcome, res.Message)
		}
	}
}

// withoutOtherAccess offers what the case asks of the driver before it asks for the other
// ways in.
type withoutOtherAccess struct {
	Driver
	AccessChecker
	HeldCounter
	SecretReplacer
}

// renamedWays is a driver whose ways in are named otherwise once the switch is off.
type renamedWays struct {
	*fixture.Connector
	tries int
}

func (d *renamedWays) TryOtherAccess(ctx context.Context, r *v0_1.Recipient, email, key string) (map[string]bool, error) {
	ways, err := d.Connector.TryOtherAccess(ctx, r, email, key)
	if d.tries++; d.tries > 1 && err == nil {
		delete(ways, fixture.ReaderWay)
	}
	return ways, err
}

// unnamedWay is a driver that tries one other way in and does not name it.
type unnamedWay struct{ *fixture.Connector }

func (d unnamedWay) TryOtherAccess(ctx context.Context, r *v0_1.Recipient, email, key string) (map[string]bool, error) {
	ways, err := d.Connector.TryOtherAccess(ctx, r, email, key)
	return map[string]bool{"": ways[fixture.FeedWay]}, err
}

// The access case requires every named way to work while the switch is on and none while it
// is off, under the same names both times, and its note lists them, or says that the one way
// tried has no name.
func TestEveryNamedOtherWayInIsHeldToTheSwitch(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			res := runCaseWith(t, tr, accessCase, fixture.Faults{}, nil)
			if res.Outcome != Passed || !strings.Contains(res.Note, "the other ways in tried: feed client password, reader password.") {
				t.Errorf("%s: %q: %s", res.Outcome, res.Note, res.Message)
			}
			res = runCaseWith(t, tr, accessCase, fixture.Faults{LeavesOneNamedWayOpen: true}, nil)
			if res.Outcome != Failed || !strings.Contains(res.Message, `named "reader password" still worked`) {
				t.Errorf("one way left open: %s: %s", res.Outcome, res.Message)
			}
			res = runCaseWith(t, tr, accessCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return &renamedWays{Connector: c} })
			if res.Outcome != Failed || !strings.Contains(res.Message, "under the same names") {
				t.Errorf("other names: %s: %s", res.Outcome, res.Message)
			}
			res = runCaseWith(t, tr, accessCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return unnamedWay{c} })
			if res.Outcome != Passed || !strings.Contains(res.Note, "one other way in was tried, which the driver did not name") {
				t.Errorf("one way with no name: %s: %q: %s", res.Outcome, res.Note, res.Message)
			}
		})
	}
}

// manyWays is a driver whose try of the other ways in answers beyond the bounds a driver
// program is held to.
type manyWays struct {
	*fixture.Connector
	ways map[string]bool
}

func (d manyWays) TryOtherAccess(context.Context, *v0_1.Recipient, string, string) (map[string]bool, error) {
	return d.ways, nil
}

// A Go driver's names of the other ways in are held to the bounds of a driver program's.
func TestTheNamesAGoDriverGivesTheOtherWaysAreHeldToTheBounds(t *testing.T) {
	seventeen := map[string]bool{}
	for i := range 17 {
		seventeen["way "+strconv.Itoa(i)] = true
	}
	for name, ways := range map[string]map[string]bool{
		"seventeen ways":          seventeen,
		"a name of 41 characters": {strings.Repeat("a", 41): true},
		"a name with a line end":  {"a\nb": true},
		"one of two with no name": {"": true, "reader": true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			res := runCaseWith(t, Push, accessCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return manyWays{Connector: c, ways: ways} })
			if res.Outcome != Failed || !strings.Contains(res.Message, "the driver's try of the other ways in") {
				t.Errorf("%s: %s", res.Outcome, res.Message)
			}
		})
	}
}
