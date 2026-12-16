// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bufio"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"membcons.dev/connector/conformance/fixture"
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

const accessCase = "connector-obligations/switch-off-ends-the-recipients-access"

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
)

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

func runCaseWith(t *testing.T, transport, id string, faults fixture.Faults, driver func(*fixture.Connector) Driver) Result {
	t.Helper()
	cfg, o, conn := startReference(t, transport, func(got string) bool { return got == id }, faults)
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
			{"only the sign-in ended", fixture.Faults{EndsOnlyTheSignInOfASwitchThatIsOff: true}, "with the credential it kept"},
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
				if strings.Contains(res.Message, "secret-") || strings.Contains(res.Message, "session-") {
					t.Errorf("the failure shows a credential: %s", res.Message)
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
		})
	}
}

// A driver that counts 0 for an account the application holds fails the lost-store case
// before the loss, where it would otherwise pass every check after it.
func TestACountThatIsNotTheAccountFailsTheLostStoreCaseBeforeTheLoss(t *testing.T) {
	const id = "connector-obligations/lost-store-reads-every-record-and-makes-nothing-twice"
	res := runCaseWith(t, Push, id, fixture.Faults{}, func(c *fixture.Connector) Driver { return countsNothing{c} })
	if res.Outcome != Failed || !strings.Contains(res.Message, "the application holds nothing for") ||
		!strings.Contains(res.Message, "count the account the key made, not the switch's state") {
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

// The author answers whether the act worked with yes or no; a line that starts with skip,
// or any other, fails the case, and never skips it.
func TestTheAuthorAnswersWhetherTheActWorkedWithYesOrNo(t *testing.T) {
	r := &v0_1.Recipient{Kind: "person", Id: "p"}
	for _, tc := range []struct {
		line string
		want bool
		ok   bool
	}{
		{"yes\n", true, true}, {" No \n", false, true}, {"YES\n", true, true},
		{"skip\n", false, false}, {"maybe\n", false, false}, {"\n", false, false}, {"yes please\n", false, false},
	} {
		var out strings.Builder
		d := stdinDriver{in: bufio.NewReader(strings.NewReader(tc.line)), out: &out, caseID: "x/y"}
		got, err := d.TryAccess(context.Background(), r, "p@x.invalid", "k", true)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("%q: %v, %v", tc.line, got, err)
		}
		if err != nil && (errors.Is(err, ErrNotApplicable) || !strings.HasPrefix(err.Error(), "the case could not be run")) {
			t.Errorf("%q: %v", tc.line, err)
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
