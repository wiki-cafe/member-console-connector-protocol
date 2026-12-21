// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bufio"
	"context"
	"errors"
	"strings"
	"testing"

	"membcons.dev/connector/conformance/fixture"
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

const offOnlyCase = "connector-obligations/off-only-record-links-no-account"

// A correct connector passes the case under each transport, and the connector that links an
// account by a record that holds only a switch that is off fails it, with the answer it
// gave.
func TestARecordOfSwitchesThatAreOffMustLinkNoAccountThatExists(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		for _, tc := range []struct {
			name   string
			faults fixture.Faults
			want   string
		}{
			{"a correct connector", fixture.Faults{}, ""},
			{"a connector that links the account", fixture.Faults{LinksAnAccountByARecordThatHoldsNothing: true}, `was answered "applied", not "unlinked"`},
		} {
			t.Run(tr+" "+tc.name, func(t *testing.T) {
				t.Parallel()
				res := runCaseWith(t, tr, offOnlyCase, tc.faults, nil)
				if tc.want == "" {
					if res.Outcome != Passed {
						t.Fatalf("%s: %s", res.Outcome, res.Message)
					}
					return
				}
				if res.Outcome != Failed || !strings.Contains(res.Message, tc.want) || res.MessageSent == "" {
					t.Errorf("%s: %s", res.Outcome, res.Message)
				}
			})
		}
	}
}

// A connector that answers `unlinked` and still ends the way in of the account made by
// hand, or makes a second thing under the key, fails the case, where the driver tries
// access and counts.
func TestAnUnlinkedAnswerThatTouchedTheAccountFailsTheCase(t *testing.T) {
	for _, tc := range []struct {
		name   string
		driver func(*fixture.Connector) Driver
		want   string
	}{
		{"the way in ended", func(c *fixture.Connector) Driver { return &endsTheWayIn{Connector: c} }, "no longer worked"},
		{"a thing made", func(c *fixture.Connector) Driver { return &makesAThing{Connector: c} }, "holds 2 now, though the connector answered `unlinked`"},
		{"cannot make an account", func(c *fixture.Connector) Driver { return cannotMake{c} }, "the driver could not make an account by hand"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := runCaseWith(t, Push, offOnlyCase, fixture.Faults{}, tc.driver)
			if res.Outcome != Failed || !strings.Contains(res.Message, tc.want) {
				t.Errorf("%s: %s", res.Outcome, res.Message)
			}
		})
	}
}

type (
	// endsTheWayIn answers the first two tries yes and every later one no, as an application
	// does whose account the connector took the way in from.
	endsTheWayIn struct {
		*fixture.Connector
		tries int
	}
	// makesAThing counts one more after the first count.
	makesAThing struct {
		*fixture.Connector
		counted int
	}
	// cannotMake cannot make an account.
	cannotMake struct{ *fixture.Connector }
)

func (d *endsTheWayIn) TryAccess(ctx context.Context, r *v0_1.Recipient, email, key string, fresh bool) (bool, error) {
	d.tries++
	if d.tries > 2 {
		return false, nil
	}
	return d.Connector.TryAccess(ctx, r, email, key, fresh)
}

func (d *makesAThing) CountHeld(ctx context.Context, r *v0_1.Recipient, email, key string) (int64, error) {
	n, err := d.Connector.CountHeld(ctx, r, email, key)
	if d.counted++; d.counted > 1 {
		n++
	}
	return n, err
}

func (cannotMake) MakeAccount(context.Context, *v0_1.Recipient, string, string) error {
	return errors.New("the case could not be run: the driver program cannot make an account")
}

func (cannotMake) MakeAccountOrNone(context.Context, *v0_1.Recipient, string, string, *v0_1.OidcSubject) (string, error) {
	return "", errors.New("the case could not be run: the driver program cannot make an account")
}

// A driver that cannot make an account by hand fails the case, never skips it, and a
// manifest with no switch for a person, or whose identity names no item, gives a case that does
// not apply, whatever the driver offers.
func TestTheCaseOfAnAccountMadeByHandAppliesOnlyWhereARecordCarriesAnIdentityItem(t *testing.T) {
	c, ok := Default.Lookup(offOnlyCase)
	if !ok {
		t.Fatalf("%s is not registered", offOnlyCase)
	}
	manifest := func(identity, keys string) *Console {
		m, err := decode.Manifest([]byte(`{"protocol_version":"0.1","provider":"someapp","display_name":"Some","classes":[],
			"max_read_back_page":50,"identity":` + identity + `,"keys":[` + keys + `],
			"on_forget":{"value":"detach","sentence":"The account stays."}}`))
		if err != nil {
			t.Fatal(err)
		}
		return &Console{manifest: m}
	}
	const person = `{"key":"someapp_signin","display_name":"Sign in","recipient":"person","kind":"switch","while_off":"Nothing."}`
	const workspace = `{"key":"someapp_site","display_name":"Site","recipient":"workspace","kind":"switch","while_off":"Nothing."}`
	for _, tc := range []struct {
		name    string
		console *Console
		skipped bool
	}{
		{"no switch for a person", manifest(`["email"]`, workspace), true},
		{"no identity item", manifest(`[]`, person), true},
		{"a person's switch and an email", manifest(`["email"]`, person), false},
		{"a person's switch and a provider identity", manifest(`["oidc_subject"]`, person), false},
	} {
		err := c.Run(&T{Driver: plainDriver{}, Console: tc.console})
		if errors.Is(err, ErrNotApplicable) != tc.skipped || err == nil {
			t.Errorf("%s: %v, skipped %v wanted", tc.name, err, tc.skipped)
			continue
		}
		if !tc.skipped && !errors.Is(err, errNoAccountMaker) {
			t.Errorf("%s: %v, want the failure of a driver that cannot make an account", tc.name, err)
		}
		if tc.skipped && !strings.Contains(err.Error(), "the manifest") {
			t.Errorf("%s: the skip says nothing of why: %v", tc.name, err)
		}
	}
}

// The author makes the account by hand as the prompt says, and a line that starts with skip
// fails the case and never skips it.
func TestTheAuthorMakesTheAccountByHand(t *testing.T) {
	r := &v0_1.Recipient{Kind: "person", Id: "p"}
	var out strings.Builder
	d := stdinDriver{in: bufio.NewReader(strings.NewReader("\n")), out: &out, caseID: "x/y"}
	if got, err := d.MakeAccountOrNone(context.Background(), r, "p@x.invalid", "k", nil); err != nil || got != AccountMade {
		t.Errorf("MakeAccount after the author did it: %q, %v", got, err)
	}
	if got := out.String(); !strings.Contains(got, "the account that the switch k gates, for the person p (email p@x.invalid)") || !strings.Contains(got, "never through the connector") {
		t.Errorf("the prompt: %q", got)
	}
	d = stdinDriver{in: bufio.NewReader(strings.NewReader("skip\n")), caseID: "x/y"}
	if _, err := d.MakeAccountOrNone(context.Background(), r, "p@x.invalid", "k", nil); err == nil || errors.Is(err, ErrNotApplicable) {
		t.Errorf("MakeAccount after a skip: %v", err)
	}
	d = stdinDriver{in: bufio.NewReader(strings.NewReader("none\n")), caseID: "x/y"}
	if got, err := d.MakeAccountOrNone(context.Background(), r, "p@x.invalid", "k", nil); err != nil || got != AccountNone {
		t.Errorf("MakeAccount after none: %q, %v", got, err)
	}
}
