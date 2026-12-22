// SPDX-License-Identifier: Apache-2.0

package fixture

import (
	"context"
	"testing"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/applyloop"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// A flag the connector set is never left without its note: the note is written first, so that
// where the second of the two writes fails and the record is sent again, coming back on still
// takes the flag off. One that writes the flag first takes its own flag for one it found set,
// and leaves the person locked out.
func TestAFlagAndItsNoteSurviveAFailureBetweenTheTwoWrites(t *testing.T) {
	const connection, key, email = "c1", "app_editing", "p@example.invalid"
	for name, flagFirst := range map[string]bool{"the note first": false, "the flag first": true} {
		t.Run(name, func(t *testing.T) {
			a := NewApplication()
			c := connected{a: a, connection: connection, flags: true, keepsPassword: true, flagFirst: flagFirst}
			ctx := context.Background()
			r := &v0_1.Recipient{Kind: decode.RecipientPerson, Id: "p1"}
			on := decode.Entry{Kind: decode.KindSwitch, Key: key, Granted: true}
			off := decode.Entry{Kind: decode.KindSwitch, Key: key}
			if _, err := c.Link(ctx, r, applyloop.Identity{Email: email}, []decode.Entry{on}); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Carry(ctx, r, on); err != nil {
				t.Fatal(err)
			}
			secret, _, err := a.OpenAccess(connection, r, email, key)
			if err != nil {
				t.Fatal(err)
			}
			id, err := a.AccountID(connection, r, email)
			if err != nil {
				t.Fatal(err)
			}
			a.failsSecondWrite = true
			if _, err := c.Carry(ctx, r, off); err == nil {
				t.Fatal("the second write did not fail")
			}
			for _, e := range []decode.Entry{off, on} {
				if _, err := c.Carry(ctx, r, e); err != nil {
					t.Fatal(err)
				}
			}
			if _, ok := a.SignIn(id, key, secret); ok == flagFirst {
				t.Errorf("after the switch came back on, the sign-in works: %v", ok)
			}
		})
	}
}
