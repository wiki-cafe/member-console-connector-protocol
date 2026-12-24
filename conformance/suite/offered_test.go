// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"testing"

	"membcons.dev/connector/conformance/fixture"
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// The record the case offers while the full read runs holds a switch that is on, so that a
// connector that lost its store before the read has something to link: the first record of the
// book may hold only switches that an earlier case turned off, which such a connector rightly
// answers `unlinked` where it keeps its links only in its store.
func TestTheItemOfferedWhileTheFullReadRunsHoldsASwitchThatIsOn(t *testing.T) {
	// The record sorts before every record the suite makes, so that it is the first the read
	// serves; its switch is turned on and then off.
	off := Case{ID: "connector-pairing/books-a-record-that-is-off-first", Group: ConnectorPairing, Run: func(c *T) error {
		km, _, err := c.manifestKeys()
		if err != nil {
			return err
		}
		r := &v0_1.Recipient{Kind: decode.RecipientPerson, Id: "0-first"}
		for i, entry := range []*v0_1.Entry{onSwitch(km.person), offSwitch(km.person)} {
			if _, err := c.Apply(c.record(r, int64(i+1), entry)); err != nil {
				return err
			}
		}
		return nil
	}}
	cfg, o, _ := startReference(t, Pull, func(string) bool { return false }, fixture.Faults{}, linkOnlyInTheStore)
	const id = "protocol-transports/feed-read-while-the-full-read-runs"
	c, ok := Default.Lookup(id)
	if !ok {
		t.Fatalf("%s is not registered", id)
	}
	o.Registry = registryOf(t, off, c)
	rep, err := Run(context.Background(), cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	for id, got := range outcomes(rep) {
		if got.Outcome != Passed {
			t.Errorf("%s: %s: %s", id, got.Outcome, got.Message)
		}
	}
}

// A connector that makes no account, was given one by an operator and keeps the link in its
// store alone rightly answers the record `unlinked` once the case has deleted that store.
func TestAGivenAccountWhoseLinkWentWithTheStoreMayStayUnlinkedWhileTheReadRuns(t *testing.T) {
	const id = "protocol-transports/feed-read-while-the-full-read-runs"
	for name, edits := range map[string][]func(*fixture.Options){
		"no identity item": {personOnlyUnlink(), func(o *fixture.Options) { o.LosesItsLinksWithItsStore = true }},
		"email, found by nothing": {personOnlyUnlink("email"), func(o *fixture.Options) {
			o.FindsNoAccountByIdentity, o.LosesItsLinksWithItsStore = true, true
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if res := runCaseWith(t, Pull, id, fixture.Faults{}, nil, edits...); res.Outcome != Passed {
				t.Errorf("%s: %s", res.Outcome, res.Message)
			}
		})
	}
}
