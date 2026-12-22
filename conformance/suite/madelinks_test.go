// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"strings"
	"testing"

	"membcons.dev/connector/conformance/fixture"
)

const (
	pairedAgainCase = "connector-pairing/store-lost-paired-again-same-counts"
	nothingTwice    = "connector-obligations/lost-store-reads-every-record-and-makes-nothing-twice"
)

var lossCases = []string{linkStaysCase, pairedAgainCase, nothingTwice}

// A connector that finds each account again after it loses its store passes the cases of a loss:
// one that makes accounts and keeps only its note of who made each in the store, and one that
// makes none, which may keep a link in the store alone and finds the account by the identity.
// One that makes none and leaves an operator's given account `unlinked` passes too, with a note.
func TestAConnectorThatFindsItsAccountsAfterALossPassesTheCasesOfOne(t *testing.T) {
	notes := func(o *fixture.Options) { o.KeepsItsNotesOnlyInItsStore = true }
	inStore := func(o *fixture.Options) { o.KeepsTheLinkOnlyInItsStore = true }
	given := func(o *fixture.Options) { o.FindsNoAccountByIdentity, o.LosesItsLinksWithItsStore = true, true }
	const noted = "whose account an operator gave"
	for _, tr := range []string{Push, Pull} {
		for name, tc := range map[string]struct {
			edits []func(*fixture.Options)
			note  string
		}{
			"delete":                                {nil, ""},
			"detach":                                {[]func(*fixture.Options){onForget("detach")}, ""},
			"delete, the note only in the store":    {[]func(*fixture.Options){notes}, ""},
			"unlink, by the identity":               {[]func(*fixture.Options){personOnlyUnlink("email")}, ""},
			"unlink, the link only in the store":    {[]func(*fixture.Options){personOnlyUnlink("email"), inStore}, ""},
			"unlink, an operator's account left so": {[]func(*fixture.Options){personOnlyUnlink("email"), given}, noted},
		} {
			for _, id := range lossCases {
				t.Run(tr+" "+name+" "+id, func(t *testing.T) {
					t.Parallel()
					res := runCaseWith(t, tr, id, fixture.Faults{}, nil, tc.edits...)
					if res.Outcome != Passed || !strings.Contains(res.Note, tc.note) || (tc.note == "" && strings.Contains(res.Note, noted)) {
						t.Errorf("%s: %q: %s", res.Outcome, res.Note, res.Message)
					}
				})
			}
		}
	}
}

// One that makes accounts and keeps a link only in its store fails each of the three, in words
// that point to the rule, as does one that makes none, finds accounts by the identity and links
// none of them again.
func TestAConnectorThatLosesALinkFailsTheCasesOfALoss(t *testing.T) {
	loses := fixture.Faults{LosesALinkNoOperatorGave: true}
	for _, tr := range []string{Push, Pull} {
		for name, edits := range map[string][]func(*fixture.Options){
			"delete": nil, "detach": {onForget("detach")}, "unlink, by the identity": {personOnlyUnlink("email")},
		} {
			for _, id := range lossCases {
				t.Run(tr+" "+name+" "+id, func(t *testing.T) {
					t.Parallel()
					res := runCaseWith(t, tr, id, loses, nil, edits...)
					if res.Outcome != Failed || !strings.Contains(res.Message, "An account a connector makes") {
						t.Errorf("%s: %q: %s", res.Outcome, res.Note, res.Message)
					}
				})
			}
		}
	}
}
