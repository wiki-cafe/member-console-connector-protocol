// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"membcons.dev/connector/conformance/fixture"
)

const (
	pairedAgainCase = "connector-pairing/store-lost-paired-again-same-counts"
	nothingTwice    = "connector-obligations/lost-store-reads-every-record-and-makes-nothing-twice"
)

var lossCases = []string{linkStaysCase, pairedAgainCase, nothingTwice}

// The four ways a connector of these tests closes: the mark in the password's field, which the
// reference connector uses, a flag with a note, a flag with none, and a seat that sign-in
// requires.
var closings = map[string]struct {
	edit   func(*fixture.Options)
	driver func(*fixture.Connector) Driver
}{
	"a mark":            {func(*fixture.Options) {}, nil},
	"a flag and a note": {flagAndNote, nil},
	"a bare flag":       {bareFlag, nil},
	"a seat":            {seat, seatedDriver},
}

// A connector that finds each account again after it loses its store fails no case of the
// obligations group, nor the case of a store lost and paired again: one that makes accounts and
// keeps only its note of who made each in the store, one that finds them by the provider
// identity alone, and one that makes none, which may keep a link in its store alone, finding the
// account by the identity or, where an operator gave it, leaving it `unlinked`. Each closes by a
// mark, a flag with a note, a bare flag or a seat. The cases of a loss pass, and say in a note
// where an operator's account was left `unlinked`. No case of the group waits minutes, so that
// none is left out.
func TestAConnectorThatFindsItsAccountsAfterALossFailsNoCase(t *testing.T) {
	notes := func(o *fixture.Options) { o.KeepsItsNotesOnlyInItsStore = true }
	inStore := func(o *fixture.Options) { o.KeepsTheLinkOnlyInItsStore = true }
	given := func(o *fixture.Options) { o.FindsNoAccountByIdentity, o.LosesItsLinksWithItsStore = true, true }
	const noted = "whose account an operator gave"
	type variant struct {
		edits  []func(*fixture.Options)
		driver func(*fixture.Connector) Driver
		note   string
	}
	variants := map[string]variant{
		"delete":                                {},
		"detach":                                {edits: []func(*fixture.Options){onForget("detach")}},
		"unlink, by the identity":               {edits: []func(*fixture.Options){personOnlyUnlink("email")}},
		"unlink, the link only in the store":    {edits: []func(*fixture.Options){personOnlyUnlink("email"), inStore}},
		"delete, by the provider identity":      {edits: []func(*fixture.Options){personOnly("delete", "oidc_subject"), inStore}},
		"delete, by an email and by a provider": {edits: []func(*fixture.Options){personOnly("delete", "email", "oidc_subject"), inStore}},
	}
	for name, c := range closings {
		variants["delete, the note only in the store, "+name] = variant{edits: []func(*fixture.Options){notes, c.edit}, driver: c.driver}
		variants["detach, the note only in the store, "+name] = variant{edits: []func(*fixture.Options){onForget("detach"), notes, c.edit}, driver: c.driver}
		variants["unlink, an operator's account, "+name] = variant{edits: []func(*fixture.Options){personOnlyUnlink("email"), given, c.edit}, driver: c.driver, note: noted}
	}
	group := func(id string) bool {
		return (strings.HasPrefix(id, "connector-obligations/") && !longCases[id]) || id == pairedAgainCase
	}
	for _, tr := range []string{Push, Pull} {
		for name, v := range variants {
			t.Run(tr+" "+name, func(t *testing.T) {
				t.Parallel()
				cfg, o, conn := startReference(t, tr, group, fixture.Faults{}, v.edits...)
				if v.driver != nil {
					o.Driver = v.driver(conn)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
				defer cancel()
				rep, err := Run(ctx, cfg, o)
				if err != nil {
					t.Fatal(err)
				}
				for _, r := range rep.Results {
					lost := slices.Contains(lossCases, r.ID)
					switch {
					case r.Outcome == Failed:
						t.Errorf("%s: %s", r.ID, r.Message)
					case lost && r.Outcome != Passed:
						t.Errorf("%s: %s: %s", r.ID, r.Outcome, r.Message)
					case lost && (!strings.Contains(r.Note, v.note) || (v.note == "" && strings.Contains(r.Note, noted))):
						t.Errorf("%s: the note %q", r.ID, r.Note)
					}
				}
			})
		}
	}
}

// The case of a switch that goes off holds a connector that marks to find the account by its
// mark, or its note beside a flag, on a record after a loss, and accepts `unlinked` first from
// one that leaves neither.
func TestTheAccessCaseHoldsAMarkToFindTheAccount(t *testing.T) {
	given := func(o *fixture.Options) { o.FindsNoAccountByIdentity, o.LosesItsLinksWithItsStore = true, true }
	for _, tr := range []string{Push, Pull} {
		for _, name := range []string{"a mark", "a flag and a note"} {
			t.Run(tr+" "+name, func(t *testing.T) {
				t.Parallel()
				res := runCaseWith(t, tr, accessCase, fixture.Faults{IgnoresTheMarkOnARecord: true}, nil, personOnlyUnlink("email"), given, closings[name].edit)
				if res.Outcome != Failed || !strings.Contains(res.Message, "it finds the account by it after the loss") {
					t.Errorf("%s: %q: %s", res.Outcome, res.Note, res.Message)
				}
			})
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
