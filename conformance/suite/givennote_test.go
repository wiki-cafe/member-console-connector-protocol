// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"strings"
	"testing"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// A record answered `unlinked` for a person the driver gave an account to says that it did, so
// that the author looks at the link and not at the account.
func TestAnUnlinkedAnswerForAGivenAccountSaysThatItWasGiven(t *testing.T) {
	tc := &T{Console: &Console{}}
	person := &v0_1.Recipient{Kind: decode.RecipientPerson, Id: "p"}
	rep := &Reply{Answered: true, Outcome: decode.OutcomeUnlinked, Recipient: person}
	const want = "the driver answered given to give-account for this person before the record"
	if err := tc.wantOutcome(rep, decode.OutcomeApplied, "the record"); strings.Contains(err.Error(), want) {
		t.Errorf("no account was given: %v", err)
	}
	tc.Console.NoteGiven(bookKey(person))
	if err := tc.wantOutcome(rep, decode.OutcomeApplied, "the record"); !strings.Contains(err.Error(), want) {
		t.Errorf("%v, want %q", err, want)
	}
}
