// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"strings"
	"testing"

	"membcons.dev/connector/conformance/fixture"
)

// Where the identity names no item, the case of an account an operator gave still looks at it
// after the forget: a correct connector passes it, and one that deletes the account fails it.
func TestAGivenAccountIsLookedAtAfterAForgetWhereTheIdentityNamesNoItem(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			if res := runCaseWith(t, tr, givenForgetCase, fixture.Faults{}, nil, personOnlyUnlink()); res.Outcome != Passed {
				t.Errorf("a correct connector: %s: %s", res.Outcome, res.Message)
			}
			res := runCaseWith(t, tr, givenForgetCase, fixture.Faults{DeletesAnAccountItDidNotMakeOnForget: true}, nil, personOnlyUnlink())
			if res.Outcome != Failed || !strings.Contains(res.Message, "account is gone") {
				t.Errorf("a connector that deletes the account: %s: %s", res.Outcome, res.Message)
			}
		})
	}
}
