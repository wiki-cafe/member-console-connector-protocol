// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"strings"
	"testing"

	"membcons.dev/connector/conformance/fixture"
	"membcons.dev/connector/protocol/v0_1"
)

const linkStaysCase = "connector-obligations/link-stays-on-the-account-whatever-its-name"

// noRename is a driver for an application that renames no account.
type noRename struct{ *fixture.Connector }

func (noRename) RenameAccount(context.Context, *v0_1.Recipient, string, string, string) (string, error) {
	return RenameNone, nil
}

// A connector that keeps its link in the application, or only in its store, passes the case of a
// renamed account, one that looks a username up again fails it, and an application that renames
// no account leaves it out.
func TestALinkStaysOnItsAccount(t *testing.T) {
	storeOnly := func(o *fixture.Options) { o.KeepsTheLinkOnlyInItsStore = true }
	noField := func(o *fixture.Options) { o.FindsNoAccountByIdentity = true }
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			for name, edits := range map[string][]func(*fixture.Options){
				"the reference connector": nil, "a link kept in the store alone": {storeOnly}, "no account found by hand": {noField},
			} {
				if res := runCaseWith(t, tr, linkStaysCase, fixture.Faults{}, nil, edits...); res.Outcome != Passed {
					t.Errorf("%s: %s: %s", name, res.Outcome, res.Message)
				}
			}
			res := runCaseWith(t, tr, linkStaysCase, fixture.Faults{LooksTheUsernameUpAgain: true}, nil)
			if res.Outcome != Failed || !strings.Contains(res.Message, "a link is to one account and not to a name") {
				t.Errorf("a username looked up again: %s: %s", res.Outcome, res.Message)
			}
			res = runCaseWith(t, tr, linkStaysCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return noRename{c} })
			if res.Outcome != Skipped || !strings.Contains(res.Message, "none to rename-account") {
				t.Errorf("no rename: %s: %s", res.Outcome, res.Message)
			}
		})
	}
}
