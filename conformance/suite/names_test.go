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

// renameEndsSessions is a driver for an application that ends an account's sessions when it is
// renamed.
type renameEndsSessions struct {
	*fixture.Connector
	renamed map[string]bool
}

func (d *renameEndsSessions) RenameAccount(ctx context.Context, r *v0_1.Recipient, email, key, name string) (string, error) {
	d.renamed[r.GetId()] = true
	return d.Connector.RenameAccount(ctx, r, email, key, name)
}

func (d *renameEndsSessions) TryAccess(ctx context.Context, r *v0_1.Recipient, email, key string, fresh bool) (bool, error) {
	if d.renamed[r.GetId()] && !fresh {
		return false, nil
	}
	return d.Connector.TryAccess(ctx, r, email, key, fresh)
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
			// A link by name is allowed where only an administrator renames an account.
			res = runCaseWith(t, tr, linkStaysCase, fixture.Faults{LooksTheUsernameUpAgain: true}, nil,
				func(o *fixture.Options) { o.OnlyAnAdministratorRenames = true })
			if res.Outcome != Skipped || !strings.Contains(res.Message, "only an administrator renames") {
				t.Errorf("a link by a name its holder cannot change: %s: %s", res.Outcome, res.Message)
			}
			// A rename that ends the sessions of an account leaves the fresh sign-in to judge by.
			endsSessions := func(c *fixture.Connector) Driver {
				return &renameEndsSessions{Connector: c, renamed: map[string]bool{}}
			}
			if res = runCaseWith(t, tr, linkStaysCase, fixture.Faults{}, endsSessions); res.Outcome != Passed {
				t.Errorf("a rename that ends sessions: %s: %s", res.Outcome, res.Message)
			}
			if res = runCaseWith(t, tr, linkStaysCase, fixture.Faults{LooksTheUsernameUpAgain: true}, endsSessions); res.Outcome != Failed {
				t.Errorf("a username looked up again, where a rename ends sessions: %s: %s", res.Outcome, res.Message)
			}
			// A member still let in after `unlinked` is noted.
			const stillIn = "right only where the connector keeps the link in its store alone"
			linksLost := func(o *fixture.Options) { o.LosesItsLinksWithItsStore = true }
			if res = runCaseWith(t, tr, linkStaysCase, fixture.Faults{}, nil, linksLost); res.Outcome != Passed || !strings.Contains(res.Note, stillIn) {
				t.Errorf("unlinked with the member let in: %s: %q: %s", res.Outcome, res.Note, res.Message)
			}
			if res = runCaseWith(t, tr, linkStaysCase, fixture.Faults{}, nil); strings.Contains(res.Note, stillIn) {
				t.Errorf("the reference connector: %q", res.Note)
			}
		})
	}
}
