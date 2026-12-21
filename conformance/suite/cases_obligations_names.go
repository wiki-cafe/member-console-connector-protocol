// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"errors"
	"fmt"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// linkStaysOnTheAccount checks that a link is to one account and not to a name
// (spec/obligations.md, "Linking an account to a recipient"). A record links a member and turns
// their switch on; the driver renames the member's account, gives a stranger's account the name it
// had, and the record that turns the switch off follows. The member must be shut out and the
// stranger left as they were. It runs twice, each time with a new member and stranger, the second
// time with the connector's store lost after the names changed, where `unlinked` is an allowed
// answer: a connector that kept the link in its store alone no longer knows the account, and the
// stranger is still left alone.
func linkStaysOnTheAccount(t *T) error {
	km, m, err := t.manifestKeys()
	if err != nil {
		return err
	}
	if km.person == "" {
		return fmt.Errorf("%w: the manifest declares no switch for a person", ErrNotApplicable)
	}
	renamer, ok := t.Driver.(AccountRenamer)
	if !ok {
		return errNoRenamer
	}
	checker, ok := t.Driver.(AccessChecker)
	if !ok {
		return errNoAccessChecker
	}
	key := km.person
	others := otherSwitchesOn(m, decode.RecipientPerson, key)
	for _, lost := range []bool{false, true} {
		member, stranger := t.recipient(decode.RecipientPerson), t.recipient(decode.RecipientPerson)
		on := t.record(member, 1, append([]*v0_1.Entry{onSwitch(key)}, others...)...)
		rep, err := t.Apply(on)
		if err != nil {
			return err
		}
		if err := t.wantOutcome(rep, decode.OutcomeApplied, "the record that turns the switch "+key+" on for a new person"); err != nil {
			return err
		}
		driverFailed := func(rep *Reply, what string, err error) error {
			if t.Ctx.Err() != nil {
				return err
			}
			return t.fail(rep, "the driver could not %s: %v", what, err)
		}
		// theirs is the record that stands for the stranger's identity, sent only where the
		// account cannot be made by hand.
		theirs := t.record(stranger, 1, append([]*v0_1.Entry{onSwitch(key)}, others...)...)
		if err := t.strangersAccount(theirs, key); err != nil {
			return driverFailed(rep, "give the stranger "+stranger.Id+" an account", err)
		}
		// mustTry tries both ways to act for a person and fails the case, in words, where either
		// does not answer want.
		mustTry := func(rep *Reply, r *v0_1.Recipient, email string, want bool, words string) error {
			for _, fresh := range []bool{true, false} {
				worked, err := checker.TryAccess(t.dctx(r), r, email, key, fresh)
				if err != nil {
					return driverFailed(rep, "try the act "+accessWay(fresh)+" for the person "+r.Id, err)
				}
				if worked != want {
					return t.fail(rep, "%s: the driver's try %s for the person %s answered %s", words, accessWay(fresh), r.Id, map[bool]string{true: "yes", false: "no"}[worked])
				}
			}
			return nil
		}
		for _, who := range []*v0_1.Record{on, theirs} {
			if err := checker.OpenAccess(t.dctx(who.Recipient), who.Recipient, who.Email, key); err != nil {
				return driverFailed(rep, "open access for the person "+who.Recipient.Id, err)
			}
			if err := mustTry(rep, who.Recipient, who.Email, true, "while the switch was on and before any account was renamed, the driver must open a way to act that works"); err != nil {
				return err
			}
		}
		// rename renames a person's account and returns the name it had.
		rename := func(r *v0_1.Recipient, email, name string) (string, error) {
			was, err := renamer.RenameAccount(t.dctx(r), r, email, key, name)
			if err != nil {
				return "", driverFailed(rep, "rename the account of the person "+r.Id, err)
			}
			if was == RenameNone {
				return "", fmt.Errorf("%w: the driver answered none to rename-account, which says no act of an account's holder or an administrator gives it the name, so that no account takes another's", ErrNotApplicable)
			}
			return was, nil
		}
		// A name no account holds: lowercase letters and digits, 18 in all.
		was, err := rename(member, on.Email, "mc"+t.Console.Token())
		if err != nil {
			return err
		}
		if _, err := rename(stranger, theirs.Email, was); err != nil {
			return err
		}
		for _, who := range []*v0_1.Record{on, theirs} {
			if err := mustTry(rep, who.Recipient, who.Email, true, "after the accounts were renamed and before any record turned the switch off, rename-account must change nothing but the name"); err != nil {
				return err
			}
		}
		when := "with the connector's store kept"
		if lost {
			when = "after the connector lost its store"
			if err := readAgainWhole(t); err != nil {
				return driverFailed(rep, "go on after the connector lost its store", err)
			}
		}
		rep, err = t.Apply(t.record(member, 2, append([]*v0_1.Entry{offSwitch(key)}, others...)...))
		if err != nil {
			return err
		}
		unlinked := lost && rep.Outcome == decode.OutcomeUnlinked
		if !unlinked {
			if err := t.wantOutcome(rep, decode.OutcomeApplied, "the record that turns the switch "+key+" off for the member whose account was renamed, "+when+","); err != nil {
				return err
			}
		}
		// The stranger first: the account that took the old name is the one a connector that looks
		// the name up again changes.
		if err := mustTry(rep, stranger, theirs.Email, true, "after the record that turns the member's switch off, "+when+", the account of a stranger who took the member's old name was changed: a link is to one account and not to a name (spec/obligations.md, \"Linking an account to a recipient\")"); err != nil {
			return err
		}
		if unlinked {
			continue
		}
		if err := mustTry(rep, member, on.Email, false, "the connector answered applied to the record that turns the switch "+key+" off, "+when+", and the member, whose account was renamed, is not shut out: a link stays on its account whatever the account's name becomes (spec/obligations.md, \"Linking an account to a recipient\")"); err != nil {
			return err
		}
	}
	return nil
}

// strangersAccount gives the person of a record an account of their own: one made by hand,
// which no record links, and where the connector finds no account made by hand, or the manifest
// declares no identity item, the account the record itself links.
func (t *T) strangersAccount(rec *v0_1.Record, key string) error {
	if len(t.Console.Manifest().GetIdentity()) > 0 && !t.Console.NoIdentityField() {
		maker, ok := t.Driver.(AccountMaker)
		if !ok {
			return errNoAccountMaker
		}
		err := t.madeByHand(maker, rec.Recipient, rec.Email, key, rec.OidcSubject)
		if !errors.Is(err, errNoFieldByHand) {
			return err
		}
	}
	rep, err := t.Apply(rec)
	if err != nil {
		return err
	}
	return t.wantOutcome(rep, decode.OutcomeApplied, "the record that turns the switch "+key+" on for the stranger, whose account no other way gives")
}
