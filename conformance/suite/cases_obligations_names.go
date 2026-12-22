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
// their switch on; the driver renames the member's account as its holder does, gives a stranger's
// account the name it had, and the record that turns the switch off follows. The member must be shut out and the
// stranger left as they were. It runs twice, each time with a new member and stranger, the second
// time with the connector's store lost after the names changed. The member's account is linked
// again, and the record that turns the switch on is answered `applied` before the one that turns it
// off: a connector makes an account only where it can find it again, and one that kept its links in
// its store alone, and made the account, fails. Only an account an operator gave may be left
// `unlinked`, and the stranger is still left alone.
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
		// ended names the people whose kept credential a rename ended, as one does in an
		// application whose sessions name the user: the later steps try their fresh sign-in alone.
		ended := map[string]bool{}
		// mustTry tries both ways to act for a person and fails the case, in words, where either
		// does not answer want.
		mustTry := func(rep *Reply, r *v0_1.Recipient, email string, want bool, words string) error {
			for _, fresh := range []bool{true, false} {
				if !fresh && ended[r.Id] {
					continue
				}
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
				return "", fmt.Errorf("%w: the driver answered none to rename-account, which says an account's holder cannot give it the name, as where only an administrator renames an account and a connector may keep its link by the name, so that no holder takes another's", ErrNotApplicable)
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
			r := who.Recipient
			fresh, err := checker.TryAccess(t.dctx(r), r, who.Email, key, true)
			if err != nil {
				return driverFailed(rep, "try the act "+accessWay(true)+" for the person "+r.Id, err)
			}
			if !fresh {
				return t.fail(rep, "after the accounts were renamed and before any record turned the switch off, the driver's try %s for the person %s answered no: rename-account changes what the holder's rename changes and nothing else, and try-access signs in with the name the account has then, found by the application's own identifier of it", accessWay(true), r.Id)
			}
			kept, err := checker.TryAccess(t.dctx(r), r, who.Email, key, false)
			if err != nil {
				return driverFailed(rep, "try the act "+accessWay(false)+" for the person "+r.Id, err)
			}
			ended[r.Id] = !kept
		}
		when := "with the connector's store kept"
		if lost {
			when = "after the connector lost its store"
			if err := readAgainWhole(t); err != nil {
				return driverFailed(rep, "go on after the connector lost its store", err)
			}
		}
		given := t.mayStayUnlinked(bookKey(member))
		gen := int64(2)
		if lost && !given {
			again, err := t.Apply(t.record(member, gen, append([]*v0_1.Entry{onSwitch(key)}, others...)...))
			if err != nil {
				return err
			}
			if again.Outcome != decode.OutcomeApplied {
				return t.fail(again, "after the connector lost its store, the record that turns the switch %s on for the member whose account was renamed was answered %q, not %q: %s", key, again.Outcome, decode.OutcomeApplied, madeAccountsAreFound)
			}
			gen++
		}
		rep, err = t.Apply(t.record(member, gen, append([]*v0_1.Entry{offSwitch(key)}, others...)...))
		if err != nil {
			return err
		}
		unlinked := lost && given && rep.Outcome == decode.OutcomeUnlinked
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
			worked, err := checker.TryAccess(t.dctx(member), member, on.Email, key, true)
			if err != nil {
				return driverFailed(rep, "try the act "+accessWay(true)+" for the person "+member.Id, err)
			}
			t.noteGivenUnlinked()
			if worked {
				t.note("After the lost store the member was still let in, the account staying as it was until an operator gives it to the member again.")
			}
			continue
		}
		words := "the connector answered applied to the record that turns the switch " + key + " off, " + when + ", and the member, whose account was renamed, is not shut out: a link stays on its account whatever the account's name becomes (spec/obligations.md, \"Linking an account to a recipient\")"
		if lost {
			words += "; " + madeAccountsAreFound
		}
		if err := mustTry(rep, member, on.Email, false, words); err != nil {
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
