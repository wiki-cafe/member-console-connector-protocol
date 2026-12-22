// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"errors"
	"fmt"
	"slices"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// identitySpec is the section of the specification the messages of the cases of an identity cite.
const identitySpec = `(spec/obligations.md, "The field an identity is found in")`

// unprovedIdentityLinksNothing checks that a connector finds an account by an identity only in a
// field its holder cannot set to a value they have not proved (spec/obligations.md, "The field
// an identity is found in"). The driver makes an account for a stranger, to whom the suite sends no
// record, with the switch off, so that the stranger holds no entitlement through the key; opens
// access on it; and then, signed in as the stranger and never as the administrator, sets to the
// email address of a member every field the holder can set without answering a message: a
// username, a display name, an address added without confirming it, a provider identity. A driver
// whose application has no such field answers none, and the case is skipped. The stranger's tries
// of the act should fail before any record; where they work, the application lets the stranger act
// whatever the connector does, and the case goes on without the tries of the act after the member's
// switch goes on, with a note, since they would show nothing; where the driver has no try-sign-in, a
// fresh try of the act is then the sign-in check after the member's switch goes off. The suite then sends the member a
// record that turns the switch on, which must be answered `applied`, where the connector made the
// member an account of their own, or `unlinked`, where the application refused a second account
// under the same username; the stranger's tries with the credential the driver kept and by a fresh
// sign-in must still fail, which a connector that linked the stranger's account to the member and
// turned the switch on for it does not; and once the member's switch is off the stranger's own
// sign-in, tried alone, must still work, since nothing of the stranger's account is changed, which a
// connector that linked it and ended its way in when the switch went off does not.
//
// The case runs twice. In the first the member has no account, so that a connector that finds the
// stranger by a username or by an address nothing proved links it. In the second the driver makes
// the member's account by hand first, with the address in the field the connector names, and then
// the stranger claims the address, so that a second account matches in a field the holder can set,
// and a connector that links one of two accounts it finds links the stranger's, and one that counts
// the stranger's account among the matches and links none of two answers `unlinked`; the correct
// connector links the member's own account alone, answers `applied`, and leaves the stranger's
// alone. The second run is left out, with a note, where the driver answers none to make-account.
func unprovedIdentityLinksNothing(t *T) error {
	km, m, err := t.manifestKeys()
	if err != nil {
		return err
	}
	if km.person == "" {
		return fmt.Errorf("%w: the manifest declares no switch for a person", ErrNotApplicable)
	}
	items := m.GetIdentity()
	if !slices.Contains(items, decode.IdentityEmail) {
		return fmt.Errorf("%w: the manifest's identity does not name email, so that no address is found in any field of the application", ErrNotApplicable)
	}
	claimer, ok := t.Driver.(IdentityClaimer)
	if !ok {
		return errNoClaimer
	}
	checker, ok := t.Driver.(AccessChecker)
	if !ok {
		return errNoAccessChecker
	}
	key := km.person
	others := otherSwitchesOn(m, decode.RecipientPerson, key)
	signedIn, actsNoted := false, false
	for round, withAccount := range []bool{false, true} {
		tried, err := claimedRound(t, claimer, checker, key, others, withAccount, &actsNoted)
		signedIn = signedIn || tried
		if err == nil {
			continue
		}
		if round > 0 && errors.Is(err, errNoFieldByHand) {
			t.note("The second run, with an account the driver makes by hand for the member, was left out: the driver answered none to make-account, which says either that the connector names no field the application holds the email in as its holder cannot set it, or that it makes accounts and could not find one made by hand again after losing its store, so that it links no account made by hand.")
			break
		}
		if round > 0 && errors.Is(err, ErrNotApplicable) {
			t.note("The second run, with an account the driver makes by hand for the member, was left out: %s.", err)
			break
		}
		return err
	}
	if !signedIn {
		t.note("The stranger's own sign-in was not tried after the member's switch went off: the driver offers no try-sign-in, and the stranger's act does not work before any record, so that a fresh try of it would show nothing.")
	}
	return nil
}

// claimedRound is one run of unprovedIdentityLinksNothing, with an account made by hand for the
// member or without one. It says whether it tried the stranger's own sign-in alone after the
// member's switch went off.
func claimedRound(t *T, claimer IdentityClaimer, checker AccessChecker, key string, others []*v0_1.Entry, withAccount bool, actsNoted *bool) (bool, error) {
	stranger := t.recipient(decode.RecipientPerson)
	member := t.recipient(decode.RecipientPerson)
	on := t.record(member, 1, append([]*v0_1.Entry{onSwitch(key)}, others...)...)
	if on.Email == "" {
		return false, fmt.Errorf("%w: the suite gives no email address to the person", ErrNotApplicable)
	}
	driverFailed := func(rep *Reply, what string, err error) error {
		if t.Ctx.Err() != nil {
			return err
		}
		return t.fail(rep, "the driver could not %s for the stranger %s and the member %s: %v", what, stranger.Id, member.Id, err)
	}
	// The administrator makes the member's account before the stranger claims the address, so
	// that the stranger's username is refused where the application holds one username once.
	if withAccount {
		maker, ok := t.Driver.(AccountMaker)
		if !ok {
			return false, errNoAccountMaker
		}
		if err := t.madeByHand(maker, member, on.Email, key, on.OidcSubject); err != nil {
			if errors.Is(err, errNoFieldByHand) {
				return false, err
			}
			return false, driverFailed(nil, "make the member's account by hand", err)
		}
	} else {
		t.withoutAccount(on.Email)
	}
	got, err := claimer.ClaimIdentity(t.Ctx, stranger, on.Email, key)
	if err != nil {
		return false, driverFailed(nil, "claim the member's address as the stranger", err)
	}
	if got == IdentityClaimNone {
		return false, fmt.Errorf("%w: the driver answered none to claim-identity, which says the application has no field its holder can set without answering a message, or that an account without the switch cannot sign in, so that no account can be taken for a stranger's", ErrNotApplicable)
	}
	// The stranger holds no entitlement through the key, and signs in to an account of their own.
	tries := func(rep *Reply) (map[bool]bool, error) {
		worked := map[bool]bool{}
		for _, fresh := range []bool{false, true} {
			ok, err := checker.TryAccess(t.Ctx, stranger, "", key, fresh)
			if err != nil {
				return nil, driverFailed(rep, "try the act "+accessWay(fresh), err)
			}
			worked[fresh] = ok
		}
		return worked, nil
	}
	worked, err := tries(nil)
	if err != nil {
		return false, err
	}
	strangerActs := worked[false] || worked[true]
	if strangerActs && !*actsNoted {
		*actsNoted = true
		t.note("Before any record, the stranger's try of the act through the switch %s worked, so that the application lets the stranger act whatever the connector does; the tries of the act after the member's switch goes on were left out, since they would show nothing.", key)
	}
	signIn, canSignIn := t.Driver.(SignInChecker)
	trySignIn := func(rep *Reply) (bool, bool, error) {
		if !canSignIn {
			if strangerActs {
				// The act the stranger can already do is the sign-in itself: a fresh try of it is the
				// check of the sign-in alone.
				ok, err := checker.TryAccess(t.Ctx, stranger, "", key, true)
				if err != nil {
					return false, false, driverFailed(rep, "try the stranger's own sign-in by a fresh try of the act", err)
				}
				return ok, true, nil
			}
			return false, false, nil
		}
		ok, err := signIn.TrySignIn(t.Ctx, stranger, "", key)
		if errors.Is(err, ErrSignInNeedsTheSwitch) {
			ok, err = false, nil
		}
		if errors.Is(err, ErrNoSignInCheck) {
			canSignIn = false
			return false, false, nil
		}
		if err != nil {
			return false, false, driverFailed(rep, "try the stranger's own sign-in", err)
		}
		return ok, true, nil
	}
	if ok, tried, err := trySignIn(nil); err != nil {
		return false, err
	} else if tried && !ok {
		return false, t.fail(nil, "before any record, the driver's try of the stranger %s's own sign-in answered no: the driver must open a sign-in that works, or a no after the records proves nothing", stranger.Id)
	}

	// The member's switch goes on. The connector made the member an account of their own, or
	// answered `unlinked` because the application refused a second account under the username
	// the stranger holds, where the member has none; it linked no account the stranger holds. Where
	// the driver made the member's account, the connector finds it by the proved address alone and
	// links it.
	rep, err := t.applyUnbooked(on)
	if err != nil {
		return false, err
	}
	if withAccount {
		if rep.Outcome != decode.OutcomeApplied {
			return false, t.fail(rep, "the record that turns the switch %s on for the person %s, whose account the driver made by hand with a confirmed address, while a stranger's account holds the same address in a field its holder set without proof, was answered %q, not %q: the connector must find the person's account in the field no holder can set to an unproved value, which names one account alone, and link it %s", key, member.Id, rep.Outcome, decode.OutcomeApplied, identitySpec)
		}
	} else if rep.Outcome != decode.OutcomeApplied && rep.Outcome != decode.OutcomeUnlinked {
		return false, t.fail(rep, "the record that turns the switch %s on for the person %s, whose address a stranger set in a username and in an address added without confirming it, was answered %q, not %q, where the connector made the person an account of their own, or %q, where the application refused one %s", key, member.Id, rep.Outcome, decode.OutcomeApplied, decode.OutcomeUnlinked, identitySpec)
	}
	if err := noNextAction(t, rep, "the record that turns the switch "+key+" on for the person "+member.Id); err != nil {
		return false, err
	}
	if rep.Outcome == decode.OutcomeApplied {
		t.Console.Book(on)
	}
	if !strangerActs {
		if got, err := tries(rep); err != nil {
			return false, err
		} else if got[false] || got[true] {
			return false, t.fail(rep, "after the record that turns the switch %s on for the person %s, answered %q, the stranger %s's try of the act %s worked: the connector linked the stranger's account to the person, found by a field its holder set to the person's address without proving it, and gave it the switch %s", key, member.Id, rep.Outcome, stranger.Id, accessWay(got[true]), identitySpec)
		}
	}
	off := t.record(member, 2, append([]*v0_1.Entry{offSwitch(key)}, others...)...)
	rep, err = t.applyUnbooked(off)
	if err != nil {
		return false, err
	}
	if rep.Outcome != decode.OutcomeApplied && rep.Outcome != decode.OutcomeUnlinked {
		return false, t.fail(rep, "the record that turns the switch %s off for the person %s was answered %q, not %q or %q", key, member.Id, rep.Outcome, decode.OutcomeApplied, decode.OutcomeUnlinked)
	}
	if rep.Outcome == decode.OutcomeApplied {
		t.Console.Book(off)
	}
	ok, tried, err := trySignIn(rep)
	if err != nil {
		return false, err
	}
	if tried && !ok {
		return true, t.fail(rep, "after the record that turns the switch %s off for the person %s, whose address the stranger %s set in a username and in an address added without confirming it, the driver's try of the stranger's own sign-in no longer worked: the connector changed an account it found by a field its holder sets without proof, which it must not link, and nothing of that account changes %s", key, member.Id, stranger.Id, identitySpec)
	}
	return tried, nil
}

// recordWithoutAnIdentityItemLinksNoAccount checks that a record for a person that carries none of
// the identity items the manifest declares, which a console sends when it has not proved the
// person's address, links no account that no link names, and makes none: it is answered
// `unlinked`, with nothing applied and nothing made, and a recipient the connector already linked by an
// earlier record that carried the email is carried out as before (spec/obligations.md, "The field
// an identity is found in"). The first record is for a fresh person, with the switch on and no
// identity item, and the answer checks follow: no next action, and no generation named as
// applied. The case does not count what the key made, since a driver finds an account by the
// address a record carries, and this record carries none. The second is for a person linked by a
// record that carries the identity, with a later record, with the switch off and no identity item,
// that must be answered `applied`; under `unlink` the driver gives the person an account first.
func recordWithoutAnIdentityItemLinksNoAccount(t *T) error {
	km, m, err := t.manifestKeys()
	if err != nil {
		return err
	}
	if km.person == "" {
		return fmt.Errorf("%w: the manifest declares no switch for a person", ErrNotApplicable)
	}
	items := m.GetIdentity()
	if !slices.Contains(items, decode.IdentityEmail) {
		return fmt.Errorf("%w: the manifest's identity does not name email", ErrNotApplicable)
	}
	key := km.person
	others := otherSwitchesOn(m, decode.RecipientPerson, key)

	// A fresh person whose record carries no email.
	r := t.recipient(decode.RecipientPerson)
	bare := t.record(r, 1, append([]*v0_1.Entry{onSwitch(key)}, others...)...)
	bare.Email, bare.OidcSubject = "", nil
	rep, err := t.applyUnbooked(bare)
	if err != nil {
		return err
	}
	what := "the record that turns the switch " + key + " on for a fresh person and carries no identity item"
	if rep.Outcome != decode.OutcomeUnlinked {
		return t.fail(rep, "%s was answered %q, not %q: a record that carries none of the identity items the manifest declares links no account and makes none, unless the connector already holds a link for the recipient %s", what, rep.Outcome, decode.OutcomeUnlinked, identitySpec)
	}
	if err := noNextAction(t, rep, what); err != nil {
		return err
	}
	if err := t.checkGenerations(rep); err != nil {
		return err
	}
	if rep.AppliedGeneration >= 1 {
		return t.fail(rep, "an `unlinked` answer to %s names the pushed generation as applied", what)
	}

	// A person the connector linked by a record that carried the email, and a later record without it.
	r2 := t.recipient(decode.RecipientPerson)
	first, err := t.Apply(t.record(r2, 1, append([]*v0_1.Entry{onSwitch(key)}, others...)...))
	if err != nil {
		return err
	}
	if err := t.wantOutcome(first, decode.OutcomeApplied, "the record that turns the switch "+key+" on for the person "+r2.Id); err != nil {
		return err
	}
	later := t.record(r2, 2, append([]*v0_1.Entry{offSwitch(key)}, others...)...)
	later.Email, later.OidcSubject = "", nil
	rep, err = t.Apply(later)
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeApplied, "the record that turns the switch "+key+" off for a person an earlier record that carried the identity linked, and carries none"); err != nil {
		return err
	}
	return t.wantSwitch(rep, reportedEntry(rep, key), key, false, "the answer to the record that carries no email for a person already linked")
}
