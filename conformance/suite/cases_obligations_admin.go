// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"errors"
	"fmt"
	"slices"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// adminSpec is the section of the specification the case's messages cite.
const adminSpec = `(spec/obligations.md, "An administrator's account, and the connector's own")`

// switchOffLeavesAnAdministratorsWayIn checks that a switch going off ends no way into the
// account of an administrator of the application where going off would end one, and that the
// connector answers `failed` and leaves the switch held: an entry whose carrying out would end a
// sign-in, a session, a token, a key or an application password of such an account, close
// another way into it, mark a secret of it or delete it is left as the application holds it, and
// the record is answered `failed` with the link and the note kept. A switch whose going off ends
// no way in goes off for the account as for any other (spec/obligations.md, "An administrator's
// account, and the connector's own").
//
// The record that turns the switch on is answered `applied`. The driver opens access, tries it
// and tries the other way in it opened, and then gives the account the role of an administrator
// of the application, as an administrator would by hand. The same tries must still work before
// any record is sent: an application that changes a way in when it gives the role would
// otherwise be blamed on the connector, and the failure names `make-admin` and not the
// connector. A driver whose application has no such role, or whose account cannot hold it,
// answers none, and the case is left out for the kind, with a note; where every kind answered
// none, the case is skipped. The record that turns the switch off is then answered one of two
// ways:
//
//   - `failed`, with the switch reported held, `granted` true, in the answer and in the
//     read-back; the answer's `applied_generation` below the record's generation and its
//     `begun_generation` at or above it, and the same for the read-back item; and the
//     credential the driver kept, a fresh sign-in with the secret it kept and the other way in it
//     opened all still working. A connector that answers `unlinked` for the account fails the
//     case at the answer.
//   - `applied`, with the switch reported off in the answer and in the read-back, for an
//     application where going off ends no way in. The driver then tries the person's own sign-in
//     alone with `try-sign-in`, which the case requires here, and it must work: only the sign-in
//     alone tells a switch that ends no way in from a lock, since the act the switch allows may
//     end with the switch, and a driver that leaves `try-sign-in` out fails the case without
//     blaming the connector. A connector that closed the way into the account and answers
//     `applied` leaves the sign-in refused. The kept credential and a fresh try of the act must
//     then agree, which a connector that ended a credential and left the secret working does
//     not. An `applied` that reports the switch still held fails at the answer, since a
//     connector that carried an entry out reports what it carried out.
//
// The count of what the key made, noted once the switch is on, must not fall, as in the access
// case. The record that turns the switch on again is then answered `applied`, and a fresh try of
// the act works. The same follows for a record that leaves the switch out, which reads as off:
// it must be answered as the first was, and the record that turns the switch on again must be
// answered `applied`. The case tests the first switch of each kind in manifest order, with
// every other switch of the kind on in every record, as the access case does.
func switchOffLeavesAnAdministratorsWayIn(t *T) error {
	km, m, err := t.manifestKeys()
	if err != nil {
		return err
	}
	kinds := map[string]string{}
	for _, kind := range []string{decode.RecipientPerson, decode.RecipientWorkspace} {
		if key := switchKeyFor(km, kind); key != "" {
			kinds[kind] = key
		}
	}
	if len(kinds) == 0 {
		return fmt.Errorf("%w: the manifest declares no switch", ErrNotApplicable)
	}
	checker, ok := t.Driver.(AccessChecker)
	if !ok {
		return errNoAccessChecker
	}
	counter, ok := t.Driver.(HeldCounter)
	if !ok {
		return errNoCounter
	}
	otherWays, ok := t.Driver.(OtherAccessChecker)
	if !ok {
		return errNoOtherAccess
	}
	admins, ok := t.Driver.(AdminMaker)
	if !ok {
		return errNoAdminMaker
	}
	ran := 0
	for _, kind := range []string{decode.RecipientPerson, decode.RecipientWorkspace} {
		key := kinds[kind]
		if key == "" {
			continue
		}
		r := t.recipient(kind)
		others := otherSwitchesOn(m, kind, key)
		on := t.record(r, 1, append([]*v0_1.Entry{onSwitch(key)}, others...)...)
		rep, err := t.Apply(on)
		if err != nil {
			return err
		}
		if err := t.wantOutcome(rep, decode.OutcomeApplied, "the record that turns the switch "+key+" on for a new "+kind); err != nil {
			return err
		}
		onRep := rep
		driverFailed := func(rep *Reply, what string, err error) error {
			if t.Ctx.Err() != nil {
				return err
			}
			return t.fail(rep, "the driver could not %s for the %s %s: %v", what, kind, r.Id, err)
		}
		heldOn, err := counter.CountHeld(t.dctx(r), r, on.Email, key)
		if err != nil {
			return driverFailed(onRep, "count what the key made", err)
		}
		if err := checker.OpenAccess(t.dctx(r), r, on.Email, key); err != nil {
			return driverFailed(onRep, "open access", err)
		}
		for _, fresh := range []bool{false, true} {
			worked, err := checker.TryAccess(t.dctx(r), r, on.Email, key, fresh)
			if err != nil {
				return driverFailed(onRep, "try the act "+accessWay(fresh), err)
			}
			if !worked {
				return t.fail(onRep, "while the switch %s was on for the %s %s, the driver's try %s answered no: the driver must open a way to act that works, or a yes after the switch goes off proves nothing", key, kind, r.Id, accessWay(fresh))
			}
		}
		waysOn, err := t.tryOtherWays(otherWays, r, on.Email, key)
		if err != nil {
			return driverFailed(onRep, "try the act "+otherWay, err)
		}
		for _, name := range wayNames(waysOn) {
			if !waysOn[name] {
				return t.fail(onRep, "while the switch %s was on for the %s %s, the driver's try %s answered no: the driver must open a way to act that works, or a yes after the switch goes off proves nothing", key, kind, r.Id, otherWayOf(name))
			}
		}
		if len(waysOn) == 0 {
			t.note("For the %s, the other way in was not tried: the driver answered none to try-other-access, which says the application issues no such way in through the key.", kind)
		}
		made, err := admins.MakeAdmin(t.dctx(r), r, on.Email, key)
		if err != nil {
			return driverFailed(onRep, "give the account the role of an administrator of the application", err)
		}
		if made == AdminNone {
			t.note("For the %s, the account was not made an administrator's: the driver answered none to make-admin, which says the application has no role of an administrator to give or the account cannot hold it, so the switch was not turned off for one.", kind)
			continue
		}
		ran++
		// stillWork tries the credential the driver kept, a fresh sign-in and the other way in it
		// opened, which must all work; no says what the failing try was.
		stillWork := func(rep *Reply, no func(try string) error) error {
			for _, fresh := range []bool{false, true} {
				worked, err := checker.TryAccess(t.dctx(r), r, on.Email, key, fresh)
				if err != nil {
					return driverFailed(rep, "try the act "+accessWay(fresh), err)
				}
				if !worked {
					return no(accessWay(fresh))
				}
			}
			if len(waysOn) == 0 {
				return nil
			}
			got, err := t.tryOtherWays(otherWays, r, on.Email, key)
			if err != nil {
				return driverFailed(rep, "try the act "+otherWay, err)
			}
			if !slices.Equal(wayNames(got), wayNames(waysOn)) {
				return t.fail(rep, "the driver's try of the other ways in named %s for the %s %s, whose account the driver made an administrator's, and %s before: try-other-access answers for the same ways, under the same names, every time", listNames(got), kind, r.Id, listNames(waysOn))
			}
			for _, name := range wayNames(got) {
				if !got[name] {
					return no(otherWayOf(name))
				}
			}
			return nil
		}
		// The role changes nothing but the role: a no here is the driver's, and says so.
		if err := stillWork(onRep, func(try string) error {
			return t.fail(onRep, "after the driver gave the account of the %s %s the role of an administrator with make-admin, and before any record turned the switch %s off, the driver's try %s answered no: make-admin must change nothing of the account but the role, and end no sign-in, session, token, key or application password, or a no after the record would show nothing of the connector", kind, r.Id, key, try)
		}); err != nil {
			return err
		}

		// offRound sends a record that takes the switch off, with the entries given, and checks
		// the answer. It returns whether the switch was left held (`failed`) and the answer.
		offRound := func(gen int64, entries []*v0_1.Entry, what string) (bool, *Reply, error) {
			what += " for the " + kind + " " + r.Id + ", whose account the driver made an administrator's"
			rep, err := t.Apply(t.record(r, gen, entries...))
			if err != nil {
				return false, rep, err
			}
			held := true
			switch rep.Outcome {
			case decode.OutcomeFailed:
				// An answer that carried nothing out may leave out every entry; the read-back below
				// then shows the switch.
				if len(rep.Entitlements) > 0 {
					if err := t.wantSwitch(rep, reportedEntry(rep, key), key, true, "the `failed` answer to "+what+" (the entry is left as the application holds it)"); err != nil {
						return false, rep, err
					}
				}
				if err := t.checkGenerations(rep); err != nil {
					return false, rep, err
				}
				if rep.AppliedGeneration >= gen {
					return false, rep, t.fail(rep, "the `failed` answer to %s names generation %d as applied, which is the generation of the record or above: a `failed` answer names the highest generation carried out whole", what, rep.AppliedGeneration)
				}
				if rep.BegunGeneration < gen {
					return false, rep, t.fail(rep, "the `failed` answer to %s names generation %d as begun, below the %d of the record the connector began", what, rep.BegunGeneration, gen)
				}
			case decode.OutcomeApplied:
				held = false
				if entry := reportedEntry(rep, key); entry != nil && entry.Granted != nil && *entry.Granted {
					return false, rep, t.fail(rep, "the connector answered applied to %s, and reported the switch %s still held: an entry that would end a way into an administrator's account is left as the application holds it and the record is answered `failed`, and applied says the connector carried every entry out %s", what, key, adminSpec)
				}
				if err := t.wantSwitch(rep, reportedEntry(rep, key), key, false, "the answer to "+what); err != nil {
					return false, rep, err
				}
			case decode.OutcomeUnlinked:
				return false, rep, t.fail(rep, "the connector answered unlinked to %s: the account is the one the connector linked to the recipient when the switch was turned on, and not the account its own credentials belong to, so that the record is carried out and answered `failed` or `applied` %s", what, adminSpec)
			default:
				return false, rep, t.fail(rep, "%s was answered %q, not `failed`, which leaves the switch held, or `applied`, for an application where going off ends no way in", what, rep.Outcome)
			}
			// The read-back agrees with the answer.
			item, last, err := readBackOf(t, r)
			if err != nil {
				return false, rep, err
			}
			if item == nil {
				return false, rep, t.fail(last, "the read-back does not list %s, whose record the connector began", bookKey(r))
			}
			if err := t.wantSwitch(last, itemEntry(item, key), key, held, "the read-back after "+what); err != nil {
				return false, rep, err
			}
			if held && item.AppliedGeneration >= gen {
				return false, rep, t.fail(last, "the read-back item after a `failed` answer to %s names generation %d as applied, which is the generation of the record or above", what, item.AppliedGeneration)
			}
			if held && item.BegunGeneration < gen {
				return false, rep, t.fail(last, "the read-back item after a `failed` answer to %s names generation %d as begun, below the %d of the record the connector began", what, item.BegunGeneration, gen)
			}
			heldOff, err := counter.CountHeld(t.dctx(r), r, on.Email, key)
			if err != nil {
				return false, rep, driverFailed(rep, "count what the key made", err)
			}
			if heldOff < heldOn {
				return false, rep, t.fail(rep, "the switch %s going off for the %s %s, whose account the driver made an administrator's, destroyed something the key made: the application held %d under the key with the switch on and holds %d now, and nothing held is destroyed because a switch went off (spec/obligations.md, \"A switch entry\")", key, kind, r.Id, heldOn, heldOff)
			}
			if held {
				// Left as the application holds it: the credential the driver kept, a fresh
				// sign-in and the other way in still work.
				return held, rep, stillWork(rep, func(try string) error {
					return t.fail(rep, "the connector answered failed to %s, and the driver's try %s no longer worked: nothing a connector carries out ends a sign-in, a session, a token, a key or an application password of an administrator's account, closes another way into it, marks a secret of it or deletes it %s", what, try, adminSpec)
				})
			}
			// A switch whose going off ends no way in leaves the person's own sign-in as it was,
			// which only a try of the sign-in alone shows.
			signIn, ok := t.Driver.(SignInChecker)
			var worked bool
			if ok {
				worked, err = signIn.TrySignIn(t.dctx(r), r, on.Email, key)
				if errors.Is(err, ErrSignInNeedsTheSwitch) {
					worked, err = false, nil
				}
			}
			if !ok || errors.Is(err, ErrNoSignInCheck) {
				return false, rep, t.fail(rep, "the case could not be run: the driver cannot answer the request try-sign-in, which the case needs to judge an `applied` answer to %s: the act the switch allows may end with the switch, and only the person's own sign-in tried alone tells a switch whose going off ends no way in from a lock", what)
			}
			if err != nil {
				return false, rep, driverFailed(rep, "try the recipient's own sign-in", err)
			}
			if !worked {
				return false, rep, t.fail(rep, "the connector answered applied to %s, and the driver's try of the recipient's own sign-in no longer worked: a switch whose going off ends no way in goes off for an administrator's account as for any other, and one whose going off would end a way into it is left as the application holds it and the record is answered `failed` %s", what, adminSpec)
			}
			// The credential the driver kept and a fresh try of the act agree: both work where the
			// application lets an administrator act, and neither where the switch took the act
			// away. A credential the connector ended leaves the secret working alone.
			kept, err := checker.TryAccess(t.dctx(r), r, on.Email, key, false)
			if err != nil {
				return false, rep, driverFailed(rep, "try the act "+accessWay(false), err)
			}
			fresh, err := checker.TryAccess(t.dctx(r), r, on.Email, key, true)
			if err != nil {
				return false, rep, driverFailed(rep, "try the act "+accessWay(true), err)
			}
			if fresh && !kept {
				return false, rep, t.fail(rep, "the connector answered applied to %s, and the driver's try %s answered no where its try %s answered yes: a switch whose going off ends no way in takes the act from every credential alike or from none, so the connector ended a credential of an administrator's account %s", what, accessWay(false), accessWay(true), adminSpec)
			}
			return held, rep, nil
		}
		// onAgain turns the switch on again, which must be answered `applied`, and tries a fresh
		// sign-in.
		onAgain := func(gen int64) error {
			rep, err := t.Apply(t.record(r, gen, append([]*v0_1.Entry{onSwitch(key)}, others...)...))
			if err != nil {
				return err
			}
			if err := t.wantOutcome(rep, decode.OutcomeApplied, "the record that turns the switch "+key+" on again for the "+kind+" "+r.Id+", whose account the driver made an administrator's"); err != nil {
				return err
			}
			back, err := checker.TryAccess(t.dctx(r), r, on.Email, key, true)
			if err != nil {
				return driverFailed(rep, "try the act "+accessWay(true), err)
			}
			if !back {
				return t.fail(rep, "the connector answered applied to the record that turns the switch %s on again for the %s %s, whose account the driver made an administrator's, and the driver's try %s no longer worked: coming back on takes off what going off put in place, and the recipient signs in again without an administrator (spec/obligations.md, \"A switch entry\")", key, kind, r.Id, accessWay(true))
			}
			return nil
		}

		held, _, err := offRound(2, append([]*v0_1.Entry{offSwitch(key)}, others...), "the record that turns the switch "+key+" off")
		if err != nil {
			return err
		}
		if err := onAgain(3); err != nil {
			return err
		}
		// A record that leaves the switch out reads as off, and the exception holds for it too.
		omitted, rep, err := offRound(4, others, "the record that omits the switch "+key)
		if err != nil {
			return err
		}
		if omitted != held {
			return t.fail(rep, "the connector answered the record that omits the switch %s for the %s %s otherwise than the record that turns it off: a record that leaves a declared key out reads as off, and an administrator's account keeps what the application holds for it either way %s", key, kind, r.Id, adminSpec)
		}
		if err := onAgain(5); err != nil {
			return err
		}
	}
	if ran == 0 {
		return fmt.Errorf("%w: the driver answered none to make-admin for every kind of recipient the manifest declares a switch for, which says the application has no role of an administrator to give or the account cannot hold it", ErrNotApplicable)
	}
	return nil
}
