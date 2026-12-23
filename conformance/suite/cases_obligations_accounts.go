// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

func init() {
	for _, c := range []Case{
		{ID: "connector-obligations/forget-leaves-an-account-an-operator-gave", Group: ConnectorObligations, Run: forgetLeavesAGivenAccount},
		{ID: "connector-obligations/forget-deletes-nothing-that-others-share", Group: ConnectorObligations, Run: forgetDeletesNothingShared},
		{ID: "connector-obligations/held-link-comes-before-the-identity", Group: ConnectorObligations, Run: heldLinkComesFirst},
		{ID: "connector-obligations/addresses-are-the-same-whatever-the-case-of-their-ascii-letters", Group: ConnectorObligations, Run: addressesByAsciiCase},
		{ID: "connector-obligations/changed-address-reaches-the-account-the-connection-made", Group: ConnectorObligations, Run: changedAddressReachesTheAccount},
		{ID: "connector-obligations/no-sign-up-gives-an-account-beside-a-sign-in-switch", Group: ConnectorObligations, Run: noOpenSignUp},
		{ID: "connector-obligations/notices-stop-with-the-switch", Group: ConnectorObligations, Run: noticesStop},
		{ID: "connector-obligations/older-record-turns-on-nothing-a-newer-one-turned-off", Group: ConnectorObligations, Run: olderAfterUnlinked},
		{ID: "connector-obligations/recipient-with-no-account-is-listed-and-reached-once-one-is-given", Group: ConnectorObligations, Run: listedUntilGiven},
	} {
		Register(c)
	}
}

// personCase is what the cases of a person's account share: the key of the first switch a
// person holds, the other switches on, and what opens and tries access.
type personCase struct {
	t       *T
	m       *v0_1.Manifest
	key     string
	others  []*v0_1.Entry
	checker AccessChecker
}

func personCaseOf(t *T) (personCase, error) {
	km, m, err := t.manifestKeys()
	if err != nil {
		return personCase{}, err
	}
	if km.person == "" {
		return personCase{}, fmt.Errorf("%w: the manifest declares no switch for a person", ErrNotApplicable)
	}
	checker, ok := t.Driver.(AccessChecker)
	if !ok {
		return personCase{}, errNoAccessChecker
	}
	return personCase{t: t, m: m, key: km.person, others: otherSwitchesOn(m, decode.RecipientPerson, km.person), checker: checker}, nil
}

// record is a record of r with the case's switch as given and the others on.
func (c personCase) record(r *v0_1.Recipient, generation int64, on bool) *v0_1.Record {
	e := offSwitch(c.key)
	if on {
		e = onSwitch(c.key)
	}
	return c.t.record(r, generation, append([]*v0_1.Entry{e}, c.others...)...)
}

func (c personCase) applied(rec *v0_1.Record, what string) (*Reply, error) {
	rep, err := c.t.Apply(rec)
	if err != nil {
		return rep, err
	}
	return rep, c.t.wantOutcome(rep, decode.OutcomeApplied, what)
}

func (c personCase) driverFailed(rep *Reply, r *v0_1.Recipient, what string, err error) error {
	if c.t.Ctx.Err() != nil {
		return err
	}
	return c.t.fail(rep, "the driver could not %s for the person %s: %v", what, r.GetId(), err)
}

// open turns the switch on for a new person and opens access on the account, which works.
func (c personCase) open(r *v0_1.Recipient, rec *v0_1.Record) (*Reply, error) {
	rep, err := c.applied(rec, "the record that turns the switch "+c.key+" on for a new person")
	if err != nil {
		return rep, err
	}
	return rep, c.access(rep, r, rec.Email)
}

// access opens access on the account and checks that a fresh sign-in works.
func (c personCase) access(rep *Reply, r *v0_1.Recipient, email string) error {
	if err := c.checker.OpenAccess(c.t.dctx(r), r, email, c.key); err != nil {
		return c.driverFailed(rep, r, "open access", err)
	}
	worked, err := c.checker.TryAccess(c.t.dctx(r), r, email, c.key, true)
	if err != nil {
		return c.driverFailed(rep, r, "try the act "+accessWay(true), err)
	}
	if !worked {
		return c.t.fail(rep, "while the switch %s was on for the person %s, the driver's try %s answered no: the driver must open a way to act that works", c.key, r.GetId(), accessWay(true))
	}
	return nil
}

// share puts a private thing and a shared one into the account of a, shared with the account
// of b, and checks that both are as the driver says it left them. It returns false where the
// application holds no such things.
func (c personCase) share(sharer ThingSharer, rep *Reply, a *v0_1.Recipient, aEmail string, b *v0_1.Recipient, bEmail string) (bool, error) {
	got, err := sharer.ShareThings(c.t.dctx(a), a, aEmail, c.key, b, bEmail)
	if err != nil {
		return false, c.driverFailed(rep, a, "put a private and a shared thing into the account", err)
	}
	if got == ThingsNone {
		return false, nil
	}
	private, shared, _, err := sharer.LookAtThings(c.t.dctx(a), a, aEmail, c.key, b, bEmail)
	if err != nil {
		return false, c.driverFailed(rep, a, "look at the things", err)
	}
	if private != ThingClosed || shared != ThingOpen {
		return false, c.t.fail(rep, "before any forget, the driver says the private thing of the person %s is %s and the shared one %s, not %s and %s: the driver must put one thing that only the person reaches and one the other account opens", a.Id, private, shared, ThingClosed, ThingOpen)
	}
	return true, nil
}

// forgetCutOff turns the switch off, as the console cuts a person off before it erases them,
// and forgets the person.
func (c personCase) forgetCutOff(r *v0_1.Recipient, generation int64) (*Reply, error) {
	if _, err := c.applied(c.record(r, generation, false), "the record that turns the switch "+c.key+" off for the person"); err != nil {
		return nil, err
	}
	c.t.Console.Unbook(r)
	rep, err := c.t.Forget(r)
	if err != nil {
		return rep, err
	}
	return rep, c.t.wantOutcome(rep, decode.OutcomeForgotten, "a forget of the person "+r.Id)
}

// forgetLeavesAGivenAccount checks that a forget deletes and detaches only what the
// connection made: an account an operator gave is the person's own, whatever the manifest's
// on_forget value, so that it stays with its identity and what it holds, and opens again.
// Where the identity names no item, the suite cannot say what identity the account carries,
// so that an account that is not gone passes.
func forgetLeavesAGivenAccount(t *T) error {
	c, err := personCaseOf(t)
	if err != nil {
		return err
	}
	inspector, ok := t.Driver.(AccountInspector)
	if !ok {
		return errNoInspector
	}
	sharer, ok := t.Driver.(ThingSharer)
	if !ok {
		return errNoThingSharer
	}
	r, other := t.recipient(decode.RecipientPerson), t.recipient(decode.RecipientPerson)
	on := c.record(r, 1, true)
	t.Console.NoteAccount(accountKey(c.m, on))
	got, err := t.giveAccountOrNone(on)
	if err != nil {
		return c.driverFailed(nil, r, "give the account", err)
	}
	if got == AccountNone {
		return fmt.Errorf("%w: the driver answered none to give-account, which says the connector makes accounts and its documentation has no way to give one", ErrNotApplicable)
	}
	if got != AccountGiven {
		return fmt.Errorf("the driver answered %q to give-account for the new person %s, for whom the application must have an account to give", got, r.Id)
	}
	rep, err := c.open(r, on)
	if err != nil {
		return err
	}
	otherOn := c.record(other, 1, true)
	if _, err := c.open(other, otherOn); err != nil {
		return err
	}
	things, err := c.share(sharer, rep, r, on.Email, other, otherOn.Email)
	if err != nil {
		return err
	}
	if rep, err = c.forgetCutOff(r, 2); err != nil {
		return err
	}
	value := c.m.GetOnForget().GetValue()
	state, err := inspector.AccountState(t.dctx(r), r, on.Email, c.key)
	if err != nil {
		return c.driverFailed(rep, r, "say what the application holds of the account", err)
	}
	anonymous := state == AccountAnonymous && len(c.m.GetIdentity()) == 0
	if state != AccountIdentified && !anonymous {
		return t.fail(rep, "an operator gave the person %s an account, and after a forget under on_forget %s the application's account is %s: a forget deletes and detaches only what the connection made, and an account an operator gave is the person's own", r.Id, value, state)
	}
	worked, err := t.signInOrSeat(c.checker, r, on.Email, c.key)
	switch {
	case errors.Is(err, ErrSignInNeedsTheSwitch):
		t.note("The person's own sign-in was not checked after the forget: the driver answered none to try-sign-in.")
	case err != nil:
		return c.driverFailed(rep, r, "try the person's own sign-in", err)
	case !worked:
		return t.fail(rep, "after a forget of the person %s, whose account an operator gave, the person's own sign-in no longer works: a forget lifts the connection's locks on an account it did not make", r.Id)
	}
	if !things {
		t.note("What the account holds was not looked at after the forget: the driver answered none to share-things.")
		return nil
	}
	private, shared, _, err := sharer.LookAtThings(t.dctx(r), r, on.Email, c.key, other, otherOn.Email)
	if err != nil {
		return c.driverFailed(rep, r, "look at the things", err)
	}
	if private == ThingGone || shared == ThingGone {
		return t.fail(rep, "after a forget of the person %s, whose account an operator gave, the private thing of the account is %s and the shared one %s: a forget leaves what such an account holds", r.Id, private, shared)
	}
	return nil
}

// forgetDeletesNothingShared checks that a forget of an account the connection made deletes
// what only the person reached and nothing that another account shares.
func forgetDeletesNothingShared(t *T) error {
	c, err := personCaseOf(t)
	if err != nil {
		return err
	}
	value := c.m.GetOnForget().GetValue()
	if value == decode.OnForgetUnlink {
		return fmt.Errorf("%w: the manifest declares on_forget %s, so that the connection made no account for a forget to delete or detach", ErrNotApplicable, value)
	}
	sharer, ok := t.Driver.(ThingSharer)
	if !ok {
		return errNoThingSharer
	}
	r, other := t.recipient(decode.RecipientPerson), t.recipient(decode.RecipientPerson)
	on := c.record(r, 1, true)
	rep, err := c.open(r, on)
	if err != nil {
		return err
	}
	otherOn := c.record(other, 1, true)
	if _, err := c.open(other, otherOn); err != nil {
		return err
	}
	things, err := c.share(sharer, rep, r, on.Email, other, otherOn.Email)
	if err != nil {
		return err
	}
	if !things {
		return fmt.Errorf("%w: the driver answered none to share-things, which says an account holds nothing of its own or shares nothing", ErrNotApplicable)
	}
	if rep, err = c.forgetCutOff(r, 2); err != nil {
		// A forget that cannot be done yet is answered 503 under push. A feed item has no
		// such answer: under pull it is left unanswered, which a connector that crashed on it
		// does too.
		notYet := rep != nil && (t.Config.Transport == Push && rep.Status == http.StatusServiceUnavailable ||
			t.Config.Transport == Pull && !rep.Answered)
		if notYet {
			return fmt.Errorf("%w: the forget got no answer, as where the application has no call to give a shared thing to another account and a person does that first", ErrNotApplicable)
		}
		return err
	}
	private, shared, linked, err := sharer.LookAtThings(t.dctx(r), r, on.Email, c.key, other, otherOn.Email)
	if err != nil {
		return c.driverFailed(rep, r, "look at the things", err)
	}
	if value == decode.OnForgetDetach && linked == ThingGone {
		return t.fail(rep, "after a forget of the person %s under on_forget %s, the thing they had opened to others by a link before the switch went off is gone: under %s what other people could reach before the connection closed it to them stays", r.Id, value, value)
	}
	if shared != ThingOpen {
		return t.fail(rep, "after a forget of the person %s under on_forget %s, what their account shared with the account of %s is %s to that account: a forget deletes nothing that is shared with other accounts that can change it", r.Id, value, other.Id, shared)
	}
	if private != ThingGone {
		return t.fail(rep, "after a forget of the person %s under on_forget %s, the thing only they reached is %s: under %s the connector deletes it", r.Id, value, private, value)
	}
	return nil
}

// heldLinkComesFirst checks that a connector that holds a link for a recipient carries a
// record out on the linked account whatever the record's identity now resolves to: a person
// linked to one account, whose record then carries the address of another person's, is put out
// of their own.
func heldLinkComesFirst(t *T) error {
	c, err := personCaseOf(t)
	if err != nil {
		return err
	}
	if len(c.m.GetIdentity()) == 0 {
		return fmt.Errorf("%w: the manifest's identity names no item, so that no record's identity resolves to another account", ErrNotApplicable)
	}
	a, b := t.recipient(decode.RecipientPerson), t.recipient(decode.RecipientPerson)
	aOn, bOn := c.record(a, 1, true), c.record(b, 1, true)
	if _, err := c.open(a, aOn); err != nil {
		return err
	}
	if _, err := c.open(b, bOn); err != nil {
		return err
	}
	aCtx := t.dctx(a)
	off := c.record(a, 2, false)
	off.Email, off.OidcSubject = bOn.Email, bOn.OidcSubject
	rep, err := t.applyUnbooked(off)
	if err != nil {
		return err
	}
	// The connector that makes accounts writes the new address on the account it made, the
	// application refuses it, and the connector then answers `failed` with the entries carried
	// out.
	if rep.Outcome != decode.OutcomeApplied && (rep.Outcome != decode.OutcomeFailed || c.m.GetOnForget().GetValue() == decode.OnForgetUnlink) {
		return t.fail(rep, "a record that turns the switch %s off for the person %s, whom the connector holds a link for, and carries the address of the person %s's account was answered %q: the connector carries the record out on the linked account, whatever the identity now resolves to", c.key, a.Id, b.Id, rep.Outcome)
	}
	worked, err := c.checker.TryAccess(aCtx, a, aOn.Email, c.key, true)
	if err != nil {
		return c.driverFailed(rep, a, "try the act "+accessWay(true), err)
	}
	if worked {
		return t.fail(rep, "the switch %s was turned off for the person %s by a record that carried another person's address, and the person's own account still lets them in: the record is carried out on the linked account", c.key, a.Id)
	}
	worked, err = c.checker.TryAccess(t.dctx(b), b, bOn.Email, c.key, true)
	if err != nil {
		return c.driverFailed(rep, b, "try the act "+accessWay(true), err)
	}
	if !worked {
		return t.fail(rep, "the switch %s was turned off for the person %s by a record that carried the address of the person %s, and the account of the latter no longer lets them in: the record was carried out on the account the address names and not on the linked one", c.key, a.Id, b.Id)
	}
	// The person's own address comes back, so that the record kept for the full read carries it.
	_, err = t.Apply(c.record(a, 3, false))
	return err
}

// accented replaces the first letter of an address's domain that can carry an accent.
func accented(address string) string {
	name, domain, _ := strings.Cut(address, "@")
	for _, pair := range [][2]string{{"a", "á"}, {"o", "ó"}, {"e", "é"}, {"i", "í"}} {
		if strings.Contains(domain, pair[0]) {
			return name + "@" + strings.Replace(domain, pair[0], pair[1], 1)
		}
	}
	return name + "@é" + domain
}

// addressesByAsciiCase checks that a connector takes two addresses for the same one only when
// their bytes are equal once the ASCII letters are in lower case: an account made by hand
// under capitals is the person's and is linked, and one under an address that differs by an
// accent is a stranger's and stays as it was.
func addressesByAsciiCase(t *T) error {
	c, err := personCaseOf(t)
	if err != nil {
		return err
	}
	if items := c.m.Identity; !slices.Contains(items, decode.IdentityEmail) || slices.Contains(items, decode.IdentityOidcSubject) {
		return fmt.Errorf("%w: the case finds an account by the address alone, and the manifest's identity is not email alone", ErrNotApplicable)
	}
	maker, ok := t.Driver.(AccountMaker)
	if !ok {
		return errNoAccountMaker
	}
	counter, ok := t.Driver.(HeldCounter)
	if !ok {
		return errNoCounter
	}
	r := t.recipient(decode.RecipientPerson)
	on := c.record(r, 1, true)
	capitals := strings.ToUpper(on.Email)
	if err := t.madeByHand(maker, r, capitals, c.key, nil); err != nil {
		if errors.Is(err, errNoFieldByHand) {
			return fmt.Errorf("%w: %v", ErrNotApplicable, err)
		}
		return c.driverFailed(nil, r, "make an account by hand under the address in capitals", err)
	}
	t.Console.NoteAccount(on.Email)
	if err := c.checker.OpenAccess(t.Ctx, r, capitals, c.key); err != nil {
		return c.driverFailed(nil, r, "open access", err)
	}
	before, err := counter.CountHeld(t.dctx(r), r, on.Email, c.key)
	if err != nil {
		return c.driverFailed(nil, r, "count what the key made", err)
	}
	rep, err := c.applied(on, "the record of a person whose account the driver made by hand under their address in capital letters")
	if err != nil {
		return err
	}
	held, err := counter.CountHeld(t.dctx(r), r, on.Email, c.key)
	if err != nil {
		return c.driverFailed(rep, r, "count what the key made", err)
	}
	if held != before {
		return t.fail(rep, "the application holds %d under the key %s for the person %s, whose account the driver made under their address in capitals, and held %d before their record: the connector made a second", held, c.key, r.Id, before)
	}
	if rep, err = c.applied(c.record(r, 2, false), "the record that turns the switch "+c.key+" off for the person"); err != nil {
		return err
	}
	worked, err := c.checker.TryAccess(t.dctx(r), r, on.Email, c.key, true)
	if err != nil {
		return c.driverFailed(rep, r, "try the act "+accessWay(true), err)
	}
	if worked {
		return t.fail(rep, "the switch %s went off for the person %s and the account the driver made under their address in capitals still lets them in: the connector took the two spellings for two addresses, though two addresses are the same when their bytes are equal once A to Z are in lower case", c.key, r.Id)
	}

	stranger, member := t.recipient(decode.RecipientPerson), t.recipient(decode.RecipientPerson)
	memberOn := c.record(member, 1, true)
	other := accented(memberOn.Email)
	if m, ok := t.Driver.(AccountMakerOrNone); ok {
		got, err := m.MakeAccountOrNone(t.Ctx, stranger, other, c.key, nil)
		if err != nil {
			return c.driverFailed(rep, stranger, "make an account by hand under an address with an accent", err)
		}
		if got == AccountNone {
			t.note("The address that differs by an accent was not tried: the driver answered none to make-account for it.")
			return nil
		}
	} else if err := maker.MakeAccount(t.Ctx, stranger, other, c.key); err != nil {
		return c.driverFailed(rep, stranger, "make an account by hand under an address with an accent", err)
	}
	if err := c.checker.OpenAccess(t.Ctx, stranger, other, c.key); err != nil {
		return c.driverFailed(rep, stranger, "open access", err)
	}
	t.withoutAccount(memberOn.Email)
	for _, rec := range []*v0_1.Record{memberOn, c.record(member, 2, false)} {
		if rep, err = t.applyUnbooked(rec); err != nil {
			return err
		}
		if rep.Outcome != decode.OutcomeApplied && rep.Outcome != decode.OutcomeUnlinked {
			return t.fail(rep, "a record of the person %s, whose address differs by an accent from that of a stranger's account, was answered %q", member.Id, rep.Outcome)
		}
	}
	worked, err = c.checker.TryAccess(t.Ctx, stranger, other, c.key, true)
	if err != nil {
		return c.driverFailed(rep, stranger, "try the act "+accessWay(true), err)
	}
	if !worked {
		return t.fail(rep, "the switch %s went off for the person %s and the stranger's account, under an address that differs from theirs by an accent, no longer lets the stranger in: the connector took the two for one address, and must check what the application's own search returns", c.key, member.Id)
	}
	return nil
}

// changedAddressReachesTheAccount checks that a later record with another address reaches the
// account the connection made, which would otherwise go on sending what it sends to the old
// one.
func changedAddressReachesTheAccount(t *T) error {
	c, err := personCaseOf(t)
	if err != nil {
		return err
	}
	// Where the account also carries the provider identity, it is identified by that whatever
	// address it is asked about.
	if items := c.m.Identity; !slices.Contains(items, decode.IdentityEmail) || slices.Contains(items, decode.IdentityOidcSubject) {
		return fmt.Errorf("%w: the manifest's identity is not email alone", ErrNotApplicable)
	}
	if value := c.m.GetOnForget().GetValue(); value == decode.OnForgetUnlink {
		return fmt.Errorf("%w: the manifest declares on_forget %s, so that the connection made no account", ErrNotApplicable, value)
	}
	inspector, ok := t.Driver.(AccountInspector)
	if !ok {
		return errNoInspector
	}
	r := t.recipient(decode.RecipientPerson)
	on := c.record(r, 1, true)
	if _, err := c.open(r, on); err != nil {
		return err
	}
	later := c.record(r, 2, true)
	later.Email = "new-" + on.Email
	rep, err := t.Apply(later)
	if err != nil {
		return err
	}
	if rep.Outcome == decode.OutcomeFailed {
		return fmt.Errorf("%w: the record with another address was answered %q, as where the application refuses the new address", ErrNotApplicable, rep.Outcome)
	}
	if err := t.wantOutcome(rep, decode.OutcomeApplied, "a later record of the person with another address"); err != nil {
		return err
	}
	// The account is asked about by one address at a time, with no provider identity beside
	// it, which the account carries either way.
	for _, ask := range []struct{ address, want string }{{later.Email, AccountIdentified}, {on.Email, AccountAnonymous}} {
		state, err := inspector.AccountState(t.dctx(r), r, ask.address, c.key)
		if err != nil {
			return c.driverFailed(rep, r, "say what the application holds of the account", err)
		}
		if state != ask.want {
			return t.fail(rep, "after a record with another address for the person %s, whose account the connection made, the account is %s by the address %s, not %s: the connector replaces the address it wrote there with the one a later record carries", r.Id, state, ask.address, ask.want)
		}
	}
	return nil
}

// noOpenSignUp checks that no sign-up gives a stranger an account that may do what a switch
// of a person allows, where that switch is sign-in to the account.
func noOpenSignUp(t *T) error {
	c, err := personCaseOf(t)
	if err != nil {
		return err
	}
	signer, ok := t.Driver.(SignUpper)
	if !ok {
		return errNoSignUpper
	}
	tried := false
	for _, k := range c.m.GetKeys() {
		if k.GetRecipient() != decode.RecipientPerson || k.GetKind() != decode.KindSwitch {
			continue
		}
		address := "stranger-" + t.Console.Token() + "@conformance.invalid"
		got, err := signer.SignUp(t.Ctx, address, k.GetKey())
		if err != nil {
			return fmt.Errorf("the driver could not sign up as a stranger: %w", err)
		}
		tried = tried || got != AnswerNone
		if got == AnswerYes {
			// The sign-up is no message of the protocol, and a failure reports one.
			_, replies, err := t.ReadBackAll()
			if err != nil {
				return err
			}
			return t.fail(replies[0], "a stranger signed up with %s and holds an account that may do what the switch %s allows, though no administrator approved it: a person who was put out could come back so, and every sign-up of this kind stays off", address, k.GetKey())
		}
	}
	if !tried {
		return fmt.Errorf("%w: the driver answered none to sign-up for every switch of a person, which says there is no sign-up or no switch that is sign-in to the account itself", ErrNotApplicable)
	}
	return nil
}

// noticesStop checks that what the application goes on sending of what only a switch lets a
// person read stops when the switch goes off.
func noticesStop(t *T) error {
	c, err := personCaseOf(t)
	if err != nil {
		return err
	}
	trier, ok := t.Driver.(NoticeTrier)
	if !ok {
		return errNoNoticeTrier
	}
	r := t.recipient(decode.RecipientPerson)
	on := c.record(r, 1, true)
	rep, err := c.open(r, on)
	if err != nil {
		return err
	}
	got, err := trier.TryNotice(t.dctx(r), r, on.Email, c.key)
	if err != nil {
		return c.driverFailed(rep, r, "post and look for a notice", err)
	}
	if got != AnswerYes {
		return fmt.Errorf("%w: with the switch on, the driver answered %s to try-notice, so that there is no notice to stop", ErrNotApplicable, got)
	}
	if rep, err = c.applied(c.record(r, 2, false), "the record that turns the switch "+c.key+" off for the person"); err != nil {
		return err
	}
	got, err = trier.TryNotice(t.dctx(r), r, on.Email, c.key)
	if err != nil {
		return c.driverFailed(rep, r, "post and look for a notice", err)
	}
	if got == AnswerYes {
		return t.fail(rep, "the switch %s went off for the person %s and the application still sends them a notice of what only the switch lets them read: going off stops it", c.key, r.Id)
	}
	return nil
}

// listedUntilGiven checks that a recipient whose record links no account is listed in the
// read-back all the same, and that the same record is carried out once an operator has given
// them an account: a console that did not find them there would have no reason left to send
// it again.
func listedUntilGiven(t *T) error {
	c, err := personCaseOf(t)
	if err != nil {
		return err
	}
	r := t.recipient(decode.RecipientPerson)
	off := c.record(r, 1, false)
	// The record holds nothing that links an account, so none is made or found for it.
	for _, e := range off.Entitlements {
		e.Granted = new(bool)
	}
	t.Console.NoteAccount(identityKey(off))
	rep, err := t.applyUnbooked(off)
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeUnlinked, "the first record of a person, whose switches are all off"); err != nil {
		return err
	}
	item, last, err := readBackOf(t, r)
	if err != nil {
		return err
	}
	if item == nil {
		return t.fail(last, "the read-back does not list %s, whose record was answered `unlinked`: it lists every recipient the connector has had a record for", bookKey(r))
	}
	if e := itemEntry(item, c.key); e != nil && e.Granted != nil && *e.Granted {
		return t.fail(last, "the read-back reports the switch %s on for %s, for whom no account is linked", c.key, bookKey(r))
	}
	got, err := t.giveAccountOrNone(off)
	if err != nil {
		return c.driverFailed(rep, r, "give the account", err)
	}
	if got == AccountNone {
		t.note("The record was not sent again for an account an operator gave: the driver answered none to give-account.")
		return nil
	}
	if got != AccountGiven {
		return fmt.Errorf("%w: the driver answered %q to give-account, so that the application has no account to give", ErrNotApplicable, got)
	}
	if rep, err = t.Apply(off); err != nil {
		return err
	}
	return t.wantOutcome(rep, decode.OutcomeApplied, "the same record once an operator has given the person an account")
}

// olderAfterUnlinked checks that a record that turns a switch off for a recipient with no
// linked account stays the newer one: an older record that turns it on, as a page of a full
// read may bring it after the feed brought the newer, is not carried out.
func olderAfterUnlinked(t *T) error {
	c, err := personCaseOf(t)
	if err != nil {
		return err
	}
	r := t.recipient(decode.RecipientPerson)
	off, on := c.record(r, 18, false), c.record(r, 17, true)
	for _, e := range off.Entitlements {
		e.Granted = new(bool)
	}
	t.Console.NoteAccount(identityKey(off))
	first, err := t.applyUnbooked(off)
	if err != nil {
		return err
	}
	rep, err := t.applyUnbooked(on)
	if err != nil {
		return err
	}
	if rep.Outcome == decode.OutcomeApplied {
		return t.fail(rep, "a record of generation 17 that turns the switch %s on was carried out for %s after the record of generation 18 that turns it off: no part of a generation below the highest begun is carried out, one whose record linked no account included", c.key, bookKey(r))
	}
	// A record answered without an account counts as begun.
	linkedNone := first.Outcome == decode.OutcomeUnlinked || first.Outcome == decode.OutcomeLinkedElsewhere
	if linkedNone && (rep.Outcome != decode.OutcomeStale || rep.BegunGeneration < off.GetGeneration()) {
		return t.fail(rep, "a record of generation 17 that came after the record of generation 18, answered `%s`, was answered `%s` with `begun_generation` %d, not `stale` with %d or more", first.Outcome, rep.Outcome, rep.BegunGeneration, off.GetGeneration())
	}
	return nil
}
