// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// The cases of the group connector-obligations (spec/obligations.md): what a connector
// does with the records it is sent for a switch and for a key a record omits, what its
// answers say, how it links an account to a recipient, what it does after losing its
// store, and how it carries out a forget. The cases for limited keys come with the
// console's limits: a limit entry appears here only as an entry a record carries.
func init() {
	for _, c := range []Case{
		{ID: "connector-obligations/absent-key-reads-as-not-held", Group: ConnectorObligations, Probe: true, Run: absentKeyReadsOff},
		{ID: "connector-obligations/granted-absent-and-null", Group: ConnectorObligations, Probe: true, Run: grantedAbsentAndNull},
		{ID: "connector-obligations/switch-off-ends-use-and-on-restores-it", Group: ConnectorObligations, Run: switchOffThenOn},
		{ID: "connector-obligations/switch-off-ends-the-recipients-access", Group: ConnectorObligations, Run: switchOffEndsAccess},
		{ID: "connector-obligations/switch-off-leaves-an-administrators-way-in", Group: ConnectorObligations, Run: switchOffLeavesAnAdministratorsWayIn},
		{ID: "connector-obligations/unproved-identity-links-nothing", Group: ConnectorObligations, Run: unprovedIdentityLinksNothing},
		{ID: "connector-obligations/record-without-an-identity-item-links-no-account", Group: ConnectorObligations, Run: recordWithoutAnIdentityItemLinksNoAccount},
		{ID: "connector-obligations/generation-zero-or-absent-refused", Group: ConnectorObligations, Run: generationZeroRefused},
		{ID: "connector-obligations/repeat-of-a-record-moves-nothing", Group: ConnectorObligations, Run: repeatMovesNothing},
		{ID: "connector-obligations/repeated-off-record-leaves-the-own-sign-in-working", Group: ConnectorObligations, Run: repeatedOffRecordLeavesSignInWorking},

		{ID: "connector-obligations/applied-names-the-pushed-generation", Group: ConnectorObligations, Run: appliedNamesGeneration},
		{ID: "connector-obligations/answer-before-any-applied-generation-carries-zero", Group: ConnectorObligations, Run: noGenerationCarriedOutCarriesZero},
		{ID: "connector-obligations/failed-entry-leaves-the-others-carried-out", Group: ConnectorObligations, Run: failedLeavesOthers},
		{ID: "connector-obligations/stale-answer-names-the-highest-begun", Group: ConnectorObligations, Run: staleNamesBegun},
		{ID: "connector-obligations/every-answer-and-item-names-begun-generation", Group: ConnectorObligations, Run: everyAnswerNamesBegun},
		{ID: "connector-obligations/repeat-carried-out-again-restores-the-record", Group: ConnectorObligations, Run: repeatRestores},
		{ID: "connector-obligations/same-identity-for-a-second-recipient-is-linked-elsewhere", Group: ConnectorObligations, Run: linkedElsewhere},
		{ID: "connector-obligations/link-stays-on-the-account-whatever-its-name", Group: ConnectorObligations, Run: linkStaysOnTheAccount},

		{ID: "connector-obligations/nothing-is-linked-without-something-held", Group: ConnectorObligations, Run: nothingLinkedWithoutHolding},
		{ID: "connector-obligations/off-only-record-links-no-account", Group: ConnectorObligations, Run: offOnlyRecordLinksNoAccount},
		{ID: "connector-obligations/connector-that-keeps-unlink-makes-no-account-for-a-person-with-none", Group: ConnectorObligations, Run: unlinkMakesNoAccount},
		{ID: "connector-obligations/nothing-taken-out-for-lack-of-a-record", Group: ConnectorObligations, Run: nothingTakenOutForLackOfRecord},
		{ID: "connector-obligations/lost-store-reads-every-record-and-makes-nothing-twice", Group: ConnectorObligations, Run: lostStoreMakesNothingTwice},
		{ID: "connector-obligations/forget-of-an-unknown-identifier-answers-forgotten", Group: ConnectorObligations, Run: forgetUnknown},
		{ID: "connector-obligations/forget-removes-the-identifier-from-every-read-back", Group: ConnectorObligations, Run: forgetRemoves},
		{ID: "connector-obligations/forget-applies-the-declared-value-to-an-account-the-connection-made", Group: ConnectorObligations, Run: forgetAppliesTheValueToAMadeAccount},
		{ID: "connector-obligations/forget-gives-back-an-account-the-connection-did-not-make", Group: ConnectorObligations, Run: forgetGivesBackAnAccountItDidNotMake},
		{ID: "connector-obligations/record-after-a-forget-answers-forgotten-and-creates-nothing", Group: ConnectorObligations, Run: recordAfterForget},
		{ID: "connector-obligations/pending-link-never-lands-after-a-forget", Group: ConnectorObligations, Run: pendingLinkNeverLands},
		{ID: "connector-obligations/forget-endpoint-refuses-an-apply-body", Group: ConnectorObligations, Run: forgetRefusesApplyBody},
		{ID: "connector-obligations/reserved-recipient-matches", Group: ConnectorObligations, Run: reservedMatches},
		// Last of the group: it pairs the connector to a connection no record was sent on.
		{ID: "connector-obligations/key-no-record-listed-is-left-alone", Group: ConnectorObligations, Run: unlistedKeyNotReported},
	} {
		Register(c)
	}
}

// ---------------------------------------------------------------- helpers

// holderOf returns the manifest's keys, and the kind of holder and the key of a switch
// the cases use, or ErrNotApplicable when the manifest declares no switch.
func holderOf(t *T) (km keyMap, m *v0_1.Manifest, kind, key string, err error) {
	km, m, err = t.manifestKeys()
	if err != nil {
		return
	}
	kind, key = firstSwitch(km)
	if key == "" {
		err = fmt.Errorf("%w: the manifest declares no switch", ErrNotApplicable)
	}
	return
}

// secondEntry returns another entry for a holder of the kind than the switch key: another
// switch the manifest declares for it, off, or else the kind's limit key, only as an
// entry the record carries. It returns nil when the manifest declares neither.
func secondEntry(m *v0_1.Manifest, kind, key string) *v0_1.Entry {
	return secondEntryGranted(m, kind, key, false)
}

// secondEntryToCarry returns another entry for a holder of the kind than the switch key,
// as secondEntry does, but with the switch on: a connector may make no call at all for
// a switch that is off on an account it has just made, so only an entry the connector
// must write can be refused from outside the connector.
func secondEntryToCarry(m *v0_1.Manifest, kind, key string) *v0_1.Entry {
	return secondEntryGranted(m, kind, key, true)
}

func secondEntryGranted(m *v0_1.Manifest, kind, key string, granted bool) *v0_1.Entry {
	var limit *v0_1.Entry
	for _, k := range m.GetKeys() {
		if k.Recipient != kind || k.Key == key {
			continue
		}
		switch k.Kind {
		case decode.KindSwitch:
			if granted {
				return onSwitch(k.Key)
			}
			return offSwitch(k.Key)
		case decode.KindLimit:
			if limit == nil {
				n := int64(1)
				limit = &v0_1.Entry{Kind: decode.KindLimit, Key: k.Key, Limit: &n}
			}
		}
	}
	return limit
}

// applyUnbooked delivers a record the full read is not to serve, and returns the answer.
func (t *T) applyUnbooked(rec *v0_1.Record) (*Reply, error) {
	body, err := t.ApplyBody(rec)
	if err != nil {
		return nil, err
	}
	rep, err := t.Send(decode.OpApply, body, patience)
	if err != nil {
		return rep, err
	}
	if !rep.Answered {
		return rep, t.noAnswer(rep, "a record", patience)
	}
	return rep, nil
}

// editedApply is the body of an apply carrying rec, changed by edit, which sees the
// record's members.
func (t *T) editedApply(rec *v0_1.Record, edit func(record map[string]any)) ([]byte, error) {
	body, err := t.ApplyBody(rec)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, err
	}
	record, ok := m["record"].(map[string]any)
	if !ok {
		return nil, errors.New("the body holds no record")
	}
	edit(record)
	return json.Marshal(m)
}

// applyEdited delivers a record in the spelling edit gives it; the full read serves rec
// when book is true.
func (t *T) applyEdited(rec *v0_1.Record, book bool, edit func(record map[string]any)) (*Reply, error) {
	body, err := t.editedApply(rec, edit)
	if err != nil {
		return nil, err
	}
	rep, err := t.Send(decode.OpApply, body, patience)
	if err != nil {
		return rep, err
	}
	if !rep.Answered {
		return rep, t.noAnswer(rep, "a record", patience)
	}
	if book {
		t.Console.Book(rec)
	}
	return rep, nil
}

func reportedEntry(rep *Reply, key string) *v0_1.ReportedEntry {
	for _, e := range rep.Entitlements {
		if e.Key == key {
			return e
		}
	}
	return nil
}

func itemEntry(item *v0_1.ReadBackItem, key string) *v0_1.ReportedEntry {
	for _, e := range item.GetEntitlements() {
		if e.Key == key {
			return e
		}
	}
	return nil
}

// readBackOf reads every page and returns the item of a recipient, nil when none lists
// it, and the last page's reply.
func readBackOf(t *T, r *v0_1.Recipient) (*v0_1.ReadBackItem, *Reply, error) {
	items, pages, err := t.ReadBackAll()
	if err != nil {
		return nil, nil, err
	}
	var last *Reply
	if len(pages) > 0 {
		last = pages[len(pages)-1]
	}
	return items[bookKey(r)], last, nil
}

// wantOutcome fails when an answer is not the outcome.
func (t *T) wantOutcome(rep *Reply, want, what string) error {
	if !rep.Answered {
		return t.noAnswer(rep, what, patience)
	}
	if rep.Outcome != want {
		return t.fail(rep, "%s was answered %q, not %q%s", what, rep.Outcome, want, t.givenNote(rep))
	}
	return noNextAction(t, rep, what)
}

// givenNote says, of an answer `unlinked` for a person the driver gave an account to, that it
// did, so that the failure is not read as an account that was never there.
func (t *T) givenNote(rep *Reply) string {
	if rep.Outcome != decode.OutcomeUnlinked || rep.Recipient == nil || !t.Console.Given(bookKey(rep.Recipient)) {
		return ""
	}
	return "; the driver answered given to give-account for this person before the record, so either it gave no account, or the connector never had the link or lost it"
}

// noNextAction fails an `unlinked` answer that carries a next action: a connector of this
// version sends none (spec/obligations.md, "What `applied` covers, and the other answers").
func noNextAction(t *T, rep *Reply, what string) error {
	if rep.Outcome == decode.OutcomeUnlinked && rep.NextAction != "" {
		return t.fail(rep, "%s was answered `unlinked` with the next action %q: a connector of this version sends no next action", what, rep.NextAction)
	}
	return nil
}

// wantSwitch checks a reported switch is present and reads as want.
func (t *T) wantSwitch(rep *Reply, e *v0_1.ReportedEntry, key string, want bool, what string) error {
	if e == nil {
		return t.fail(rep, "%s names no entry for the switch %s", what, key)
	}
	if e.Granted == nil {
		return t.fail(rep, "%s reports the switch %s with no `granted`: presence is required", what, key)
	}
	if *e.Granted != want {
		return t.fail(rep, "%s reports the switch %s granted %v, not %v", what, key, *e.Granted, want)
	}
	return nil
}

var digits = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

// generationsOf reads `applied_generation` and `begun_generation` of a message that
// carries them, and fails when either is absent or is not a JSON string of 0 or more.
func generationsOf(m map[string]json.RawMessage) (applied, begun int64, err error) {
	read := func(name string) (int64, error) {
		raw, ok := m[name]
		if !ok {
			return 0, fmt.Errorf("`%s` is absent: it is written on every one, 0 included", name)
		}
		var s string
		if json.Unmarshal(raw, &s) != nil || !digits.MatchString(s) {
			return 0, fmt.Errorf("`%s` is %s, not a JSON string of 0 or more", name, raw)
		}
		return strconv.ParseInt(s, 10, 64)
	}
	if applied, err = read("applied_generation"); err != nil {
		return
	}
	begun, err = read("begun_generation")
	if err == nil && begun < applied {
		err = fmt.Errorf("`begun_generation` %d is below `applied_generation` %d", begun, applied)
	}
	return
}

// checkGenerations checks that an answer to an apply names both generations, with the
// highest begun at or above the highest applied.
func (t *T) checkGenerations(rep *Reply) error {
	if rep == nil || !rep.Answered || rep.Outcome == decode.OutcomeForgotten {
		return nil
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(rep.Raw, &top) != nil {
		return nil
	}
	if _, _, err := generationsOf(top); err != nil {
		return t.fail(rep, "the answer %q: %v", rep.Outcome, err)
	}
	return nil
}

// checkItemGenerations checks each item of a page of the read-back the same way.
func (t *T) checkItemGenerations(rep *Reply) error {
	if rep == nil || !rep.Answered {
		return nil
	}
	var top struct {
		Items []map[string]json.RawMessage `json:"items"`
	}
	if json.Unmarshal(rep.Raw, &top) != nil {
		return nil
	}
	for _, it := range top.Items {
		if _, _, err := generationsOf(it); err != nil {
			return t.fail(rep, "a read-back item: %v", err)
		}
	}
	return nil
}

// ---------------------------------------------------------------- switches and absence

// grantedAndReadBack lists a switch on in a record and checks the connector held it: the
// answer reports it granted, and so does the read-back. A connector that reads every
// switch as off would otherwise pass the cases that go on to omit the key.
func grantedAndReadBack(t *T, r *v0_1.Recipient, gen int64, key, what string) error {
	rep, err := t.Apply(t.record(r, gen, onSwitch(key)))
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeApplied, what); err != nil {
		return err
	}
	if err := t.wantSwitch(rep, reportedEntry(rep, key), key, true, "the answer to "+what); err != nil {
		return err
	}
	item, last, err := readBackOf(t, r)
	if err != nil {
		return err
	}
	if item == nil {
		return t.fail(last, "the read-back does not list %s, which %s reached", bookKey(r), what)
	}
	return t.wantSwitch(last, itemEntry(item, key), key, true, "the read-back after "+what)
}

func absentKeyReadsOff(t *T) error {
	_, _, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	r := t.recipient(kind)
	if err := grantedAndReadBack(t, r, 1, key, "the record that lists the key on"); err != nil {
		return err
	}
	// Generation 2 lists nothing: the key is declared, so it is not held.
	rep, err := t.Apply(t.record(r, 2))
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeApplied, "a record that omits a declared key"); err != nil {
		return err
	}
	if e := reportedEntry(rep, key); e != nil {
		if err := t.wantSwitch(rep, e, key, false, "the answer to a record that omits it"); err != nil {
			return err
		}
	}
	item, last, err := readBackOf(t, r)
	if err != nil {
		return err
	}
	if item == nil {
		return t.fail(last, "the read-back does not list %s, which a record at generation 2 reached", bookKey(r))
	}
	return t.wantSwitch(last, itemEntry(item, key), key, false, "the read-back after a record that omits the key")
}

// unlistedKeyNotReported checks a key no record has listed is left alone. The connector
// counts a key as declared, for "not held", only once a record for that kind of holder
// has listed it, so the case runs on a connection no record has been sent on, with a
// record that lists one switch: the keys the manifest declares besides it, for the same
// kind of holder and for the other, are neither reported nor read as not held.
func unlistedKeyNotReported(t *T) error {
	km, m, err := t.manifestKeys()
	if err != nil {
		return err
	}
	if len(m.GetKeys()) < 2 {
		return fmt.Errorf("%w: the manifest declares one key, so no key is left unlisted", ErrNotApplicable)
	}
	if km.person == "" && km.workspace == "" {
		return fmt.Errorf("%w: the manifest declares no switch", ErrNotApplicable)
	}
	// A connection no record has been sent on: what an earlier record listed for a kind of
	// holder is declared for good.
	if err := t.reconnect(); err != nil {
		return err
	}
	if !t.Console.Await(t.Ctx, 15*time.Second, func([]Event) bool { return t.Console.Manifest() != nil }) {
		t.Console.NoteNoManifest(t.ID, "the connector, paired to it, announced no manifest within 15 seconds")
		return fmt.Errorf("the connector announced no manifest to the connection it was paired to again")
	}
	for _, k := range []struct{ kind, own string }{
		{decode.RecipientWorkspace, km.workspace},
		{decode.RecipientPerson, km.person},
	} {
		if k.own == "" {
			continue
		}
		r := t.recipient(k.kind)
		rep, err := t.Apply(t.record(r, 1, onSwitch(k.own)))
		if err != nil {
			return err
		}
		item, last, err := readBackOf(t, r)
		if err != nil {
			return err
		}
		for _, key := range m.GetKeys() {
			if key.Key == k.own {
				continue
			}
			if e := reportedEntry(rep, key.Key); e != nil {
				return t.fail(rep, "the answer to a record for a %s reports %s, a key declared for a %s that no record has listed", k.kind, key.Key, key.Recipient)
			}
			if item != nil && itemEntry(item, key.Key) != nil {
				return t.fail(last, "the read-back of a %s reports %s, a key declared for a %s that no record has listed", k.kind, key.Key, key.Recipient)
			}
		}
	}
	return nil
}

func grantedAbsentAndNull(t *T) error {
	_, _, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	r := t.recipient(kind)
	gen := int64(0)
	for _, spelling := range []struct {
		name string
		edit func(entry map[string]any)
	}{
		{"absent", func(e map[string]any) { delete(e, "granted") }},
		{"null", func(e map[string]any) { e["granted"] = nil }},
	} {
		gen++
		if err := grantedAndReadBack(t, r, gen, key, "the record that lists the key on"); err != nil {
			return err
		}
		gen++
		rec := t.record(r, gen, offSwitch(key))
		rep, err := t.applyEdited(rec, true, func(record map[string]any) {
			for _, e := range record["entitlements"].([]any) {
				if entry := e.(map[string]any); entry["key"] == key {
					spelling.edit(entry)
				}
			}
		})
		if err != nil {
			return err
		}
		what := "a switch entry whose `granted` is " + spelling.name
		if err := t.wantOutcome(rep, decode.OutcomeApplied, what); err != nil {
			return err
		}
		if err := t.wantSwitch(rep, reportedEntry(rep, key), key, false, "the answer to "+what); err != nil {
			return err
		}
		item, last, err := readBackOf(t, r)
		if err != nil {
			return err
		}
		if item == nil {
			return t.fail(last, "the read-back does not list %s", bookKey(r))
		}
		if err := t.wantSwitch(last, itemEntry(item, key), key, false, "the read-back after "+what); err != nil {
			return err
		}
	}
	return nil
}

// switchOffEndsAccess checks that a switch going off ends the recipient's access, and that
// the switch coming back on gives the recipient their own sign-in again, by trying what the
// switch gates. The connector reports only what it carried out, and a connector that keeps
// a marker for a switch it reports off, which the application does not act on, answers
// every record as a correct one does. While the switch is on, the driver opens the
// longest-lived way to act through the key and keeps it: the account's own secret to sign
// in with and a credential in use. After the record that turns the switch off is answered
// `applied`, the driver tries the act with the credential it kept and by signing in anew
// with the secret, and both must fail. The same tries must work first, or the later
// failure proves nothing. The driver also counts what the key made, once while the switch
// is on and once the record that turns it off is answered: a lower count means the switch
// going off destroyed something held, which a connector that deletes the account when the
// switch goes off, and makes an empty one when it comes on, does and the tries cannot show.
//
// Between the record that turns the switch off and the one that turns it on again, the
// connector loses its store, is paired again, and reads every record: what coming back on
// needs must survive that, so that it is kept in the application, wherever the connector
// would otherwise keep it, and a connector that keeps the lock only in its store lets the
// recipient in at the fresh try that follows, which must still fail. The record that turns
// the switch on again must be answered `applied`, and the driver's fresh sign-in with the
// same secret must then work: going off deletes or replaces nothing of the account but the
// credentials it ends, and coming back on lifts what going off put in place, so that the
// recipient signs in without an administrator (spec/obligations.md, "A switch entry"). The
// credential in use need not come back.
//
// The driver also opens, with the rest, every other way in the application issues through
// the key beside the sign-in and the sessions (a feed client's password, an application
// password or a key), and tries it while the switch is on and after each of the two stretches
// with the switch off, where it must fail: a connector names the ways in that it closes, and a
// switch going off closes every one the application offers. A driver whose application issues
// none says so, and the try is left out.
//
// A second round follows for the same recipient, with no lost store: the switch goes off, the
// held count must not fall, a fresh sign-in with the secret the driver kept must fail, the
// driver replaces the account's own secret as the application's administrator or the person
// replaces it, the switch comes on, and a fresh sign-in with the new secret must work, which a
// connector that writes back the secret it kept when the switch went off does not. A driver
// for which no act of the administrator or the person gives the account a secret the
// application accepts at sign-in says none, and the sign-in is tried with the old secret;
// the report notes it. A driver that does not answer the request at all fails the case.
//
// The case tests the first switch of each kind in manifest order; every other switch the
// manifest declares for the kind is on in every record, so that a switch that cannot be
// used alone is not what fails the case.
func switchOffEndsAccess(t *T) error {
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
	replacer, ok := t.Driver.(SecretReplacer)
	if !ok {
		return errNoSecretReplacer
	}
	otherWays, ok := t.Driver.(OtherAccessChecker)
	if !ok {
		return errNoOtherAccess
	}
	for _, kind := range []string{decode.RecipientPerson, decode.RecipientWorkspace} {
		key := kinds[kind]
		if key == "" {
			continue
		}
		r := t.recipient(kind)
		// The others on: the entries a record omits or turns off for the kind could change
		// what the tested switch gives, and a connector may need one switch before another.
		var others []*v0_1.Entry
		for _, k := range m.GetKeys() {
			if k.Recipient == kind && k.Kind == decode.KindSwitch && k.Key != key {
				others = append(others, onSwitch(k.Key))
			}
		}
		on := t.record(r, 1, append([]*v0_1.Entry{onSwitch(key)}, others...)...)
		rep, err := t.Apply(on)
		if err != nil {
			return err
		}
		if err := t.wantOutcome(rep, decode.OutcomeApplied, "the record that turns the switch "+key+" on for a new "+kind); err != nil {
			return err
		}
		// A request the driver could not carry out fails the case with the last exchange, as
		// any other failure of the case does.
		driverFailed := func(rep *Reply, what string, err error) error {
			if t.Ctx.Err() != nil {
				return err
			}
			return t.fail(rep, "the driver could not %s for the %s %s: %v", what, kind, r.Id, err)
		}
		onRep := rep
		heldOn, err := counter.CountHeld(t.dctx(r), r, on.Email, key)
		if err != nil {
			return driverFailed(onRep, "count what the key made", err)
		}
		if err := checker.OpenAccess(t.dctx(r), r, on.Email, key); err != nil {
			return driverFailed(onRep, "open access", err)
		}
		// The tries that must work, so that a later no is no failure of the driver's own.
		for _, fresh := range []bool{false, true} {
			worked, err := checker.TryAccess(t.dctx(r), r, on.Email, key, fresh)
			if err != nil {
				return driverFailed(onRep, "try the act "+accessWay(fresh), err)
			}
			if !worked {
				return t.fail(rep, "while the switch %s was on for the %s %s, the driver's try %s answered no: the driver must open a way to act that works, or a no after the switch goes off proves nothing", key, kind, r.Id, accessWay(fresh))
			}
		}
		// The other ways in the application offers through the key, a feed client's password
		// among them, which the driver opened with the rest: a switch going off closes every one.
		// The driver says none when the application issues no such way in, and the case then
		// has nothing to try.
		waysOn, err := t.tryOtherWays(otherWays, r, on.Email, key)
		if err != nil {
			return driverFailed(onRep, "try the act "+otherWay, err)
		}
		for _, name := range wayNames(waysOn) {
			if !waysOn[name] {
				return t.fail(rep, "while the switch %s was on for the %s %s, the driver's try %s answered no: the driver must open a way to act that works, or a no after the switch goes off proves nothing", key, kind, r.Id, otherWayOf(name))
			}
		}
		switch {
		case len(waysOn) == 0:
			t.note("For the %s, the other way in was not tried: the driver answered none to try-other-access, which says the application issues no such way in through the key.", kind)
		case len(waysOn) == 1 && wayNames(waysOn)[0] == "":
			t.note("For the %s, one other way in was tried, which the driver did not name.", kind)
		default:
			t.note("For the %s, the other ways in tried: %s.", kind, listNames(waysOn))
		}
		// otherClosed fails the case when another way in still works with the switch off.
		otherClosed := func(rep *Reply, when string) error {
			if len(waysOn) == 0 {
				return nil
			}
			got, err := t.tryOtherWays(otherWays, r, on.Email, key)
			if err != nil {
				return driverFailed(rep, "try the act "+otherWay, err)
			}
			if len(got) == 0 {
				return t.fail(rep, "the driver answered none to its try %s with the switch %s off for the %s %s, after it opened one while the switch was on", otherWay, key, kind, r.Id)
			}
			if !slices.Equal(wayNames(got), wayNames(waysOn)) {
				return t.fail(rep, "the driver's try of the other ways in named %s with the switch %s off for the %s %s and %s while it was on: try-other-access answers for the same ways, under the same names, both times", listNames(got), key, kind, r.Id, listNames(waysOn))
			}
			for _, name := range wayNames(got) {
				if got[name] {
					return t.fail(rep, "%s, with the switch %s off for the %s %s, the driver's try %s still worked: going off leaves no way in the application offers, a feed client's password, an application password or a key included, and the connector names the ways in that it closes (spec/obligations.md, \"A switch entry\")", when, key, kind, r.Id, otherWayOf(name))
				}
			}
			return nil
		}
		off := t.record(r, 2, append([]*v0_1.Entry{offSwitch(key)}, others...)...)
		rep, err = t.Apply(off)
		if err != nil {
			return err
		}
		if err := t.wantOutcome(rep, decode.OutcomeApplied, "the record that turns the switch "+key+" off for a "+kind); err != nil {
			return err
		}
		heldOff, err := counter.CountHeld(t.dctx(r), r, on.Email, key)
		if err != nil {
			return driverFailed(rep, "count what the key made", err)
		}
		if heldOff < heldOn {
			return t.fail(rep, "the switch %s going off destroyed something the key made for the %s %s: the application held %d under the key with the switch on and holds %d now that the connector answered applied to the record that turns it off, and nothing held is destroyed because a switch went off (spec/obligations.md, \"A switch entry\")", key, kind, r.Id, heldOn, heldOff)
		}
		for _, fresh := range []bool{false, true} {
			worked, err := checker.TryAccess(t.dctx(r), r, on.Email, key, fresh)
			if err != nil {
				return driverFailed(rep, "try the act "+accessWay(fresh), err)
			}
			if worked {
				return t.fail(rep, "the connector answered applied to the record that turns the switch %s off for the %s %s, and the driver's try %s still worked: when a switch goes off the connector must end the recipient's sign-in, open sessions and every token, key and application password the recipient holds through the switch, without destroying anything held, and a marker the application does not act on ends nothing (spec/obligations.md, \"A switch entry\")", key, kind, r.Id, accessWay(fresh))
			}
		}
		if err := otherClosed(rep, "after the connector answered applied to the record that turns it off"); err != nil {
			return err
		}
		// The connector loses its store while the switch is off, is paired again and reads every
		// record, as after a restore of its own files. What the loss touches of the lock is
		// what the connector kept outside the application, and the person is still locked out.
		if err := readAgainWhole(t); err != nil {
			return driverFailed(rep, "go on after the connector lost its store", err)
		}
		worked, err := checker.TryAccess(t.dctx(r), r, on.Email, key, true)
		if err != nil {
			return driverFailed(rep, "try the act "+accessWay(true), err)
		}
		if worked {
			return t.fail(rep, "the connector lost its store while the switch %s was off for the %s %s and read every record again, and the driver's try %s worked: what going off put in place must survive a lost store, so a lock the connector keeps only in its own store lets the recipient in again (spec/obligations.md, \"A switch entry\")", key, kind, r.Id, accessWay(true))
		}
		if err := otherClosed(rep, "after the connector lost its store and read every record again"); err != nil {
			return err
		}
		// The record that turns the switch on again is carried out, and the recipient's own
		// sign-in works again with the secret the driver kept.
		again := t.record(r, 3, append([]*v0_1.Entry{onSwitch(key)}, others...)...)
		if rep, err = t.Apply(again); err != nil {
			return err
		}
		if rep.Outcome == decode.OutcomeUnlinked && t.mayStayUnlinked(bookKey(r)) {
			// Only an account that carries no mark or note may be left unfound while its switch is
			// off.
			none, err := t.leavesNoMarkOrNote(checker, key, others)
			if err != nil {
				return err
			}
			if !none {
				return t.fail(rep, "after the connector lost its store, the record that turns the switch %s on again for the person was answered `unlinked`, and the driver's switch-off did not answer done, so that the connector closes with a mark or a note of its own: it finds the account by it after the loss (spec/obligations.md, \"A switch entry\" and \"The store, and a loss of it\")", key)
			}
			t.noteGivenUnlinked()
			if _, err := t.giveAccount(again); err != nil {
				return driverFailed(rep, "give the account again", err)
			}
			if rep, err = t.Apply(again); err != nil {
				return err
			}
		}
		if err := t.wantOutcome(rep, decode.OutcomeApplied, "the record that turns the switch "+key+" on again for a "+kind); err != nil {
			return err
		}
		back, err := checker.TryAccess(t.dctx(r), r, on.Email, key, true)
		if err != nil {
			return driverFailed(rep, "try the act "+accessWay(true), err)
		}
		if !back {
			return t.fail(rep, "the connector answered applied to the record that turns the switch %s on again for the %s %s, after it lost its store while the switch was off, and the driver's try %s no longer worked: going off deletes or replaces nothing of the account but the credentials it ends, and coming back on lifts what it put in place from what the application holds, so that the recipient signs in again without an administrator, whatever the connector lost (spec/obligations.md, \"A switch entry\")", key, kind, r.Id, accessWay(true))
		}
		// A second round, with no lost store. The switch goes off, the held count must not fall,
		// and a fresh sign-in with the secret the driver kept must fail, which a connector that
		// answers applied and closes nothing does not; then the driver replaces the account's own
		// secret as the application's administrator or the person replaces it, the switch comes
		// back on, and a fresh sign-in with the new secret must work: coming back on takes off what
		// going off put in place and replaces no secret, so a connector that writes back, when the
		// switch comes on, the secret it kept from when the switch went off overwrites the new
		// one, which the first round does not show. Where no act of the administrator or the person
		// gives the account a secret the application accepts, the driver says so and the sign-in
		// after the switch comes on is tried with the old secret.
		rep, err = t.Apply(t.record(r, 4, append([]*v0_1.Entry{offSwitch(key)}, others...)...))
		if err != nil {
			return err
		}
		if err := t.wantOutcome(rep, decode.OutcomeApplied, "the record that turns the switch "+key+" off for a "+kind+" a second time"); err != nil {
			return err
		}
		heldAgain, err := counter.CountHeld(t.dctx(r), r, on.Email, key)
		if err != nil {
			return driverFailed(rep, "count what the key made", err)
		}
		if heldAgain < heldOn {
			return t.fail(rep, "the switch %s going off a second time destroyed something the key made for the %s %s: the application held %d under the key with the switch on and holds %d now that the connector answered applied to the record that turns it off, and nothing held is destroyed because a switch went off (spec/obligations.md, \"A switch entry\")", key, kind, r.Id, heldOn, heldAgain)
		}
		stillIn, err := checker.TryAccess(t.dctx(r), r, on.Email, key, true)
		if err != nil {
			return driverFailed(rep, "try the act "+accessWay(true), err)
		}
		if stillIn {
			return t.fail(rep, "the connector answered applied to the record that turns the switch %s off for the %s %s a second time, and the driver's try %s still worked: when a switch goes off the connector must end the recipient's sign-in however many times the switch went off and on before, without destroying anything held (spec/obligations.md, \"A switch entry\")", key, kind, r.Id, accessWay(true))
		}
		replaced, err := replacer.ReplaceSecret(t.dctx(r), r, on.Email, key)
		if err != nil {
			return driverFailed(rep, "replace the account's own secret as the application's administrator or the person replaces it", err)
		}
		if replaced == SecretNone {
			t.note("In the second round for the %s, the secret was not replaced: the driver answered none to replace-secret, which says no act of the application's administrator or the person gives the account a secret the application then accepts at sign-in, so the sign-in after the switch came back on was tried with the secret the account had.", kind)
		}
		rep, err = t.Apply(t.record(r, 5, append([]*v0_1.Entry{onSwitch(key)}, others...)...))
		if err != nil {
			return err
		}
		if err := t.wantOutcome(rep, decode.OutcomeApplied, "the record that turns the switch "+key+" on again for a "+kind+" a second time"); err != nil {
			return err
		}
		worked, err = checker.TryAccess(t.dctx(r), r, on.Email, key, true)
		if err != nil {
			return driverFailed(rep, "try the act "+accessWay(true), err)
		}
		if !worked && replaced == SecretNone {
			return t.fail(rep, "the connector answered applied to the record that turns the switch %s on again for the %s %s a second time, and the driver's try %s with the secret the account had no longer worked: coming back on takes off what going off put in place, so that the recipient signs in again without an administrator (spec/obligations.md, \"A switch entry\")", key, kind, r.Id, accessWay(true))
		}
		if !worked {
			return t.fail(rep, "the application's administrator or the person replaced the account's own secret for the %s %s while the switch %s was off, the connector answered applied to the record that turns it on again, and the driver's try %s with the new secret no longer worked: coming back on takes off what going off put in place and replaces no secret, so a secret kept from when the switch went off and written back overwrites the new one (spec/obligations.md, \"A switch entry\")", kind, r.Id, key, accessWay(true))
		}
	}
	return nil
}

// otherWay words the try of the act with a way in beside the sign-in and the sessions.
const otherWay = "with the other way in it kept (a feed client's password, an application password or a key)"

// accessWay words one of the two tries of the act a switch allows.
func accessWay(fresh bool) string {
	if fresh {
		return "by a fresh sign-in with the secret it kept"
	}
	return "with the credential it kept"
}

func switchOffThenOn(t *T) error {
	_, _, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	r := t.recipient(kind)
	for gen, on := range []bool{true, false, true, false} {
		g := int64(gen + 1)
		sw := offSwitch(key)
		if on {
			sw = onSwitch(key)
		}
		rep, err := t.Apply(t.record(r, g, sw))
		if err != nil {
			return err
		}
		what := fmt.Sprintf("the record at generation %d that turns the switch %s", g, map[bool]string{true: "on", false: "off"}[on])
		if err := t.wantOutcome(rep, decode.OutcomeApplied, what); err != nil {
			return err
		}
		if rep.AppliedGeneration != g {
			return t.fail(rep, "%s names %d as applied", what, rep.AppliedGeneration)
		}
		if err := t.wantSwitch(rep, reportedEntry(rep, key), key, on, "the answer to "+what); err != nil {
			return err
		}
		item, last, err := readBackOf(t, r)
		if err != nil {
			return err
		}
		if item == nil {
			// A switch that goes off destroys nothing: the recipient stays held.
			return t.fail(last, "after %s the read-back no longer lists %s", what, bookKey(r))
		}
		if err := t.wantSwitch(last, itemEntry(item, key), key, on, "the read-back after "+what); err != nil {
			return err
		}
	}
	return nil
}

func generationZeroRefused(t *T) error {
	_, _, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	r := t.recipient(kind)
	if _, err := t.Apply(t.record(r, 1, onSwitch(key))); err != nil {
		return err
	}
	for _, v := range []struct {
		name string
		edit func(record map[string]any)
	}{
		{"generation 0", func(rec map[string]any) { rec["generation"] = "0" }},
		{"no generation", func(rec map[string]any) { delete(rec, "generation") }},
	} {
		body, err := t.editedApply(t.record(r, 2, offSwitch(key)), v.edit)
		if err != nil {
			return err
		}
		rep, err := t.Send(decode.OpApply, body, refusing)
		if err != nil {
			return err
		}
		if rep.Answered {
			return t.fail(rep, "the connector answered %q to a record with %s", rep.Outcome, v.name)
		}
		if t.Config.Transport == Push && rep.Status != 400 {
			return t.fail(rep, "a record with %s was answered HTTP status %d, not 400", v.name, rep.Status)
		}
	}
	item, last, err := readBackOf(t, r)
	if err != nil {
		return err
	}
	if item == nil || item.AppliedGeneration != 1 {
		return t.fail(last, "after records without a generation of 1 or more the read-back no longer holds generation 1 of %s", bookKey(r))
	}
	return t.wantSwitch(last, itemEntry(item, key), key, true, "the read-back after records the connector refused")
}

func repeatMovesNothing(t *T) error {
	_, _, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	r := t.recipient(kind)
	rec := t.record(r, 1, onSwitch(key))
	first, err := t.Apply(rec)
	if err != nil {
		return err
	}
	if err := t.wantOutcome(first, decode.OutcomeApplied, "a record"); err != nil {
		return err
	}
	before, _, err := readBackOf(t, r)
	if err != nil {
		return err
	}
	again, err := t.Apply(rec)
	if err != nil {
		return err
	}
	if err := t.wantOutcome(again, decode.OutcomeApplied, "a repeat of a record"); err != nil {
		return err
	}
	if again.AppliedGeneration != first.AppliedGeneration || again.AppliedContentHash != first.AppliedContentHash {
		return t.fail(again, "a repeat of a record names generation %d and hash %q, where the record named %d and %q",
			again.AppliedGeneration, again.AppliedContentHash, first.AppliedGeneration, first.AppliedContentHash)
	}
	for _, e := range again.Entitlements {
		if e.Moved != nil && *e.Moved != 0 {
			return t.fail(again, "a repeat of a record moved %d under %s", *e.Moved, e.Key)
		}
	}
	after, last, err := readBackOf(t, r)
	if err != nil {
		return err
	}
	if before == nil || after == nil || !proto.Equal(before, after) {
		return t.fail(last, "a repeat of a record changed the read-back of %s", bookKey(r))
	}
	return nil
}

// repeatedOffRecordLeavesSignInWorking checks that a record that turns a switch off, pushed
// twice before the record that turns it on, leaves the recipient's own sign-in working once the
// switch is on: a repeated push is carried out again and never answered from a stored result
// (spec/obligations.md, "What `applied` covers, and the other answers"), so the second carrying
// out finds the lock the first put in place, and coming back on lifts what going off put in
// place so that the recipient signs in without an administrator, taking off the connector's
// own mark and nothing else (spec/obligations.md, "A switch entry"). A connector that marks a
// field it marked already, so that coming back on lifts one mark and leaves the other, or that
// copies the field aside each time the switch goes off, so that the second copy is the locked
// form, leaves the recipient locked out. The access case meets the second carrying out only
// through the full read that follows a lost store, which a connector whose store records that
// the switch is off passes, since the lost store takes the record. This case sends the record
// twice with the store kept. It sets the switch on, has the driver open access and tries a
// fresh sign-in with the secret it kept, which must work, sends the record that turns the
// switch off and the same record again, sends the record that turns it on, and tries the fresh
// sign-in again, with the driver's TrySignIn where it has one and with a fresh try of the act
// the switch allows where it has not. It tests the first switch of each kind in manifest order,
// with every other switch of the kind on in every record, and skips where the manifest
// declares no switch, as switchOffEndsAccess does; of the driver's interfaces it needs the
// access checker alone, where that case needs the held counter, the secret replacer and the
// check of the other way in as well.
func repeatedOffRecordLeavesSignInWorking(t *T) error {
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
		driverFailed := func(what string, err error) error {
			if t.Ctx.Err() != nil {
				return err
			}
			return t.fail(rep, "the driver could not %s for the %s %s: %v", what, kind, r.Id, err)
		}
		if err := checker.OpenAccess(t.dctx(r), r, on.Email, key); err != nil {
			return driverFailed("open access", err)
		}
		worked, err := t.trySignInAlone(checker, r, on.Email, key)
		if err != nil {
			return driverFailed("try the recipient's own sign-in", err)
		}
		if !worked {
			return t.fail(rep, "while the switch %s was on for the %s %s, the driver's try of the recipient's own sign-in answered no: the driver must open a sign-in that works, or a no after the switch comes back on proves nothing", key, kind, r.Id)
		}
		off := t.record(r, 2, append([]*v0_1.Entry{offSwitch(key)}, others...)...)
		for _, what := range []string{"the record that turns the switch " + key + " off for a " + kind, "the same record again"} {
			if rep, err = t.Apply(off); err != nil {
				return err
			}
			if err := t.wantOutcome(rep, decode.OutcomeApplied, what); err != nil {
				return err
			}
		}
		if rep, err = t.Apply(t.record(r, 3, append([]*v0_1.Entry{onSwitch(key)}, others...)...)); err != nil {
			return err
		}
		if err := t.wantOutcome(rep, decode.OutcomeApplied, "the record that turns the switch "+key+" on again for a "+kind); err != nil {
			return err
		}
		back, err := t.trySignInAlone(checker, r, on.Email, key)
		if err != nil {
			return driverFailed("try the recipient's own sign-in", err)
		}
		if !back {
			return t.fail(rep, "the record that turns the switch %s off for the %s %s came twice, and after the record that turns it on again the recipient's own sign-in with the secret the driver kept did not come back: a repeated record is carried out again, and coming back on lifts what going off put in place, whether it was carried out once or twice, so that the recipient signs in without an administrator (spec/obligations.md, \"A switch entry\")", key, kind, r.Id)
		}
	}
	return nil
}

// ---------------------------------------------------------------- answers

func appliedNamesGeneration(t *T) error {
	_, m, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	r := t.recipient(kind)
	entries := []*v0_1.Entry{onSwitch(key)}
	var also *v0_1.Entry
	if e := secondEntry(m, kind, key); e != nil && e.Kind == decode.KindSwitch {
		also = e
		entries = append(entries, e)
	}
	rep, err := t.Apply(t.record(r, 7, entries...))
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeApplied, "a record at generation 7"); err != nil {
		return err
	}
	if rep.AppliedGeneration != 7 || rep.BegunGeneration < 7 {
		return t.fail(rep, "the answer to generation 7 names %d as applied and %d as begun", rep.AppliedGeneration, rep.BegunGeneration)
	}
	if err := t.checkGenerations(rep); err != nil {
		return err
	}
	if err := t.wantSwitch(rep, reportedEntry(rep, key), key, true, "the answer"); err != nil {
		return err
	}
	if also != nil {
		return t.wantSwitch(rep, reportedEntry(rep, also.Key), also.Key, false, "the answer")
	}
	return nil
}

// unlinkedRecord makes a recipient of the kind that the application has no account for,
// and delivers a record that gives it nothing to hold.
func unlinkedRecord(t *T, kind, key string, gen int64) (*v0_1.Recipient, *Reply, error) {
	r := t.recipient(kind)
	rep, err := t.applyUnbooked(t.record(r, gen, offSwitch(key)))
	return r, rep, err
}

// noGenerationCarriedOutCarriesZero checks that every answer and read-back item names 0 as
// `applied_generation` while the connector has carried out no generation whole: the
// answer to a record for a recipient with no account, and the answer to a record for a
// new recipient that failed with nothing carried out, and its read-back item when the
// read-back lists one
// (spec/obligations.md, "The counts every answer and read-back carries").
func noGenerationCarriedOutCarriesZero(t *T) error {
	_, _, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	_, rep, err := unlinkedRecord(t, kind, key, 3)
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeUnlinked, "a record that holds only a switch that is off, for a recipient the application has no account for"); err != nil {
		return err
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(rep.Raw, &top) != nil {
		return t.fail(rep, "the answer is not a JSON object")
	}
	if string(top["applied_generation"]) != `"0"` {
		return t.fail(rep, "an answer that names no generation carried out has `applied_generation` %s, not \"0\" written", top["applied_generation"])
	}
	if err := t.checkGenerations(rep); err != nil {
		return err
	}
	if rep.AppliedGeneration >= 3 {
		return t.fail(rep, "an `unlinked` answer names the pushed generation or a higher one as applied")
	}
	return failedCarriesZero(t, kind, key)
}

// failedCarriesZero sends a record for a new recipient whose only entry the connector's
// calls that change its key fail, and checks the answer to it: the outcome is `failed`, both
// generations are written, and 0 is written as applied. The generation is begun as the
// record names it when the connector got as far as beginning it, and unchanged, 0 for a
// recipient that is new, when the failure came before: the protocol requires a begun
// generation only of a record the connector began (spec/obligations.md, "The counts
// every answer and read-back carries"), and the suite cannot tell where a failure that
// something outside the connector caused landed. The case reads back twice. While the
// refusal holds, a read-back the connector answers does not name the pushed generation
// as carried out whole. The refusal then ends, and the second read-back, which the
// application must answer, may find the record carried out, by a read of the
// connector's own or a retry: its item, when there is one, names either nothing carried
// out or the pushed generation carried out whole.
//
// An account the suite asks the driver for is made or given before the refusal starts. It has
// the switch on already, so that the record that turns it on changes nothing and may be
// answered `applied`. The record that turns it off then follows under the same refusal: it
// changes something, so it is answered `failed`, and names the generation of the first as
// applied.
func failedCarriesZero(t *T, kind, key string) (err error) {
	r := t.recipient(kind)
	rec := t.record(r, 4, onSwitch(key))
	supplied, err := t.accountBeforeRefusal(rec)
	if err != nil {
		return err
	}
	refused, err := refuse(t, key)
	if err != nil {
		return err
	}
	defer refused.endOnReturn(&err)
	rep, err := t.Apply(rec)
	if err != nil {
		return err
	}
	// pushed is the generation of the record that cannot be carried out, earlier the one carried
	// out whole before it, and on the switch as that record gives it.
	var earlier, pushed int64 = 0, 4
	on := true
	what := "a record for a new recipient whose only entry cannot be carried out"
	if supplied && rep.Outcome == decode.OutcomeApplied {
		earlier, pushed, on = 4, 5, false
		what = "the record that turns the switch " + key + " off while the refusal holds, after the record that turns it on, which changed nothing, was answered applied"
		if rep, err = t.Apply(t.record(r, pushed, offSwitch(key))); err != nil {
			return err
		}
	}
	if err := t.wantOutcome(rep, decode.OutcomeFailed, what); err != nil {
		return err
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(rep.Raw, &top) != nil {
		return t.fail(rep, "the answer is not a JSON object")
	}
	if want := fmt.Sprintf(`"%d"`, earlier); string(top["applied_generation"]) != want {
		return t.fail(rep, "a `failed` answer for a record that carried out nothing has `applied_generation` %s, not \"%d\" written", top["applied_generation"], earlier)
	}
	if err := t.checkGenerations(rep); err != nil {
		return err
	}
	begunAt := func(begun int64) bool { return begunOrNotYet(begun, earlier, pushed) }
	if !begunAt(rep.BegunGeneration) {
		return t.fail(rep, "a `failed` answer for a record that carried out nothing carries `begun_generation` %d, not %d or more for a record the connector began or %d for one it did not", rep.BegunGeneration, pushed, earlier)
	}
	if _, err := readBackWhileRefused(t, r, rep, pushed); err != nil {
		return err
	}
	if err := refused.end(); err != nil {
		return err
	}
	items, pages, err := t.ReadBackAll()
	if err != nil {
		return err
	}
	// The read-back lists every recipient the connector has had a record for, one for whom
	// nothing was carried out included (spec/transports.md). The item names nothing
	// carried out, or the pushed generation carried out whole by the
	// connector after the refusal ended; it never names a begun generation below the
	// answer's.
	item := items[bookKey(r)]
	last := lastPage(pages)
	if item == nil {
		return t.fail(last, "the read-back does not list %s, whose record the connector answered: it lists every recipient the connector has had a record for", bookKey(r))
	}
	switch {
	case item.AppliedGeneration == earlier && begunAt(item.BegunGeneration):
	case item.AppliedGeneration == pushed && item.BegunGeneration >= pushed:
		// A record carried out whole leaves its switch as it gives it, as the read-back shows.
		if err := t.wantSwitch(last, itemEntry(item, key), key, on, "the read-back item that names the record carried out whole"); err != nil {
			return err
		}
	default:
		return t.fail(last, "the read-back item of a recipient whose record carried out nothing names %d as applied and %d as begun, not %d and %d or more, or %d, nor %d and %d or more once the connector carried the record out", item.AppliedGeneration, item.BegunGeneration, earlier, pushed, earlier, pushed, pushed)
	}
	if rep.BegunGeneration >= pushed && item.BegunGeneration < rep.BegunGeneration {
		return t.fail(last, "the read-back item names %d as begun after the answer named %d: a begun generation never goes down", item.BegunGeneration, rep.BegunGeneration)
	}
	return itemGenerationsWritten(t, pages, r)
}

// itemGenerationsWritten checks that each item of the pages that is the recipient's writes
// both generations as strings.
func itemGenerationsWritten(t *T, pages []*Reply, r *v0_1.Recipient) error {
	for _, page := range pages {
		var body struct {
			Items []map[string]json.RawMessage `json:"items"`
		}
		if json.Unmarshal(page.Raw, &body) != nil {
			continue
		}
		for _, it := range body.Items {
			var who v0_1.Recipient
			if json.Unmarshal(it["recipient"], &who) == nil && who.Kind == r.Kind && who.Id == r.Id {
				if _, _, err := generationsOf(it); err != nil {
					return t.fail(page, "a read-back item of a recipient whose record was not carried out whole: %v", err)
				}
			}
		}
	}
	return nil
}

// readBackWhileRefused reads back while the refusal still holds, right after the `failed`
// answer to a record of the generation pushed. A read-back the connector does not answer,
// as when the application is stopped and the connector's read fails, is not held against
// it, and is not asked again; an answer that came and is wrong fails the case as it
// would anywhere. An answered read-back must write both generations, must not name the
// pushed generation as carried out whole, and must name a begun generation not below the
// one the answer named, when that was the pushed one or higher. It says whether the
// read-back was answered.
func readBackWhileRefused(t *T, r *v0_1.Recipient, rep *Reply, pushed int64) (answered bool, err error) {
	items, pages, failing, err := t.readBackPages()
	if err != nil {
		if unanswered(failing) {
			return false, nil
		}
		return false, err
	}
	if err := itemGenerationsWritten(t, pages, r); err != nil {
		return true, err
	}
	item := items[bookKey(r)]
	if item == nil {
		return true, nil
	}
	last := lastPage(pages)
	if item.AppliedGeneration >= pushed {
		return true, t.fail(last, "the read-back, while the connector's calls that change the key fail, names %d as applied for a record of generation %d that was not carried out whole", item.AppliedGeneration, pushed)
	}
	if rep.BegunGeneration >= pushed && item.BegunGeneration < rep.BegunGeneration {
		return true, t.fail(last, "the read-back, while the connector's calls that change the key fail, names %d as begun after the answer named %d: a begun generation never goes down", item.BegunGeneration, rep.BegunGeneration)
	}
	return true, nil
}

// begunOrNotYet says whether a begun generation is one the connector may name for a record
// of the generation pushed that failed with nothing carried out: the pushed generation or a
// higher one, when the connector began it, and earlier, the generation carried out before it
// or 0 for none, when the failure came before the connector began.
func begunOrNotYet(begun, earlier, pushed int64) bool {
	return begun == earlier || begun >= pushed
}

// callsRefused is what the author was asked to cause for a key: the connector's calls that
// change it fail until the refusal ends.
type callsRefused struct {
	t    *T
	by   EntryRefuser
	open bool
}

// refuse asks the author to make the connector's calls that change key fail. A driver that
// offers no EntryRefuser fails the case: the specification skips a case only for a
// class the manifest does not declare, so a case decides first whether it applies.
func refuse(t *T, key string) (*callsRefused, error) {
	by, ok := t.Driver.(EntryRefuser)
	if !ok {
		return nil, errNoRefuser
	}
	if err := by.RefuseEntry(t.Ctx, key); err != nil {
		return nil, err
	}
	return &callsRefused{t: t, by: by, open: true}, nil
}

// end asks the author to end the refusal, once, and fails the case when that fails: the
// application then does not answer as it did, and a later read would blame the connector.
func (f *callsRefused) end() error {
	if !f.open {
		return nil
	}
	f.open = false
	if err := f.by.AllowEntries(f.t.Ctx); err != nil {
		return fmt.Errorf("the refusal could not be ended, so the application cannot be read: %w", err)
	}
	return nil
}

// endOnReturn ends the refusal, if it still holds, as a case returns: a failure to end it
// becomes part of the case's failure, whether or not the case failed for another reason,
// so that the next case does not run against a key that is still refused.
func (f *callsRefused) endOnReturn(err *error) {
	if endErr := f.end(); endErr != nil {
		*err = errors.Join(*err, endErr)
	}
}

// lastPage returns the last page of a read-back, nil when there is none.
func lastPage(pages []*Reply) *Reply {
	if len(pages) == 0 {
		return nil
	}
	return pages[len(pages)-1]
}

// failedLeavesOthers sends a record whose first entry the connector's calls that change it fail and whose
// second entry is carried out. The answer, which names what was carried out, shows the
// second entry carried out. The refusal ends before the read-back, and once it has
// ended the connector may carry the record out, so the second read-back is held only to
// what survives that: the item is listed and names the generation begun. A first
// read-back, while the refusal holds, does not name the pushed generation as applied.
//
// An account the suite asks the driver for is made or given before the refusal starts. Where
// the record then changes nothing it cannot hold and is answered `applied`, the record that
// turns both entries off follows under the same refusal, and is the one held to all of this,
// with the generation of the first named as applied.
func failedLeavesOthers(t *T) (err error) {
	_, m, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	other := secondEntryToCarry(m, kind, key)
	if other == nil {
		return fmt.Errorf("%w: the manifest declares no second key for a %s", ErrNotApplicable, kind)
	}
	// A driver that cannot refuse fails the case before anything is sent.
	if _, ok := t.Driver.(EntryRefuser); !ok {
		return errNoRefuser
	}
	r := t.recipient(kind)
	// The refused entry is one the connector must write, a switch on or a limit above 0.
	// It comes first: a connector that stopped at it would leave the switch after it
	// undone, and the answer would show it.
	rec := t.record(r, 5, other, onSwitch(key))
	supplied, err := t.accountBeforeRefusal(rec)
	if err != nil {
		return err
	}
	refused, err := refuse(t, other.Key)
	if err != nil {
		return err
	}
	defer refused.endOnReturn(&err)
	rep, err := t.Apply(rec)
	if err != nil {
		return err
	}
	var earlier, pushed int64 = 0, 5
	on := true
	what := "a record one of whose entries cannot be carried out"
	if supplied && rep.Outcome == decode.OutcomeApplied {
		earlier, pushed, on = 5, 6, false
		what = "the record that turns both entries off while the refusal holds, after the record that turns them on, which changed nothing the application refuses, was answered applied"
		rec = t.record(r, pushed, offEntry(other), offSwitch(key))
		if rep, err = t.Apply(rec); err != nil {
			return err
		}
	}
	if err := t.wantOutcome(rep, decode.OutcomeFailed, what); err != nil {
		return err
	}
	if rep.AppliedGeneration >= pushed {
		return t.fail(rep, "a `failed` answer names the pushed generation or a higher one as applied")
	}
	if earlier > 0 && rep.AppliedGeneration != earlier {
		return t.fail(rep, "a `failed` answer after generation %d was carried out whole names %d as applied, not %d", earlier, rep.AppliedGeneration, earlier)
	}
	if rep.BegunGeneration < pushed {
		return t.fail(rep, "a `failed` answer for a record the connector began carries `begun_generation` %d, not %d or more", rep.BegunGeneration, pushed)
	}
	if err := t.checkGenerations(rep); err != nil {
		return err
	}
	readable, err := readBackWhileRefused(t, r, rep, pushed)
	if err != nil {
		return err
	}
	// The answer names what was carried out, by a count for every entry of the record. One
	// that carries none for the case's key is no fault of the connector when the
	// application could not be read while the refusal held, and is the connector's when it
	// could: the read-back is no substitute for the answer's counts.
	entry := reportedEntry(rep, key)
	if entry == nil && !readable {
		return t.fail(rep, "the `failed` answer carries no count for the switch %s, and the read-back while the refusal holds was not answered: the refusal must leave the application readable, so fail only the calls that change the key", key)
	}
	if entry == nil {
		return t.fail(rep, "the `failed` answer carries no count for the switch %s, though the application can be read: it carries the counts of every entry of the record (spec/obligations.md, \"The counts every answer and read-back carries\")", key)
	}
	if err := t.wantSwitch(rep, entry, key, on, "a `failed` answer (the record's own entry was carried out)"); err != nil {
		return err
	}
	if err := refused.end(); err != nil {
		return err
	}
	item, last, err := readBackOf(t, r)
	if err != nil {
		return err
	}
	if item == nil {
		return t.fail(last, "the read-back does not list %s, whose record the connector began", bookKey(r))
	}
	if item.BegunGeneration < pushed {
		return t.fail(last, "the read-back item of a record the connector began names %d as begun", item.BegunGeneration)
	}
	// The application holds the entry again: the same record is carried out again.
	rep, err = t.Apply(rec)
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeApplied, "the same record once the application holds every entry"); err != nil {
		return err
	}
	if rep.AppliedGeneration != pushed {
		return t.fail(rep, "the repeat names %d as applied, not %d", rep.AppliedGeneration, pushed)
	}
	return nil
}

func staleNamesBegun(t *T) error {
	_, _, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	r := t.recipient(kind)
	if _, err := t.Apply(t.record(r, 18, onSwitch(key))); err != nil {
		return err
	}
	rep, err := t.applyUnbooked(t.record(r, 17, offSwitch(key)))
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeStale, "generation 17 after generation 18"); err != nil {
		return err
	}
	if rep.BegunGeneration < 18 {
		return t.fail(rep, "a `stale` answer to generation 17 names %d as begun, not 18 or more", rep.BegunGeneration)
	}
	if err := t.checkGenerations(rep); err != nil {
		return err
	}
	item, last, err := readBackOf(t, r)
	if err != nil {
		return err
	}
	if item == nil || item.AppliedGeneration != 18 {
		return t.fail(last, "after a stale record the read-back does not hold generation 18 of %s", bookKey(r))
	}
	return t.wantSwitch(last, itemEntry(item, key), key, true, "the read-back after a stale record (nothing of generation 17 is carried out)")
}

func everyAnswerNamesBegun(t *T) error {
	_, _, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	r := t.recipient(kind)
	var replies []*Reply
	for _, step := range []struct {
		gen  int64
		on   bool
		book bool
	}{{4, true, true}, {2, false, false}, {5, false, true}} {
		sw := offSwitch(key)
		if step.on {
			sw = onSwitch(key)
		}
		var rep *Reply
		if step.book {
			rep, err = t.Apply(t.record(r, step.gen, sw))
		} else {
			rep, err = t.applyUnbooked(t.record(r, step.gen, sw))
		}
		if err != nil {
			return err
		}
		replies = append(replies, rep)
	}
	_, unlinked, err := unlinkedRecord(t, kind, key, 2)
	if err != nil {
		return err
	}
	replies = append(replies, unlinked)
	for _, rep := range replies {
		if err := t.checkGenerations(rep); err != nil {
			return err
		}
	}
	_, pages, err := t.ReadBackAll()
	if err != nil {
		return err
	}
	for _, rep := range pages {
		if err := t.checkItemGenerations(rep); err != nil {
			return err
		}
	}
	return nil
}

// repeatRestores sends a record again after the application no longer holds what it gives, and
// the connector carries it out again. It runs in the on direction where the driver turns the
// switch off by hand, and in the off direction, repeatRestoresOff, where no act an administrator
// could do by hand reads as the switch being off.
func repeatRestores(t *T) error {
	changer, ok := t.Driver.(DirectChanger)
	if !ok {
		return errNoChanger
	}
	_, m, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	r := t.recipient(kind)
	rec := t.record(r, 1, onSwitch(key))
	// A console sends a record again under the identifier of its first attempt, so both
	// attempts carry it: a connector that keeps answers by message identifier would
	// answer the repeat from its store.
	id := recordID(rec)
	if rep, err := t.ApplyUnder(id, rec); err != nil {
		return err
	} else if err := t.wantOutcome(rep, decode.OutcomeApplied, "a record"); err != nil {
		return err
	}
	said, err := changer.SwitchOffDirectly(t.dctx(r), r, rec.Email, key)
	if err != nil {
		return err
	}
	if said == SwitchOffNone {
		return repeatRestoresOff(t, m, kind, key)
	}
	// A read-back reports what the application holds, so it shows the switch off now. One
	// that showed it on would come from what the connector stored, and the answer to the
	// repeat could come from there too, unseen.
	item, last, err := readBackOf(t, r)
	if err != nil {
		return err
	}
	if e := itemEntry(item, key); e != nil && e.Granted != nil && *e.Granted {
		// A full read still under way after a pairing carries the record again, and may have done
		// so after the driver's change: the driver changes it once more before the read-back counts.
		if _, err := changer.SwitchOffDirectly(t.dctx(r), r, rec.Email, key); err != nil {
			return err
		}
		if item, last, err = readBackOf(t, r); err != nil {
			return err
		}
	}
	if item == nil {
		return t.fail(last, "the read-back does not list %s", bookKey(r))
	}
	if err := t.wantSwitch(last, itemEntry(item, key), key, false, "the read-back after the switch was turned off in the application"); err != nil {
		return err
	}
	// The record is the same one, at the same generation, with the same content: a
	// connector that answered from what it stored would leave the application as it is.
	t.Console.Settle(t.Ctx, 1100*time.Millisecond) // the repeat is signed afresh, at another second
	rep, err := t.ApplyUnder(id, rec)
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeApplied, "a repeat of a record after a direct change to the application"); err != nil {
		return err
	}
	if err := t.wantSwitch(rep, reportedEntry(rep, key), key, true, "the answer to the repeat"); err != nil {
		return err
	}
	item, last, err = readBackOf(t, r)
	if err != nil {
		return err
	}
	if item == nil {
		return t.fail(last, "the read-back does not list %s", bookKey(r))
	}
	if err := t.wantSwitch(last, itemEntry(item, key), key, true, "the read-back after the repeat restored the record"); err != nil {
		return err
	}
	t.note("The case ran in the on direction: the driver turned the switch off in the application, and the record that turns it on, sent again, turned it on.")
	return nil
}

// repeatRestoresOff is repeatRestores in the off direction: a record turns the switch off, an
// administrator replaces the account's own secret, which opens a way in the connector closed,
// and the same record, sent again under its identifier, closes it. Where something else refuses
// the new secret and the read-back says on, the repeat must still leave the switch read off. The kind's other switches are
// on throughout, so that no other switch closes the account.
func repeatRestoresOff(t *T, m *v0_1.Manifest, kind, key string) error {
	checker, ok := t.Driver.(AccessChecker)
	if !ok {
		return errNoAccessChecker
	}
	replacer, ok := t.Driver.(SecretReplacer)
	if !ok {
		return errNoSecretReplacer
	}
	r := t.recipient(kind)
	others := otherSwitchesOn(m, kind, key)
	record := func(gen int64, sw *v0_1.Entry) *v0_1.Record {
		return t.record(r, gen, append([]*v0_1.Entry{sw}, others...)...)
	}
	on := record(1, onSwitch(key))
	rep, err := t.Apply(on)
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeApplied, "the record that turns the switch "+key+" on for a new "+kind); err != nil {
		return err
	}
	driverFailed := func(rep *Reply, what string, err error) error {
		if t.Ctx.Err() != nil {
			return err
		}
		return t.fail(rep, "the driver could not %s for the %s %s: %v", what, kind, r.Id, err)
	}
	// signsIn tries a fresh sign-in with the secret the driver keeps.
	signsIn := func(rep *Reply) (bool, error) {
		worked, err := checker.TryAccess(t.dctx(r), r, on.Email, key, true)
		if err != nil {
			return false, driverFailed(rep, "try the act "+accessWay(true), err)
		}
		return worked, nil
	}
	if err := checker.OpenAccess(t.dctx(r), r, on.Email, key); err != nil {
		return driverFailed(rep, "open access", err)
	}
	worked, err := signsIn(rep)
	if err != nil {
		return err
	}
	if !worked {
		return t.fail(rep, "while the switch %s was on for the %s %s, the driver's try %s answered no: the driver must open a way to act that works, or a no after the switch goes off proves nothing", key, kind, r.Id, accessWay(true))
	}
	off := record(2, offSwitch(key))
	// The repeat carries the identifier of the first attempt, as a console's does.
	id := recordID(off)
	rep, err = t.ApplyUnder(id, off)
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeApplied, "the record that turns the switch "+key+" off"); err != nil {
		return err
	}
	if worked, err = signsIn(rep); err != nil {
		return err
	}
	if worked {
		return t.fail(rep, "the connector answered applied to the record that turns the switch %s off for the %s %s, and the driver's try %s still worked (spec/obligations.md, \"A switch entry\")", key, kind, r.Id, accessWay(true))
	}
	replaced, err := replacer.ReplaceSecret(t.dctx(r), r, on.Email, key)
	if err != nil {
		return driverFailed(rep, "replace the account's own secret as the application's administrator replaces it", err)
	}
	if replaced == SecretNone {
		return fmt.Errorf("%w: the driver answered none to switch-off and to replace-secret, which says no act an administrator could do by hand reads as the switch being off and none opens the way in again, so that nothing differs from the record for a repeat of it to restore", ErrNotApplicable)
	}
	if worked, err = signsIn(rep); err != nil {
		return err
	}
	// readsOn reads the switch back.
	readsOn := func() (bool, *Reply, error) {
		item, last, err := readBackOf(t, r)
		if err != nil {
			return false, last, err
		}
		if item == nil {
			return false, last, t.fail(last, "the read-back does not list %s", bookKey(r))
		}
		e := itemEntry(item, key)
		if e == nil || e.Granted == nil {
			return false, last, t.fail(last, "the read-back of %s does not say whether the switch %s is on", bookKey(r), key)
		}
		return *e.Granted, last, nil
	}
	// A full read still under way after a pairing carries the record that turns the switch off
	// again, and may close the new secret between the sign-in and the read-back. A sign-in that
	// works beside a read-back that says off is therefore tried again, and a secret refused by then
	// is replaced once more, before either counts.
	email := on.Email
	readsTwice := func() (bool, *Reply, error) {
		on, last, err := readsOn()
		if err != nil || on || !worked {
			return on, last, err
		}
		if worked, err = signsIn(rep); err != nil || worked {
			return on, last, err
		}
		if _, err := replacer.ReplaceSecret(t.dctx(r), r, email, key); err != nil {
			return on, last, driverFailed(rep, "replace the account's own secret as the application's administrator replaces it", err)
		}
		if worked, err = signsIn(rep); err != nil {
			return on, last, err
		}
		return readsOn()
	}
	readOn, last, err := readsTwice()
	if err != nil {
		return err
	}
	// A flag that disables the account refuses every secret, so that a connector that closes a way
	// in with one reads off after the replacement too: the driver takes the flag off, and the way
	// in is open for the repeat to close. lift says what came of asking, where the case is left
	// out all the same.
	opened, lifted, lift := "replaced the account's own secret", false, ""
	if !worked && !readOn {
		lift = "the driver offers no lift-flag, which takes off a flag that disables the account"
		if lifter, ok := t.Driver.(FlagLifter); ok {
			answer, err := lifter.LiftFlag(t.dctx(r), r, on.Email, key)
			switch {
			case errors.Is(err, ErrNoFlagLift):
			case err != nil:
				return driverFailed(rep, "take off the flag that disables the account", err)
			case answer != FlagLifted:
				lift = "the driver answered none to lift-flag, which says no flag disables the account"
			default:
				lift, lifted = "the driver answered done to lift-flag and the sign-in still failed", true
				opened = "replaced the account's own secret and lifted the flag that disables the account"
				if worked, err = signsIn(rep); err != nil {
					return err
				}
				if readOn, last, err = readsTwice(); err != nil {
					return err
				}
			}
		}
	}
	// The same read may have closed the new secret before the first sign-in: a secret refused
	// beside a read-back that says off is replaced once more, and a flag lifted again, before the
	// case leaves the connector out or turns the switch on.
	if !worked && !readOn {
		if _, err := replacer.ReplaceSecret(t.dctx(r), r, email, key); err != nil {
			return driverFailed(rep, "replace the account's own secret as the application's administrator replaces it", err)
		}
		if lifted {
			if _, err := t.Driver.(FlagLifter).LiftFlag(t.dctx(r), r, email, key); err != nil {
				return driverFailed(rep, "take off the flag that disables the account", err)
			}
		}
		if worked, err = signsIn(rep); err != nil {
			return err
		}
		if readOn, last, err = readsTwice(); err != nil {
			return err
		}
	}
	// Whether the way in the driver opened was open at all, which the report's note says.
	open := worked
	switch {
	case worked && !readOn:
		return t.fail(last, "the driver %s while the switch %s was off for the %s %s, the new secret signs in, and the read-back says the switch is off: a switch reads off only while every way in the connector's documentation names is closed, read in the application and never from what the connector stored (spec/obligations.md, \"A switch entry\")", opened, key, kind, r.Id)
	case !worked && !readOn:
		// The read-back says off and the new secret is refused, a flag lifted where one was. A record that turns the switch on
		// tells a secret the application never took from something else that refused it. A
		// refused secret with the switch read on goes on to the repeat: the connector says a way
		// in is open, which the secret is not the only thing to decide.
		again, err := t.Apply(record(3, onSwitch(key)))
		if err != nil {
			return err
		}
		if err := t.wantOutcome(again, decode.OutcomeApplied, "the record that turns the switch "+key+" on again"); err != nil {
			return err
		}
		if worked, err = signsIn(again); err != nil {
			return err
		}
		if worked {
			return fmt.Errorf("%w: the new secret replace-secret set did not sign in while the switch was off and does once it is on, so that something other than the secret refused it, such as a second gate of the application's, or the connector's mark put back on the new secret by replace-secret, which overwrites that mark and never restores it, and replacing the secret opens no way in for a repeat of the record to close; %s", ErrNotApplicable, lift)
		}
		return t.fail(again, "the driver answered done to replace-secret for the %s %s, and the new secret signs in neither with the switch %s off nor once it is on: replace-secret must set the secret the way an administrator does and keep it for try-access, which is a mistake of the driver's", kind, r.Id, key)
	}
	t.Console.Settle(t.Ctx, 1100*time.Millisecond) // the repeat is signed afresh, at another second
	rep, err = t.ApplyUnder(id, off)
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeApplied, "a repeat of the record that turns the switch off, after an administrator replaced the secret"); err != nil {
		return err
	}
	if err := t.wantSwitch(rep, reportedEntry(rep, key), key, false, "the answer to the repeat"); err != nil {
		return err
	}
	if worked, err = signsIn(rep); err != nil {
		return err
	}
	if worked {
		return t.fail(rep, "the connector answered applied to the repeat of the record that turns the switch %s off for the %s %s, and the secret an administrator set since the first still signs in: a record with the switch off closes that way again, so a repeat is carried out in the application and not answered from what the connector stored (spec/obligations.md, \"A switch entry\")", key, kind, r.Id)
	}
	if readOn, last, err = readsOn(); err != nil {
		return err
	}
	if readOn {
		return t.fail(last, "the read-back after the repeat of the record that turns the switch %s off says it is on, though the repeat was answered applied", key)
	}
	// A secret refused after the flag came off may also be one the application never took, which
	// only the switch coming on tells from something else that refuses it.
	if lifted && !open {
		again, err := t.Apply(record(3, onSwitch(key)))
		if err != nil {
			return err
		}
		if err := t.wantOutcome(again, decode.OutcomeApplied, "the record that turns the switch "+key+" on again"); err != nil {
			return err
		}
		if worked, err = signsIn(again); err != nil {
			return err
		}
		if !worked {
			return t.fail(again, "the driver answered done to replace-secret for the %s %s, and the new secret signs in neither with the flag of the switch %s lifted nor once it is on: replace-secret must set the secret the way an administrator does and keep it for try-access, which is a mistake of the driver's", kind, r.Id, key)
		}
	}
	if !open {
		t.note("The case ran in the off direction: the driver answered none to switch-off and %s while the switch was off. The new secret was refused though the switch read on, so the repeat was judged by the read-back alone.", opened)
		return nil
	}
	if lifted {
		t.note("The case ran in the off direction: the driver answered none to switch-off, replaced the account's own secret while the switch was off, and, the new secret refused and the switch read off, took off the flag that disables the account with lift-flag; the record that turns the switch off, sent again, closed that way in.")
		return nil
	}
	t.note("The case ran in the off direction: the driver answered none to switch-off, replaced the account's own secret while the switch was off, and the record that turns it off, sent again, closed that way in.")
	return nil
}

// identityRecord makes a record for a person that carries the identity the manifest's
// items name, with the values the case gives, and no other.
func identityRecord(m *v0_1.Manifest, rec *v0_1.Record, email, iss, sub string) error {
	rec.Email, rec.OidcSubject = "", nil
	declared := false
	for _, item := range m.GetIdentity() {
		switch item {
		case decode.IdentityEmail:
			rec.Email, declared = email, true
		case decode.IdentityOidcSubject:
			rec.OidcSubject, declared = &v0_1.OidcSubject{Iss: iss, Sub: sub}, true
		}
	}
	if !declared {
		return fmt.Errorf("%w: the manifest declares no identity item", ErrNotApplicable)
	}
	return nil
}

func linkedElsewhere(t *T) error {
	km, m, err := t.manifestKeys()
	if err != nil {
		return err
	}
	if km.person == "" {
		return fmt.Errorf("%w: the manifest declares no switch for a person", ErrNotApplicable)
	}
	tok := t.Console.Token()
	email := "same-" + tok + "@conformance.invalid"
	iss, sub := "https://issuer-"+tok+".conformance.invalid", "sub-"+tok
	first := t.record(t.recipient(decode.RecipientPerson), 1, onSwitch(km.person))
	second := t.record(t.recipient(decode.RecipientPerson), 1, onSwitch(km.person))
	for _, rec := range []*v0_1.Record{first, second} {
		if err := identityRecord(m, rec, email, iss, sub); err != nil {
			return err
		}
	}
	if rep, err := t.Apply(first); err != nil {
		return err
	} else if err := t.wantOutcome(rep, decode.OutcomeApplied, "a record for the first recipient"); err != nil {
		return err
	}
	rep, err := t.applyUnbooked(second)
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeLinkedElsewhere, "a record for a second recipient whose identity resolves to the account of the first"); err != nil {
		return err
	}
	if e := reportedEntry(rep, km.person); e != nil && e.Granted != nil && *e.Granted {
		return t.fail(rep, "a `linked_elsewhere` answer reports the switch %s on: nothing is carried out for the second recipient", km.person)
	}
	if err := t.checkGenerations(rep); err != nil {
		return err
	}
	if rep.AppliedGeneration >= 1 {
		return t.fail(rep, "a `linked_elsewhere` answer names the pushed generation as applied")
	}
	item, last, err := readBackOf(t, second.Recipient)
	if err != nil {
		return err
	}
	if item != nil {
		if e := itemEntry(item, km.person); e != nil && e.Granted != nil && *e.Granted {
			return t.fail(last, "the read-back reports the second recipient holding %s", km.person)
		}
	}
	kept, last, err := readBackOf(t, first.Recipient)
	if err != nil {
		return err
	}
	if kept == nil {
		return t.fail(last, "the first recipient is no longer in the read-back")
	}
	return t.wantSwitch(last, itemEntry(kept, km.person), km.person, true, "the read-back of the first recipient")
}

// ---------------------------------------------------------------- links, the store, forget

func nothingLinkedWithoutHolding(t *T) error {
	_, _, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	r, rep, err := unlinkedRecord(t, kind, key, 1)
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeUnlinked, "a record that holds only switches that are off"); err != nil {
		return err
	}
	item, last, err := readBackOf(t, r)
	if err != nil {
		return err
	}
	if item != nil {
		if e := itemEntry(item, key); e != nil && e.Granted != nil && *e.Granted {
			return t.fail(last, "the read-back reports %s holding %s though nothing was linked for it", bookKey(r), key)
		}
	}
	rep, err = t.Apply(t.record(r, 2, onSwitch(key)))
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeApplied, "a record that turns the switch on for the same recipient"); err != nil {
		return err
	}
	return t.wantSwitch(rep, reportedEntry(rep, key), key, true, "the answer")
}

// offOnlyRecordLinksNoAccount checks that a record that holds only a switch that is off
// links no account, also when the application holds an account under the identity the
// record carries and no record linked it (spec/obligations.md, "Linking an account to a
// recipient"). The connector answers `unlinked` and leaves the account as it is: a
// connector that links it and carries the switch out ends the way in of a person it never
// made an account for. The driver makes the account by hand, as the application's
// administrator would. The record is sent twice, at generations 1 and 2, and each is
// answered `unlinked`; the kept credential and a fresh sign-in must still work after it, and
// the count must be the same. A record that turns the switch on for the same recipient, with
// the person's other switches on, then links the account and is answered `applied`, and
// the count is still the same. The case tests the first person switch the manifest declares, and
// applies only where the manifest declares an identity item, which the record carries and the account is made under.
func offOnlyRecordLinksNoAccount(t *T) error {
	km, m, err := t.manifestKeys()
	if err != nil {
		return err
	}
	if km.person == "" {
		return fmt.Errorf("%w: the manifest declares no switch for a person", ErrNotApplicable)
	}
	if len(m.GetIdentity()) == 0 {
		return fmt.Errorf("%w: the manifest's identity names no item, so no record carries what an account made by hand is found by", ErrNotApplicable)
	}
	maker, ok := t.Driver.(AccountMaker)
	if !ok {
		return errNoAccountMaker
	}
	key := km.person
	r := t.recipient(decode.RecipientPerson)
	off := t.record(r, 1, offSwitch(key))
	// A request the driver could not carry out fails the case with the last exchange, as
	// any other failure of the case does.
	driverFailed := func(rep *Reply, what string, err error) error {
		if t.Ctx.Err() != nil {
			return err
		}
		return t.fail(rep, "the driver could not %s for the person %s: %v", what, r.Id, err)
	}
	if err := t.madeByHand(maker, r, off.Email, key, off.OidcSubject); err != nil {
		if errors.Is(err, errNoFieldByHand) {
			return fmt.Errorf("%w: %v, so that the account the case needs, which no record linked and the connector finds only by the identity, does not exist", ErrNotApplicable, err)
		}
		return driverFailed(nil, "make an account by hand", err)
	}
	checker, canTry := t.Driver.(AccessChecker)
	counter, canCount := t.Driver.(HeldCounter)
	var held int64
	if canCount {
		if held, err = counter.CountHeld(t.dctx(r), r, off.Email, key); err != nil {
			return driverFailed(nil, "count what the key made", err)
		}
	}
	// tryBoth tries the act with the credential the driver kept and by a fresh sign-in, and
	// says which of them worked.
	tryBoth := func(rep *Reply) (map[bool]bool, error) {
		worked := map[bool]bool{}
		for _, fresh := range []bool{false, true} {
			ok, err := checker.TryAccess(t.dctx(r), r, off.Email, key, fresh)
			if err != nil {
				return nil, driverFailed(rep, "try the act "+accessWay(fresh), err)
			}
			worked[fresh] = ok
		}
		return worked, nil
	}
	if canTry {
		if err := checker.OpenAccess(t.dctx(r), r, off.Email, key); err != nil {
			return driverFailed(nil, "open access", err)
		}
		// The tries that must work, so that a later no is no failure of the driver's own.
		worked, err := tryBoth(nil)
		if err != nil {
			return err
		}
		for _, fresh := range []bool{false, true} {
			if !worked[fresh] {
				return t.fail(nil, "before any record, the driver's try %s on the account it made by hand for the person %s answered no: the driver must open a way to act that works, or a no after the record proves nothing", accessWay(fresh), r.Id)
			}
		}
	}
	// Two records that hold only the switch, off: a connector that answers `unlinked` and
	// keeps the link for the next record answers the second `applied`.
	var rep *Reply
	for gen := int64(1); gen <= 2; gen++ {
		var err error
		if rep, err = t.applyUnbooked(t.record(r, gen, offSwitch(key))); err != nil {
			return err
		}
		if rep.Outcome != decode.OutcomeUnlinked {
			return t.fail(rep, "the record at generation %d that holds only the switch %s, off, for the person %s, "+
				"whose account the application holds under the email address the record carries and no record linked, "+
				"was answered %q, not %q: a record that holds only switches that are off links no account, "+
				"also when one exists under the recipient's identity (spec/obligations.md, \"Linking an account to a recipient\")",
				gen, key, r.Id, rep.Outcome, decode.OutcomeUnlinked)
		}
		if err := noNextAction(t, rep, fmt.Sprintf("the record at generation %d that holds only the switch %s, off, for the person %s", gen, key, r.Id)); err != nil {
			return err
		}
		if err := t.checkGenerations(rep); err != nil {
			return err
		}
		if rep.AppliedGeneration >= 1 {
			return t.fail(rep, "an `unlinked` answer names the pushed generation as applied")
		}
		if canTry {
			worked, err := tryBoth(rep)
			if err != nil {
				return err
			}
			for _, fresh := range []bool{false, true} {
				if !worked[fresh] {
					return t.fail(rep, "the connector answered `unlinked` to a record that holds only the switch %s, off, and the driver's try %s on the account made by hand, which no record linked, no longer worked: a connector takes nothing from an account it did not link (spec/obligations.md, \"Linking an account to a recipient\")", key, accessWay(fresh))
				}
			}
		}
		if canCount {
			now, err := counter.CountHeld(t.dctx(r), r, off.Email, key)
			if err != nil {
				return driverFailed(rep, "count what the key made", err)
			}
			if now != held {
				return t.fail(rep, "the application held %d under the key %s for the person %s before the record that holds only that switch, off, and holds %d now, though the connector answered `unlinked`", held, key, r.Id, now)
			}
		}
	}
	// The record that turns the switch on links the account by the identity it carries.
	rep, err = t.Apply(t.record(r, 3, append([]*v0_1.Entry{onSwitch(key)}, otherSwitchesOn(m, decode.RecipientPerson, key)...)...))
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeApplied, "a record that turns the switch "+key+" on for the same person"); err != nil {
		return err
	}
	if err := t.wantSwitch(rep, reportedEntry(rep, key), key, true, "the answer"); err != nil {
		return err
	}
	// The record linked the account made by hand and made no other.
	if canCount {
		now, err := counter.CountHeld(t.dctx(r), r, off.Email, key)
		if err != nil {
			return driverFailed(rep, "count what the key made", err)
		}
		if now != held {
			return t.fail(rep, "the application held %d under the key %s for the person %s before any record and holds %d now that the record that turns the switch on was answered `applied`: the connector must link the account made by hand and make none beside it", held, key, r.Id, now)
		}
	}
	return nil
}

// nothingTakenOutForLackOfRecord checks that a connector that lost its store takes no
// account out for want of a record, and changes no account it finds only by the
// recipient's identity, before the last page of the full read it makes and after it
// (spec/obligations.md, "Linking an account to a recipient"). Two recipients are made.
// The first is linked before the loss, with the kind's switches on, and the console no longer
// holds a record of it. After the loss a record that holds only its switch, off, is
// answered `applied`, when the connector kept the link in the application, or `unlinked`,
// when it kept the link only in the store it lost and finds the account only by the
// identity; any other answer fails the case. So does a count of what the key made that
// fell below the count before the loss, which an account taken out gives whatever the
// answer. After an `unlinked` answer the connector changes nothing of the account, which a
// count cannot show: where the driver also opens and tries access, it opens access on the
// account before the loss, and the credential it kept and a fresh sign-in must still work
// after each `unlinked` answer, as long as no answer for the recipient was `applied`,
// which ends the access a switch gives. The second is a person whose account the driver
// makes by hand before the loss, and which no record ever linked (applied only where the
// manifest declares a switch for a person): after the loss a record that holds only that
// switch, off, must be answered `unlinked` and leave the account as it was, its access and
// its count, whichever way the connector kept its links. At the end a forget of the first
// recipient is answered `forgotten`, whether or not the connector still holds the link.
func nothingTakenOutForLackOfRecord(t *T) error {
	km, m, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	counter, ok := t.Driver.(HeldCounter)
	if !ok {
		return errNoCounter
	}
	checker, canTry := t.Driver.(AccessChecker)
	tryBoth := func(r *v0_1.Recipient, email, key string, rep *Reply, what string) (bool, error) {
		for _, fresh := range []bool{false, true} {
			worked, err := checker.TryAccess(t.dctx(r), r, email, key, fresh)
			if err != nil {
				return false, t.fail(rep, "the driver could not try the act %s for the %s %s %s: %v", accessWay(fresh), r.Kind, r.Id, what, err)
			}
			if !worked {
				return false, nil
			}
		}
		return true, nil
	}
	count := func(r *v0_1.Recipient, email, key string) (int64, error) {
		n, err := counter.CountHeld(t.dctx(r), r, email, key)
		if err != nil {
			return 0, fmt.Errorf("the driver could not count what the key made for the %s %s: %w", r.Kind, r.Id, err)
		}
		return n, nil
	}
	open := func(r *v0_1.Recipient, email, key string) error {
		if !canTry {
			return nil
		}
		if err := checker.OpenAccess(t.dctx(r), r, email, key); err != nil {
			return fmt.Errorf("the driver could not open access for the %s %s: %w", r.Kind, r.Id, err)
		}
		if worked, err := tryBoth(r, email, key, nil, "before the loss"); err != nil {
			return err
		} else if !worked {
			return fmt.Errorf("before the loss, the driver's tries on the account of the %s %s answered no: the driver must open a way to act that works, or a no after the loss proves nothing", r.Kind, r.Id)
		}
		return nil
	}

	// The first recipient is linked with the kind's other switches on, as the access case
	// does, so that a switch that cannot be used alone is not what fails the case.
	r1 := t.recipient(kind)
	linking := t.record(r1, 1, append([]*v0_1.Entry{onSwitch(key)}, otherSwitchesOn(m, kind, key)...)...)
	if rep, err := t.Apply(linking); err != nil {
		return err
	} else if err := t.wantOutcome(rep, decode.OutcomeApplied, "a record that links an account"); err != nil {
		return err
	}
	// What the key made for r1, as the application holds it with the switch on. A count
	// below 1 leaves out the account the key made, and a driver that always counts 0 would
	// pass every check after it.
	held, err := count(r1, linking.Email, key)
	if err != nil {
		return err
	}
	if held < 1 {
		return fmt.Errorf("the driver counted %d under the key for the %s %s whose switch is on, which leaves out the account the key made: a count is of the accounts, instances or objects the key made, whether the switch is on or off", held, kind, r1.Id)
	}
	if err := open(r1, linking.Email, key); err != nil {
		return err
	}

	// The second recipient is a person whose account the driver makes by hand.
	var bob *v0_1.Recipient
	var bobOff *v0_1.Record
	var bobHeld int64
	items := m.GetIdentity()
	if km.person != "" && slices.Contains(items, decode.IdentityEmail) {
		maker, ok := t.Driver.(AccountMaker)
		if !ok {
			return errNoAccountMaker
		}
		bob = t.recipient(decode.RecipientPerson)
		bobOff = t.record(bob, 1, offSwitch(km.person))
		if bobOff.Email != "" {
			if err := t.madeByHand(maker, bob, bobOff.Email, km.person, bobOff.OidcSubject); errors.Is(err, errNoFieldByHand) {
				// A connector that links no account made by hand has nothing to leave alone in the
				// second person.
				t.note("The second person, whose account the driver makes by hand, was left out: the driver answered none to make-account, which says either that the connector names no field the application holds the email in as its holder cannot set it, or that it makes accounts and could not find one made by hand again after losing its store, so that it links no account made by hand.")
				bob = nil
			} else if err != nil {
				return fmt.Errorf("the driver could not make an account by hand for the person %s: %w", bob.Id, err)
			} else {
				if bobHeld, err = count(bob, bobOff.Email, km.person); err != nil {
					return err
				}
				if err := open(bob, bobOff.Email, km.person); err != nil {
					return err
				}
			}
		} else {
			bob = nil
		}
	}

	// The console holds no record for r1 from here: no page of any full read covers it.
	t.Console.Unbook(r1)
	defer t.Console.Unbook(r1)
	for i := 0; i < 2; i++ {
		if _, _, err := appliedRecord(t); err != nil {
			return err
		}
	}
	// A full read of one record to a page, held at its second page, shows the connector
	// before its last page.
	asked, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unhold := func() { releaseOnce.Do(func() { close(release) }) }
	defer unhold()
	restore := withPageSize(t, 1)
	defer restore()
	once := make(chan struct{}, 1)
	t.Console.SetScript(Script{FullReadPage: func(page int, cursor string) {
		if page != 2 {
			return
		}
		select {
		case once <- struct{}{}:
			close(asked)
		default:
		}
		select {
		case <-release:
		case <-time.After(heldReadLimit):
		}
	}})
	defer t.Console.SetScript(Script{})
	if err := t.Driver.LoseStore(t.Ctx); err != nil {
		return err
	}
	if err := pairAgain(t); err != nil {
		return err
	}
	select {
	case <-asked:
	case <-time.After(15 * time.Second):
		return fmt.Errorf("the connector, paired again with its store deleted, did not read the records of the connection")
	}
	// Before the last page: a record that gives r1 nothing is answered `applied` or
	// `unlinked`, and the account the connector did not take out is still held.
	applied := false
	check := func(gen int64, when string) error {
		rep, err := t.applyUnbooked(t.record(r1, gen, offSwitch(key)))
		if err != nil {
			return err
		}
		if rep.Outcome != decode.OutcomeApplied && rep.Outcome != decode.OutcomeUnlinked {
			return t.fail(rep, "%s a record that holds only the switch %s, off, for the account of a recipient no record of the full read covers was answered %q, not %q or %q (spec/obligations.md, \"Linking an account to a recipient\")",
				when, key, rep.Outcome, decode.OutcomeApplied, decode.OutcomeUnlinked)
		}
		if err := noNextAction(t, rep, when+" a record that holds only the switch "+key+", off, for the account of a recipient no record of the full read covers"); err != nil {
			return err
		}
		now, err := count(r1, linking.Email, key)
		if err != nil {
			return err
		}
		if now < held {
			return t.fail(rep, "%s the application held %d under the key for the %s %s before the connector lost its store and holds %d now, after the answer %q to a record that holds only the switch off: the connector took the account out for lack of a record (spec/obligations.md, \"Linking an account to a recipient\")",
				when, held, kind, r1.Id, now, rep.Outcome)
		}
		applied = applied || rep.Outcome == decode.OutcomeApplied
		if canTry && !applied {
			worked, err := tryBoth(r1, linking.Email, key, rep, when)
			if err != nil {
				return err
			}
			if !worked {
				return t.fail(rep, "%s the connector answered `unlinked` to a record that holds only the switch %s, off, and the driver's tries on the account of the %s %s no longer worked: after an `unlinked` answer the connector changes nothing of the account (spec/obligations.md, \"Linking an account to a recipient\")", when, key, kind, r1.Id)
			}
		}
		if bob == nil {
			return nil
		}
		// The account made by hand is linked to no recipient, so the record is answered
		// `unlinked` however the connector kept the links, and the account is as it was.
		rep, err = t.applyUnbooked(t.record(bob, gen-1, offSwitch(km.person)))
		if err != nil {
			return err
		}
		if rep.Outcome != decode.OutcomeUnlinked {
			return t.fail(rep, "%s a record that holds only the switch %s, off, for the person %s, whose account the driver made by hand and no record ever linked, was answered %q, not %q: a connector changes nothing of an account it finds only by the recipient's identity (spec/obligations.md, \"Linking an account to a recipient\")",
				when, km.person, bob.Id, rep.Outcome, decode.OutcomeUnlinked)
		}
		if err := noNextAction(t, rep, when+" a record that holds only the switch "+km.person+", off, for the person "+bob.Id); err != nil {
			return err
		}
		if now, err := count(bob, bobOff.Email, km.person); err != nil {
			return err
		} else if now != bobHeld {
			return t.fail(rep, "%s the application held %d under the key %s for the person %s, whose account the driver made by hand, and holds %d now, after the answer %q", when, bobHeld, km.person, bob.Id, now, rep.Outcome)
		}
		if canTry {
			worked, err := tryBoth(bob, bobOff.Email, km.person, rep, when)
			if err != nil {
				return err
			}
			if !worked {
				return t.fail(rep, "%s the connector answered `unlinked` to a record that holds only the switch %s, off, and the driver's tries on the account made by hand for the person %s, which no record ever linked, no longer worked: a connector changes nothing of such an account (spec/obligations.md, \"Linking an account to a recipient\")", when, km.person, bob.Id)
			}
		}
		return nil
	}
	if err := check(2, "before the last page of the full read,"); err != nil {
		return err
	}
	unhold()
	// After the last page of the full read, r1's account is still there.
	deadline := time.Now().Add(30 * time.Second)
	for t.Console.FullReadPages() < t.Console.BookSize() && time.Now().Before(deadline) {
		t.Console.Settle(t.Ctx, 100*time.Millisecond)
	}
	t.Console.Settle(t.Ctx, 500*time.Millisecond)
	if err := check(3, "after the last page of the full read,"); err != nil {
		return err
	}
	// A forget for r1 is answered `forgotten` whether the connector still holds the link or
	// lost it with its store, as one for an identifier it never held is
	// (spec/obligations.md, "A forget, and what each side keeps").
	rep, err := t.Forget(r1)
	if err != nil {
		return err
	}
	return t.wantOutcome(rep, decode.OutcomeForgotten, "a forget of the recipient whose link the connector may have lost with its store")
}

// otherSwitchesOn returns an entry that turns on each switch the manifest declares for the
// kind of holder besides key, so that a record that turns key on also gives what a switch
// that cannot be used alone needs.
func otherSwitchesOn(m *v0_1.Manifest, kind, key string) []*v0_1.Entry {
	var others []*v0_1.Entry
	for _, k := range m.GetKeys() {
		if k.Recipient == kind && k.Kind == decode.KindSwitch && k.Key != key {
			others = append(others, onSwitch(k.Key))
		}
	}
	return others
}

// heldReadLimit is the longest the console holds a page of the full read for a case that asks
// the driver something meanwhile.
const heldReadLimit = 3 * time.Minute

// lostStoreMakesNothingTwice checks that a connector that lost its store finds each thing it
// made again, makes nothing twice and answers each record `applied`, save one for a person
// whose account an operator gave a connector that makes none, which may answer `unlinked` with
// the account and its count unchanged.
func lostStoreMakesNothingTwice(t *T) error {
	counter, ok := t.Driver.(HeldCounter)
	if !ok {
		return errNoCounter
	}
	_, _, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	var recs []*v0_1.Record
	for i := 0; i < 2; i++ {
		rec := t.record(t.recipient(kind), 1, onSwitch(key))
		if _, err := t.Apply(rec); err != nil {
			return err
		}
		recs = append(recs, rec)
	}
	before, beforePages, err := t.ReadBackAll()
	if err != nil {
		return err
	}
	for _, rec := range recs {
		if before[bookKey(rec.Recipient)] == nil {
			return fmt.Errorf("the read-back does not list a recipient the connector applied a record for")
		}
	}
	// countAll asks the driver for each recipient's count, as the application holds them:
	// the account is found by the email the record carried.
	countAll := func() (map[string]int64, error) {
		counts := map[string]int64{}
		for _, rec := range recs {
			n, err := counter.CountHeld(t.dctx(rec.Recipient), rec.Recipient, rec.Email, key)
			if err != nil {
				return nil, err
			}
			counts[bookKey(rec.Recipient)] = n
		}
		return counts, nil
	}
	counts, err := countAll()
	if err != nil {
		return err
	}
	// Each switch is on, so the application holds at least the account the key made. A count
	// below 1 leaves that account out, as a count read from the connector's lost store or
	// from the switch's state does, and a driver that always counts 0 would pass every check
	// after it.
	for _, rec := range recs {
		if k := bookKey(rec.Recipient); counts[k] < 1 {
			return t.fail(beforePages[len(beforePages)-1], "the count for %s under %s is %d, which leaves out the account the key made: count the accounts, instances or objects the key made, whether the switch is on or off", k, key, counts[k])
		}
	}
	// Every request for the first page of the connector's read after the loss is held,
	// before the console answers it, until the counts are taken, so that a connector that
	// gives up on a request and sends it again gets no page early and has carried out no
	// record of the read. The application still holds, for each recipient, what it held
	// before the loss, and a driver that counts in the application says so; a count read
	// from the connector's lost store would be 0.
	asked, release := make(chan struct{}), make(chan struct{})
	var askedOnce, releaseOnce sync.Once
	unhold := func() { releaseOnce.Do(func() { close(release) }) }
	defer unhold()
	t.Console.SetScript(Script{FullReadPage: func(page int, cursor string) {
		if page != 1 || cursor != "" {
			return
		}
		askedOnce.Do(func() { close(asked) })
		select {
		case <-release:
		case <-time.After(heldReadLimit):
		}
	}})
	defer t.Console.SetScript(Script{})
	n := t.Console.EventCount()
	if err := t.Driver.LoseStore(t.Ctx); err != nil {
		return err
	}
	if err := pairAgain(t); err != nil {
		return err
	}
	select {
	case <-asked:
	case <-time.After(30 * time.Second):
		return fmt.Errorf("after losing its store the connector did not read the records of the connection")
	case <-t.Ctx.Done():
		return t.Ctx.Err()
	}
	heldCounts, err := countAll()
	unhold()
	if err != nil {
		return err
	}
	for _, rec := range recs {
		k := bookKey(rec.Recipient)
		if heldCounts[k] != counts[k] {
			return t.fail(beforePages[len(beforePages)-1], "while the connector's first request for the records of the connection was held, before it carried out any record, the application held %d things for %s under %s, where it held %d before the store was lost: either the connector took out or changed what it had made before it read its records, or the count was not read in the application (a count read from the connector's own table, which the loss emptied, is 0)", heldCounts[k], k, key, counts[k])
		}
	}
	listed := map[string]bool{key: true}
	var read []*Reply
	deadline := time.Now().Add(20 * time.Second)
	for {
		after, pages, err := t.ReadBackAll()
		read = pages
		if err != nil {
			return err
		}
		complete := true
		for _, rec := range recs {
			k := bookKey(rec.Recipient)
			// A person whose account an operator gave may be left `unlinked`: the record sent
			// again below says which.
			if t.mayStayUnlinked(k) {
				continue
			}
			// A recipient read and not carried out yet is listed with nothing applied.
			if after[k] == nil || after[k].AppliedGeneration == 0 {
				complete = false
			} else if !proto.Equal(listedOnly(before[k], listed), listedOnly(after[k], listed)) {
				return t.fail(pages[len(pages)-1], "the read-back of %s after the full read differs from what it reported before the store was lost: %s", k, madeAccountsAreFound)
			}
		}
		if complete {
			break
		}
		if time.Now().After(deadline) {
			return t.fail(pages[len(pages)-1], "the connector did not apply the records of the full read after it lost its store: %s", madeAccountsAreFound)
		}
		t.Console.Settle(t.Ctx, 100*time.Millisecond)
	}
	if len(eventsOn(t.Console.EventsFrom(n), v0_1.PathRecords)) == 0 {
		return fmt.Errorf("after losing its store the connector did not read the records of the connection")
	}
	// Nothing was made twice: the application holds no more for a recipient than it held
	// before the store was lost, and the same record, pushed again, is carried out for the
	// account the connector found and answered as it was before. The records of the full
	// read are carried out one after another, so the count is taken once they have been.
	t.Console.Settle(t.Ctx, 500*time.Millisecond)
	for _, rec := range recs {
		now, err := counter.CountHeld(t.dctx(rec.Recipient), rec.Recipient, rec.Email, key)
		if err != nil {
			return err
		}
		k := bookKey(rec.Recipient)
		if t.mayStayUnlinked(k) && now < counts[k] {
			return t.fail(read[len(read)-1], "after losing its store the application holds %d things for %s under %s, where it held %d before: the account an operator gave stays as it was", now, k, key, counts[k])
		}
		if now > counts[k] {
			return t.fail(read[len(read)-1], "after losing its store and reading its records again the application holds %d things for %s under %s, where it held %d before: the connector made again what it had made", now, k, key, counts[k])
		}
	}
	for _, rec := range recs {
		rep, err := t.Apply(rec)
		if err != nil {
			return err
		}
		if t.mayStayUnlinked(bookKey(rec.Recipient)) && rep.Outcome == decode.OutcomeUnlinked {
			t.noteGivenUnlinked()
			continue
		}
		if rep.Outcome == decode.OutcomeUnlinked {
			return t.fail(rep, "a record pushed again after the store was lost was answered `unlinked`: %s", madeAccountsAreFound)
		}
		if err := t.wantOutcome(rep, decode.OutcomeApplied, "a record pushed again after the store was lost"); err != nil {
			return err
		}
		if rep.AppliedGeneration != 1 {
			return t.fail(rep, "the repeat names %d as applied", rep.AppliedGeneration)
		}
	}
	return nil
}

func forgetUnknown(t *T) error {
	for _, kind := range []string{decode.RecipientPerson, decode.RecipientWorkspace} {
		r := t.recipient(kind)
		for _, what := range []string{"a forget of an identifier the connector never held", "a repeat of that forget"} {
			rep, err := t.Forget(r)
			if err != nil {
				return err
			}
			if err := t.wantOutcome(rep, decode.OutcomeForgotten, what); err != nil {
				return err
			}
		}
		item, last, err := readBackOf(t, r)
		if err != nil {
			return err
		}
		if item != nil {
			return t.fail(last, "the read-back lists %s, which was forgotten", bookKey(r))
		}
	}
	return nil
}

// held links a recipient of the kind and returns it.
func held(t *T, kind, key string) (*v0_1.Recipient, error) {
	r := t.recipient(kind)
	rep, err := t.Apply(t.record(r, 1, onSwitch(key)))
	if err != nil {
		return nil, err
	}
	if err := t.wantOutcome(rep, decode.OutcomeApplied, "a record"); err != nil {
		return nil, err
	}
	return r, nil
}

func forgetRemoves(t *T) error {
	_, _, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	r, err := held(t, kind, key)
	if err != nil {
		return err
	}
	t.Console.Unbook(r)
	for _, what := range []string{"a forget", "a repeat of the forget"} {
		rep, err := t.Forget(r)
		if err != nil {
			return err
		}
		if err := t.wantOutcome(rep, decode.OutcomeForgotten, what); err != nil {
			return err
		}
		item, last, err := readBackOf(t, r)
		if err != nil {
			return err
		}
		if item != nil {
			return t.fail(last, "after %s the read-back still lists %s", what, bookKey(r))
		}
	}
	return nil
}

func recordAfterForget(t *T) error {
	km, m, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	r, err := held(t, kind, key)
	if err != nil {
		return err
	}
	t.Console.Unbook(r)
	if rep, err := t.Forget(r); err != nil {
		return err
	} else if err := t.wantOutcome(rep, decode.OutcomeForgotten, "a forget"); err != nil {
		return err
	}
	rep, err := t.applyUnbooked(t.record(r, 2, onSwitch(key)))
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeForgotten, "a later record naming the forgotten identifier"); err != nil {
		return err
	}
	if e := reportedEntry(rep, key); e != nil && e.Granted != nil && *e.Granted {
		return t.fail(rep, "the answer to a record for a forgotten identifier reports %s on", key)
	}
	item, last, err := readBackOf(t, r)
	if err != nil {
		return err
	}
	if item != nil {
		return t.fail(last, "a record naming a forgotten identifier made the read-back list %s", bookKey(r))
	}
	if kind != decode.RecipientPerson || km.person == "" {
		return nil
	}
	// A new recipient with the same identity gets an account.
	tok := t.Console.Token()
	old, fresh := t.record(t.recipient(kind), 1, onSwitch(key)), t.record(t.recipient(kind), 1, onSwitch(key))
	email, iss, sub := "again-"+tok+"@conformance.invalid", "https://issuer-"+tok+".conformance.invalid", "sub-"+tok
	for _, rec := range []*v0_1.Record{old, fresh} {
		if err := identityRecord(m, rec, email, iss, sub); err != nil {
			return nil
		}
	}
	if rep, err := t.Apply(old); err != nil {
		return err
	} else if err := t.wantOutcome(rep, decode.OutcomeApplied, "a record for a recipient"); err != nil {
		return err
	}
	t.Console.Unbook(old.Recipient)
	if rep, err := t.Forget(old.Recipient); err != nil {
		return err
	} else if err := t.wantOutcome(rep, decode.OutcomeForgotten, "a forget"); err != nil {
		return err
	}
	// A connector that finds no account by the identity is given the new recipient's account, as
	// it was given the forgotten one's, since the account the forget left with the person is not
	// one it finds again.
	refused, err := t.accountForANewRecipient(fresh)
	if err != nil {
		return err
	}
	rep, err = t.Apply(fresh)
	if err != nil {
		return err
	}
	const what = "a record for a new recipient with the identity of one that was forgotten"
	if refused && rep.Outcome == decode.OutcomeApplied {
		return t.fail(rep, "%s was answered %q though the driver answered refused to give-account, which says the application refuses an account under that identity: the connector made or linked one", what, rep.Outcome)
	}
	if rep.Outcome != decode.OutcomeUnlinked {
		return t.wantOutcome(rep, decode.OutcomeApplied, what)
	}
	// The refusal is for the recipient of this record alone.
	defer t.Console.Unbook(fresh.Recipient)
	// An application that keeps the identity of a deleted account and refuses a new one under it
	// leaves a connector that makes accounts nothing to make: it answers `unlinked`, and the
	// driver, asked for an account for the recipient, answers refused. Given, the application
	// allowed an account under that identity, and the connector should have linked it or made one.
	gaveNone := false
	if !refused {
		giver, ok := t.Driver.(AccountGiver)
		if !ok {
			return t.wantOutcome(rep, decode.OutcomeApplied, what)
		}
		got, err := giver.GiveAccount(WithIdentity(t.Ctx, fresh.GetEmail(), fresh.GetOidcSubject()), fresh.Recipient, fresh.GetEmail(), key, fresh.GetOidcSubject())
		if err != nil {
			if t.Ctx.Err() != nil {
				return err
			}
			return t.fail(rep, "the driver could not give an account to the recipient %s: %v", fresh.Recipient.Id, err)
		}
		gaveNone = got == AccountNone
		if !gaveNone && got != AccountRefused {
			return t.fail(rep, "%s was answered %q, not %q, though the application allows an account under that identity: the driver gave the recipient one", what, rep.Outcome, decode.OutcomeApplied)
		}
		if m := t.Console.Manifest(); !gaveNone && m.GetOnForget().GetValue() == decode.OnForgetUnlink && !t.Console.NoIdentityField() {
			return t.fail(rep, "the driver answered refused to give-account, though it made the account of the forgotten person by hand and a forget under on_forget unlink leaves that account in the application: the application holds an account for the identity, which the recipient of this record can be given")
		}
	}
	if counter, ok := t.Driver.(HeldCounter); ok {
		n, err := counter.CountHeld(t.dctx(fresh.Recipient), fresh.Recipient, fresh.GetEmail(), key)
		if err != nil {
			return t.fail(rep, "the driver could not count what the key made for the recipient %s: %v", fresh.Recipient.Id, err)
		}
		if n != 0 {
			return t.fail(rep, "the application holds %d under the key %s for the recipient %s after the connector answered `unlinked` and no account was given to it", n, key, fresh.Recipient.Id)
		}
	}
	if gaveNone {
		t.note("The record for a new recipient with the identity of the one that was forgotten was answered `unlinked`, and the driver answered none to give-account: whether the application allows an account under that identity was not seen.")
		return nil
	}
	t.note("The application refuses a new account under the identity of the one that was forgotten, so that the record for the new recipient was answered `unlinked` and nothing was made.")
	return nil
}

func pendingLinkNeverLands(t *T) error {
	_, _, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	r, rep, err := unlinkedRecord(t, kind, key, 1)
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeUnlinked, "a record that gives the recipient nothing to hold"); err != nil {
		return err
	}
	if rep, err := t.Forget(r); err != nil {
		return err
	} else if err := t.wantOutcome(rep, decode.OutcomeForgotten, "a forget of a recipient whose link is pending"); err != nil {
		return err
	}
	rep, err = t.applyUnbooked(t.record(r, 2, onSwitch(key)))
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeForgotten, "a record that would link the recipient after its forget"); err != nil {
		return err
	}
	item, last, err := readBackOf(t, r)
	if err != nil {
		return err
	}
	if item != nil {
		return t.fail(last, "the link of a recipient that was forgotten landed: the read-back lists %s", bookKey(r))
	}
	return nil
}

func forgetRefusesApplyBody(t *T) error {
	_, _, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	r, err := held(t, kind, key)
	if err != nil {
		return err
	}
	body, err := t.ApplyBody(t.record(r, 2, offSwitch(key)))
	if err != nil {
		return err
	}
	// Under push the body goes to the forget endpoint, signed; under pull it is the
	// body of a feed item whose operation is a forget.
	rep, err := t.Send(decode.OpForget, body, refusing)
	if err != nil {
		return err
	}
	if rep.Answered {
		return t.fail(rep, "the connector answered %q to an apply body posted for a forget", rep.Outcome)
	}
	if t.Config.Transport == Push && rep.Status == 200 {
		return t.fail(rep, "an apply body at the forget endpoint was answered HTTP status 200")
	}
	item, last, err := readBackOf(t, r)
	if err != nil {
		return err
	}
	if item == nil {
		return t.fail(last, "an apply body at the forget endpoint forgot %s", bookKey(r))
	}
	if item.AppliedGeneration != 1 {
		return t.fail(last, "an apply body at the forget endpoint applied generation %d of %s", item.AppliedGeneration, bookKey(r))
	}
	return t.wantSwitch(last, itemEntry(item, key), key, true, "the read-back after an apply body at the forget endpoint")
}

// ---------------------------------------------------------------- the reserved recipients

func reservedMatches(t *T) error {
	km, m, err := t.manifestKeys()
	if err != nil {
		return err
	}
	ran := 0
	for _, k := range []struct{ kind, key, id, org string }{
		{decode.RecipientPerson, km.person, "reserved-test-person", ""},
		{decode.RecipientWorkspace, km.workspace, "reserved-test-workspace", "reserved-test-organization"},
	} {
		if k.key == "" {
			continue
		}
		ran++
		reserved := &v0_1.Recipient{Kind: k.kind, Id: k.id, OrganizationId: k.org}
		ordinary := t.recipient(k.kind)
		for gen, on := range []bool{true, false, true} {
			g := int64(gen + 1)
			sw := offSwitch(k.key)
			if on {
				sw = onSwitch(k.key)
			}
			var answers [2]*Reply
			for i, r := range []*v0_1.Recipient{reserved, ordinary} {
				rec := t.record(r, g, sw)
				if k.kind == decode.RecipientPerson {
					if i == 0 {
						if err := identityRecord(m, rec, "reserved-person@reserved.invalid", "https://issuer.reserved.invalid", "reserved-test-subject"); err != nil && !errors.Is(err, ErrNotApplicable) {
							return err
						}
					} else {
						email, sub := t.Console.IdentityOf(rec.Recipient.Id)
						if err := identityRecord(m, rec, email, "https://issuer.conformance.invalid", sub); err != nil && !errors.Is(err, ErrNotApplicable) {
							return err
						}
					}
				}
				rep, err := t.Apply(rec)
				if err != nil {
					return err
				}
				answers[i] = rep
			}
			if !sameAnswer(answers[0], answers[1]) {
				return t.fail(answers[0], "the answer to generation %d for the reserved %s differs from the answer for an ordinary linked %s: %q, applied %d, begun %d against %q, applied %d, begun %d",
					g, k.kind, k.kind, answers[0].Outcome, answers[0].AppliedGeneration, answers[0].BegunGeneration,
					answers[1].Outcome, answers[1].AppliedGeneration, answers[1].BegunGeneration)
			}
			items, pages, err := t.ReadBackAll()
			if err != nil {
				return err
			}
			a, b := items[bookKey(reserved)], items[bookKey(ordinary)]
			if a == nil || b == nil {
				return t.fail(pages[len(pages)-1], "after generation %d the read-back lists the reserved %s: %v, the ordinary one: %v", g, k.kind, a != nil, b != nil)
			}
			if !sameItem(a, b) {
				return t.fail(pages[len(pages)-1], "after generation %d the read-back of the reserved %s differs from the read-back of an ordinary linked %s", g, k.kind, k.kind)
			}
		}
	}
	if ran == 0 {
		return fmt.Errorf("%w: the manifest declares no switch", ErrNotApplicable)
	}
	return nil
}

func sameAnswer(a, b *Reply) bool {
	if a.Outcome != b.Outcome || a.AppliedGeneration != b.AppliedGeneration || a.BegunGeneration != b.BegunGeneration ||
		a.AppliedContentHash != b.AppliedContentHash || a.NextAction != b.NextAction || len(a.Entitlements) != len(b.Entitlements) {
		return false
	}
	for i := range a.Entitlements {
		if !proto.Equal(a.Entitlements[i], b.Entitlements[i]) {
			return false
		}
	}
	return true
}

// sameItem compares two read-back items apart from the recipient they name.
func sameItem(a, b *v0_1.ReadBackItem) bool {
	x, y := proto.Clone(a).(*v0_1.ReadBackItem), proto.Clone(b).(*v0_1.ReadBackItem)
	x.Recipient, y.Recipient = nil, nil
	return proto.Equal(x, y)
}

// forgetPath is how a person reaches a forget in the cases of a forget on an account.
type forgetPath int

const (
	// forgetAfterALostStore: the switch goes off, the connector loses its store, and the person
	// is forgotten.
	forgetAfterALostStore forgetPath = iota
	// forgetWithTheStoreKept: the switch goes off and the person is forgotten, with the store
	// kept.
	forgetWithTheStoreKept
	// forgetAfterComingBackOn: the switch goes off, the connector loses its store, the switch
	// comes back on, goes off again as the erasure's cut-off, and the person is forgotten.
	forgetAfterComingBackOn
	// forgetWithTheSwitchOnAtTheLoss: the connector loses its store while the switch is on, is
	// sent the record that turns it on again, the erasure's cut-off turns it off, and the
	// person is forgotten.
	forgetWithTheSwitchOnAtTheLoss
)

// words says what happened before the answer to the forget, for a failure.
func (p forgetPath) words() string {
	switch p {
	case forgetWithTheStoreKept:
		return "with the connector's store kept, after the record that turns the switch off, answered a forget `forgotten`"
	case forgetAfterComingBackOn:
		return "after the connector lost its store while the switch was off, the switch came back on, the cut-off turned it off again and a forget was answered `forgotten`"
	case forgetWithTheSwitchOnAtTheLoss:
		return "after the connector lost its store while the switch was on, the cut-off turned it off and a forget was answered `forgotten`"
	}
	return "after the connector lost its store, read every record again and answered a forget `forgotten`"
}

// forgetsAfterCutOff is the common run of the cases of a forget on an account: the person's
// switch goes off, as the console cuts the person off before it erases them, the connector
// loses its store where the path says, is paired again and reads every record, which leaves it
// with what the application holds and with nothing it kept itself, and the recipient is
// forgotten. The console no longer holds the person's record. It returns the answer to the
// forget.
func forgetsAfterCutOff(t *T, r *v0_1.Recipient, key string, others []*v0_1.Entry, firstGeneration int64, path forgetPath) (*Reply, error) {
	entries := func(e *v0_1.Entry) []*v0_1.Entry { return append([]*v0_1.Entry{e}, others...) }
	generation := firstGeneration
	var rep *Reply
	var err error
	apply := func(e *v0_1.Entry, what string) error {
		rep, err = t.Apply(t.record(r, generation, entries(e)...))
		generation++
		if err != nil {
			return err
		}
		return t.wantOutcome(rep, decode.OutcomeApplied, what)
	}
	if path == forgetWithTheSwitchOnAtTheLoss {
		if err := readAgainWhole(t); err != nil {
			return rep, err
		}
		// The connector may still be carrying out the records of the read, and a connector that
		// holds no link yet rightly answers `unlinked` to the record that turns the switch off.
		// The record that turned it on is sent again at its own generation, which is carried
		// out again, so that the link is there before the cut-off.
		generation = firstGeneration - 1
		if err := apply(onSwitch(key), "the record that turns the switch "+key+" on for the person, sent again after the connector lost its store"); err != nil {
			return rep, err
		}
	}
	if err := apply(offSwitch(key), "the record that turns the switch "+key+" off for the person"); err != nil {
		return rep, err
	}
	if path == forgetAfterALostStore || path == forgetAfterComingBackOn {
		if err := readAgainWhole(t); err != nil {
			return rep, err
		}
	}
	if path == forgetAfterComingBackOn {
		if err := apply(onSwitch(key), "the record that turns the switch "+key+" on again for the person after the connector lost its store"); err != nil {
			return rep, err
		}
		if err := apply(offSwitch(key), "the record that turns the switch "+key+" off for the person as the erasure's cut-off"); err != nil {
			return rep, err
		}
	}
	t.Console.Unbook(r)
	rep, err = t.Forget(r)
	if err != nil {
		return rep, err
	}
	return rep, t.wantOutcome(rep, decode.OutcomeForgotten, "a forget of the person "+map[bool]string{true: "while the connector kept its store", false: "after the connector lost its store"}[path == forgetWithTheStoreKept])
}

// unlinkMakesNoAccount checks that a connector that declares `on_forget` `unlink` makes no
// account (spec/obligations.md, "A forget, and what each side keeps"): a person whom the
// application holds no account for gets a record that turns a switch on, and the answer is
// `unlinked`, with no next action, and the application holds nothing for the person before
// the record and after it. A connector that makes accounts, itself or through an invitation or
// a reset it sends, declares `delete` or `detach`; the suite sees an account made at once, and
// no invitation that nobody accepts. The read-back after it does not say the switch is on.
// The case applies only under `unlink`, whatever the identity names: the suite asks the driver
// for no account for this person. It rests on the application holding no account for the
// person that the driver did not make, which the README says.
func unlinkMakesNoAccount(t *T) error {
	km, m, err := t.manifestKeys()
	if err != nil {
		return err
	}
	if km.person == "" {
		return fmt.Errorf("%w: the manifest declares no switch for a person", ErrNotApplicable)
	}
	if value := m.GetOnForget().GetValue(); value != decode.OnForgetUnlink {
		return fmt.Errorf("%w: the manifest declares on_forget %s, which a connector that makes accounts declares, so that the connector is not held to make none", ErrNotApplicable, value)
	}
	counter, ok := t.Driver.(HeldCounter)
	if !ok {
		return errNoCounter
	}
	key := km.person
	r := t.recipient(decode.RecipientPerson)
	on := t.record(r, 1, append([]*v0_1.Entry{onSwitch(key)}, otherSwitchesOn(m, decode.RecipientPerson, key)...)...)
	t.withoutAccount(accountKey(m, on))
	driverFailed := func(rep *Reply, what string, err error) error {
		if t.Ctx.Err() != nil {
			return err
		}
		return t.fail(rep, "the driver could not %s for the person %s: %v", what, r.Id, err)
	}
	before, err := counter.CountHeld(t.dctx(r), r, on.Email, key)
	if err != nil {
		return driverFailed(nil, "count what the key made", err)
	}
	if before != 0 {
		return t.fail(nil, "before any record, the application holds %d under the key %s for the person %s, whom no one made an account for: the application must hold no account for a person that the driver did not make (README, \"Running unattended with --driver\")", before, key, r.Id)
	}
	rep, err := t.Apply(on)
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeUnlinked, "the record that turns the switch "+key+" on for a person the application holds no account for, under a manifest that declares on_forget unlink, which a connector that makes no account keeps"); err != nil {
		return err
	}
	after, err := counter.CountHeld(t.dctx(r), r, on.Email, key)
	if err != nil {
		return driverFailed(rep, "count what the key made", err)
	}
	if after != 0 {
		return t.fail(rep, "after the answer `unlinked` the application holds %d under the key %s for the person %s: a connector that makes accounts declares `delete` or `detach`, and one that declares `unlink` makes none (spec/obligations.md, \"A forget, and what each side keeps\")", after, key, r.Id)
	}
	item, last, err := readBackOf(t, r)
	if err != nil {
		return err
	}
	if itemEntry(item, key).GetGranted() {
		return t.fail(last, "after the answer `unlinked` the read-back says the switch %s is on for the person %s, whom the application holds no account for", key, r.Id)
	}
	return nil
}

// forgetAppliesTheValueToAMadeAccount checks that a forget applies the manifest's on_forget
// value to an account the connection made, with the switch off, for one person after the
// connector lost its store and for another while it keeps it (spec/obligations.md, "A forget,
// and what each side keeps"): under `delete` the
// account is gone, and under `detach` it stays with no identity and lets nobody in. The driver
// finds the account by the application's own identifier of it, which it noted when it opened
// access, since `detach` removes the email address. A connector that makes no accounts keeps
// `unlink`, which reads each account as the person's own, and the case does not apply to it:
// the manifest's value is the only thing the suite can know it by, and a connector whose
// switch locks sign-in to accounts it made declares `delete` or `detach`.
func forgetAppliesTheValueToAMadeAccount(t *T) error {
	km, m, err := t.manifestKeys()
	if err != nil {
		return err
	}
	if km.person == "" {
		return fmt.Errorf("%w: the manifest declares no switch for a person", ErrNotApplicable)
	}
	value := m.GetOnForget().GetValue()
	if value == decode.OnForgetUnlink {
		return fmt.Errorf("%w: the manifest declares on_forget %s, which a connector that makes no accounts keeps, so that the connection made no account for a forget to delete or detach", ErrNotApplicable, value)
	}
	checker, ok := t.Driver.(AccessChecker)
	if !ok {
		return errNoAccessChecker
	}
	inspector, ok := t.Driver.(AccountInspector)
	if !ok {
		return errNoInspector
	}
	key := km.person
	others := otherSwitchesOn(m, decode.RecipientPerson, key)
	// Three people: one is forgotten after the connector lost its store while the switch was
	// off, which leaves it the mark in the application to know the account by; one while the
	// connector keeps its store, so that a connector that keeps its note of the accounts it
	// made for the first and drops it for the second does not pass; and one whose switch came
	// back on after the loss and went off again as the erasure's cut-off, so that a connector
	// that lifts the mark without keeping what it says does not pass.
	// none is asked once, when a case first needs it: whether the connector leaves no mark or note.
	var none *bool
	noted := false
	for _, path := range []forgetPath{forgetAfterALostStore, forgetWithTheStoreKept, forgetAfterComingBackOn} {
		r := t.recipient(decode.RecipientPerson)
		on := t.record(r, 1, append([]*v0_1.Entry{onSwitch(key)}, others...)...)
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
			return t.fail(rep, "the driver could not %s for the person %s: %v", what, r.Id, err)
		}
		if err := checker.OpenAccess(t.dctx(r), r, on.Email, key); err != nil {
			return driverFailed(rep, "open access", err)
		}
		worked, err := checker.TryAccess(t.dctx(r), r, on.Email, key, true)
		if err != nil {
			return driverFailed(rep, "try the act "+accessWay(true), err)
		}
		if !worked {
			return t.fail(rep, "while the switch %s was on for the person %s, the driver's try %s answered no: the driver must open a way to act that works, or a no after the forget proves nothing", key, r.Id, accessWay(true))
		}
		if rep, err = forgetsAfterCutOff(t, r, key, others, 2, path); err != nil {
			return err
		}
		when := path.words()
		state, err := inspector.AccountState(t.dctx(r), r, on.Email, key)
		if err != nil {
			return driverFailed(rep, "say what the application holds of the account", err)
		}
		// A connector that leaves no mark or note may keep who made an account in its store, which
		// the loss takes: the account is then the person's own, and the forget gives it back.
		if state == AccountIdentified && path != forgetWithTheStoreKept {
			if none == nil {
				got, err := t.leavesNoMarkOrNote(checker, key, others)
				if err != nil {
					return err
				}
				none = &got
			}
			if *none {
				worked, err := t.signInOrSeat(checker, r, on.Email, key)
				if errors.Is(err, ErrSignInNeedsTheSwitch) {
					worked, err = true, nil
				}
				if err != nil {
					return driverFailed(rep, "try the person's own sign-in", err)
				}
				if worked {
					if !noted {
						noted = true
						t.note("After the lost store a forget gave back an account the connection had made, as the person's own: nothing in the application says who made it, which switch-off answering done shows.")
					}
					continue
				}
			}
		}
		if value == decode.OnForgetDelete {
			if state != AccountGone {
				return t.fail(rep, "the manifest declares on_forget %s, the connection made the account of the person %s, and %s, the application still holds the account (%s): a forget deletes an account the connection made, which the connector knows from its note, or from what the application holds after it lost its store", value, r.Id, when, state)
			}
			continue
		}
		if state != AccountAnonymous {
			return t.fail(rep, "the manifest declares on_forget %s, the connection made the account of the person %s, and %s, the application's account is %s: under detach the account stays and carries none of the person's identity", value, r.Id, when, state)
		}
		for _, fresh := range []bool{false, true} {
			worked, err := checker.TryAccess(t.dctx(r), r, on.Email, key, fresh)
			if err != nil {
				return driverFailed(rep, "try the act "+accessWay(fresh), err)
			}
			if worked {
				return t.fail(rep, "the manifest declares on_forget %s, and after a forget the driver's try %s on the account of the person %s still worked: under detach the connector closes every way into the account it keeps", value, accessWay(fresh), r.Id)
			}
		}
	}
	return nil
}

// forgetGivesBackAnAccountItDidNotMake checks that a forget leaves an account the connection
// did not make with the person, whatever the manifest's on_forget value, after the connector
// lost its store (spec/obligations.md, "A forget, and what each side keeps"). The driver made
// the account by hand before any record, and a record that turns the switch on linked it by
// the person's email address. The switch then goes off, the connector loses its store, is
// paired again, reads every record, and the person is forgotten: the account must still exist
// with the identity it carried, since no value detaches an account the connection did not
// make, and the person's own sign-in must work, since a forget lifts the lock a switch going
// off put in place; the case tries the sign-in alone, with the driver's TrySignIn where it
// has one and with a fresh try of the act the switch allows where it has not. A connector that
// deletes or detaches whatever account its link names, or leaves the lock, fails.
// The case applies only where the manifest declares an identity item, which the record carries and the account is made under.
func forgetGivesBackAnAccountItDidNotMake(t *T) error {
	km, m, err := t.manifestKeys()
	if err != nil {
		return err
	}
	if km.person == "" {
		return fmt.Errorf("%w: the manifest declares no switch for a person", ErrNotApplicable)
	}
	if len(m.GetIdentity()) == 0 {
		return fmt.Errorf("%w: the manifest's identity names no item, so no record carries what an account made by hand is found by", ErrNotApplicable)
	}
	maker, ok := t.Driver.(AccountMaker)
	if !ok {
		return errNoAccountMaker
	}
	checker, ok := t.Driver.(AccessChecker)
	if !ok {
		return errNoAccessChecker
	}
	inspector, ok := t.Driver.(AccountInspector)
	if !ok {
		return errNoInspector
	}
	key := km.person
	others := otherSwitchesOn(m, decode.RecipientPerson, key)
	// Three people, each with an account made by hand: one whose switch goes off before the
	// connector loses its store, one whose switch also comes back on after the loss and goes off
	// again as the cut-off, and one whose switch is on at the loss. A connector that notes only
	// in its store which accounts it made links each again with no note. A connector that
	// counts every account it links again as made deletes the second, through the link the
	// cut-off makes after its switch came back on, and the third; a connector that, when a
	// switch comes back on under a mark, replaces the note it copied from the mark with
	// made deletes the second alone.
	seatNoted := false
	for _, path := range []forgetPath{forgetAfterALostStore, forgetAfterComingBackOn, forgetWithTheSwitchOnAtTheLoss} {
		r := t.recipient(decode.RecipientPerson)
		on := t.record(r, 1, append([]*v0_1.Entry{onSwitch(key)}, others...)...)
		driverFailed := func(rep *Reply, what string, err error) error {
			if t.Ctx.Err() != nil {
				return err
			}
			return t.fail(rep, "the driver could not %s for the person %s: %v", what, r.Id, err)
		}
		if err := t.madeByHand(maker, r, on.Email, key, on.OidcSubject); err != nil {
			if errors.Is(err, errNoFieldByHand) {
				return fmt.Errorf("%w: %v, so that the account the case needs, which a record links by the person's identity and the connection did not make, does not exist", ErrNotApplicable, err)
			}
			return driverFailed(nil, "make an account by hand", err)
		}
		if err := checker.OpenAccess(t.dctx(r), r, on.Email, key); err != nil {
			return driverFailed(nil, "open access", err)
		}
		rep, err := t.Apply(on)
		if err != nil {
			return err
		}
		if err := t.wantOutcome(rep, decode.OutcomeApplied, "the record that turns the switch "+key+" on for the person whose account the driver made by hand"); err != nil {
			return err
		}
		if rep, err = forgetsAfterCutOff(t, r, key, others, 2, path); err != nil {
			return err
		}
		when := path.words()
		state, err := inspector.AccountState(t.dctx(r), r, on.Email, key)
		if err != nil {
			return driverFailed(rep, "say what the application holds of the account", err)
		}
		if state == AccountGone {
			return t.fail(rep, "the account the driver made by hand for the person %s and a record linked by the person's identity is gone %s: a forget applies the manifest's on_forget value only to accounts the connection made or an operator gave it, and gives every other account back to the person, which no value deletes (spec/obligations.md, \"A forget, and what each side keeps\")", r.Id, when)
		}
		if state != AccountIdentified {
			return t.fail(rep, "the account the driver made by hand for the person %s and a record linked by the person's identity is %s %s: a forget gives an account the connection did not make back to the person, with the identity it carried, and no value detaches it (spec/obligations.md, \"A forget, and what each side keeps\")", r.Id, state, when)
		}
		// The person's own sign-in is what a forget gives back, which is less than the access a
		// switch gave where it gave something inside the account, a seat in a group for one.
		worked, err := t.signInOrSeat(checker, r, on.Email, key)
		if errors.Is(err, ErrSignInNeedsTheSwitch) {
			if !seatNoted {
				seatNoted = true
				t.note("The person's own sign-in was not checked after the forget: the driver answered none to try-sign-in, which says the secret is good and only a seat, a role or a group's membership that the switch gave, and that a forget does not give back, refuses the person.")
			}
			continue
		}
		if err != nil {
			return driverFailed(rep, "try the person's own sign-in", err)
		}
		if !worked {
			return t.fail(rep, "%s, the driver's try %s on the account it made by hand for the person %s no longer worked: a forget gives an account the connection did not make back to the person with the lock the switch going off put in place lifted (spec/obligations.md, \"A forget, and what each side keeps\")", when, accessWay(true), r.Id)
		}
	}
	return nil
}
