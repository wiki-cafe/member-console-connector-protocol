// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"fmt"
	"strings"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

func init() {
	for _, c := range []Case{
		{ID: "connector-obligations/read-back-lists-a-recipient-switched-off", Group: ConnectorObligations, Run: readBackListsSwitchedOff},
		{ID: "connector-obligations/identifiers-of-64-characters-are-kept-whole", Group: ConnectorObligations, Run: longIdentifiers},
		{ID: "connector-obligations/repeat-not-carried-out-reads-as-not-applied", Group: ConnectorObligations, Run: repeatNotCarriedOut},
		{ID: "connector-obligations/unknown-key-answered-failed-with-the-others-carried-out", Group: ConnectorObligations, Run: unknownKeyFails},
	} {
		Register(c)
	}
}

// readBackListsSwitchedOff checks that the read-back still lists a recipient after the record
// that turns their switch off: a console that misses a recipient there sends the record again.
func readBackListsSwitchedOff(t *T) error {
	_, _, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	r := t.recipient(kind)
	for gen, entry := range []*v0_1.Entry{onSwitch(key), offSwitch(key)} {
		rep, err := t.Apply(t.record(r, int64(gen+1), entry))
		if err != nil {
			return err
		}
		if err := t.wantOutcome(rep, decode.OutcomeApplied, "a record that turns the switch "+key+" on and then off"); err != nil {
			return err
		}
	}
	item, last, err := readBackOf(t, r)
	if err != nil {
		return err
	}
	if item == nil {
		return t.fail(last, "the read-back does not list %s, whose switch %s is off: it lists every recipient the connector has had a record for, one whose record is off included", bookKey(r), key)
	}
	return nil
}

// longIdentifiers checks that a connector keeps recipients apart by the whole of an
// identifier of 64 characters, capitals, - and _ included: three that differ only in their
// last characters, one of them only in the case of a letter.
func longIdentifiers(t *T) error {
	_, _, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	stem := ("Id_-" + t.Console.Tag() + strings.Repeat("-_Zz", 16))[:62]
	organization := ("Org_-" + t.Console.Tag() + strings.Repeat("-_Zz", 16))[:64]
	want := map[string]bool{stem + "xX": true, stem + "xx": false, stem + "-X": true}
	var recipients []*v0_1.Recipient
	for _, id := range []string{stem + "xX", stem + "xx", stem + "-X"} {
		r := &v0_1.Recipient{Kind: kind, Id: id}
		if kind == decode.RecipientWorkspace {
			r.OrganizationId = organization
		}
		recipients = append(recipients, r)
		entries := []*v0_1.Entry{onSwitch(key)}
		if !want[id] {
			entries = append(entries, offSwitch(key))
		}
		for gen, entry := range entries {
			rep, err := t.Apply(t.record(r, int64(gen+1), entry))
			if err != nil {
				return err
			}
			if err := t.wantOutcome(rep, decode.OutcomeApplied, "a record for a recipient whose identifier has 64 characters"); err != nil {
				return err
			}
			if got := rep.Recipient.GetId(); got != id {
				return t.fail(rep, "the answer names the recipient %q, not %q", got, id)
			}
		}
	}
	items, pages, err := t.ReadBackAll()
	if err != nil {
		return err
	}
	for _, r := range recipients {
		item := items[bookKey(r)]
		if item == nil {
			return t.fail(lastPage(pages), "the read-back does not list the recipient %q: an identifier of 64 characters is kept whole, as it was sent", r.Id)
		}
		if err := t.wantSwitch(lastPage(pages), itemEntry(item, key), key, want[r.Id], "the read-back of the recipient "+r.Id+", whose identifier differs from others' only in its last characters"); err != nil {
			return err
		}
	}
	return nil
}

// repeatNotCarriedOut checks that a record carried out whole, sent again and not carried out
// whole this time, is applied no longer: the answer and the read-back name 0 as applied.
func repeatNotCarriedOut(t *T) (err error) {
	_, _, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	changer, ok := t.Driver.(DirectChanger)
	if !ok {
		return errNoChanger
	}
	if _, ok := t.Driver.(EntryRefuser); !ok {
		return errNoRefuser
	}
	r := t.recipient(kind)
	rec := t.record(r, 5, onSwitch(key))
	rep, err := t.Apply(rec)
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeApplied, "the record that turns the switch "+key+" on"); err != nil {
		return err
	}
	// The switch is turned off in the application, so that the repeat has something to write
	// and the refusal meets it.
	said, err := changer.SwitchOffDirectly(t.dctx(r), r, rec.Email, key)
	if err != nil {
		return t.fail(rep, "the driver could not turn the switch %s off in the application: %v", key, err)
	}
	refused, err := refuse(t, key)
	if err != nil {
		return err
	}
	defer refused.endOnReturn(&err)
	if rep, err = t.applyUnbooked(rec); err != nil {
		return err
	}
	if rep.Outcome == decode.OutcomeApplied {
		return fmt.Errorf("%w: the repeat was answered applied while the connector's calls that change %s failed, after switch-off answered %s, so that nothing was left not carried out", ErrNotApplicable, key, said)
	}
	if err := t.wantOutcome(rep, decode.OutcomeFailed, "the same record again while the connector's calls that change the key fail"); err != nil {
		return err
	}
	if rep.AppliedGeneration != 0 || rep.BegunGeneration < 5 {
		return t.fail(rep, "a record carried out whole and sent again was not carried out whole this time, and the answer names %d as applied and %d as begun: applied_generation falls to 0 until a record is carried out whole again, and begun_generation stays", rep.AppliedGeneration, rep.BegunGeneration)
	}
	// Read while the calls still fail: a connector may carry the record out again at any time
	// once they succeed, as at a full read. A read-back the connector does not answer, as
	// when its application is stopped, is not held against it.
	items, pages, failing, err := t.readBackPages()
	switch {
	case err != nil && !unanswered(failing):
		return err
	case err == nil:
		if item := items[bookKey(r)]; item == nil || item.AppliedGeneration != 0 || item.BegunGeneration < 5 {
			return t.fail(lastPage(pages), "after the repeat was answered failed, the read-back item of %s does not name 0 as applied and 5 as begun: what is applied falls in every read-back as in the answer", bookKey(r))
		}
	}
	if err := refused.end(); err != nil {
		return err
	}
	rep, err = t.Apply(rec)
	if err != nil {
		return err
	}
	return t.wantOutcome(rep, decode.OutcomeApplied, "the same record once the application holds every entry")
}

// unknownKey is a key no manifest of a connector under test declares.
const unknownKey = "conformance_key_nobody_declares"

// unknownKeyFails checks that a record with an entry whose key the connector does not know is
// answered `failed` with the other entries carried out, and that the key is held against no
// later record that omits it.
func unknownKeyFails(t *T) error {
	_, _, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	r := t.recipient(kind)
	rep, err := t.applyUnbooked(t.record(r, 1, onSwitch(unknownKey), onSwitch(key)))
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeFailed, "a record one of whose entries has a key the manifest does not declare"); err != nil {
		return err
	}
	if e := reportedEntry(rep, key); e != nil && e.Granted != nil && !*e.Granted {
		return t.fail(rep, "the answer reports the switch %s off: the connector carries out the other entries of a record with a key it does not know", key)
	}
	item, last, err := readBackOf(t, r)
	if err != nil {
		return err
	}
	if item == nil {
		return t.fail(last, "the read-back does not list %s, whose record the connector began", bookKey(r))
	}
	if err := t.wantSwitch(last, itemEntry(item, key), key, true, "the read-back after a record with an unknown key, whose other entry the connector carries out"); err != nil {
		return err
	}
	for _, next := range []*v0_1.Record{t.record(r, 2, onSwitch(key)), t.record(t.recipient(kind), 1, onSwitch(key))} {
		rep, err := t.Apply(next)
		if err != nil {
			return err
		}
		if err := t.wantOutcome(rep, decode.OutcomeApplied, "a later record that does not list the unknown key"); err != nil {
			return err
		}
	}
	return nil
}
