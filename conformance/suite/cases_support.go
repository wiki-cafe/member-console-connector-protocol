// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/vectors"
)

// vec is one message vector of protocol 0.1: a body, and what a receiver does with it.
type vec struct {
	Name    string          `json:"name"`
	Message string          `json:"message"`
	Note    string          `json:"note"`
	Body    json.RawMessage `json:"body"`
	// BodyText is the exact bytes of a body whose spelling a JSON parser does not keep.
	BodyText *string         `json:"body_text"`
	Verdict  string          `json:"verdict"`
	Reading  json.RawMessage `json:"reading"`
}

// text is the body as it is sent.
func (v vec) text() string {
	if v.BodyText != nil {
		return *v.BodyText
	}
	var b bytes.Buffer
	if err := json.Compact(&b, v.Body); err != nil {
		return string(v.Body)
	}
	return b.String()
}

type vecFile struct {
	Messages []vec `json:"messages"`
	Refusals []vec `json:"refusals"`
	Readings []vec `json:"readings"`
}

type secretForm struct {
	Name    string `json:"name"`
	Entered string `json:"entered"`
	Secret  string `json:"secret"`
	Verdict string `json:"verdict"`
}

type pairingFile struct {
	SecretForms []secretForm `json:"secret_forms"`
}

type vectorSet struct {
	messages vecFile
	pairing  pairingFile
}

var (
	vectorOnce sync.Once
	vectorData vectorSet
	vectorErr  error
)

// loadVectors reads the vectors of protocol 0.1 the root module embeds, so that the
// suite needs no file beside its program.
func loadVectors() (*vectorSet, error) {
	vectorOnce.Do(func() {
		if vectorErr = readVector("messages.json", &vectorData.messages); vectorErr != nil {
			return
		}
		vectorErr = readVector("pairing.json", &vectorData.pairing)
	})
	return &vectorData, vectorErr
}

// readVector reads a file of the vectors, by its path under vectors/0.1/, into v.
func readVector(name string, v any) error {
	b, err := vectors.File(vectors.Dir + "/" + name)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// find returns the vector of a list by its name.
func find(list []vec, name string) (vec, bool) {
	for _, v := range list {
		if v.Name == name {
			return v, true
		}
	}
	return vec{}, false
}

// keyMap names the keys of the connector's manifest that stand in for the keys the
// vectors use: a person's switch, a workspace's switch and a workspace's limit with
// its steps.
type keyMap struct {
	person, workspace, limit  string
	restrictStep, reclaimStep string
}

func keyMapOf(m *v0_1.Manifest) keyMap {
	var km keyMap
	for _, k := range m.GetKeys() {
		switch {
		case k.Kind == decode.KindSwitch && k.Recipient == decode.RecipientPerson && km.person == "":
			km.person = k.Key
		case k.Kind == decode.KindSwitch && k.Recipient == decode.RecipientWorkspace && km.workspace == "":
			km.workspace = k.Key
		case k.Kind == decode.KindLimit && k.Recipient == decode.RecipientWorkspace && km.limit == "":
			km.limit = k.Key
			for _, s := range k.Steps {
				if s.Does == decode.DoesRestrict && km.restrictStep == "" {
					km.restrictStep = s.Id
				}
				if s.Does == decode.DoesReclaim && km.reclaimStep == "" {
					km.reclaimStep = s.Id
				}
			}
		}
	}
	return km
}

func quoted(s string) string { b, _ := json.Marshal(s); return string(b) }

// adapt rewrites a vector's body for the connector under test: the vectors' keys,
// steps, recipients and connection identifier become the manifest's, and a recipient
// of its own is made for each call. ok is false when the manifest declares nothing
// that stands in for a key or step the body uses.
func (km keyMap) adapt(text, connection, tag string, n int) (string, bool) {
	text, lacks := km.adaptOrLack(text, connection, tag, n)
	return text, lacks == ""
}

// adaptOrLack is adapt, and when the manifest declares nothing that stands in for a key or
// step the body uses, it says what the manifest lacks: a switch or a limit it declares none
// of, in the words a skipped case gives, such as "switch for a workspace".
func (km keyMap) adaptOrLack(text, connection, tag string, n int) (adapted, lacks string) {
	// A vector's switch is the connector's switch of the kind of holder the record is
	// for, so that no record lists a key of the other kind of holder.
	kind, _ := recipientOf([]byte(text))
	sw, holder := switchKeyFor(km, kind), decode.RecipientWorkspace
	if kind == decode.RecipientPerson {
		holder = decode.RecipientPerson
	}
	rules := []struct{ from, to, lacks string }{
		{`"wikifarm_editing"`, sw, "switch for a " + holder},
		{`"wikifarm_hosting"`, sw, "switch for a " + holder},
		{`"wikifarm_sites"`, km.limit, "limit for a workspace"},
		{`"read_only"`, km.restrictStep, "limit step that restricts"},
		{`"archived"`, km.reclaimStep, "limit step that reclaims"},
	}
	for _, r := range rules {
		if !strings.Contains(text, r.from) {
			continue
		}
		if r.to == "" {
			return "", r.lacks
		}
		text = strings.ReplaceAll(text, r.from, quoted(r.to))
	}
	if strings.Contains(text, "wikifarm_") {
		return "", "key the vector names"
	}
	text = strings.ReplaceAll(text, "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12", connection)
	text = strings.ReplaceAll(text, `"ws-2c19"`, quoted(fmt.Sprintf("ws-%s-%d", tag, n)))
	text = strings.ReplaceAll(text, `"person-7f3a"`, quoted(fmt.Sprintf("pr-%s-%d", tag, n)))
	return text, ""
}

// errNoSwitch is the skip of a case whose records each hold a switch, on a manifest that
// declares none.
var errNoSwitch = fmt.Errorf("%w: the manifest declares no switch", ErrNotApplicable)

// lackingError says a vector's records cannot be made for the manifest, for want of what
// it declares none of. It is ErrNotApplicable, as the skipped case reports.
type lackingError struct{ what string }

func (e lackingError) Error() string        { return "not applicable: the manifest declares no " + e.what }
func (e lackingError) Is(target error) bool { return target == ErrNotApplicable }

// noneOf words what the manifest lacks, each once and in the order it was first lacked,
// as a skipped case says it: "no switch for a workspace and no limit for a workspace".
func noneOf(lacks []string) string {
	var seen []string
	for _, l := range lacks {
		if !slices.Contains(seen, l) {
			seen = append(seen, l)
		}
	}
	return "no " + strings.Join(seen, " and no ")
}

// recipientOf reads the recipient a body of an `apply` names.
func recipientOf(body []byte) (kind, id string) {
	var m struct {
		Record struct {
			Recipient struct {
				Kind string `json:"kind"`
				ID   string `json:"id"`
			} `json:"recipient"`
		} `json:"record"`
	}
	_ = json.Unmarshal(body, &m)
	return m.Record.Recipient.Kind, m.Record.Recipient.ID
}

// addEntry adds an entry to the record of an `apply` body, so that a record whose
// entry a case looks at also holds something the connector must apply.
func addEntry(body string, entry map[string]any) (string, error) {
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		return "", err
	}
	rec, ok := m["record"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("the body holds no record")
	}
	list, _ := rec["entitlements"].([]any)
	rec["entitlements"] = append(list, entry)
	out, err := json.Marshal(m)
	return string(out), err
}

// recipient makes a recipient of the kind that no other case names.
func (t *T) recipient(kind string) *v0_1.Recipient {
	if t.probe != nil {
		return t.probe.recipient(kind)
	}
	// A console makes its identifiers at random and numbers no recipient in turn.
	id := t.Console.Tag() + "-" + t.Console.Token()
	switch kind {
	case decode.RecipientWorkspace:
		return &v0_1.Recipient{Kind: kind, Id: "ws-" + id, OrganizationId: "org-" + t.Console.Tag()}
	}
	return &v0_1.Recipient{Kind: kind, Id: "pr-" + id}
}

// accountBeforeFirstRecord asks the driver, where the manifest declares `on_forget` `unlink`,
// to make by hand the account of a person under the identity the person's first record carries,
// the email address, the provider identity, or both as the manifest declares them. A connector
// that keeps `unlink` makes no account, and the application holds no account under a suite
// identity that `make-account` did not make or `give-account` gave, so a record that turns a
// switch on has an account to link only where the driver made or gave one (spec/obligations.md,
// "A forget, and what each side keeps"). The driver is asked to make it first, and to give the
// recipient an account where it answers none, since a connector that finds no account by the
// identity links only one an operator gave it. A case that asks for the account itself, or that
// tests a person who has none, says so with madeByHand and withoutAccount, and an identity the
// suite gave an account to once is not asked for again.
func (t *T) accountBeforeFirstRecord(rec *v0_1.Record) error {
	if t.probe != nil || rec.GetRecipient().GetKind() != decode.RecipientPerson {
		return nil
	}
	m := t.Console.Manifest()
	if m == nil || m.GetOnForget().GetValue() != decode.OnForgetUnlink {
		return nil
	}
	// A manifest that declares no identity item gives the connector nothing to find an account by:
	// it links only the account an operator gave the recipient, named by the kind and the identifier.
	declared := len(m.GetIdentity()) > 0
	who := accountKey(m, rec)
	if who == "" {
		return nil
	}
	key := keyMapOf(m).person
	if key == "" || t.Console.AccountNoted(who) {
		return nil
	}
	email, oidc := rec.GetEmail(), rec.GetOidcSubject()
	fail := func(what string, err error) error {
		if t.Ctx.Err() != nil {
			return err
		}
		return fmt.Errorf("the driver could not %s for the person %s, which the manifest's on_forget unlink asks for before the person's first record: %w", what, rec.Recipient.GetId(), err)
	}
	if declared && !t.Console.NoIdentityField() {
		_, canMake := t.Driver.(AccountMaker)
		_, canMakeOrNone := t.Driver.(AccountMakerOrNone)
		if !canMake && !canMakeOrNone {
			return errNoAccountMaker
		}
		maker, _ := t.Driver.(AccountMaker)
		err := t.madeByHand(maker, rec.Recipient, email, key, oidc)
		if err == nil {
			t.Console.NoteAccount(who)
			return nil
		}
		if !errors.Is(err, errNoFieldByHand) {
			return fail("make an account by hand", err)
		}
	}
	// A connector that finds no account by the identity and makes none links an account only where
	// an operator gave it one, the way its documentation says. A record that holds nothing needs
	// none: an account given to the recipient is linked at once, and the cases that send such a
	// record to a person with no account ask for the answer a person with none gets.
	if !recordHoldsSomething(rec) {
		return nil
	}
	t.Console.NoteAccount(who)
	got, err := t.giveAccount(rec)
	if err != nil {
		return fail("give an account to the recipient", err)
	}
	if got == AccountRefused {
		return fmt.Errorf("the driver answered refused to give-account for the person %s before the person's first record: a connector that keeps on_forget unlink and finds no account by the identity links only an account an operator gave it, so that the application must have one to give; refused is accepted only for the recipient of a record that follows a forget of another recipient with the same identity", rec.Recipient.GetId())
	}
	return nil
}

// accountBeforeRefusal makes or gives, before a case starts a refusal, the account the suite asks
// the driver for before a person's first record, so that the driver makes it in an application
// that refuses nothing, and says whether the person of the record has an account made or given so.
// Such an account already has the first switch of the person kind on, so that a record that turns
// that switch on changes nothing, and a connector may answer it `applied` under the refusal.
func (t *T) accountBeforeRefusal(rec *v0_1.Record) (bool, error) {
	if err := t.accountBeforeFirstRecord(rec); err != nil {
		return false, err
	}
	m := t.Console.Manifest()
	return t.probe == nil && m != nil && m.GetOnForget().GetValue() == decode.OnForgetUnlink && keyMapOf(m).person != "" &&
		rec.GetRecipient().GetKind() == decode.RecipientPerson && recordHoldsSomething(rec), nil
}

// offEntry is the entry that turns off what e gives: a switch that is off, or a limit of 0.
func offEntry(e *v0_1.Entry) *v0_1.Entry {
	if e.GetKind() == decode.KindLimit {
		zero := int64(0)
		return &v0_1.Entry{Kind: decode.KindLimit, Key: e.GetKey(), Limit: &zero}
	}
	return offSwitch(e.GetKey())
}

// giveAccount asks the driver to give the person of a record an account, and returns its answer.
func (t *T) giveAccount(rec *v0_1.Record) (string, error) {
	got, err := t.giveAccountOrNone(rec)
	if err == nil && got == AccountNone {
		return "", fmt.Errorf("the case could not be run: the driver answered none to give-account for the person %s, and the case has no other way to an account for them", rec.Recipient.GetId())
	}
	return got, err
}

// giveAccountOrNone is giveAccount for a case that runs without the account too, where the
// connector makes accounts and offers no way to give one.
func (t *T) giveAccountOrNone(rec *v0_1.Record) (string, error) {
	m := t.Console.Manifest()
	giver, ok := t.Driver.(AccountGiver)
	if !ok || m == nil {
		return "", errNoGiver
	}
	got, err := giver.GiveAccount(WithIdentity(t.Ctx, rec.GetEmail(), rec.GetOidcSubject()), rec.Recipient, rec.GetEmail(), keyMapOf(m).person, rec.GetOidcSubject())
	if err == nil && got == AccountGiven {
		t.Console.NoteGiven(bookKey(rec.Recipient))
	}
	return got, err
}

// madeAccountsAreFound points, in a case's failure after a lost store, to the rule it rests on.
const madeAccountsAreFound = "a connector that makes accounts keeps every link where a lost store does not take it, and only one that keeps `on_forget` `unlink` may leave `unlinked` by a loss an account an operator gave (spec/obligations.md, \"An account a connector makes\" and \"The store, and a loss of it\")"

// mayStayUnlinked says whether a connector may answer `unlinked` for the recipient after it
// loses its store: it keeps `on_forget` `unlink`, so that it makes no account, and an operator
// gave the recipient's.
func (t *T) mayStayUnlinked(recipient string) bool {
	m := t.Console.Manifest()
	return m != nil && m.GetOnForget().GetValue() == decode.OnForgetUnlink && t.Console.Given(recipient)
}

// leavesNoMarkOrNote says whether the connector closes a switch with neither a mark nor a note
// of its own, which is where switch-off answers done: it asks for a person of its own, whose
// switch it turns on and then off in the application. A mark, or a note beside a flag, holds
// what a connector must find an account by after it loses its store, and who made it
// (spec/obligations.md, "A switch entry"). A driver that cannot be asked leaves the answer no.
func (t *T) leavesNoMarkOrNote(checker AccessChecker, key string, others []*v0_1.Entry) (bool, error) {
	changer, ok := t.Driver.(DirectChanger)
	if !ok {
		return false, nil
	}
	r := t.recipient(decode.RecipientPerson)
	on := t.record(r, 1, append([]*v0_1.Entry{onSwitch(key)}, others...)...)
	rep, err := t.Apply(on)
	if err != nil {
		return false, err
	}
	if err := t.wantOutcome(rep, decode.OutcomeApplied, "the record that turns the switch "+key+" on for a new person"); err != nil {
		return false, err
	}
	if err := checker.OpenAccess(t.dctx(r), r, on.Email, key); err != nil {
		return false, t.fail(rep, "the driver could not open access for the person %s: %v", r.Id, err)
	}
	said, err := changer.SwitchOffDirectly(t.dctx(r), r, on.Email, key)
	if err != nil {
		return false, t.fail(rep, "the driver could not turn the switch %s off in the application for the person %s: %v", key, r.Id, err)
	}
	return said == SwitchedOff, nil
}

// noteGivenUnlinked says in the report that an operator's given account was left `unlinked`.
func (t *T) noteGivenUnlinked() {
	t.note("After the lost store the connector answered unlinked for a person whose account an operator gave (give-account), and left the account and what it holds as they were.")
}

// accountForANewRecipient gives, where the manifest declares `on_forget` `unlink` and the driver
// answered none to make-account, an account to the person of a record for a recipient the suite
// has not given one, though the person's identity was given an account for another recipient that
// a forget has since taken: a connector that finds no account by the identity links only the
// account an operator gave the recipient. It says whether the driver answered refused, which the
// case accepts here as an application that keeps the identity of a deleted account and refuses a
// new one under it.
func (t *T) accountForANewRecipient(rec *v0_1.Record) (bool, error) {
	m := t.Console.Manifest()
	if t.probe != nil || m == nil || m.GetOnForget().GetValue() != decode.OnForgetUnlink || !t.Console.NoIdentityField() || !recordHoldsSomething(rec) {
		return false, nil
	}
	got, err := t.giveAccount(rec)
	if err != nil {
		if t.Ctx.Err() != nil || errors.Is(err, errNoGiver) {
			return false, err
		}
		return false, fmt.Errorf("the driver could not give an account to the recipient %s: %w", rec.Recipient.GetId(), err)
	}
	return got == AccountRefused, nil
}

// recordHoldsSomething says whether a record gives the recipient anything to hold: a switch that
// is on, or a limit above 0.
func recordHoldsSomething(rec *v0_1.Record) bool {
	for _, e := range rec.GetEntitlements() {
		if (e.GetKind() == decode.KindSwitch && e.GetGranted()) || (e.GetKind() == decode.KindLimit && e.GetLimit() > 0) {
			return true
		}
	}
	return false
}

// identityKey names the identity a person's record carries, for the suite's notes of whom it
// gave an account: the email address, or the OIDC subject where it carries none.
func identityKey(rec *v0_1.Record) string {
	if e := rec.GetEmail(); e != "" {
		return e
	}
	if s := rec.GetOidcSubject(); s != nil {
		return s.GetIss() + " " + s.GetSub()
	}
	return ""
}

// accountKey is what the console notes an account of a record's person under: what the
// connector finds it by, or the recipient where the manifest declares no identity item.
func accountKey(m *v0_1.Manifest, rec *v0_1.Record) string {
	if len(m.GetIdentity()) == 0 {
		return "recipient " + rec.GetRecipient().GetId()
	}
	return identityKey(rec)
}

// trySignInAlone tries the person's own sign-in without the act a switch allows, with the
// driver's own check where it offers one and with a fresh try of the act where it does not,
// for a driver whose access through the key is the sign-in itself.
func (t *T) trySignInAlone(checker AccessChecker, r *v0_1.Recipient, email, key string) (bool, error) {
	worked, err := t.signInOrSeat(checker, r, email, key)
	if errors.Is(err, ErrSignInNeedsTheSwitch) {
		return false, nil
	}
	return worked, err
}

// signInOrSeat is trySignInAlone for the one case that leaves the sign-in out where only the seat
// or role the switch gives refuses the person: it returns ErrSignInNeedsTheSwitch there.
func (t *T) signInOrSeat(checker AccessChecker, r *v0_1.Recipient, email, key string) (bool, error) {
	if s, ok := t.Driver.(SignInChecker); ok {
		worked, err := s.TrySignIn(t.dctx(r), r, email, key)
		if !errors.Is(err, ErrNoSignInCheck) {
			return worked, err
		}
	}
	return checker.TryAccess(t.dctx(r), r, email, key, true)
}

// madeByHand asks the driver for the account of a person and notes that the email address
// has one, so that the suite asks no second time. It returns errNoFieldByHand where the driver
// answered none, which says the connector names no field the application holds the identity in as
// its holder cannot set it, or makes accounts and could not find one made by hand again after
// losing its store, so that it links none; the caller leaves out what needs one. oidc is the provider identity the record carries, nil where it carries none, and
// a driver that offers only AccountMaker is asked with the email alone.
func (t *T) madeByHand(maker AccountMaker, r *v0_1.Recipient, email, key string, oidc *v0_1.OidcSubject) error {
	if m, ok := t.Driver.(AccountMakerOrNone); ok {
		got, err := m.MakeAccountOrNone(t.dctx(r), r, email, key, oidc)
		if err != nil {
			return err
		}
		if got == AccountNone {
			t.Console.NoteNoIdentityField()
			return errNoFieldByHand
		}
	} else if err := maker.MakeAccount(t.dctx(r), r, email, key); err != nil {
		return err
	}
	// What the suite notes is the identity a record for the person carries, as accountBeforeFirstRecord
	// reads it.
	if who := identityKey(&v0_1.Record{Email: email, OidcSubject: oidc}); who != "" {
		t.Console.NoteAccount(who)
	}
	return nil
}

// errNoFieldByHand is what madeByHand returns for an answer of none to make-account.
var errNoFieldByHand = errors.New("the driver answered none to make-account, which says either that the connector names no field the application holds the identity in as its holder cannot set it, or that it makes accounts and could not find one made by hand again after losing its store, so that it links no account made by hand")

// withoutAccount notes that a person with the email address is to have no account, so that the
// suite asks the driver for none before the person's first record.
func (t *T) withoutAccount(email string) { t.Console.NoteAccount(email) }

// onSwitch is an entry of a switch that is on, and offSwitch one that is off.
func onSwitch(key string) *v0_1.Entry {
	g := true
	return &v0_1.Entry{Kind: decode.KindSwitch, Key: key, Granted: &g}
}

func offSwitch(key string) *v0_1.Entry {
	g := false
	return &v0_1.Entry{Kind: decode.KindSwitch, Key: key, Granted: &g}
}

// record makes a record at a generation for a recipient, with entries.
func (t *T) record(r *v0_1.Recipient, generation int64, entries ...*v0_1.Entry) *v0_1.Record {
	rec := &v0_1.Record{
		Recipient: r, Generation: generation, Entitlements: entries,
		ContentHash: strings.Repeat("ab", 32),
	}
	if t.probe != nil {
		return t.probe.shape(t.Console.Manifest(), rec)
	}
	if r.Kind == decode.RecipientPerson {
		email, sub := t.Console.IdentityOf(r.Id)
		rec.Email = email
		// A console sends the identity items the manifest declares and no other: the address
		// where it names email, the provider identity where it names oidc_subject, and none where
		// it names none. Before the manifest is known, the address.
		if m := t.Console.Manifest(); m != nil {
			rec.Email = ""
			for _, item := range m.GetIdentity() {
				switch item {
				case decode.IdentityEmail:
					rec.Email = email
				case decode.IdentityOidcSubject:
					rec.OidcSubject = &v0_1.OidcSubject{Iss: "https://idp-" + t.Console.Tag() + ".conformance.invalid", Sub: sub}
				}
			}
		}
	}
	if r.Kind == decode.RecipientPerson {
		id := r.Id
		t.Console.NoteRecordIdentity(id, rec.Email, rec.OidcSubject)
	}
	return rec
}

// dctx is the context of a request to the driver about a recipient: the suite's own, and for a
// person the identity the person's record carries, which the driver reads with IdentityOf and the
// command driver passes after the values of the request.
func (t *T) dctx(r *v0_1.Recipient) context.Context {
	if t.probe != nil || r.GetKind() != decode.RecipientPerson {
		return t.Ctx
	}
	id := r.GetId()
	email, oidc, ok := t.Console.RecordIdentity(id)
	if !ok {
		return t.Ctx
	}
	return WithIdentity(t.Ctx, email, oidc)
}

// noManifest is the error of a case that needs the manifest the connector announced when it
// announced none. When the console is on a connection the connector was not paired to, because
// an earlier case could not pair it again, it names that case and what failed, so that every
// case after it reports the cause and not only its effect.
func (t *T) noManifest() error {
	if cause := t.Console.NoManifestCause(); cause != "" {
		return fmt.Errorf("the connector announced no manifest, because %s", cause)
	}
	return errors.New("the connector announced no manifest")
}

// reconnect makes the console another connection and pairs the connector to it. A connector
// that cannot be paired leaves the console on a connection that has no manifest, which every
// later case would report as a connector that announced none; the console notes the case and
// the failure instead (Console.NoteNoManifest).
func (t *T) reconnect() error {
	if err := t.Console.Reconnect(); err != nil {
		return err
	}
	if err := pairAgain(t); err != nil {
		t.Console.NoteNoManifest(t.ID, fmt.Sprintf("the connector could not be paired to it: %v", err))
		return err
	}
	return nil
}

// manifestKeys returns the manifest the connector announced, or an error naming that
// it announced none.
func (t *T) manifestKeys() (keyMap, *v0_1.Manifest, error) {
	m := t.Console.Manifest()
	if m == nil {
		return keyMap{}, nil, t.noManifest()
	}
	return keyMapOf(m), m, nil
}

// switchKeyFor returns a switch key of the manifest held by a kind of recipient.
func switchKeyFor(km keyMap, kind string) string {
	if kind == decode.RecipientPerson {
		return km.person
	}
	return km.workspace
}

// ---------------------------------------------------------------- reading raw answers

// walkJSON calls fn for each member of every object in a JSON value, with the member's
// name and its raw value.
func walkJSON(raw []byte, fn func(name string, value json.RawMessage)) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&v) != nil {
		return
	}
	var rec func(v any)
	rec = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				b, _ := json.Marshal(e)
				fn(k, b)
				rec(e)
			}
		case []any:
			for _, e := range x {
				rec(e)
			}
		}
	}
	rec(v)
}

// unknownMembers returns the members of a body that the message's definition does not
// define, with the path of each.
func unknownMembers(m proto.Message, body []byte) []string {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return nil
	}
	var out []string
	var visit func(md protoreflect.MessageDescriptor, v any, at string)
	visit = func(md protoreflect.MessageDescriptor, v any, at string) {
		obj, ok := v.(map[string]any)
		if !ok {
			return
		}
		for name, val := range obj {
			fd := md.Fields().ByName(protoreflect.Name(name))
			if fd == nil {
				out = append(out, at+"/"+name)
				continue
			}
			if fd.Message() == nil || fd.Message().FullName() == "google.protobuf.Timestamp" || fd.Message().FullName() == "google.protobuf.Duration" {
				continue
			}
			switch x := val.(type) {
			case []any:
				for i, e := range x {
					visit(fd.Message(), e, fmt.Sprintf("%s/%s/%d", at, name, i))
				}
			default:
				visit(fd.Message(), x, at+"/"+name)
			}
		}
	}
	visit(m.ProtoReflect().Descriptor(), v, "")
	return out
}

// messageOfPath is the message a connector sends to a console path.
func messageOfPath(path string) proto.Message {
	switch {
	case strings.Contains(path, v0_1.PathPair):
		return new(v0_1.Pair)
	case strings.HasSuffix(path, v0_1.PathManifest):
		return new(v0_1.Announce)
	case strings.HasSuffix(path, v0_1.PathFeedAnswers):
		return new(v0_1.FeedAnswer)
	case strings.HasSuffix(path, v0_1.PathFeed):
		return new(v0_1.Feed)
	case strings.HasSuffix(path, v0_1.PathRecords):
		return new(v0_1.FullRead)
	}
	return nil
}

var (
	sigVectorOnce sync.Once
	sigVectors    []sigVector
	sigVectorErr  error
)

// loadSignatureVectors computes the signature vectors of protocol 0.1.
func loadSignatureVectors() ([]sigVector, error) {
	sigVectorOnce.Do(func() {
		var f struct {
			Vectors []sigVector `json:"vectors"`
		}
		if sigVectorErr = readVector("signatures.json", &f); sigVectorErr == nil {
			sigVectors = f.Vectors
		}
	})
	return sigVectors, sigVectorErr
}

// manifestVector is a manifest of the vectors, and for a refused one the problem the
// console answers.
type manifestVector struct {
	Name     string          `json:"name"`
	Manifest json.RawMessage `json:"manifest"`
	Problem  string          `json:"problem"`
	Field    string          `json:"field"`
}

var (
	manifestVectorOnce sync.Once
	validManifests     []manifestVector
	refusedManifests   []manifestVector
	manifestVectorErr  error
)

// loadManifestVectors computes the manifest vectors of protocol 0.1.
func loadManifestVectors() (valid, refused []manifestVector, err error) {
	manifestVectorOnce.Do(func() {
		var v struct {
			Manifests []manifestVector `json:"manifests"`
		}
		var r struct {
			Refused []manifestVector `json:"refused"`
		}
		if manifestVectorErr = readVector("manifest/valid.json", &v); manifestVectorErr != nil {
			return
		}
		if manifestVectorErr = readVector("manifest/refused.json", &r); manifestVectorErr != nil {
			return
		}
		validManifests, refusedManifests = v.Manifests, r.Refused
	})
	return validManifests, refusedManifests, manifestVectorErr
}
