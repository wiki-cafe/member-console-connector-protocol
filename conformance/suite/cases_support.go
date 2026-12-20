// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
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
	n := t.Console.NextSeq()
	switch kind {
	case decode.RecipientWorkspace:
		return &v0_1.Recipient{Kind: kind, Id: fmt.Sprintf("ws-%s-%d", t.Console.Tag(), n), OrganizationId: "org-" + t.Console.Tag()}
	}
	return &v0_1.Recipient{Kind: kind, Id: fmt.Sprintf("pr-%s-%d", t.Console.Tag(), n)}
}

// accountBeforeFirstRecord asks the driver, where the manifest declares `on_forget` `unlink`,
// to make by hand the account of a person under the email address the person's first record
// carries. A connector that keeps `unlink` makes no account, and the application holds no
// account under a suite email that `make-account` did not make, so a record that turns a
// switch on has an account to link only where the driver made one (spec/obligations.md, "A
// forget, and what each side keeps"). A case that asks for the account itself, or that tests a
// person who has none, says so with madeByHand and withoutAccount, and an email address the
// suite gave an account to once is not asked for again.
func (t *T) accountBeforeFirstRecord(rec *v0_1.Record) error {
	if t.probe != nil || rec.GetRecipient().GetKind() != decode.RecipientPerson || rec.GetEmail() == "" {
		return nil
	}
	m := t.Console.Manifest()
	if m == nil || m.GetOnForget().GetValue() != decode.OnForgetUnlink || !slices.Contains(m.Identity, decode.IdentityEmail) {
		return nil
	}
	key := keyMapOf(m).person
	if key == "" || t.Console.AccountNoted(rec.Email) {
		return nil
	}
	maker, ok := t.Driver.(AccountMaker)
	if !ok {
		return errNoAccountMaker
	}
	if err := t.madeByHand(maker, rec.Recipient, rec.Email, key); err != nil {
		if t.Ctx.Err() != nil {
			return err
		}
		return fmt.Errorf("the driver could not make an account by hand for the person %s, which the manifest's on_forget unlink asks for before the person's first record: %w", rec.Recipient.GetId(), err)
	}
	return nil
}

// trySignInAlone tries the person's own sign-in without the act a switch allows, with the
// driver's own check where it offers one and with a fresh try of the act where it does not,
// for a driver whose access through the key is the sign-in itself.
func (t *T) trySignInAlone(checker AccessChecker, r *v0_1.Recipient, email, key string) (bool, error) {
	if s, ok := t.Driver.(SignInChecker); ok {
		worked, err := s.TrySignIn(t.Ctx, r, email, key)
		if !errors.Is(err, ErrNoSignInCheck) {
			return worked, err
		}
	}
	return checker.TryAccess(t.Ctx, r, email, key, true)
}

// madeByHand asks the driver for the account of a person and notes that the email address
// has one, so that the suite asks no second time.
func (t *T) madeByHand(maker AccountMaker, r *v0_1.Recipient, email, key string) error {
	t.Console.NoteAccount(email)
	return maker.MakeAccount(t.Ctx, r, email, key)
}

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
		rec.Email, _ = t.Console.IdentityOf(r.Id)
	}
	return rec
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
