// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"google.golang.org/protobuf/proto"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// The cases of the group protocol-personal-data (spec/personal-data.md): what a connector
// may put in a message it sends. Protocol 0.1 defines no region data, no acquire, no
// commit and no release, so the cases check that no message carries text an
// application chose, outside the manifest, and that no personal data the console sent
// comes back.
func init() {
	for _, c := range []Case{
		{ID: "protocol-personal-data/no-marker-outside-region-data", Group: ProtocolPersonalData, Run: noMarkerEchoed},
		{ID: "protocol-personal-data/no-free-text-in-any-message", Group: ProtocolPersonalData, Run: noFreeText},
		{ID: "protocol-personal-data/failed-carries-no-reason-or-text", Group: ProtocolPersonalData, Run: failedCarriesNoText},
	} {
		Register(c)
	}
}

// ---------------------------------------------------------------- what a message may hold

var (
	tokenShape   = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	versionShape = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)
	uuidShape    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// closedMembers are the members whose value comes from a list the specification
// closes, each with the lists that may hold it.
var closedMembers = map[string][]string{
	"op":          {"op"},
	"outcome":     {"outcome"},
	"next_action": {"next_action"},
	"kind":        {"recipient_kind", "kind"},
}

// tokenMembers are the members that hold a token the console minted or only returns, and
// the most characters each may have.
var tokenMembers = map[string]int{
	"in_reply_to": 256, "id": 256, "organization_id": 256, "applied_content_hash": 256,
	"cursor": 4096, "next_cursor": 4096, "feed_position": 256, "position": 256,
}

// keyMembers are the members that hold a public key or a pairing proof: 32 bytes in
// unpadded base64url, 43 characters.
var keyMembers = map[string]bool{"caller_key": true, "proof": true, "answer_key": true, "answer_proof": true}

// freeTextProblems returns what a message the connector sent holds outside the values the
// specification allows: a string in a member that is not a number, a time, a value of a
// closed list, a token, a key or a proof, or a key the manifest declares. The manifest's
// own members are not looked into. The members are named by their path.
func freeTextProblems(raw []byte, declared map[string]bool) []string {
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&v) != nil {
		return []string{"the message is not JSON"}
	}
	var out []string
	var walk func(v any, at, name string)
	walk = func(v any, at, name string) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				if k == "manifest" && at == "" {
					continue
				}
				walk(e, at+"/"+k, k)
			}
		case []any:
			for i, e := range x {
				walk(e, fmt.Sprintf("%s/%d", at, i), name)
			}
		case string:
			if why := stringProblem(name, x, declared); why != "" {
				out = append(out, at+": "+why)
			}
		}
	}
	walk(v, "", "")
	sort.Strings(out)
	return out
}

func stringProblem(name, v string, declared map[string]bool) string {
	switch {
	case name == "protocol_version":
		if !versionShape.MatchString(v) {
			return "a version that is not <major>.<minor>"
		}
	case name == "connection_id":
		if !uuidShape.MatchString(v) {
			return "a connection identifier that is not a lowercase UUID"
		}
	case name == "key":
		if !declared[v] {
			return "a key the manifest does not declare"
		}
	case closedMembers[name] != nil:
		for _, list := range closedMembers[name] {
			if contains(decode.Lists[list], v) {
				return ""
			}
		}
		return "a value outside the closed list of " + name
	case tokenMembers[name] > 0:
		if len(v) > tokenMembers[name] {
			return fmt.Sprintf("a token of %d characters, over the %d allowed", len(v), tokenMembers[name])
		}
		if !tokenShape.MatchString(v) {
			return "a token outside A-Z, a-z, 0-9, - and _"
		}
	case keyMembers[name]:
		if len(v) != 43 || !tokenShape.MatchString(v) {
			return "a key or proof that is not 32 bytes in unpadded base64url"
		}
	case countMembers[name]:
		if !countText.MatchString(v) {
			return "a count that is not a string of 0 or more"
		}
	default:
		return "text in a member the specification does not close"
	}
	return ""
}

var countMembers = map[string]bool{
	"applied_generation": true, "begun_generation": true, "limit": true, "held": true,
	"restricted": true, "locked": true, "before_delete": true, "moved": true,
}

// declaredKeys are the keys the connector's manifest declares.
func declaredKeys(m *v0_1.Manifest) map[string]bool {
	out := map[string]bool{}
	for _, k := range m.GetKeys() {
		out[k.Key] = true
	}
	return out
}

// sentSince returns the bodies of what the connector sent after the first n requests the
// console received, and the answers it gave to the replies: every message the connector
// wrote.
func sentSince(t *T, n int, replies []*Reply) [][]byte {
	var out [][]byte
	for _, e := range t.Console.EventsFrom(n) {
		out = append(out, e.Body)
	}
	for _, r := range replies {
		if r != nil && r.Answered {
			out = append(out, r.Raw)
		}
	}
	return out
}

// leaves returns every member name and string value of a JSON message, but those of its
// manifest, in lower case.
func leaves(raw []byte) string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return strings.ToLower(string(raw))
	}
	return strings.ToLower(strings.Join(leafTexts(v), "\n") + "\n")
}

// leafTexts returns every member name and string value of a decoded JSON message, but
// those of its manifest, as they are written.
func leafTexts(v any) []string {
	var out []string
	var walk func(v any, top bool)
	walk = func(v any, top bool) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				if top && k == "manifest" {
					continue
				}
				out = append(out, k)
				walk(e, false)
			}
		case []any:
			for _, e := range x {
				walk(e, false)
			}
		case string:
			out = append(out, x)
		}
	}
	walk(v, true)
	return out
}

// ---------------------------------------------------------------- driving every answer

// driveAnswers makes the connector send each kind of answer it can: applied, stale,
// unlinked, linked elsewhere when the identity makes it so, a read-back, a forget and
// the answer to a record after it, and `failed` when the driver can make the
// application refuse an entry. The records for a person carry the identity items the
// manifest declares, with the values the function gives.
func driveAnswers(t *T, identity func(rec *v0_1.Record, m *v0_1.Manifest) error) ([]*Reply, error) {
	km, m, kind, key, err := holderOf(t)
	if err != nil {
		return nil, err
	}
	if identity != nil && km.person != "" {
		// The identity items travel in a person's record, so that is the record whose
		// answers are looked at.
		kind, key = decode.RecipientPerson, km.person
	}
	var replies []*Reply
	add := func(rep *Reply, err error) error {
		if rep != nil {
			replies = append(replies, rep)
		}
		return err
	}
	mk := func(r *v0_1.Recipient, gen int64, entries ...*v0_1.Entry) (*v0_1.Record, error) {
		rec := t.record(r, gen, entries...)
		if r.Kind == decode.RecipientPerson && identity != nil {
			if err := identity(rec, m); err != nil && !errorsIsNotApplicable(err) {
				return nil, err
			}
		}
		return rec, nil
	}
	r := t.recipient(kind)
	for _, step := range []struct {
		gen  int64
		on   bool
		book bool
	}{{2, true, true}, {3, false, true}, {1, true, false}} {
		sw := offSwitch(key)
		if step.on {
			sw = onSwitch(key)
		}
		rec, err := mk(r, step.gen, sw)
		if err != nil {
			return replies, err
		}
		var rep *Reply
		if step.book {
			rep, err = t.Apply(rec)
		} else {
			rep, err = t.applyUnbooked(rec)
		}
		if err := add(rep, err); err != nil {
			return replies, err
		}
	}
	// A recipient that holds nothing.
	rec, err := mk(t.recipient(kind), 1, offSwitch(key))
	if err != nil {
		return replies, err
	}
	if err := add(t.applyUnbooked(rec)); err != nil {
		return replies, err
	}
	// A second recipient with the identity of the first.
	if kind == decode.RecipientPerson && km.person != "" && identity != nil {
		second, err := mk(t.recipient(kind), 1, onSwitch(key))
		if err != nil {
			return replies, err
		}
		if err := add(t.applyUnbooked(second)); err != nil {
			return replies, err
		}
	}
	// A driver that cannot make the connector's calls that change a key fail collects no `failed`
	// answer here; one that offers it and errs fails the case.
	if _, ok := t.Driver.(EntryRefuser); ok {
		if other := secondEntryToCarry(m, kind, key); other != nil {
			rep, err := refusedAnswer(t, mk, kind, key, other)
			if err := add(rep, err); err != nil {
				return replies, err
			}
		}
	}
	_, pages, err := t.ReadBackAll()
	replies = append(replies, pages...)
	if err != nil {
		return replies, err
	}
	t.Console.Unbook(r)
	if err := add(t.Forget(r)); err != nil {
		return replies, err
	}
	rec, err = mk(r, 4, onSwitch(key))
	if err != nil {
		return replies, err
	}
	return replies, add(t.applyUnbooked(rec))
}

func errorsIsNotApplicable(err error) bool { return errors.Is(err, ErrNotApplicable) }

// ---------------------------------------------------------------- the cases

func noMarkerEchoed(t *T) error {
	m := t.Console.Manifest()
	if m == nil {
		return t.noManifest()
	}
	if len(m.GetIdentity()) == 0 {
		return fmt.Errorf("%w: the manifest declares no identity item", ErrNotApplicable)
	}
	markers := []string{
		"marker-email-" + t.Console.Token(),
		"marker-issuer-" + t.Console.Token(),
		"marker-subject-" + t.Console.Token(),
	}
	identity := func(rec *v0_1.Record, m *v0_1.Manifest) error {
		return identityRecord(m, rec, markers[0]+"@marker.invalid", "https://"+markers[1]+".marker.invalid", markers[2])
	}
	n := t.Console.EventCount()
	replies, err := driveAnswers(t, identity)
	if err != nil {
		return err
	}
	for _, raw := range sentSince(t, n, replies) {
		if mk := markerIn(raw, "", markers); mk != "" {
			return &Failure{
				Message: fmt.Sprintf("a message the connector sent carries the marker %q the console sent as a person's identity, outside region data", mk),
				Sent:    raw,
			}
		}
	}
	for _, e := range t.Console.EventsFrom(n) {
		if mk := markerIn(nil, e.ID, markers); mk != "" {
			return &Failure{
				Message: fmt.Sprintf("a message identifier the connector chose carries the marker %q the console sent as a person's identity", mk),
				Sent:    e.Body,
			}
		}
	}
	return nil
}

// markerIn returns the marker a message body, or a message identifier, carries, in the
// text of a member name or a string value or in a token that decodes to it as base64,
// base64url or hex; empty when none.
func markerIn(body []byte, id string, markers []string) string {
	var texts []string
	if body != nil {
		var v any
		if json.Unmarshal(body, &v) != nil {
			texts = []string{string(body)}
		} else {
			texts = leafTexts(v)
		}
	}
	if id != "" {
		texts = append(texts, id)
	}
	for _, text := range texts {
		for _, form := range append([]string{strings.ToLower(text)}, decodedForms(text)...) {
			for _, mk := range markers {
				if strings.Contains(form, strings.ToLower(mk)) {
					return mk
				}
			}
		}
	}
	return ""
}

// decodedForms reads a token as each encoding that could hide a name in it, and returns
// what decodes, in lower case.
func decodedForms(token string) []string {
	var out []string
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, err := enc.DecodeString(token); err == nil {
			out = append(out, strings.ToLower(string(b)))
		}
	}
	if b, err := hex.DecodeString(token); err == nil {
		out = append(out, strings.ToLower(string(b)))
	}
	return out
}

func noFreeText(t *T) error {
	m := t.Console.Manifest()
	if m == nil {
		return t.noManifest()
	}
	n := t.Console.EventCount()
	replies, err := driveAnswers(t, nil)
	if err != nil {
		return err
	}
	declared := declaredKeys(m)
	for _, raw := range sentSince(t, n, replies) {
		if problems := freeTextProblems(raw, declared); len(problems) > 0 {
			return &Failure{
				Message: "a message the connector sent holds a value other than a number, a time, a value of a closed list, a token the console minted, a key or a proof: " + strings.Join(problems, "; "),
				Sent:    raw,
			}
		}
	}
	// An answer names the recipient the console gave and no other.
	for _, rep := range replies {
		if rep == nil || !rep.Answered || rep.Recipient == nil {
			continue
		}
		if rep.Recipient.Id == "" || !strings.HasPrefix(rep.Recipient.Id, "pr-"+t.Console.Tag()) && !strings.HasPrefix(rep.Recipient.Id, "ws-"+t.Console.Tag()) {
			return t.fail(rep, "an answer names the recipient %q, which is no identifier the console gave", rep.Recipient.Id)
		}
	}
	return nil
}

// refusedAnswer sends a record for a new recipient of the kind with the switch key on and
// the entry other, while the connector's calls that change other's key fail, and returns the
// answer. The refusal ends before it returns, and a failure to end it is part of the
// error.
func refusedAnswer(t *T, mk func(*v0_1.Recipient, int64, ...*v0_1.Entry) (*v0_1.Record, error), kind, key string, other *v0_1.Entry) (rep *Reply, err error) {
	rec, err := mk(t.recipient(kind), 1, onSwitch(key), other)
	if err != nil {
		return nil, err
	}
	// An account the record needs is made before the refusal starts.
	if _, err := t.accountBeforeRefusal(rec); err != nil {
		return nil, err
	}
	refused, err := refuse(t, other.Key)
	if err != nil {
		return nil, err
	}
	defer refused.endOnReturn(&err)
	return t.applyUnbooked(rec)
}

func failedCarriesNoText(t *T) (err error) {
	_, m, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	other := secondEntryToCarry(m, kind, key)
	if other == nil {
		return fmt.Errorf("%w: the manifest declares no second key for a %s", ErrNotApplicable, kind)
	}
	if _, ok := t.Driver.(EntryRefuser); !ok {
		return errNoRefuser
	}
	r := t.recipient(kind)
	rec := t.record(r, 1, onSwitch(key), other)
	// An account the record needs is made before the refusal starts. The record may then change
	// nothing the application refuses and be answered `applied`: the record that turns both
	// entries off follows under the same refusal, and is answered `failed`.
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
	what, after := "a record one of whose entries cannot be carried out", false
	if supplied && rep.Outcome == decode.OutcomeApplied {
		what, after = "the record that turns both entries off while the refusal holds, after the record that turns them on was answered applied", true
		if rep, err = t.applyUnbooked(t.record(r, 2, offSwitch(key), offEntry(other))); err != nil {
			return err
		}
	}
	if err := refused.end(); err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeFailed, what); err != nil {
		return err
	}
	if after && rep.AppliedGeneration != 1 {
		return t.fail(rep, "a `failed` answer after generation 1 was carried out whole names %d as applied, not 1", rep.AppliedGeneration)
	}
	var msg proto.Message = new(v0_1.ApplyResult)
	if t.Config.Transport == Pull {
		msg = new(v0_1.FeedAnswer)
	}
	if extra := unknownMembers(msg, rep.Raw); len(extra) > 0 {
		return t.fail(rep, "a `failed` answer carries members the definition does not give it: %s", strings.Join(extra, ", "))
	}
	if problems := freeTextProblems(rep.Raw, declaredKeys(m)); len(problems) > 0 {
		return t.fail(rep, "a `failed` answer carries text: %s", strings.Join(problems, "; "))
	}
	return nil
}
