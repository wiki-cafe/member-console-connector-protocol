// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"google.golang.org/protobuf/proto"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// The cases of the group protocol-specification: what a connector reads of the
// messages it is sent and how it writes the messages it sends, under the definitions
// and the JSON spelling (spec/json-spelling.md). A limit entry is checked only for
// decoding; the cases for limited keys come with the console's limits.
func init() {
	for _, c := range []Case{
		{ID: "protocol-specification/connector-messages-decode", Group: ProtocolSpecification, Run: connectorMessagesDecode},
		{ID: "protocol-specification/refused-spellings-apply-nothing", Group: ProtocolSpecification, Run: func(t *T) error {
			return refusedBodies(t, func(v vec) bool { return true })
		}},
		{ID: "protocol-specification/unknown-kinds-apply-nothing", Group: ProtocolSpecification, Run: func(t *T) error {
			return refusedBodies(t, func(v vec) bool {
				return strings.HasPrefix(v.Name, "entry kind") || strings.HasPrefix(v.Name, "recipient kind")
			})
		}},
		{ID: "protocol-specification/switch-granted-absent-reads-off", Group: ProtocolSpecification, Run: func(t *T) error {
			return applyAccepted(t, "switch with granted absent")
		}},
		{ID: "protocol-specification/switch-granted-null-reads-off", Group: ProtocolSpecification, Run: func(t *T) error {
			return applyAccepted(t, "switch with granted null")
		}},
		{ID: "protocol-specification/switch-extra-fields-read-as-on-or-off", Group: ProtocolSpecification, Run: switchExtraFields},
		{ID: "protocol-specification/limit-entry-decodes", Group: ProtocolSpecification, Run: func(t *T) error {
			return applyAccepted(t, "limit under keep", "limit 0 under a step", "step with a declared id", "keep with a step")
		}},
		{ID: "protocol-specification/limit-entry-limit-absent", Group: ProtocolSpecification, Run: func(t *T) error {
			return applyAccepted(t, "limit absent")
		}},
		{ID: "protocol-specification/limit-entry-limit-null", Group: ProtocolSpecification, Run: func(t *T) error {
			return applyAccepted(t, "limit null")
		}},
		{ID: "protocol-specification/limit-entry-limit-negative", Group: ProtocolSpecification, Run: func(t *T) error {
			return applyAccepted(t, "limit below 0")
		}},
		{ID: "protocol-specification/counts-are-strings-of-zero-or-more", Group: ProtocolSpecification, Run: countsAreStrings},
	} {
		Register(c)
	}
}

// observed is a message the connector sent, with the definition it must decode under.
type observed struct {
	what string
	m    proto.Message
	raw  []byte
}

// connectorMessages are the messages the connector sent so far, as the console
// received them, and the answers to the replies given.
func connectorMessages(t *T, replies ...*Reply) []observed {
	var out []observed
	for _, e := range t.Console.Events() {
		if m := messageOfPath(e.Path); m != nil {
			out = append(out, observed{what: "the request to " + e.Path, m: m, raw: e.Body})
		}
	}
	for _, r := range replies {
		if r == nil || !r.Answered {
			continue
		}
		var m proto.Message
		switch {
		case t.Config.Transport == Pull:
			m = new(v0_1.FeedAnswer)
		case r.Op == decode.OpApplyResult:
			m = new(v0_1.ApplyResult)
		case r.Op == decode.OpReadBackResult:
			m = new(v0_1.ReadBackResult)
		case r.Op == decode.OpForgetResult:
			m = new(v0_1.ForgetResult)
		default:
			continue
		}
		out = append(out, observed{what: "the answer " + r.Op, m: m, raw: r.Raw})
	}
	return out
}

// drive makes the connector send each answer it can: a record applied, a read-back
// and a forget of an identifier it never held. It returns the replies.
func drive(t *T) ([]*Reply, error) {
	km, _, err := t.manifestKeys()
	if err != nil {
		return nil, err
	}
	var replies []*Reply
	kind, key := decode.RecipientWorkspace, km.workspace
	if key == "" {
		kind, key = decode.RecipientPerson, km.person
	}
	if key == "" {
		return nil, errNoSwitch
	}
	r := t.recipient(kind)
	entries := []*v0_1.Entry{onSwitch(key)}
	rep, err := t.Apply(t.record(r, 1, entries...))
	if rep != nil {
		replies = append(replies, rep)
	}
	if err != nil {
		return replies, err
	}
	_, pages, err := t.ReadBackAll()
	replies = append(replies, pages...)
	if err != nil {
		return replies, err
	}
	rep, err = t.Forget(t.recipient(decode.RecipientPerson))
	if rep != nil {
		replies = append(replies, rep)
	}
	return replies, err
}

func connectorMessagesDecode(t *T) error {
	// The reading the suite checks with holds for the vectors first: it accepts every
	// message of them and refuses every answer a requester counts as a protocol error.
	vs, err := loadVectors()
	if err != nil {
		return err
	}
	for _, v := range vs.messages.Refusals {
		if v.Verdict != "protocol_error" {
			continue
		}
		mk, ok := messageNames[v.Message]
		if !ok {
			continue
		}
		if err := readMessage([]byte(v.text()), mk()); err == nil {
			return fmt.Errorf("the suite's reading accepts the answer %q that the vectors refuse", v.Name)
		}
	}
	replies, err := drive(t)
	if err != nil {
		return err
	}
	for _, o := range connectorMessages(t, replies...) {
		if err := readMessage(o.raw, o.m); err != nil {
			return &Failure{Message: fmt.Sprintf("%s does not decode under the definition and the JSON spelling: %v", o.what, err), Sent: o.raw}
		}
	}
	if raw := t.Console.ManifestRaw(); raw != nil {
		if _, err := decode.Manifest(raw); err != nil {
			return &Failure{Message: "the announced manifest does not decode: " + err.Error(), Sent: raw}
		}
	}
	return nil
}

// readMessage reads a body as every receiver of this version does: the spelling and
// the definition, then the checks that need no manifest.
func readMessage(body []byte, m proto.Message) error {
	if err := decode.Unmarshal(body, m); err != nil {
		return err
	}
	if r := decode.Check(m); r != nil {
		return r
	}
	return nil
}

var messageNames = map[string]func() proto.Message{
	"ApplyResult":    func() proto.Message { return new(v0_1.ApplyResult) },
	"ReadBackResult": func() proto.Message { return new(v0_1.ReadBackResult) },
}

// refusedBodies sends the bodies of a refused spelling and checks that the connector
// applies nothing of them: a push connector answers HTTP status 400 and a pull
// connector gives no answer, and the read-back then names none of their recipients.
func refusedBodies(t *T, want func(vec) bool) error {
	vs, err := loadVectors()
	if err != nil {
		return err
	}
	km, _, err := t.manifestKeys()
	if err != nil {
		return err
	}
	sent := map[string]string{} // recipient key -> vector
	tested := 0
	var lacks []string
	for _, v := range vs.messages.Refusals {
		if (v.Message != "Apply" && v.Message != "ReadBack") || !want(v) {
			continue
		}
		text, lack := km.adaptOrLack(v.text(), t.Console.ConnectionID(), t.Console.Tag(), t.Console.NextSeq())
		if lack != "" {
			lacks = append(lacks, lack)
			continue
		}
		op := decode.OpApply
		if v.Message == "ReadBack" {
			op = decode.OpReadBack
		}
		rep, err := t.Send(op, []byte(text), refusing)
		if err != nil {
			return err
		}
		tested++
		if rep.Answered {
			return t.fail(rep, "the connector answered a body the vectors refuse (%s): %s", v.Name, v.Note)
		}
		if t.Config.Transport == Push && rep.Status != 400 {
			return t.fail(rep, "a body the vectors refuse (%s) was answered HTTP status %d, not 400", v.Name, rep.Status)
		}
		if op == decode.OpApply {
			kind, id := recipientOf([]byte(text))
			sent[kind+"/"+id] = v.Name
		}
	}
	if tested == 0 {
		if len(lacks) == 0 {
			return fmt.Errorf("%w: the vectors hold no body of the refused spellings this case sends", ErrNotApplicable)
		}
		return fmt.Errorf("%w: the manifest declares %s, which the vectors for this case need", ErrNotApplicable, noneOf(lacks))
	}
	items, pages, err := t.ReadBackAll()
	if err != nil {
		return err
	}
	for key, name := range sent {
		if _, held := items[key]; held {
			var last *Reply
			if len(pages) > 0 {
				last = pages[len(pages)-1]
			}
			return t.fail(last, "the connector applied part of a body the vectors refuse (%s): %s is in its read-back", name, key)
		}
	}
	return nil
}

// applyAccepted sends the accepted bodies of the vectors that carry these names, each
// with one switch the connector must also apply, and checks that the connector applies
// the record and reads each switch as the vector's reading says.
func applyAccepted(t *T, names ...string) error {
	vs, err := loadVectors()
	if err != nil {
		return err
	}
	km, _, err := t.manifestKeys()
	if err != nil {
		return err
	}
	ran := 0
	var lacks []string
	for _, name := range names {
		v, ok := find(vs.messages.Readings, name)
		if !ok {
			return fmt.Errorf("the vectors hold no reading named %q", name)
		}
		if err := applyOne(t, km, v); err != nil {
			var lacking lackingError
			if errors.As(err, &lacking) {
				lacks = append(lacks, lacking.what)
				continue
			}
			return err
		}
		ran++
	}
	if ran == 0 {
		return fmt.Errorf("%w: the manifest declares %s, which the vectors for this case need", ErrNotApplicable, noneOf(lacks))
	}
	return nil
}

type readingEntry struct {
	Key     string `json:"key"`
	Kind    string `json:"kind"`
	Granted *bool  `json:"granted"`
	Limit   *int64 `json:"limit"`
}

// priorLimit is the limit a recipient is given before a record whose limit entry leaves
// the limit out, writes it null or writes it below 0, so that a connector that keeps the
// limit it held is told apart from one that reads such a limit as 0.
const priorLimit = 5

func applyOne(t *T, km keyMap, v vec) error {
	text, lack := km.adaptOrLack(v.text(), t.Console.ConnectionID(), t.Console.Tag(), t.Console.NextSeq())
	if lack != "" {
		return lackingError{lack}
	}
	var reading struct {
		Entries []readingEntry `json:"entries"`
	}
	readingText, lack := km.adaptOrLack(string(v.Reading), "", "", 0)
	if lack != "" {
		return lackingError{lack}
	}
	if err := json.Unmarshal([]byte(readingText), &reading); err != nil {
		return fmt.Errorf("the reading of the vector %q does not decode: %v", v.Name, err)
	}
	kind, _ := recipientOf([]byte(text))
	companion := switchKeyFor(km, kind)
	if companion == "" {
		// The record also holds a switch of the holder it is for, which a limit entry
		// alone cannot be linked by.
		return lackingError{"switch for a " + kind}
	}
	expect := map[string]bool{}
	expectLimit := map[string]int64{}
	listed := false
	for _, e := range reading.Entries {
		switch e.Kind {
		case decode.KindSwitch:
			expect[e.Key] = e.Granted != nil && *e.Granted
		case decode.KindLimit:
			expectLimit[e.Key] = 0
			if e.Limit != nil {
				expectLimit[e.Key] = *e.Limit
			}
		}
		listed = listed || e.Key == companion
	}
	prior, err := limitsWithoutALimit(text)
	if err != nil {
		return err
	}
	if !listed {
		if text, err = addEntry(text, map[string]any{"kind": "switch", "key": companion, "granted": true}); err != nil {
			return err
		}
		expect[companion] = true
	} else if err := linkFirst(t, text, onSwitch(companion)); err != nil {
		// The record is only about the switch, so the recipient is given something to
		// hold first, and the record then reads it off.
		return err
	}
	if len(prior) > 0 {
		// A limit the record leaves out reads as 0, so the recipient holds another one
		// first, and the answer then shows the record's reading and not the old limit.
		if err := linkFirst(t, text, prior...); err != nil {
			return err
		}
	}
	rep, err := t.Send(decode.OpApply, []byte(text), patience)
	if err != nil {
		return err
	}
	if !rep.Answered {
		return t.noAnswer(rep, fmt.Sprintf("a body the vectors accept (%s)", v.Name), patience)
	}
	if rep.Outcome != decode.OutcomeApplied {
		return t.fail(rep, "a body the vectors accept (%s) was not applied: outcome %q", v.Name, rep.Outcome)
	}
	for _, e := range rep.Entitlements {
		want, ok := expect[e.Key]
		if !ok {
			continue
		}
		delete(expect, e.Key)
		if e.Granted == nil || *e.Granted != want {
			return t.fail(rep, "the switch %s of %q is reported %s, not %v", e.Key, v.Name, grantedText(e.Granted), want)
		}
	}
	for key := range expect {
		return t.fail(rep, "the answer to %q names no entry for the switch %s", v.Name, key)
	}
	// A limit entry reports the limit the application holds, written when it is 0
	// (spec/json-spelling.md, "Presence"), and the vector's reading says which limit that
	// is: a limit left out, null or below 0 reads as 0.
	for _, e := range rep.Entitlements {
		want, ok := expectLimit[e.Key]
		if !ok {
			continue
		}
		delete(expectLimit, e.Key)
		if e.Limit == nil || *e.Limit != want {
			return t.fail(rep, "the limit %s of %q is reported %s, not %d", e.Key, v.Name, limitText(e.Limit), want)
		}
	}
	for key := range expectLimit {
		return t.fail(rep, "the answer to %q names no entry for the limit %s", v.Name, key)
	}
	return nil
}

// limitsWithoutALimit returns, for each limit entry of an `apply` body whose limit is
// left out, null or below 0, an entry of the same key with a limit above 0.
func limitsWithoutALimit(text string) ([]*v0_1.Entry, error) {
	var m struct {
		Record struct {
			Entitlements []struct {
				Kind  string          `json:"kind"`
				Key   string          `json:"key"`
				Limit json.RawMessage `json:"limit"`
			} `json:"entitlements"`
		} `json:"record"`
	}
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		return nil, err
	}
	var out []*v0_1.Entry
	for _, e := range m.Record.Entitlements {
		if e.Kind != decode.KindLimit {
			continue
		}
		if l := string(e.Limit); l == "" || l == "null" || strings.HasPrefix(l, `"-`) {
			limit := int64(priorLimit)
			out = append(out, &v0_1.Entry{Kind: decode.KindLimit, Key: e.Key, Limit: &limit})
		}
	}
	return out, nil
}

func limitText(l *int64) string {
	if l == nil {
		return "absent"
	}
	return fmt.Sprintf("%d", *l)
}

// linkFirst applies a record at generation 1 that gives the recipient of an `apply`
// body these entries, so that the record that follows reads them again.
func linkFirst(t *T, text string, entries ...*v0_1.Entry) error {
	var m struct {
		Record struct {
			Recipient v0_1.Recipient `json:"recipient"`
		} `json:"record"`
	}
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		return err
	}
	rep, err := t.Apply(t.record(&m.Record.Recipient, 1, entries...))
	if err != nil {
		return err
	}
	if rep.Outcome != decode.OutcomeApplied {
		return t.fail(rep, "a record that gives the recipient something to hold was answered %q, not applied", rep.Outcome)
	}
	return nil
}

func grantedText(g *bool) string {
	if g == nil {
		return "absent"
	}
	return fmt.Sprint(*g)
}

// switchExtraFields sends a switch entry that carries the members of a limit entry
// and checks it is read as on or off alone.
func switchExtraFields(t *T) error {
	km, m, err := t.manifestKeys()
	if err != nil {
		return err
	}
	kind, key := decode.RecipientWorkspace, km.workspace
	if key == "" {
		kind, key = decode.RecipientPerson, km.person
	}
	if key == "" {
		return errNoSwitch
	}
	r := t.recipient(kind)
	// A person's record carries the identity items the manifest declares
	// (protocol-specification), as every other case's person record does.
	var identity v0_1.Record
	if kind == decode.RecipientPerson {
		email, sub := t.Console.IdentityOf(r.Id)
		if err := identityRecord(m, &identity, email, "https://issuer.conformance.invalid", sub); err != nil && !errors.Is(err, ErrNotApplicable) {
			return err
		}
		// The record is sent as written, apart from the suite's other records, so that the
		// account a connector that keeps `unlink` is given is asked for here.
		identity.Recipient, identity.Entitlements = r, []*v0_1.Entry{onSwitch(key)}
		if err := t.accountBeforeFirstRecord(&identity); err != nil {
			return err
		}
	}
	for _, step := range []struct {
		gen     int64
		granted bool
	}{{1, true}, {2, false}} {
		gen, granted := step.gen, step.granted
		entry := map[string]any{
			"kind": "switch", "key": key, "granted": granted,
			"limit": "5", "over_limit": "step", "step": km.restrictStep, "delete_after": "3600s",
		}
		body := map[string]any{
			"protocol_version": v0_1.Version, "connection_id": t.Console.ConnectionID(), "op": decode.OpApply,
			"record": map[string]any{
				"recipient":  map[string]any{"kind": r.Kind, "id": r.Id, "organization_id": r.OrganizationId},
				"generation": fmt.Sprint(gen), "content_hash": strings.Repeat("ab", 32),
				"entitlements": []any{entry},
			},
		}
		if r.OrganizationId == "" {
			delete(body["record"].(map[string]any)["recipient"].(map[string]any), "organization_id")
		}
		if identity.Email != "" {
			body["record"].(map[string]any)["email"] = identity.Email
		}
		if s := identity.OidcSubject; s != nil {
			body["record"].(map[string]any)["oidc_subject"] = map[string]any{"iss": s.Iss, "sub": s.Sub}
		}
		raw, _ := json.Marshal(body)
		rep, err := t.Send(decode.OpApply, raw, patience)
		if err != nil {
			return err
		}
		if !rep.Answered || rep.Outcome != decode.OutcomeApplied {
			return t.fail(rep, "a switch entry with the members of a limit entry was not applied: outcome %q", rep.Outcome)
		}
		var got *v0_1.ReportedEntry
		for _, e := range rep.Entitlements {
			if e.Key == key {
				got = e
			}
		}
		if got == nil || got.Granted == nil || *got.Granted != granted {
			return t.fail(rep, "a switch entry with extra members was not read as granted %v", granted)
		}
		if got.Limit != nil || got.Held != nil || got.Moved != nil {
			return t.fail(rep, "a switch entry was reported with the counts of a limit")
		}
	}
	return nil
}

var countText = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

// countFields are the members that hold a count or a generation, which are 64-bit
// integers and so are JSON strings.
var countFields = map[string]bool{
	"applied_generation": true, "begun_generation": true, "limit": true, "held": true,
	"restricted": true, "locked": true, "before_delete": true, "moved": true,
}

func countsAreStrings(t *T) error {
	km, _, err := t.manifestKeys()
	if err != nil {
		return err
	}
	r := t.recipient(decode.RecipientWorkspace)
	var entries []*v0_1.Entry
	if km.workspace != "" {
		entries = append(entries, onSwitch(km.workspace))
	}
	if km.limit != "" {
		l := int64(2)
		entries = append(entries, &v0_1.Entry{Kind: decode.KindLimit, Key: km.limit, Limit: &l})
	}
	if len(entries) == 0 {
		return fmt.Errorf("%w: the manifest declares no switch and no limit for a workspace, which the record for a workspace holds", ErrNotApplicable)
	}
	rep, err := t.Apply(t.record(r, 1, entries...))
	if err != nil {
		return err
	}
	items, pages, err := t.ReadBackAll()
	if err != nil {
		return err
	}
	for _, rp := range append([]*Reply{rep}, pages...) {
		var bad string
		walkJSON(rp.Raw, func(name string, value json.RawMessage) {
			if !countFields[name] || bad != "" {
				return
			}
			var s string
			if json.Unmarshal(value, &s) != nil || !countText.MatchString(s) {
				bad = fmt.Sprintf("%s is %s, not a JSON string of 0 or more", name, value)
			}
		})
		if bad != "" {
			return t.fail(rp, "a count the connector sends: %s", bad)
		}
	}
	if km.limit == "" {
		return nil
	}
	// Every limit entry of an answer and of a read-back item carries each of its counts,
	// written as "0" when it is 0 (spec/obligations.md, "The counts every answer and
	// read-back carries"; spec/json-spelling.md, "Presence"). The application holds no
	// things behind this limit, so each count is 0 and a connector that leaves out the
	// counts that are 0 sends none.
	if err := wantCounts(t, rep, reportedEntry(rep, km.limit), true, "the answer"); err != nil {
		return err
	}
	last := pages[len(pages)-1]
	item := items[bookKey(r)]
	if item == nil {
		return t.fail(last, "the read-back does not list %s", bookKey(r))
	}
	return wantCounts(t, last, itemEntry(item, km.limit), false, "the read-back item")
}

// wantCounts checks that a reported limit entry carries `limit`, `held`, `restricted`,
// `locked` and `before_delete`, and `moved` in an answer.
func wantCounts(t *T, rep *Reply, e *v0_1.ReportedEntry, answer bool, what string) error {
	if e == nil {
		return t.fail(rep, "%s names no entry for the limit", what)
	}
	counts := []struct {
		name string
		n    *int64
	}{{"limit", e.Limit}, {"held", e.Held}, {"restricted", e.Restricted}, {"locked", e.Locked}, {"before_delete", e.BeforeDelete}}
	if answer {
		counts = append(counts, struct {
			name string
			n    *int64
		}{"moved", e.Moved})
	}
	for _, c := range counts {
		if c.n == nil {
			return t.fail(rep, "%s reports the limit %s without `%s`: a count of 0 is written", what, e.Key, c.name)
		}
	}
	return nil
}
