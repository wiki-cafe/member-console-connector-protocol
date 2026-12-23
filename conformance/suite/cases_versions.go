// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/protocol/v0_1/envelope"
	"membcons.dev/connector/reserved"
)

// The cases of the group protocol-versions (spec/versions.md): the version a connector
// speaks, and what it does with a message of another major, a manifest the console
// refuses for its version, and a field or value it does not know.
func init() {
	for _, c := range []Case{
		{ID: "protocol-versions/connector-announces-its-version", Group: ProtocolVersions, Run: announcesItsVersion},
		{ID: "protocol-versions/other-major-refused", Group: ProtocolVersions, Run: otherMajorRefused},
		{ID: "protocol-versions/announcement-above-console-version", Group: ProtocolVersions, Run: announcementAboveConsole},
		{ID: "protocol-versions/unknown-field-discarded", Group: ProtocolVersions, Run: unknownFieldDiscarded},
		{ID: "protocol-versions/reserved-field", Group: ProtocolVersions, Probe: true, Run: func(t *T) error {
			return applyWithBodyUnder(t, reserved.FieldName, reserved.WithField, recheckID)
		}},
		{ID: "protocol-versions/closed-list-values-read-as-unknown", Group: ProtocolVersions, Run: closedListValues},
		{ID: "protocol-versions/feed-operation-reserved-or-null-answers-nothing", Group: ProtocolVersions, Run: feedOperationUnknown},
		{ID: "protocol-versions/messages-name-their-version", Group: ProtocolVersions, Run: messagesNameTheirVersion},
		{ID: "protocol-versions/refused-announcement-with-unknown-problem-is-not-announced-again", Group: ProtocolVersions, Run: unknownProblemNotAnnouncedAgain},
	} {
		Register(c)
	}
}

func announcesItsVersion(t *T) error {
	m := t.Console.Manifest()
	if m == nil {
		return t.noManifest()
	}
	if m.ProtocolVersion != v0_1.Version {
		return &Failure{
			Message: fmt.Sprintf("the connector announced version %q; the console speaks %q", m.ProtocolVersion, v0_1.Version),
			Sent:    t.Console.ManifestRaw(),
		}
	}
	return nil
}

// otherMajorRefused sends a record under another major than the connection speaks and
// checks nothing of it is applied.
func otherMajorRefused(t *T) error {
	km, _, err := t.manifestKeys()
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
	body, err := t.ApplyBody(t.record(r, 1, onSwitch(key)))
	if err != nil {
		return err
	}
	other := strings.Replace(string(body), `"protocol_version":"`+v0_1.Version+`"`, `"protocol_version":"9.9"`, 1)
	rep, err := t.Send(decode.OpApply, []byte(other), refusing)
	if err != nil {
		return err
	}
	if rep.Answered {
		return t.fail(rep, "the connector answered a message of another major")
	}
	items, _, err := t.ReadBackAll()
	if err != nil {
		return err
	}
	if _, held := items[r.Kind+"/"+r.Id]; held {
		return t.fail(rep, "the connector applied part of a message of another major")
	}
	return nil
}

// announcements returns the message identifiers of the announcements received after
// the first n events, in the order they came, each once.
func announcements(t *T, n int) (ids []string, total int) {
	seen := map[string]bool{}
	for _, e := range t.Console.EventsFrom(n) {
		if !strings.HasSuffix(e.Path, v0_1.PathManifest) {
			continue
		}
		total++
		if !seen[e.ID] {
			seen[e.ID] = true
			ids = append(ids, e.ID)
		}
	}
	return ids, total
}

func announced(min int, n int, t *T) func([]Event) bool {
	return func([]Event) bool {
		ids, _ := announcements(t, n)
		return len(ids) >= min
	}
}

// restartPatience is how long a case waits for what a restarted connector does first, which
// is the arrival of a request and costs a correct connector nothing however long it is, and
// for the answer a script gives it. A load that slows the restart stretches the wait for the
// request, never what the connector does with the answer.
const restartPatience = 60 * time.Second

// announcedAndQuiet waits until the connector has announced and the console has no request in
// hand but the feed's long poll. A connector announces once it is paired, and sends the
// announcement again until it is answered, so an announcement of that kind, still in flight
// when a case counts the events it saw or sets its script, would be taken for one the case's
// restart caused, and be answered by the script that is meant for the restart's. A connector
// that announced nothing is left to the case, which reports it. An announcement answered otherwise
// than 200 and still to be sent again, as a console answers one that arrives before it has pinned
// the key, is waited for too: nothing is in flight while its sender waits.
func announcedAndQuiet(t *T) {
	t.Console.Await(t.Ctx, restartPatience, func([]Event) bool { return len(announcesAfter(t, 0)) > 0 })
	t.Console.AwaitAnnouncementTaken(t.Ctx, t.patienceForRetry())
	t.Console.AwaitQuiet(t.Ctx, 30*time.Second, 500*time.Millisecond, v0_1.PathFeed)
}

// refusalNote follows the first refusal of an announcement that a script gives: the
// identifier of the request it answered and the time the console began to write the answer,
// which is the earliest the connector can have read it. The time the console finished is
// not that: a connector that reads the answer at once can send its next announcement before
// the console's goroutine runs again to take the time, and the case would take that
// announcement for one that began before the answer. What a connector does with the
// refusal is what it sends from then on.
type refusalNote struct {
	mu   sync.Mutex
	id   string
	at   time.Time
	done chan struct{}
}

func newRefusalNote() *refusalNote { return &refusalNote{done: make(chan struct{})} }

// rewrite is a script's Rewrite, or the beginning of one: it marks the first answer to an
// announcement that refuses it, and changes nothing.
func (r *refusalNote) rewrite(path string, a *Answer) {
	if !strings.HasSuffix(path, v0_1.PathManifest) {
		return
	}
	var res v0_1.AnnounceResult
	if decode.Unmarshal(a.Body, &res) != nil || res.Outcome != decode.AnnounceRefused {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.id == "" {
		r.id = a.RequestID
	}
}

// delivered is a script's Delivered.
func (r *refusalNote) delivered(path string, a *Answer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.id == "" || a.RequestID != r.id || !r.at.IsZero() {
		return
	}
	r.at = a.Writing
	close(r.done)
}

// await waits for the refusal to be delivered and returns its identifier and the time.
func (r *refusalNote) await(t *T) (id string, at time.Time, ok bool) {
	select {
	case <-r.done:
	case <-time.After(restartPatience):
		return "", at, false
	case <-t.Ctx.Done():
		return "", at, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.id, r.at, true
}

// announcedAfter returns, of the announcements received after the first n events, the
// identifiers of those the connector began to send after at, other than id, each once, and
// how many of them carried id: what the connector sent once it could have read the answer
// to the request id, and none of what it sent before.
func announcedAfter(t *T, n int, id string, at time.Time) (others []string, again int) {
	seen := map[string]bool{}
	for _, e := range announcesAfter(t, n) {
		if !e.Began.After(at) {
			continue
		}
		if e.ID == id {
			again++
			continue
		}
		if !seen[e.ID] {
			seen[e.ID] = true
			others = append(others, e.ID)
		}
	}
	return others, again
}

// refuseAnnouncement is a script that answers an announcement with a refusal.
func refuseAnnouncement(problem string, versions []string, only int) func(*v0_1.AnnounceResult) bool {
	var mu sync.Mutex
	calls := 0
	return func(res *v0_1.AnnounceResult) bool {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if only > 0 && calls > only {
			return false
		}
		res.Outcome, res.Problem, res.Field, res.Versions = decode.AnnounceRefused, problem, "/protocol_version", versions
		return true
	}
}

// announcementAboveConsole refuses the connector's announcement as a console does that
// does not speak its version: first with a refusal signed by another key than the one
// pairing bound, after which the connector announces nothing new, and then with a
// refusal it can verify that names the version it speaks, after which it announces
// again.
func announcementAboveConsole(t *T) error {
	defer t.Console.SetScript(Script{})
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	announcedAndQuiet(t)
	n := t.Console.EventCount()
	t.Console.SetScript(Script{
		SignWith:       other,
		AnnounceResult: refuseAnnouncement(decode.ProblemUnsupportedVersion, []string{v0_1.Version}, 0),
	})
	if err := t.Driver.Restart(t.Ctx); err != nil {
		return err
	}
	if !t.Console.Await(t.Ctx, restartPatience, announced(1, n, t)) {
		return fmt.Errorf("the connector announced nothing after it was restarted")
	}
	t.Console.Settle(t.Ctx, 1500*time.Millisecond)
	if ids, _ := announcements(t, n); len(ids) != 1 {
		return announceFailure(t, n, fmt.Sprintf("the connector announced again, in %d messages, on a refusal whose signature it cannot verify", len(ids)))
	}

	// The refusal this step gives is the first announcement's: the connector announces
	// again under a new identifier once it has read it, and what it sent before is no
	// reaction to it, as the first step's announcement, sent again, is not.
	announcedAndQuiet(t)
	n = t.Console.EventCount()
	note := newRefusalNote()
	t.Console.SetScript(Script{
		AnnounceResult: refuseAnnouncement(decode.ProblemUnsupportedVersion, []string{v0_1.Version}, 1),
		Rewrite:        note.rewrite, Delivered: note.delivered,
	})
	if err := t.Driver.Restart(t.Ctx); err != nil {
		return err
	}
	id, at, ok := note.await(t)
	if !ok {
		return announceFailure(t, n, "the connector announced nothing after it was restarted")
	}
	if !t.Console.Await(t.Ctx, patience, func([]Event) bool { others, _ := announcedAfter(t, n, id, at); return len(others) > 0 }) {
		return announceFailure(t, n, "the connector did not announce again on a refusal it verified that names the version it speaks")
	}
	return nil
}

// announceFailure is a failure that carries the last announcement the connector sent
// after the first n requests the console received.
func announceFailure(t *T, n int, message string) error {
	f := &Failure{Message: message}
	for _, e := range t.Console.EventsFrom(n) {
		if strings.HasSuffix(e.Path, v0_1.PathManifest) {
			f.Sent = e.Body
		}
	}
	return f
}

// unknownProblemNotAnnouncedAgain refuses the announcement with a problem the
// connector's version does not define, which it cannot correct by itself: it shows the
// refusal and announces nothing more.
func unknownProblemNotAnnouncedAgain(t *T) error {
	defer t.Console.SetScript(Script{})
	announcedAndQuiet(t)
	n := t.Console.EventCount()
	t.Console.SetScript(Script{AnnounceResult: refuseAnnouncement("a_problem_of_a_later_minor", nil, 0)})
	if err := t.Driver.Restart(t.Ctx); err != nil {
		return err
	}
	if !t.Console.Await(t.Ctx, restartPatience, announced(1, n, t)) {
		return fmt.Errorf("the connector announced nothing after it was restarted")
	}
	t.Console.Settle(t.Ctx, 2*time.Second)
	if _, total := announcements(t, n); total != 1 {
		return announceFailure(t, n, fmt.Sprintf("the connector announced %d times after a refusal it cannot correct by itself", total))
	}
	return nil
}

// withMember adds a member to every object of a JSON body, each time with a copy of the
// value, and leaves the value's own members as they are.
func withMember(body []byte, name string, value any) ([]byte, error) {
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return nil, err
	}
	var objects []map[string]any
	var collect func(v any)
	collect = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			objects = append(objects, x)
			for _, e := range x {
				collect(e)
			}
		case []any:
			for _, e := range x {
				collect(e)
			}
		}
	}
	collect(v)
	for _, o := range objects {
		o[name] = value
	}
	return json.Marshal(v)
}

// unknownValues are the values a member that the definitions do not hold is written
// with, one of each JSON type. Every receiver discards the member whatever its value
// (spec/versions.md, "Every receiver discards unknown fields"), so a decoder that reads
// only a string past is not one.
var unknownValues = []struct {
	what  string
	value any
}{
	{"a string", "a value"},
	{"a number", 7},
	{"a boolean", true},
	{"null", nil},
	{"an object", map[string]any{"key": "value", "list": []any{1, "two", map[string]any{"three": nil}}}},
	{"an array", []any{1, "two", true, nil, map[string]any{"three": []any{}}}},
}

// unknownFieldDiscarded sends a record whose every object carries a member of a later
// minor version, once for each JSON type the member's value has, and checks that each
// record is carried out: the answer and a read-back after it show the switch on.
func unknownFieldDiscarded(t *T) error {
	const name = "a_field_of_a_later_minor"
	for _, u := range unknownValues {
		r, key, err := applyWithBodyFor(t, name, func(b []byte) ([]byte, error) { return withMember(b, name, u.value) }, nil)
		if err != nil {
			return fmt.Errorf("a member of %s: %w", u.what, err)
		}
		item, last, err := readBackOf(t, r)
		if err != nil {
			return err
		}
		if item == nil {
			return t.fail(last, "the read-back does not list %s, whose record carried a member that is %s", bookKey(r), u.what)
		}
		if err := t.wantSwitch(last, itemEntry(item, key), key, true, "the read-back after a record that carried a member that is "+u.what); err != nil {
			return err
		}
	}
	return nil
}

// applyWithBody sends a record with a member the definitions do not hold at every
// level, which add writes into the body, and checks the connector discards it and
// applies the rest. name is the member, for the failure's text.
func applyWithBody(t *T, name string, add func([]byte) ([]byte, error)) error {
	return applyWithBodyUnder(t, name, add, nil)
}

// recheckID is the message identifier of the console's re-check of a record: the
// identifier of a push of the record, followed by `-recheck` (spec/versions.md).
func recheckID(rec *v0_1.Record) string { return recordID(rec) + "-recheck" }

// applyWithBodyUnder is applyWithBody with the message sent under the identifier id
// makes of the record, and under a fresh one when id is nil. A connector answers with
// `in_reply_to` set to the identifier it was sent: under push the envelope check
// of the answer fails one that names another, and under pull the console takes no
// answer for an item it did not serve under that identifier, which counts as no answer.
func applyWithBodyUnder(t *T, name string, add func([]byte) ([]byte, error), id func(*v0_1.Record) string) error {
	_, _, err := applyWithBodyFor(t, name, add, id)
	return err
}

// applyWithBodyFor is applyWithBodyUnder that returns the recipient the record is for and
// the key of its switch.
func applyWithBodyFor(t *T, name string, add func([]byte) ([]byte, error), id func(*v0_1.Record) string) (*v0_1.Recipient, string, error) {
	km, _, err := t.manifestKeys()
	if err != nil {
		return nil, "", err
	}
	kind, key := decode.RecipientWorkspace, km.workspace
	if key == "" {
		kind, key = decode.RecipientPerson, km.person
	}
	if key == "" {
		return nil, "", errNoSwitch
	}
	r := t.recipient(kind)
	rec := t.record(r, 1, onSwitch(key))
	body, err := t.ApplyBody(rec)
	if err != nil {
		return nil, "", err
	}
	body, err = add(body)
	if err != nil {
		return nil, "", err
	}
	sent := newID()
	if id != nil {
		sent = id(rec)
	}
	rep, err := t.SendID(sent, decode.OpApply, body, patience)
	if err != nil {
		return nil, "", err
	}
	if !rep.Answered {
		return nil, "", t.noAnswer(rep, fmt.Sprintf("a message with the member %s at every level, sent under the identifier %q (an answer that names another identifier is no answer)", name, sent), patience)
	}
	if rep.Outcome != decode.OutcomeApplied {
		return nil, "", t.fail(rep, "a message with the member %s at every level, sent under the identifier %q, was not applied: outcome %q", name, sent, rep.Outcome)
	}
	for _, e := range rep.Entitlements {
		if e.Key == key && e.Granted != nil && *e.Granted {
			return r, key, nil
		}
	}
	return nil, "", t.fail(rep, "the switch %s of a message with the member %s is not reported on", key, name)
}

// messagesNameTheirVersion checks the messages the connector sends: each names the
// version of its connection, holds only members that version defines, and writes
// every required number, a zero included.
func messagesNameTheirVersion(t *T) error {
	replies, err := drive(t)
	if err != nil {
		return err
	}
	// A recipient that is linked to nothing is answered with generations of 0, which
	// the answer must still write.
	km, _, _ := t.manifestKeys()
	if key := switchKeyFor(km, decode.RecipientPerson); key != "" {
		r := t.recipient(decode.RecipientPerson)
		body, err := t.ApplyBody(t.record(r, 1, offSwitch(key)))
		if err != nil {
			return err
		}
		rep, err := t.Send(decode.OpApply, body, patience)
		if err != nil {
			return err
		}
		replies = append(replies, rep)
	}
	for _, o := range connectorMessages(t, replies...) {
		var top map[string]json.RawMessage
		if err := json.Unmarshal(o.raw, &top); err != nil {
			return &Failure{Message: o.what + " is not a JSON object", Sent: o.raw}
		}
		var version string
		if raw, ok := top["protocol_version"]; ok {
			_ = json.Unmarshal(raw, &version)
		}
		major, _ := envelope.Major(version)
		want, _ := envelope.Major(v0_1.Version)
		if major != want || major == "" {
			return &Failure{Message: fmt.Sprintf("%s names version %q, not the connection's %q", o.what, version, v0_1.Version), Sent: o.raw}
		}
		if extra := unknownMembers(o.m, o.raw); len(extra) > 0 {
			return &Failure{Message: fmt.Sprintf("%s holds members the version does not define: %s", o.what, strings.Join(extra, ", ")), Sent: o.raw}
		}
	}
	for _, rp := range replies {
		if !rp.Answered {
			continue
		}
		switch {
		case rp.Outcome != "" && rp.Items == nil && rp.NextCursor == "" && rp.Recipient != nil:
			// An answer to a record writes both generations, a zero included.
			var top map[string]json.RawMessage
			_ = json.Unmarshal(rp.Raw, &top)
			for _, name := range []string{"applied_generation", "begun_generation"} {
				if _, ok := top[name]; !ok {
					return t.fail(rp, "an answer to a record leaves out %s, which is written even when 0", name)
				}
			}
		case rp.Items != nil || rp.NextCursor != "":
			var top struct {
				Items []map[string]json.RawMessage `json:"items"`
			}
			_ = json.Unmarshal(rp.Raw, &top)
			for _, it := range top.Items {
				for _, name := range []string{"applied_generation", "begun_generation"} {
					if _, ok := it[name]; !ok {
						return t.fail(rp, "a read-back item leaves out %s, which is written even when 0", name)
					}
				}
			}
		}
	}
	return nil
}

// closedListValues sends each closed-list field a connector acts on as a value it does
// not know, which it reads as the specification says for that field: a limit entry's
// over_limit and step read as unknown and the record applies, and an entry kind or a
// recipient kind that is the list's reserved value or null refuses the record.
func closedListValues(t *T) error {
	accepted := applyAccepted(t, "over_limit absent", "over_limit null", "unknown over_limit", "over_limit in another case",
		"step without an id", "step with an empty id", "step with an id it did not declare")
	if accepted != nil && !errors.Is(accepted, ErrNotApplicable) {
		return accepted
	}
	refused := reservedKindsRefused(t)
	if refused != nil && !errors.Is(refused, ErrNotApplicable) {
		return refused
	}
	if accepted != nil && refused != nil {
		return errNoSwitch
	}
	return nil
}

// reservedKindsRefused sends a record whose entry kind, and then whose recipient kind,
// is the reserved value and then null, and checks the connector refuses each, applies
// nothing of it and names none of them in its read-back.
func reservedKindsRefused(t *T) error {
	km, _, err := t.manifestKeys()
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
	spells := []struct {
		name   string
		member func(rec map[string]any) map[string]any
		value  any
	}{
		{"an entry kind of the reserved value", firstEntry, reserved.ListValue},
		{"an entry kind of null", firstEntry, nil},
		{"a recipient kind of the reserved value", recipientMember, reserved.ListValue},
		{"a recipient kind of null", recipientMember, nil},
	}
	sent := map[string]string{} // recipient key -> what was sent
	for _, sp := range spells {
		r := t.recipient(kind)
		body, err := t.ApplyBody(t.record(r, 1, onSwitch(key)))
		if err != nil {
			return err
		}
		var msg map[string]any
		if err := json.Unmarshal(body, &msg); err != nil {
			return err
		}
		rec, _ := msg["record"].(map[string]any)
		obj := sp.member(rec)
		if obj == nil {
			return fmt.Errorf("the record the case built holds no member to change for %s", sp.name)
		}
		obj["kind"] = sp.value
		text, err := json.Marshal(msg)
		if err != nil {
			return err
		}
		rep, err := t.Send(decode.OpApply, text, refusing)
		if err != nil {
			return err
		}
		if rep.Answered {
			return t.fail(rep, "the connector answered a record with %s", sp.name)
		}
		if t.Config.Transport == Push && rep.Status != 400 {
			return t.fail(rep, "a record with %s was answered HTTP status %d, not 400", sp.name, rep.Status)
		}
		sent[bookKey(r)] = sp.name
	}
	items, pages, err := t.ReadBackAll()
	if err != nil {
		return err
	}
	for k, name := range sent {
		if _, held := items[k]; held {
			return t.fail(pages[len(pages)-1], "the connector applied part of a record with %s: %s is in its read-back", name, k)
		}
	}
	return nil
}

func firstEntry(rec map[string]any) map[string]any {
	entries, _ := rec["entitlements"].([]any)
	if len(entries) == 0 {
		return nil
	}
	first, _ := entries[0].(map[string]any)
	return first
}

func recipientMember(rec map[string]any) map[string]any {
	r, _ := rec["recipient"].(map[string]any)
	return r
}

// feedOperationUnknown offers a pull connector a feed item whose operation is the
// reserved value, and one whose operation is null, and checks it answers neither,
// applies nothing of either and carries out the item after them.
func feedOperationUnknown(t *T) error {
	if err := only(t, Pull); err != nil {
		return err
	}
	km, _, err := t.manifestKeys()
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
	sent := map[string]string{}
	for _, op := range []any{reserved.ListValue, nil} {
		r := t.recipient(kind)
		body, err := t.ApplyBody(t.record(r, 1, onSwitch(key)))
		if err != nil {
			return err
		}
		var top map[string]json.RawMessage
		if err := json.Unmarshal(body, &top); err != nil {
			return err
		}
		id := newID()
		opText, _ := json.Marshal(op)
		idText, _ := json.Marshal(id)
		raw := json.RawMessage(`{"id":` + string(idText) + `,"op":` + string(opText) + `,"record":` + string(top["record"]) + `}`)
		rep, err := t.offerPull(id, reserved.ListValue, raw, "", refusing)
		if err != nil {
			return err
		}
		if rep.Answered {
			return t.fail(rep, "the connector answered a feed item whose operation is %s", opText)
		}
		sent[bookKey(r)] = string(opText)
	}
	items, pages, err := t.ReadBackAll()
	if err != nil {
		return err
	}
	for k, op := range sent {
		if _, held := items[k]; held {
			return t.fail(pages[len(pages)-1], "the connector applied a feed item whose operation is %s: %s is in its read-back", op, k)
		}
	}
	// The item after them is carried out.
	if _, _, err := appliedRecord(t); err != nil {
		return fmt.Errorf("after the items with an operation it does not know: %w", err)
	}
	return nil
}
