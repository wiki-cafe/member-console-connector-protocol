// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/protocol/v0_1/envelope"
	"membcons.dev/connector/sign"
)

// The cases of the group protocol-signatures (spec/signatures.md): how the connector
// signs what it sends, what it refuses before it acts on a message, and how an answer
// names its request. Under push the suite sends the connector the messages that differ
// from an honest one; under pull the connector reads the console's feed, so the
// suite's console serves the feed's answers with the same differences, for a few
// seconds, and the connector must carry out no item of them and must carry the item
// out once the answers are honest again.
func init() {
	cases := []Case{
		{ID: "protocol-signatures/requests-verify-under-the-pinned-key", Group: ProtocolSignatures, Run: requestsVerify},
		{ID: "protocol-signatures/answers-name-the-request", Group: ProtocolSignatures, Run: answersNameTheRequest},
		{ID: "protocol-signatures/other-operation-refused", Group: ProtocolSignatures, Run: otherOperationRefused},
		{ID: "protocol-signatures/accepted-spellings", Group: ProtocolSignatures, Run: acceptedSpellings},
		{ID: "protocol-signatures/gzipped-answer-verifies", Group: ProtocolSignatures, Run: gzippedAnswer},
		{ID: "protocol-signatures/repeated-webhook-id-answered-again", Group: ProtocolSignatures, Run: repeatedWebhookID},
		{ID: "protocol-signatures/key-replaced-shown-and-not-retried", Group: ProtocolSignatures, Run: keyReplacedNotRetried},
		{ID: "protocol-signatures/key-replaced-ends-the-key-on-every-endpoint", Group: ProtocolSignatures, Run: keyReplacedEndsTheKey},
	}
	cases = append(cases, keyEndingCases()...)
	for _, f := range refusedForgeries {
		cases = append(cases, Case{
			ID: "protocol-signatures/" + f.name, Group: ProtocolSignatures,
			Run: func(t *T) error { return forgeryRefused(t, f) },
		})
	}
	for _, c := range cases {
		Register(c)
	}
}

// forgeWindow is how long the suite's console serves forged answers to a pull
// connector, and so how long the connector has to carry out an item it must refuse.
const forgeWindow = 1500 * time.Millisecond

// firstSwitch returns the kind of holder and the key of a switch of the manifest, a
// workspace's before a person's.
func firstSwitch(km keyMap) (kind, key string) {
	if km.workspace != "" {
		return decode.RecipientWorkspace, km.workspace
	}
	return decode.RecipientPerson, km.person
}

// freshApply makes a record for a recipient no other case named and the body that
// carries it.
func freshApply(t *T) (*v0_1.Record, []byte, error) {
	km, _, err := t.manifestKeys()
	if err != nil {
		return nil, nil, err
	}
	kind, key := firstSwitch(km)
	if key == "" {
		return nil, nil, fmt.Errorf("%w: the manifest declares no switch", ErrNotApplicable)
	}
	rec := t.record(t.recipient(kind), 1, onSwitch(key))
	body, err := t.ApplyBody(rec)
	return rec, body, err
}

// recordID is the message identifier a push of the record carries.
func recordID(rec *v0_1.Record) string {
	return fmt.Sprintf("%s-%d", rec.Recipient.Id, rec.Generation)
}

// absentFromReadBack checks the connector does not report a recipient.
func absentFromReadBack(t *T, r *v0_1.Recipient, what string) error {
	items, pages, err := t.ReadBackAll()
	if err != nil {
		return err
	}
	if _, held := items[bookKey(r)]; held {
		return t.fail(pages[len(pages)-1], "the connector applied a record that came in %s: %s is in its read-back", what, bookKey(r))
	}
	return nil
}

// forgeAnswer makes an answer of the console the forgery's message.
func forgeAnswer(a *Answer, connection string, key ed25519.PrivateKey, f forgery) {
	m := newForged(connection, a.Header.Get("webhook-id"), key, a.Body)
	f.edit(m)
	h, err := m.Headers()
	if err != nil {
		return
	}
	a.Header.Set("webhook-id", h.ID)
	a.Header.Set("webhook-timestamp", h.Timestamp)
	a.Header.Set("webhook-signature", h.Signature)
	if m.Encoding == "gzip" {
		a.Header.Set("Content-Encoding", "gzip")
	}
	a.Body = m.Wire()
}

// pullForged offers a record in the feed while the feed's answers are the forgery's,
// and checks the connector answers the item at no time during the window when the
// forgery is refused, and, once the answers are honest again, does answer it.
func pullForged(t *T, f forgery) error {
	rec, body, err := freshApply(t)
	if err != nil {
		return err
	}
	raw, _, err := pullItem(decode.OpApply, recordID(rec), body)
	if err != nil {
		return err
	}
	connection, key := t.Console.ConnectionID(), t.Console.PrivateKey()
	deadline := time.Now().Add(forgeWindow)
	// servedHonestly is set when the console makes an answer that holds the item and the
	// forgery leaves alone. It is set before that answer reaches the connector, so before
	// the connector can answer the item from it.
	var servedHonestly atomic.Bool
	t.Console.SetScript(Script{Rewrite: func(path string, a *Answer) {
		if !strings.HasSuffix(path, v0_1.PathFeed) || a.Status != http.StatusOK {
			return
		}
		// A spelling the connector must accept is served until it carries the item out, so
		// that a connector that refuses it cannot wait for the honest answers.
		if f.accept || time.Now().Before(deadline) {
			forgeAnswer(a, connection, key, f)
		} else if bytes.Contains(a.Body, []byte(recordID(rec))) {
			servedHonestly.Store(true)
		}
	}})
	defer t.Console.SetScript(Script{})
	reply := t.Console.Offer(&v0_1.FeedItem{Id: recordID(rec), Op: decode.OpApply}, raw, "")
	t.Record(body, nil)
	if f.accept {
		select {
		case r := <-reply:
			t.Console.Book(rec)
			t.Record(body, r.Raw)
			return nil
		case <-time.After(patience):
			t.Console.Withdraw(recordID(rec))
			return fmt.Errorf("the connector carried out no item of a feed answer with %s", f.what)
		case <-t.Ctx.Done():
			return t.Ctx.Err()
		}
	}
	select {
	case r := <-reply:
		if servedHonestly.Load() {
			// The window was over and the connector was given the item in an honest answer
			// before this goroutine ran again: the answer is the one that is wanted.
			t.Console.Book(rec)
			t.Record(body, r.Raw)
			return nil
		}
		t.Record(body, r.Raw)
		return fmt.Errorf("the connector carried out an item of a feed answer with %s", f.what)
	case <-time.After(time.Until(deadline)):
	case <-t.Ctx.Done():
		return t.Ctx.Err()
	}
	// The answers are honest now and the item is still kept.
	select {
	case r := <-reply:
		t.Console.Book(rec)
		t.Record(body, r.Raw)
		return nil
	case <-time.After(patience):
		t.Console.Withdraw(recordID(rec))
		return fmt.Errorf("after a feed answer with %s the connector did not carry out the item the honest answers gave it", f.what)
	case <-t.Ctx.Done():
		return t.Ctx.Err()
	}
}

// pushForged sends the forgery's message to a path of a push connector.
func pushForged(t *T, path string, body []byte, f forgery) (Response, string, error) {
	id := newID()
	m := newForged(t.Console.ConnectionID(), id, t.Console.PrivateKey(), body)
	f.edit(m)
	h, err := m.Headers()
	if err != nil {
		return Response{}, id, err
	}
	resp, err := t.Push.Post(t.Ctx, path, h, m.Encoding, m.Wire(), m.Body)
	t.Record(resp.Exchange.Sent, resp.Exchange.Received)
	if err != nil {
		return resp, id, fmt.Errorf("the connector could not be reached: %w", err)
	}
	return resp, h.ID, nil
}

func forgeryRefused(t *T, f forgery) error {
	if t.Config.Transport == Pull {
		return pullForged(t, f)
	}
	rec, body, err := freshApply(t)
	if err != nil {
		return err
	}
	resp, _, err := pushForged(t, v0_1.PathApply, body, f)
	if err != nil {
		return err
	}
	if resp.Status == http.StatusOK {
		return t.fail(&Reply{Exchange: resp.Exchange}, "the connector answered a message with %s", f.what)
	}
	if resp.Status == 0 {
		return t.fail(&Reply{Exchange: resp.Exchange}, "the connector gave no refusal of a message with %s", f.what)
	}
	if err := refusalKind(t, resp, f); err != nil {
		return err
	}
	return absentFromReadBack(t, rec.Recipient, "a message with "+f.what)
}

// refusalKind checks a refusal is the kind the forgery requires: its HTTP status, and a
// Connect error answer that carries the code of the kind and nothing else a sender reads.
func refusalKind(t *T, resp Response, f forgery) error {
	if f.status != 0 && resp.Status != f.status {
		return t.fail(&Reply{Exchange: resp.Exchange}, "the connector answered a message with %s with HTTP status %d, and the specification requires %d", f.what, resp.Status, f.status)
	}
	if f.code == "" {
		return nil
	}
	var e map[string]json.RawMessage
	if err := json.Unmarshal(resp.Body, &e); err != nil {
		return t.fail(&Reply{Exchange: resp.Exchange}, "the connector answered a message with %s with HTTP status %d and a body that is no Connect error answer, which carries the code %q", f.what, resp.Status, f.code)
	}
	var code string
	_ = json.Unmarshal(e["code"], &code) // an absent or other code is the failure below
	if code != f.code {
		return t.fail(&Reply{Exchange: resp.Exchange}, "the connector answered a message with %s with HTTP status %d and the Connect code %q, and the specification requires %q", f.what, resp.Status, code, f.code)
	}
	if _, ok := e["details"]; ok {
		return t.fail(&Reply{Exchange: resp.Exchange}, "the connector's Connect error answer to a message with %s carries `details`, which a refusal does not", f.what)
	}
	return nil
}

// ---------------------------------------------------------------- other operations

// otherOps are the operations a body is sent as to an endpoint that is not its own.
var otherOps = []string{
	decode.OpApply, decode.OpReadBack, decode.OpForget, decode.OpAnnounce, decode.OpPair,
	decode.OpFeed, decode.OpFeedAnswer, decode.OpFullRead, decode.OpApplyResult, "targets",
}

// bodyOfOp is a body of the operation, with the members its message has.
func bodyOfOp(t *T, op string, rec *v0_1.Record) ([]byte, error) {
	var recipient any
	if r := rec.Recipient; r != nil {
		recipient = map[string]any{"kind": r.Kind, "id": r.Id}
	}
	var recBody map[string]json.RawMessage
	full, err := t.ApplyBody(rec)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(full, &recBody); err != nil {
		return nil, err
	}
	m := map[string]any{
		"protocol_version": v0_1.Version, "connection_id": t.Console.ConnectionID(), "op": op,
	}
	switch op {
	case decode.OpReadBack:
		m["limit"] = 10
	case decode.OpForget:
		m["recipient"] = recipient
	default:
		m["record"] = recBody["record"]
	}
	return json.Marshal(m)
}

func otherOperationRefused(t *T) error {
	if t.Config.Transport == Pull {
		for _, op := range []string{decode.OpApplyResult, "targets"} {
			op := op
			err := pullForged(t, forgery{
				name: "other-operation", what: "the operation " + op + " in the place of feed_items",
				edit: func(m *forgedMsg) { m.SetMember("op", quotedJSON(op)) },
			})
			if err != nil {
				return err
			}
		}
		return nil
	}
	rec, _, err := freshApply(t)
	if err != nil {
		return err
	}
	endpoints := []struct{ op, path string }{
		{decode.OpApply, v0_1.PathApply}, {decode.OpReadBack, v0_1.PathReadBack}, {decode.OpForget, v0_1.PathForget},
	}
	honest := forgery{name: "other-operation", edit: func(*forgedMsg) {}}
	for _, ep := range endpoints {
		for _, op := range otherOps {
			if op == ep.op {
				continue
			}
			body, err := bodyOfOp(t, op, rec)
			if err != nil {
				return err
			}
			honest.what = "a signed body of the operation " + op + " posted to the " + ep.op + " endpoint"
			resp, _, err := pushForged(t, ep.path, body, honest)
			if err != nil {
				return err
			}
			if resp.Status == http.StatusOK || resp.Status == 0 {
				return t.fail(&Reply{Exchange: resp.Exchange}, "the connector answered %s with status %d", honest.what, resp.Status)
			}
		}
	}
	return absentFromReadBack(t, rec.Recipient, "a body of another operation")
}

// ---------------------------------------------------------------- accepted spellings

func acceptedSpellings(t *T) error {
	for _, f := range acceptedForgeries {
		if t.Config.Transport == Pull {
			if err := pullForged(t, f); err != nil {
				return err
			}
			continue
		}
		rec, body, err := freshApply(t)
		if err != nil {
			return err
		}
		resp, id, err := pushForged(t, v0_1.PathApply, body, f)
		if err != nil {
			return err
		}
		if resp.Status != http.StatusOK {
			return t.fail(&Reply{Exchange: resp.Exchange}, "the connector refused a message with %s (status %d)", f.what, resp.Status)
		}
		answers := envelope.Answers{ConnectionID: t.Console.ConnectionID(), Keys: t.Console.connectorKeys}
		decoded, _, err := answers.VerifyAnswer(decode.OpApply, id, resp.Header, resp.Body)
		if err != nil {
			return t.fail(&Reply{Exchange: resp.Exchange}, "the answer to a message with %s fails a check of every answer: %v", f.what, err)
		}
		var a v0_1.ApplyResult
		if err := decode.Unmarshal(decoded, &a); err != nil || a.Outcome != decode.OutcomeApplied {
			return t.fail(&Reply{Exchange: resp.Exchange}, "a message with %s was not applied: outcome %q", f.what, a.Outcome)
		}
		t.Console.Book(rec)
	}
	return nil
}

// ---------------------------------------------------------------- gzipped answers

// announcesAfter returns the announcements the connector sent after the first n events.
func announcesAfter(t *T, n int) []Event {
	var out []Event
	for _, e := range t.Console.EventsFrom(n) {
		if strings.HasSuffix(e.Path, v0_1.PathManifest) {
			out = append(out, e)
		}
	}
	return out
}

// settledAfterAnnounce restarts the connector and waits for its first announcement,
// whose answer the script gives; it returns the announcements the connector sent
// while the suite then waited quietly.
func settledAfterAnnounce(t *T, script Script, quiet time.Duration) ([]Event, error) {
	announcedAndQuiet(t)
	n := t.Console.EventCount()
	t.Console.SetScript(script)
	defer t.Console.SetScript(Script{})
	if err := t.Driver.Restart(t.Ctx); err != nil {
		return nil, err
	}
	ok := t.Console.Await(t.Ctx, restartPatience, func([]Event) bool { return len(announcesAfter(t, n)) > 0 })
	if !ok {
		return nil, fmt.Errorf("the connector announced nothing after it was restarted")
	}
	t.Console.Settle(t.Ctx, quiet)
	return announcesAfter(t, n), nil
}

// gzippedAnswer serves a proxy's gzipped answers. Under push the answer to the
// announcement refuses the version and names the one the connector speaks, which the
// connector acts on by announcing under a new identifier once it has read the answer:
// a connector that cannot read a gzipped answer sends its first identifier again, or
// nothing. The case counts only what the connector announces after the answer was
// delivered to it: an announcement it sent for another reason, as one sent before the
// case began and sent again, is no sign that it read the answer.
func gzippedAnswer(t *T) error {
	if t.Config.Transport == Pull {
		// An item served in a gzipped feed answer is carried out.
		return pullForged(t, forgery{
			name: "gzipped-answer", what: "a gzipped answer signed over its uncoded bytes", accept: true,
			edit: func(m *forgedMsg) { m.Encoding = "gzip" },
		})
	}
	defer t.Console.SetScript(Script{})
	announcedAndQuiet(t)
	n := t.Console.EventCount()
	note := newRefusalNote()
	t.Console.SetScript(Script{
		AnnounceResult: refuseAnnouncement(decode.ProblemUnsupportedVersion, []string{v0_1.Version}, 1),
		Rewrite: func(path string, a *Answer) {
			if !strings.HasSuffix(path, v0_1.PathManifest) {
				return
			}
			note.rewrite(path, a)
			forgeAnswer(a, t.Console.ConnectionID(), t.Console.PrivateKey(), forgery{edit: func(m *forgedMsg) { m.Encoding = "gzip" }})
		},
		Delivered: note.delivered,
	})
	if err := t.Driver.Restart(t.Ctx); err != nil {
		return err
	}
	id, at, ok := note.await(t)
	if !ok {
		return announceFailure(t, n, "the connector announced nothing after it was restarted")
	}
	if !t.Console.Await(t.Ctx, patience, func([]Event) bool { others, _ := announcedAfter(t, n, id, at); return len(others) > 0 }) {
		if _, again := announcedAfter(t, n, id, at); again > 0 {
			return announceFailure(t, n, "the connector sent its announcement again under its first identifier after an answer through a proxy that gzipped it, as it does when it cannot read the answer")
		}
		return announceFailure(t, n, "the connector did not announce again under a new identifier on a gzipped refusal that names the version it speaks: it did not read the answer")
	}
	return nil
}

// ---------------------------------------------------------------- key_replaced

// keyReplaced rewrites an answer into a signed `key_replaced` whose `op` is answerOp.
func keyReplaced(t *T, a *Answer, answerOp string) {
	connection, key := t.Console.ConnectionID(), t.Console.PrivateKey()
	body, err := decode.Marshal(&v0_1.KeyReplaced{
		ProtocolVersion: v0_1.Version, ConnectionId: connection, Op: answerOp,
		InReplyTo: a.RequestID, Outcome: decode.OutcomeKeyReplaced, ReplacedAt: timestamppb.New(time.Now().Add(-time.Minute)),
	})
	if err != nil {
		return
	}
	m := newForged(connection, a.Header.Get("webhook-id"), key, body)
	h, _ := m.Headers()
	a.Header.Set("webhook-id", h.ID)
	a.Header.Set("webhook-timestamp", h.Timestamp)
	a.Header.Set("webhook-signature", h.Signature)
	a.Status, a.Body = http.StatusOK, body
}

// afterKeyReplaced pairs the connector again once a case answered it `key_replaced`,
// since a correct connector then sends nothing more until it is paired again, and
// returns the case's error, or the pairing's.
func afterKeyReplaced(t *T, err error) error {
	t.Console.SetScript(Script{})
	if perr := pairAgain(t); err == nil && perr != nil {
		return fmt.Errorf("after the case the connector did not pair again: %w", perr)
	}
	return err
}

func keyReplacedNotRetried(t *T) error {
	events, err := settledAfterAnnounce(t, Script{Rewrite: func(path string, a *Answer) {
		if strings.HasSuffix(path, v0_1.PathManifest) {
			keyReplaced(t, a, decode.OpAnnounceResult)
		}
	}}, 4*time.Second)
	if err != nil {
		return afterKeyReplaced(t, err)
	}
	if len(events) > 1 {
		return afterKeyReplaced(t, fmt.Errorf("the connector sent its announcement %d times after it was answered key_replaced", len(events)))
	}
	// What the connector shows its operator is its own: the suite sees the lack of a retry.
	return afterKeyReplaced(t, nil)
}

// keyReplacedEndsTheKey answers a pull connector's poll of the feed `key_replaced` and
// checks that nothing more comes from the connector, on any endpoint, for the window of
// keyEndedAfter: the answer ends the key for the whole connection, and a connector that
// stopped only that poll polls again, under a new identifier, with the same key, at once
// or after a wait of its own.
func keyReplacedEndsTheKey(t *T) error {
	if err := only(t, Pull); err != nil {
		return err
	}
	return keyEndedAfter(t, v0_1.PathFeed, decode.OpFeed, "poll of the feed", nil, false, false)
}

// firstBegunAfter returns the first request that began after at. A request that began
// before at was sent before the connector could have read what was delivered at at, and
// one that finished after it, as a long upload does, is no later activity.
func firstBegunAfter(events []Event, at time.Time) (Event, bool) {
	for _, e := range events {
		if e.Began.After(at) {
			return e, true
		}
	}
	return Event{}, false
}

// ---------------------------------------------------------------- the requests the connector signs

var pathOps = map[string]string{
	v0_1.PathManifest:    decode.OpAnnounce,
	v0_1.PathFeed:        decode.OpFeed,
	v0_1.PathFeedAnswers: decode.OpFeedAnswer,
	v0_1.PathRecords:     decode.OpFullRead,
	v0_1.PathPair:        decode.OpPair,
}

func opOfPath(path string) string {
	if op, ok := pathOps[path]; ok {
		return op
	}
	// The pair call under pull names its connection in the path.
	if strings.HasPrefix(path, v0_1.PathPair+"/") {
		return decode.OpPair
	}
	return ""
}

func requestsVerify(t *T) error {
	events := t.Console.SinceLastPairing()
	if len(events) == 0 {
		n := t.Console.EventCount()
		if err := t.Driver.Restart(t.Ctx); err != nil {
			return err
		}
		t.Console.Await(t.Ctx, 20*time.Second, func([]Event) bool { return t.Console.EventCount() > n })
		events = t.Console.EventsFrom(n)
	}
	if len(events) == 0 {
		return fmt.Errorf("the connector sent no request the suite could check")
	}
	key := t.Console.ConnectorKey()
	connection := t.Console.ConnectionID()
	for _, e := range events {
		op := opOfPath(e.Path)
		if op == "" {
			continue
		}
		where := fmt.Sprintf("the request to %s", e.Path)
		fail := func(format string, args ...any) error {
			return &Failure{Message: where + " " + fmt.Sprintf(format, args...), Sent: e.Body}
		}
		keys := sign.Keys{key}
		if op == decode.OpPair {
			var p v0_1.Pair
			if err := decode.Unmarshal(e.Body, &p); err != nil {
				return fail("does not decode: %v", err)
			}
			pub, err := sign.DecodeKey(p.CallerKey)
			if err != nil {
				return fail("carries no caller_key: %v", err)
			}
			keys = sign.Keys{pub}
		}
		if err := keys.Verify(sign.Message{
			ConnectionID: connection, WebhookID: e.ID, Timestamp: e.Timestamp, Signature: e.Signature, Body: e.Body,
		}, e.At); err != nil {
			return fail("is not signed as spec/signatures.md says: %v", err)
		}
		var head struct {
			Version      string `json:"protocol_version"`
			ConnectionID string `json:"connection_id"`
			Op           string `json:"op"`
		}
		if err := json.Unmarshal(e.Body, &head); err != nil {
			return fail("is not JSON: %v", err)
		}
		if head.ConnectionID != connection || head.Op != op {
			return fail("names connection %q and operation %q, not %q and %q", head.ConnectionID, head.Op, connection, op)
		}
		want, _ := envelope.Major(v0_1.Version)
		if major, ok := envelope.Major(head.Version); !ok || major != want {
			return fail("names version %q", head.Version)
		}
		if bytes.Contains(e.Body, []byte(`"webhook_id"`)) || bytes.Contains(e.Body, []byte(`"message_id"`)) {
			return fail("carries the message identifier in its body")
		}
	}
	return nil
}

// ---------------------------------------------------------------- answers

func answersNameTheRequest(t *T) error {
	rec, body, err := freshApply(t)
	if err != nil {
		return err
	}
	check := func(what, id string, rep *Reply) error {
		if !rep.Answered {
			return t.fail(rep, "the connector gave no answer to %s", what)
		}
		var head struct {
			InReplyTo string `json:"in_reply_to"`
		}
		if err := json.Unmarshal(rep.Raw, &head); err != nil || head.InReplyTo != id {
			return t.fail(rep, "the answer to %s names %q, not the request %q", what, head.InReplyTo, id)
		}
		return nil
	}
	id := recordID(rec)
	rep, err := t.SendID(id, decode.OpApply, body, patience)
	if err != nil {
		return err
	}
	if err := check("a record", id, rep); err != nil {
		return err
	}
	t.Console.Book(rec)
	rbBody, err := decode.Marshal(&v0_1.ReadBack{
		ProtocolVersion: v0_1.Version, ConnectionId: t.Console.ConnectionID(), Op: decode.OpReadBack, Limit: 10,
	})
	if err != nil {
		return err
	}
	id = newID()
	if rep, err = t.SendID(id, decode.OpReadBack, rbBody, patience); err != nil {
		return err
	}
	if err := check("a read-back request", id, rep); err != nil {
		return err
	}
	fgBody, err := decode.Marshal(&v0_1.Forget{
		ProtocolVersion: v0_1.Version, ConnectionId: t.Console.ConnectionID(), Op: decode.OpForget,
		Recipient: t.recipient(decode.RecipientPerson),
	})
	if err != nil {
		return err
	}
	id = newID()
	if rep, err = t.SendID(id, decode.OpForget, fgBody, patience); err != nil {
		return err
	}
	return check("a forget", id, rep)
}

func repeatedWebhookID(t *T) error {
	rec, body, err := freshApply(t)
	if err != nil {
		return err
	}
	id := recordID(rec)
	for i := 1; i <= 2; i++ {
		rep, err := t.SendID(id, decode.OpApply, body, patience)
		if err != nil {
			return err
		}
		if !rep.Answered {
			return t.fail(rep, "the connector gave no answer to the %s time the message %s was sent", ordinal(i), id)
		}
		if rep.Outcome != decode.OutcomeApplied {
			return t.fail(rep, "the %s time the message %s was sent the connector answered %q", ordinal(i), id, rep.Outcome)
		}
		t.Console.Settle(t.Ctx, 1100*time.Millisecond) // the second send is signed afresh, at another second
	}
	t.Console.Book(rec)
	return nil
}

func ordinal(i int) string {
	if i == 1 {
		return "first"
	}
	return "second"
}

// ---------------------------------------------------------------- the vectors

func signatureVectors(t *T) error {
	vs, err := loadSignatureVectors()
	if err != nil {
		return err
	}
	for _, v := range vs {
		accepted, err := verifyVector(v)
		if err != nil {
			return err
		}
		if accepted != (v.Verdict == "valid") {
			return fmt.Errorf("the suite's own verification reads the signature vector %q as %v, and the vectors say %s", v.Name, accepted, v.Verdict)
		}
	}
	return nil
}
