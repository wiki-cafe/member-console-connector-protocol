// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/protocol/v0_1/envelope"
	"membcons.dev/connector/sign"
)

// The cases of key_replaced that end a key (spec/signatures.md, "A signature by a
// replaced key"): the console answers one request of the connector key_replaced, and the
// connector sends nothing more under that key, on any endpoint, under either transport,
// and after a restart.
// keyEndingCases are the cases of key_replaced that end a key and are not the feed's poll:
// the group registers them with its own, before the cases of forged messages, which leave
// the connector time to finish a full read that a pairing again began, where the connector
// reads every record then.
func keyEndingCases() []Case {
	var cases []Case
	for _, k := range keyEndings {
		cases = append(cases, Case{
			ID: "protocol-signatures/" + k.name, Group: ProtocolSignatures,
			Run: func(t *T) error { return k.run(t) },
		})
	}
	return append(cases, Case{
		ID: "protocol-signatures/key-replaced-push-connector-answers-503-until-paired-again", Group: ProtocolSignatures,
		Run: endedKeyAnswers503,
	})
}

// keyEndedWindow is how long a case watches a connector whose key a `key_replaced` answer
// ended: a connector that waits its own wait before it sends under that key, which grows
// from a second and is sixteen after four attempts, is seen to send under it, also on a
// machine slow enough to delay its request by seconds, and the cases do not wait the
// five minutes a wait can come to.
const keyEndedWindow = 20 * time.Second

// keyEndedGrace is how long after the answer was delivered a request may begin and not
// count: the connector reads the answer and ends the key, and a request of another loop
// of the connector may begin in between.
const keyEndedGrace = 250 * time.Millisecond

// keyEndedRead is how long the connector is given to read the answer and end its key
// before a case restarts it.
const keyEndedRead = 2 * time.Second

// keyEnding is a case of a key ended by `key_replaced`.
type keyEnding struct {
	// name is the case's name.
	name string
	// transport is the transport the case is about, empty for either.
	transport string
	// path and op are the request the console answers key_replaced: the first one to the
	// path after the case begins.
	path, op string
	// what names the request in a failure.
	what string
	// provoke makes the connector send the request, nil when it sends it of itself.
	provoke func(t *T) error
	// restart restarts the connector after the answer, and the window runs on.
	restart bool
	// afterPairing is set when provoke pairs the connector again: the console answers only a
	// request signed under the key the console holds once it pinned the key of that pairing,
	// so that the key the answer ends is the key the connector holds once paired and no
	// pairing follows it.
	afterPairing bool
}

// keyEndings are the cases of key_replaced that end a key and are not the feed's poll, which
// protocol-signatures/key-replaced-ends-the-key-on-every-endpoint answers under pull.
var keyEndings = []keyEnding{
	{
		name: "key-replaced-on-the-announcement-ends-the-key", path: v0_1.PathManifest, op: decode.OpAnnounce,
		what: "announcement", provoke: func(t *T) error { return t.Driver.Restart(t.Ctx) },
	},
	{
		name: "key-replaced-on-a-page-of-the-full-read-ends-the-key", path: v0_1.PathRecords, op: decode.OpFullRead,
		what: "request of the full read", provoke: readsEveryRecordAgain, afterPairing: true,
	},
	{
		name: "key-replaced-on-an-answer-to-a-feed-item-ends-the-key", transport: Pull, path: v0_1.PathFeedAnswers, op: decode.OpFeedAnswer,
		what: "answer to a feed item", provoke: offersAnItem,
	},
	{
		name: "key-replaced-ends-the-key-across-a-restart", path: v0_1.PathManifest, op: decode.OpAnnounce,
		what: "announcement", provoke: func(t *T) error { return t.Driver.Restart(t.Ctx) }, restart: true,
	},
}

// readsEveryRecordAgain makes the connector read every record: it loses its store and is
// paired again, under either transport, as the specification asks of a connector that reads
// every record again after a lost store (spec/transports.md, "The paged full read"). A
// connector that keeps its store across a pairing again is not asked to read.
func readsEveryRecordAgain(t *T) error {
	_, err := readAgain(t)
	return err
}

// offersAnItem offers a pull connector a record to carry out, which it answers at the
// feed's answers.
func offersAnItem(t *T) error {
	rec, body, err := freshApply(t)
	if err != nil {
		return err
	}
	raw, _, err := pullItem(decode.OpApply, recordID(rec), body)
	if err != nil {
		return err
	}
	reply := t.Console.Offer(&v0_1.FeedItem{Id: recordID(rec), Op: decode.OpApply}, raw, "")
	go func() {
		select {
		case <-reply:
			t.Console.Book(rec)
		case <-time.After(patience):
			t.Console.Withdraw(recordID(rec))
		case <-t.Ctx.Done():
		}
	}()
	return nil
}

// run answers the first request the connector sends to the case's path key_replaced, and
// checks that no request begins after it for keyEndedWindow, restarting the connector
// first when the case does.
func (k keyEnding) run(t *T) error {
	if k.transport != "" {
		if err := only(t, k.transport); err != nil {
			return err
		}
	}
	return keyEndedAfter(t, k.path, k.op, k.what, k.provoke, k.restart, k.afterPairing)
}

// keyAnswer is what a `key_replaced` answer left the case with: how many requests the
// console had received before it, when it was delivered, the key it ended, and that key's
// position among the keys the console pinned for the connection, counted from 1.
type keyAnswer struct {
	n        int
	at       time.Time
	key      ed25519.PublicKey
	position int
}

// answerKeyReplaced answers the first request the connector sends to path key_replaced,
// whose answer names op, once the connector is made to send it by provoke. A request the
// connector signed before it read the answer is not one the answer ended, and may reach
// the console after it, as a long upload does. So the case lets the exchanges in flight
// end before it answers, and counts as sent after the answer only a request that began
// after the answer was delivered: written and flushed to the connection, which is the
// earliest the connector can have read it. The script stays until the case sets another.
//
// The answer ends the key the answered request was signed under, which the case takes
// from the request's signature. A provoke that pairs the connector again, afterPairing,
// gives the connector another key, and a connector that is restarted to show the code
// resumes a read it had not finished under the key it still holds, so that a request to
// the path may come before the pairing, or while the console is still reading the answer to
// its pairing call, and be answered after the console pinned the new key: the console
// answers only a request signed under the key it holds once that key is pinned, and lets
// any other through. The answer then ends the key the connector holds once paired, which
// no pairing follows. The count of keyEndedAfter leaves out, besides, a request signed under
// a key pinned after the ended one that began after the console pinned it, which is the
// connector sending as the rule says it may once it is paired again.
//
// The case first waits, under push, until the connector has announced since it was paired,
// then, when a full read has begun, until it has served its last page, which a slow connector
// spreads over more than any stretch of quiet, and then until its requests end.
// The waits narrow the race of a connector that carries out the records of a page after
// the last page is served, so that it may still be reading when the case begins, and do
// not close it.
//
// A pull connector announces in the call that pairs it, which is the first request since
// the pairing, so that it has announced when the case begins. A push connector announces
// once it is paired, and a case that begins before that first announcement has reached
// the console finds nothing in flight to wait for, so that the announcement is the first
// request to the path and the script answers it key_replaced. A provoke that restarts the
// connector ends the process that sent it in the same moment, and a process ended with
// the answer in flight has read nothing: the key is not ended, the connector sends
// nothing under it, and a connector that would send under it after a wait is not seen to.
// The wait is one of events, not of time, so that how long the connector takes to
// announce does not decide it.
//
// The case tells t.keyAnswered, when a test set it, which answer it gave and how many
// requests to the path it let through before it.
func answerKeyReplaced(t *T, path, op, what string, provoke func(t *T) error, afterPairing bool) (keyAnswer, error) {
	var none keyAnswer
	if t.Config.Transport == Push {
		t.Console.Await(t.Ctx, restartPatience, func([]Event) bool {
			for _, e := range t.Console.SinceLastPairing() {
				if strings.HasSuffix(e.Path, v0_1.PathManifest) {
					return true
				}
			}
			return false
		})
	}
	if !t.Console.AwaitFullReadEnd(t.Ctx, 30*time.Second) {
		return none, fmt.Errorf("the connector's full read, begun before the case, did not reach its last page within 30 seconds, so that the case could answer its %s key_replaced with nothing else in flight", what)
	}
	if !t.Console.AwaitQuiet(t.Ctx, 30*time.Second, 500*time.Millisecond, v0_1.PathFeed) {
		return none, fmt.Errorf("the connector's requests did not end within 30 seconds, so that the case could answer its %s key_replaced with nothing else in flight", what)
	}
	var (
		mu         sync.Mutex
		answered   string
		delivered  time.Time
		got        keyAnswer
		letThrough int
	)
	// result is what the case has of the answer so far, read under the lock that a late call
	// of the script takes to write it.
	result := func() keyAnswer {
		mu.Lock()
		defer mu.Unlock()
		out := got
		out.at = delivered
		return out
	}
	done := make(chan struct{})
	got.n = t.Console.EventCount()
	pinsBefore := t.Console.Pins()
	t.Console.SetScript(Script{
		Rewrite: func(p string, a *Answer) {
			if !strings.HasSuffix(p, path) {
				return
			}
			paired := !afterPairing || (t.Console.Pins() > pinsBefore && signedUnderCurrentKey(t, a.RequestID))
			mu.Lock()
			defer mu.Unlock()
			if answered != "" {
				return
			}
			if !paired {
				letThrough++
				return
			}
			keyReplaced(t, a, envelope.AnswerOps(op)[0])
			answered = a.RequestID
			got.key, got.position = endedKey(t, a.RequestID)
		},
		Delivered: func(p string, a *Answer) {
			mu.Lock()
			defer mu.Unlock()
			if answered == "" || a.RequestID != answered || !delivered.IsZero() {
				return
			}
			delivered = time.Now()
			close(done)
		},
	})
	if provoke != nil {
		if err := provoke(t); err != nil {
			return result(), err
		}
	}
	select {
	case <-done:
	case <-time.After(patience):
		return result(), fmt.Errorf("the connector sent no %s within %v", what, patience)
	case <-t.Ctx.Done():
		return result(), t.Ctx.Err()
	}
	ans := result()
	if t.keyAnswered != nil {
		mu.Lock()
		skipped := letThrough
		mu.Unlock()
		t.keyAnswered(ans, skipped)
	}
	return ans, nil
}

// signedUnderCurrentKey says whether the latest request of the identifier is signed under the
// key the console holds.
func signedUnderCurrentKey(t *T, id string) bool {
	events := t.Console.Events()
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].ID == id {
			return signedUnder(t.Console.ConnectionID(), t.Console.ConnectorKey(), events[i])
		}
	}
	return false
}

// keyEndedAfter is the check of a key ended by `key_replaced`: no request signed under that
// key begins after the answer for keyEndedWindow, though the connector is restarted when the
// case says so. A request signed under a key the console pinned after the ended one that
// began after the console pinned it is the connector sending once it is paired again, which
// the rule allows; a request signed under the ended key, under a key before the console
// pinned it, or under no key the console pinned counts.
func keyEndedAfter(t *T, path, op, what string, provoke func(t *T) error, restart, afterPairing bool) error {
	ans, err := answerKeyReplaced(t, path, op, what, provoke, afterPairing)
	if err != nil {
		return afterKeyReplaced(t, err)
	}
	if restart {
		// The connector reads the answer and ends its key before it is stopped.
		t.Console.Settle(t.Ctx, keyEndedRead)
		if err := t.Driver.Restart(t.Ctx); err != nil {
			return afterKeyReplaced(t, err)
		}
	}
	t.Console.Settle(t.Ctx, time.Until(ans.at.Add(keyEndedWindow)))
	pins := t.Console.KeyPins()
	events := notOfALaterPairing(t.Console.ConnectionID(), ans.key, pins[min(ans.position, len(pins)):], t.Console.EventsFrom(ans.n))
	if e, ok := firstBegunAfter(events, ans.at.Add(keyEndedGrace)); ok {
		after := "its " + what + " was answered key_replaced"
		if restart {
			after += " and it was restarted"
		}
		return afterKeyReplaced(t, &Failure{
			Message: fmt.Sprintf("the connector sent a request to %s %v after %s: the answer ends the key for the whole connection, on every endpoint, until the connector is paired again", e.Path, e.Began.Sub(ans.at).Round(time.Millisecond), after),
			Sent:    e.Body,
		})
	}
	return afterKeyReplaced(t, nil)
}

// endedKey returns the key the request of the identifier was signed under, and its position
// among the keys the console pinned for the connection, counted from 1: the latest key the
// console pinned that the request's signature verifies under, and the key the console holds
// now, at its position, if none does.
func endedKey(t *T, id string) (ed25519.PublicKey, int) {
	keys := t.Console.KeysHad()
	events := t.Console.Events()
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].ID != id {
			continue
		}
		for j := len(keys) - 1; j >= 0; j-- {
			if signedUnder(t.Console.ConnectionID(), keys[j], events[i]) {
				return keys[j], j + 1
			}
		}
		break
	}
	return t.Console.ConnectorKey(), len(keys)
}

// notOfALaterPairing drops from the requests those that are signed under a key the console
// pinned after the one the answer ended, in later, and are not signed under the ended key: the
// requests that began after the console pinned the key, and any pairing call signed under a
// later key, whenever it began, since a pull connector's pairing call begins before the console,
// which pins inside the call, pins the key it carries. A push connector's requests do not begin
// before the console pinned its key: the console holds those that arrive while it reads the
// answer to its pairing call until it pinned the key. What is left is each request that is
// signed under the ended key, one that began before the console pinned the key it is signed
// under and is no pairing call, as a connector does that signs with the key of a code before
// the code is proved, and one signed under no key the console pinned, as a request without a
// signature is.
func notOfALaterPairing(connection string, ended ed25519.PublicKey, later []KeyPin, events []Event) []Event {
	var out []Event
	for _, e := range events {
		if !signedUnder(connection, ended, e) {
			again := false
			for _, k := range later {
				again = again || ((e.Began.After(k.At) || opOfPath(e.Path) == decode.OpPair) && signedUnder(connection, k.Key, e))
			}
			if again {
				continue
			}
		}
		out = append(out, e)
	}
	return out
}

// signedUnder says whether the request's signature verifies under key as
// spec/signatures.md has it: over the connection, the identifier, the timestamp and the
// body as the console read it. A pairing call under pull is signed under the key its body
// names as the caller's, and is under no other.
func signedUnder(connection string, key ed25519.PublicKey, e Event) bool {
	if len(key) == 0 {
		return false
	}
	if opOfPath(e.Path) == decode.OpPair {
		var p struct {
			CallerKey string `json:"caller_key"`
		}
		if json.Unmarshal(e.Body, &p) != nil {
			return false
		}
		pub, err := sign.DecodeKey(p.CallerKey)
		if err != nil {
			return false
		}
		if !pub.Equal(key) {
			return false
		}
	}
	return sign.Keys{key}.Verify(sign.Message{
		ConnectionID: connection, WebhookID: e.ID, Timestamp: e.Timestamp, Signature: e.Signature, Body: e.Body,
	}, e.At) == nil
}

// endedKeyAnswers503 ends a push connector's key, by answering its announcement
// `key_replaced`, and sends it each call of the console, signed by the console's key: the
// connector signs no answer under an ended key, and answers each call whose signature
// verifies with HTTP status 503, which the console reads as no answer, and one whose
// signature does not verify with the refusal, 401, it gets on any connector. Once the connector is paired again the console sends
// the same apply again, under the same identifier, and it is applied.
func endedKeyAnswers503(t *T) error {
	if err := only(t, Push); err != nil {
		return err
	}
	rec, applyBody, err := freshApply(t)
	if err != nil {
		return err
	}
	readBack, err := decode.Marshal(&v0_1.ReadBack{
		ProtocolVersion: v0_1.Version, ConnectionId: t.Console.ConnectionID(), Op: decode.OpReadBack, Limit: 10,
	})
	if err != nil {
		return err
	}
	forget, err := decode.Marshal(&v0_1.Forget{
		ProtocolVersion: v0_1.Version, ConnectionId: t.Console.ConnectionID(), Op: decode.OpForget, Recipient: rec.Recipient,
	})
	if err != nil {
		return err
	}
	if _, err := answerKeyReplaced(t, v0_1.PathManifest, decode.OpAnnounce, "announcement", func(t *T) error { return t.Driver.Restart(t.Ctx) }, false); err != nil {
		return afterKeyReplaced(t, err)
	}
	// The connector reads the answer and ends its key before it is called.
	t.Console.Settle(t.Ctx, keyEndedRead)
	applyID := recordID(rec)
	for _, c := range []struct {
		what, path, id string
		body           []byte
	}{
		{"an apply", v0_1.PathApply, applyID, applyBody},
		{"a read-back request", v0_1.PathReadBack, newID(), readBack},
		{"a forget", v0_1.PathForget, newID(), forget},
	} {
		resp, err := t.Push.SendRaw(t.Ctx, c.path, c.id, c.body)
		if err != nil {
			return afterKeyReplaced(t, fmt.Errorf("the connector could not be reached: %w", err))
		}
		t.Record(resp.Exchange.Sent, resp.Exchange.Received)
		if resp.Status != http.StatusServiceUnavailable {
			return afterKeyReplaced(t, &Failure{
				Message: fmt.Sprintf("the connector answered %s of the console, signed by the console's key, with HTTP status %d after its key was ended by key_replaced and while it was not paired again, not 503, which the console reads as no answer and sends again", c.what, resp.Status),
				Sent:    resp.Exchange.Sent, Received: resp.Exchange.Received,
			})
		}
	}
	// A call whose signature does not verify is refused as on any connector, with 401: the
	// connector checks the signature before it answers for its ended key.
	unverified, err := t.Push.SendRawAs(t.Ctx, v0_1.PathApply, newID(), applyBody, randomKey())
	if err != nil {
		return afterKeyReplaced(t, fmt.Errorf("the connector could not be reached: %w", err))
	}
	t.Record(unverified.Exchange.Sent, unverified.Exchange.Received)
	if err := refusalKind(t, unverified, forgery{
		what:   "a signature by a key the connection never had, after its key was ended by key_replaced and while it was not paired again",
		status: http.StatusUnauthorized, code: "unauthenticated",
	}); err != nil {
		return afterKeyReplaced(t, err)
	}
	if unverified.Header.Get("WWW-Authenticate") != envelope.Challenge {
		return afterKeyReplaced(t, t.fail(&Reply{Exchange: unverified.Exchange}, "the connector refused a call whose signature does not verify, after its key was ended by key_replaced, with no WWW-Authenticate header %q, which every 401 carries", envelope.Challenge))
	}
	if err := afterKeyReplaced(t, nil); err != nil {
		return err
	}
	resp, err := t.Push.SendRaw(t.Ctx, v0_1.PathApply, applyID, applyBody)
	if err != nil {
		return fmt.Errorf("the connector could not be reached: %w", err)
	}
	if resp.Status != http.StatusOK {
		return t.fail(&Reply{Exchange: resp.Exchange}, "the connector, paired again, answered the apply the console sent again with HTTP status %d", resp.Status)
	}
	answers := envelope.Answers{ConnectionID: t.Console.ConnectionID(), Keys: t.Console.connectorKeys}
	decoded, _, err := answers.VerifyAnswer(decode.OpApply, applyID, resp.Header, resp.Body)
	if err != nil {
		return t.fail(&Reply{Exchange: resp.Exchange}, "the connector, paired again, answered the apply the console sent again with an answer that fails a check of every answer: %v", err)
	}
	var a v0_1.ApplyResult
	if err := decode.Unmarshal(decoded, &a); err != nil || a.Outcome != decode.OutcomeApplied {
		return t.fail(&Reply{Exchange: resp.Exchange}, "the connector, paired again, did not apply the record the console sent again: outcome %q", a.Outcome)
	}
	t.Console.Book(rec)
	return nil
}
