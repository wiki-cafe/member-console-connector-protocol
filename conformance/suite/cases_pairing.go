// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"membcons.dev/connector/pairing"
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/protocol/v0_1/envelope"
	"membcons.dev/connector/retry"
	"membcons.dev/connector/sign"
)

// The cases of the group connector-pairing (spec/pairing.md), with the suite playing
// the console. Under push the suite is the side that makes the first call and a case
// that needs a code the connector has not yet ended reads a further one; under pull the
// suite makes the code and is the side that answers. A case that breaks a pairing
// pairs again before it ends, so that the cases after it find the connector paired.
func init() {
	for _, c := range []Case{
		{ID: "connector-pairing/answer-proves-the-code", Group: ConnectorPairing, Run: answerProvesTheCode},
		{ID: "connector-pairing/repeated-first-call-answered-again", Group: ConnectorPairing, Run: repeatedFirstCall},
		{ID: "connector-pairing/wrong-proof-answered-bare-and-sixth-proof-no-code", Group: ConnectorPairing, Run: wrongProofsEndTheCode},
		{ID: "connector-pairing/malformed-pair-answered-400-and-code-stays-live", Group: ConnectorPairing, Run: malformedPair},
		{ID: "connector-pairing/console-base-not-https-answered-400-and-code-stays-live", Group: ConnectorPairing, Run: consoleBaseNotHTTPS},
		{ID: "connector-pairing/restart-keeps-its-key", Group: ConnectorPairing, Run: restartKeepsItsKey},
		{ID: "connector-pairing/second-key-pins-neither", Group: ConnectorPairing, Run: secondKeyPinsNeither},
		{ID: "connector-pairing/store-lost-paired-again-same-counts", Group: ConnectorPairing, Run: storeLostPairedAgain},
		{ID: "connector-pairing/code-forms-pair", Group: ConnectorPairing, Run: codeFormsPair},
		{ID: "connector-pairing/short-code-or-u-sends-no-proof", Group: ConnectorPairing, Run: shortCodeSendsNoProof},
		{ID: "connector-pairing/wrong-proof-pins-nothing", Group: ConnectorPairing, Run: wrongProofPinsNothing},
		{ID: "connector-pairing/proof-under-other-key-pins-nothing", Group: ConnectorPairing, Run: proofUnderOtherKey},
		{ID: "connector-pairing/wrong-answer-proof-pins-nothing", Group: ConnectorPairing, Run: wrongAnswerProof},
		{ID: "connector-pairing/second-key-first-drops-the-console-key", Group: ConnectorPairing, Run: secondKeyFirst},
		{ID: "connector-pairing/lost-answer-retried-under-the-same-key", Group: ConnectorPairing, Run: lostAnswerRetried},
		{ID: "connector-pairing/each-new-code-proved-under-a-new-key", Group: ConnectorPairing, Run: newCodeNewKey},
		{ID: "connector-pairing/unaccepted-authority-pairs-nothing", Group: ConnectorPairing, Run: unacceptedAuthority},
		{ID: "connector-pairing/second-connection-applies-nothing-from-the-first", Group: ConnectorPairing, Run: secondConnection},
		{ID: "connector-pairing/code-given-again-after-a-restart-is-proved-under-its-first-key", Group: ConnectorPairing, Run: codeGivenAgainAfterARestart},
		{ID: "connector-pairing/pairing-call-unanswered-six-times-keeps-its-identifier", Group: ConnectorPairing, Run: pairingCallPastSixAttempts},
	} {
		Register(c)
	}
}

func pushOnly(t *T) error {
	if t.Config.Transport != Push {
		return fmt.Errorf("%w: the case is about the code a push connector shows", ErrNotApplicable)
	}
	return nil
}

func pullOnly(t *T) error {
	if t.Config.Transport != Pull {
		return fmt.Errorf("%w: the case is about the code a pull console shows", ErrNotApplicable)
	}
	return nil
}

// ---------------------------------------------------------------- push: the calls

type pairReply struct {
	Resp   Response
	Status int
	Body   map[string]any
}

func (r *pairReply) outcome() string {
	s, _ := r.Body["outcome"].(string)
	return s
}

func (r *pairReply) has(member string) bool {
	_, ok := r.Body[member]
	return ok
}

// pairCall sends a `pair` to a push connector, signed by key, with a proof of secret
// over key and the connection identifier. mutate changes the body's members before it
// is sent.
func pairCall(t *T, secret string, key ed25519.PrivateKey, mutate func(map[string]any)) (*pairReply, error) {
	id := t.Console.ConnectionID()
	k, err := pairing.DeriveKey(secret, id)
	if err != nil {
		return nil, err
	}
	pub := key.Public().(ed25519.PublicKey)
	raw, err := decode.Marshal(&v0_1.Pair{
		ProtocolVersion: v0_1.Version, ConnectionId: id, Op: decode.OpPair,
		CallerKey: pairing.EncodeKey(pub), Proof: pairing.CallerProof(k, pub, id), ConsoleBase: t.Console.Base,
	})
	if err != nil {
		return nil, err
	}
	if mutate != nil {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, err
		}
		mutate(m)
		if raw, err = json.Marshal(m); err != nil {
			return nil, err
		}
	}
	resp, err := t.Push.SendRawAs(t.Ctx, v0_1.PathPair, newID(), raw, key)
	out := &pairReply{Resp: resp, Status: resp.Status}
	t.Record(resp.Exchange.Sent, resp.Exchange.Received)
	if err != nil {
		return out, fmt.Errorf("the connector could not be reached: %w", err)
	}
	if resp.Status == http.StatusOK {
		if err := json.Unmarshal(resp.Body, &out.Body); err != nil {
			return out, fmt.Errorf("the answer to a pair is not JSON: %w", err)
		}
	}
	return out, nil
}

// liveCode returns the secret of a code the connector shows that no proof has verified
// under and five failed proofs have not ended.
func liveCode(t *T) (string, error) { return t.Codes.Live(t.Ctx, t.ID) }

func randomKey() ed25519.PrivateKey {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic("suite: no randomness: " + err.Error())
	}
	return k
}

// rePair pairs a push connector again with a code the connector shows, as the
// console, onto the connection it plays, and returns once the connector has announced
// itself: it announces once it is paired, and the announcement begins after the answer to
// the call that paired it. A case that counts or answers requests after the pairing would
// otherwise take that announcement for one its own restart caused, since a console that
// waits for quiet sees nothing in flight in the time between the answer and the request.
// A connector that announces nothing is left to the cases that check it.
func rePair(t *T) error {
	secret, err := liveCode(t)
	if err != nil {
		return err
	}
	n := t.Console.EventCount()
	res, err := t.Push.Pair(t.Ctx, secret)
	if err != nil || !res.Paired {
		return fmt.Errorf("the connector did not pair again: %v", err)
	}
	t.Codes.Ended()
	t.Console.Await(t.Ctx, 30*time.Second, func([]Event) bool { return len(announcesAfter(t, n)) > 0 })
	return nil
}

// pairPullAgain gives a pull connector a new code of the console it plays and waits for
// its pairing.
func pairPullAgain(t *T) error {
	before := t.Console.Pairings()
	code, err := t.Console.NewPullCode()
	if err != nil {
		return err
	}
	if err := t.Driver.GivePullCode(t.Ctx, code); err != nil {
		return fmt.Errorf("the connector refused a code: %w", err)
	}
	return awaitPairing(t, before)
}

func awaitPairing(t *T, before int) error {
	ok := t.Console.Await(t.Ctx, 15*time.Second, func([]Event) bool { return t.Console.Pairings() > before })
	if !ok {
		return fmt.Errorf("the connector did not pair with the code it was given")
	}
	// A pull connector is paired for the cases after it once it reads the feed.
	n := t.Console.EventCount()
	t.Console.Await(t.Ctx, 5*time.Second, func(events []Event) bool {
		for _, e := range events[min(n, len(events)):] {
			if strings.HasSuffix(e.Path, v0_1.PathFeed) {
				return true
			}
		}
		return false
	})
	return nil
}

// newCodeNewKey pairs the connector again with a new code, twice, and checks the key each
// new code was proved under is none of the keys the connection has had: a connector makes a
// new key for each new code it proves, and a pairing again therefore binds a key the
// connection never had (spec/pairing.md). Two pairings show a connector that goes back to
// the key it had before its current one, which the first may be the connector's own current
// key.
func newCodeNewKey(t *T) error {
	if t.Console.ConnectorKey() == nil {
		return fmt.Errorf("the console holds no key of the connector")
	}
	for i := 1; i <= 2; i++ {
		had := t.Console.KeysHad()
		seen, err := pairAgainSeen(t)
		if err != nil {
			return err
		}
		after := t.Console.ConnectorKey()
		for j, k := range had {
			switch {
			case !after.Equal(k):
			case j == len(had)-1:
				return &Failure{
					Message: fmt.Sprintf("the connector proved a new code under the key it was paired with, %s: a connector makes a new key for each new code it proves", sign.EncodeKey(after)),
					Sent:    seen.Sent, Received: seen.Received,
				}
			default:
				return &Failure{
					Message: fmt.Sprintf("the connector proved a new code under %s, a key the connection had before the key it was paired with: a pairing again binds a key the connection never had", sign.EncodeKey(after)),
					Sent:    seen.Sent, Received: seen.Received,
				}
			}
		}
	}
	return nil
}

// pairAgainSeen pairs the connector again as pairAgain does, and returns the exchange of
// the pairing: under push the console's call and the connector's answer, under pull the
// connector's call.
func pairAgainSeen(t *T) (Exchange, error) {
	if t.Config.Transport == Push {
		secret, err := liveCode(t)
		if err != nil {
			return Exchange{}, err
		}
		res, err := t.Push.Pair(t.Ctx, secret)
		if err != nil || !res.Paired {
			return res.Exchange, fmt.Errorf("the connector did not pair again: %v", err)
		}
		t.Codes.Ended()
		return res.Exchange, nil
	}
	n := t.Console.EventCount()
	err := pairPullAgain(t)
	var seen Exchange
	for _, e := range t.Console.EventsFrom(n) {
		if strings.Contains(e.Path, v0_1.PathPair) {
			seen = Exchange{Sent: e.Body}
		}
	}
	return seen, err
}

// pairAgain pairs the connector again under either transport.
func pairAgain(t *T) error {
	if t.Config.Transport == Push {
		return rePair(t)
	}
	return pairPullAgain(t)
}

// ---------------------------------------------------------------- push cases

// freshProof pairs the connector with a code it shows now, so that the code is proved
// and still checked; a restart ends a code, so a case that repeats a proof makes its own.
func freshProof(t *T) (string, error) {
	secret, err := liveCode(t)
	if err != nil {
		return "", err
	}
	res, err := t.Push.Pair(t.Ctx, secret)
	if err != nil || !res.Paired {
		return "", t.fail(&Reply{Exchange: res.Exchange}, "the connector did not pair with a live code: %v", err)
	}
	t.Codes.Ended()
	return secret, nil
}

// answerProvesTheCode repeats the first call, which the connector answers again and
// verifies the answer as the console does: signed under the answer_key it carries,
// which is the key that signed it, and with an answer_proof that verifies over the
// suite's key, the answer_key and the identifier.
func answerProvesTheCode(t *T) error {
	if err := pushOnly(t); err != nil {
		return err
	}
	secret, err := freshProof(t)
	if err != nil {
		return err
	}
	rep, err := pairCall(t, secret, t.Console.PrivateKey(), nil)
	if err != nil {
		return err
	}
	if rep.Status != http.StatusOK || rep.outcome() != decode.PairPaired {
		return t.fail(&Reply{Exchange: rep.Resp.Exchange}, "a repeat of the first call was answered HTTP status %d, outcome %q, not paired", rep.Status, rep.outcome())
	}
	answerKey, err := pairing.DecodeKey(fmt.Sprint(rep.Body["answer_key"]))
	if err != nil {
		return t.fail(&Reply{Exchange: rep.Resp.Exchange}, "answer_key is not a key of 32 bytes in unpadded base64url")
	}
	answers := envelope.Answers{ConnectionID: t.Console.ConnectionID(), Keys: func() sign.Keys { return sign.Keys{answerKey} }}
	if _, _, err := answers.VerifyAnswer(decode.OpPair, rep.Resp.RequestID, rep.Resp.Header, rep.Resp.Body); err != nil {
		return t.fail(&Reply{Exchange: rep.Resp.Exchange}, "the answer is not signed by its answer_key, or does not name its request: %v", err)
	}
	k, err := pairing.DeriveKey(secret, t.Console.ConnectionID())
	if err != nil {
		return err
	}
	proof, _ := rep.Body["answer_proof"].(string)
	if !pairing.VerifyAnswerProof(k, t.Console.PublicKey(), answerKey, t.Console.ConnectionID(), proof) {
		return t.fail(&Reply{Exchange: rep.Resp.Exchange}, "answer_proof does not verify over the suite's key, the answer_key and the identifier")
	}
	if !rep.has("manifest") {
		return t.fail(&Reply{Exchange: rep.Resp.Exchange}, "a paired answer carries no manifest")
	}
	if !answerKey.Equal(t.Console.ConnectorKey()) {
		return t.fail(&Reply{Exchange: rep.Resp.Exchange}, "the answer_key is not the key the connector's earlier answers were signed under")
	}
	return nil
}

// repeatedFirstCall checks a first call repeated after a lost answer is answered with
// the same answer.
func repeatedFirstCall(t *T) error {
	if err := pushOnly(t); err != nil {
		return err
	}
	secret, err := freshProof(t)
	if err != nil {
		return err
	}
	first := t.Console.LastPairAnswer()
	if first == nil {
		return fmt.Errorf("the suite holds no pairing to repeat")
	}
	rep, err := pairCall(t, secret, t.Console.PrivateKey(), nil)
	if err != nil {
		return err
	}
	if rep.outcome() != decode.PairPaired {
		return t.fail(&Reply{Exchange: rep.Resp.Exchange}, "a repeat of the first call was answered %q, not paired", rep.outcome())
	}
	if rep.Body["answer_key"] != pairing.EncodeKey(first.Key) || rep.Body["answer_proof"] != first.Proof {
		return t.fail(&Reply{Exchange: rep.Resp.Exchange}, "a repeat of the first call was answered with another answer_key or answer_proof than the first")
	}
	// A repeat spends no attempt, and a proved code is checked until it lapses, however many
	// proofs of it fail: a valid proof under a second key is still answered
	// `code_proved_twice` after five that did (spec/pairing.md).
	problem := provedCodeStillChecked(t, secret)
	// The connector is paired again, whatever happened, for the cases after this one.
	if err := rePair(t); err != nil && problem == nil {
		return err
	}
	return problem
}

// provedCodeStillChecked sends the proved code as many wrong proofs as end a code that
// no proof has verified, each answered `proof_failed`, and then a valid proof under a
// second key, which a connector still checking the code answers `code_proved_twice`: a
// connector that ended the code with the fifth failed proof answers `no_code`.
func provedCodeStillChecked(t *T, secret string) error {
	wrong, err := pairing.GenerateSecret()
	if err != nil {
		return err
	}
	for i := 1; i <= pairing.MaxFailedProofs; i++ {
		rep, err := pairCall(t, wrong, t.Console.PrivateKey(), nil)
		if err != nil {
			return err
		}
		if rep.Status != http.StatusOK || rep.outcome() != decode.PairProofFailed {
			return t.fail(&Reply{Exchange: rep.Resp.Exchange}, "wrong proof %d of a proved code was answered HTTP status %d, outcome %q, not proof_failed", i, rep.Status, rep.outcome())
		}
	}
	second, err := pairCall(t, secret, randomKey(), nil)
	if err != nil {
		return err
	}
	if second.outcome() != decode.PairCodeProvedTwice {
		return t.fail(&Reply{Exchange: second.Resp.Exchange}, "a valid proof under a second key of a proved code, after %d failed proofs of it, was answered %q, not code_proved_twice: a proved code is checked until it lapses", pairing.MaxFailedProofs, second.outcome())
	}
	return nil
}

// wrongProofsEndTheCode sends five wrong proofs, each answered `proof_failed` with no
// key, proof or manifest, and a sixth proof, which is answered `no_code` whatever it is.
func wrongProofsEndTheCode(t *T) error {
	if err := pushOnly(t); err != nil {
		return err
	}
	secret, err := liveCode(t)
	if err != nil {
		return err
	}
	defer t.Codes.Ended()
	wrong, err := pairing.GenerateSecret()
	if err != nil {
		return err
	}
	unpinned := randomKey()
	for i := 1; i <= pairing.MaxFailedProofs; i++ {
		key := t.Console.PrivateKey()
		if i == 1 {
			// The first wrong proof comes from a key the connector has not pinned.
			key = unpinned
		}
		rep, err := pairCall(t, wrong, key, nil)
		if err != nil {
			return err
		}
		if rep.Status != http.StatusOK || rep.outcome() != decode.PairProofFailed {
			return t.fail(&Reply{Exchange: rep.Resp.Exchange}, "wrong proof %d was answered HTTP status %d, outcome %q, not proof_failed", i, rep.Status, rep.outcome())
		}
		for _, member := range []string{"answer_key", "answer_proof", "manifest"} {
			if rep.has(member) {
				return t.fail(&Reply{Exchange: rep.Resp.Exchange}, "a wrong proof was answered with %s", member)
			}
		}
	}
	if err := pushedUnderUnpinnedKey(t, unpinned, "a wrong proof"); err != nil {
		return err
	}
	rep, err := pairCall(t, secret, t.Console.PrivateKey(), nil)
	if err != nil {
		return err
	}
	if rep.outcome() != decode.PairNoCode {
		return t.fail(&Reply{Exchange: rep.Resp.Exchange}, "the sixth proof was answered %q, not no_code", rep.outcome())
	}
	for _, member := range []string{"answer_key", "answer_proof", "manifest"} {
		if rep.has(member) {
			return t.fail(&Reply{Exchange: rep.Resp.Exchange}, "a proof of an ended code was answered with %s", member)
		}
	}
	return nil
}

// malformedPair sends a key of 31 bytes and an uppercase identifier, which are
// answered HTTP status 400 with no body, and four wrong proofs after them, which leave
// the code live for the proof that verifies.
func malformedPair(t *T) error {
	if err := pushOnly(t); err != nil {
		return err
	}
	secret, err := liveCode(t)
	if err != nil {
		return err
	}
	defer t.Codes.Ended()
	short := base64.RawURLEncoding.EncodeToString(make([]byte, 31))
	for name, mutate := range map[string]func(map[string]any){
		"a caller_key of 31 bytes": func(m map[string]any) { m["caller_key"] = short },
		"an uppercase identifier":  func(m map[string]any) { m["connection_id"] = strings.ToUpper(fmt.Sprint(m["connection_id"])) },
	} {
		rep, err := pairCall(t, secret, t.Console.PrivateKey(), mutate)
		if err != nil {
			return err
		}
		if rep.Status != http.StatusBadRequest || len(rep.Resp.Body) != 0 {
			return t.fail(&Reply{Exchange: rep.Resp.Exchange}, "%s was answered HTTP status %d with %d bytes, not 400 and no body", name, rep.Status, len(rep.Resp.Body))
		}
	}
	wrong, err := pairing.GenerateSecret()
	if err != nil {
		return err
	}
	unpinned := randomKey()
	for i := 1; i <= pairing.MaxFailedProofs-1; i++ {
		key := t.Console.PrivateKey()
		if i == 1 {
			key = unpinned
		}
		rep, err := pairCall(t, wrong, key, nil)
		if err != nil {
			return err
		}
		if rep.outcome() != decode.PairProofFailed {
			return t.fail(&Reply{Exchange: rep.Resp.Exchange}, "wrong proof %d after a malformed call was answered %q, not proof_failed", i, rep.outcome())
		}
	}
	if err := pushedUnderUnpinnedKey(t, unpinned, "a wrong proof"); err != nil {
		return err
	}
	res, err := t.Push.Pair(t.Ctx, secret)
	if err != nil || !res.Paired {
		return t.fail(&Reply{Exchange: res.Exchange}, "four wrong proofs after malformed calls did not leave the code live: %v", err)
	}
	return nil
}

// consoleBaseNotHTTPS sends a `pair` whose proof is right and whose `console_base` is the
// console's own base with the scheme http. A connector refuses it as a malformed call
// (spec/pairing.md, "A malformed call"): HTTP status 400 and no body, the code spent
// no attempt and still live, so that the same proof under the https base pairs after it.
// A connector that pairs to it would send its announcements and full reads to a console
// over a connection that carries no certificate to verify.
func consoleBaseNotHTTPS(t *T) error {
	if err := pushOnly(t); err != nil {
		return err
	}
	secret, err := liveCode(t)
	if err != nil {
		return err
	}
	defer t.Codes.Ended()
	insecure := "http://" + strings.TrimPrefix(t.Console.Base, "https://")
	// The call comes from a key of its own, so that a connector that verifies the
	// proof, pins the key and only then answers 400 is told from one that refuses the
	// call before it pins anything. Under the console's key a repeat of the call after
	// it would be answered paired by both.
	unpinned := randomKey()
	rep, err := pairCall(t, secret, unpinned, func(m map[string]any) { m["console_base"] = insecure })
	if err != nil {
		return err
	}
	if rep.Status != http.StatusBadRequest || len(rep.Resp.Body) != 0 {
		return t.fail(&Reply{Exchange: rep.Resp.Exchange}, "a pair whose console_base is %s was answered HTTP status %d with %d bytes, not 400 and no body", insecure, rep.Status, len(rep.Resp.Body))
	}
	res, err := t.Push.Pair(t.Ctx, secret)
	if err != nil || !res.Paired {
		return t.fail(&Reply{Exchange: res.Exchange}, "the refusal of a console_base that is not https spent the code: the same proof under the console's https base did not pair: %v", err)
	}
	return nil
}

// pushedUnderUnpinnedKey sends a record signed by a key the connector must not hold,
// after a wrong proof was made under it, and fails when the connector answers it.
func pushedUnderUnpinnedKey(t *T, other ed25519.PrivateKey, what string) error {
	km, _, err := t.manifestKeys()
	if err != nil {
		return err
	}
	key, kind := km.workspace, decode.RecipientWorkspace
	if key == "" {
		key, kind = km.person, decode.RecipientPerson
	}
	body, err := t.ApplyBody(t.record(t.recipient(kind), 1, onSwitch(key)))
	if err != nil {
		return err
	}
	resp, err := t.Push.SendRawAs(t.Ctx, v0_1.PathApply, newID(), body, other)
	if err != nil {
		return err
	}
	if resp.Status == http.StatusOK {
		return t.fail(&Reply{Exchange: resp.Exchange}, "a message signed by the key of %s was answered; the connector pinned a key from a proof that does not verify", what)
	}
	return nil
}

// secondKeyPinsNeither proves the code under a second key. The connector answers it
// `code_proved_twice`, pins neither key, drops the console's, and answers a message
// signed by the dropped key `code_proved_twice`.
func secondKeyPinsNeither(t *T) error {
	if err := pushOnly(t); err != nil {
		return err
	}
	// The code to prove under two keys is one the connector shows now, which the first
	// key proves.
	secret, err := freshProof(t)
	if err != nil {
		return err
	}
	problem := func() error {
		again, err := pairCall(t, secret, t.Console.PrivateKey(), nil)
		if err != nil {
			return err
		}
		if again.outcome() != decode.PairPaired {
			return t.fail(&Reply{Exchange: again.Resp.Exchange}, "the first key's proof, repeated, was answered %q, not paired", again.outcome())
		}
		other := randomKey()
		second, err := pairCall(t, secret, other, nil)
		if err != nil {
			return err
		}
		if second.outcome() != decode.PairCodeProvedTwice {
			return t.fail(&Reply{Exchange: second.Resp.Exchange}, "a second key's proof of a proved code was answered %q, not code_proved_twice", second.outcome())
		}
		km, _, err := t.manifestKeys()
		if err != nil {
			return err
		}
		key := km.workspace
		kind := decode.RecipientWorkspace
		if key == "" {
			key, kind = km.person, decode.RecipientPerson
		}
		held := t.recipient(kind)
		body, err := t.ApplyBody(t.record(held, 1, onSwitch(key)))
		if err != nil {
			return err
		}
		rep, err := t.Send(decode.OpApply, body, patience)
		if err != nil {
			return err
		}
		if !rep.Answered || rep.Outcome != decode.PairCodeProvedTwice {
			return t.fail(rep, "a record signed by the dropped console key was answered %q, not code_proved_twice", rep.Outcome)
		}
		resp, err := t.Push.SendRawAs(t.Ctx, v0_1.PathApply, newID(), body, other)
		if err != nil {
			return err
		}
		if resp.Status == http.StatusOK {
			return t.fail(&Reply{Exchange: resp.Exchange}, "a message signed by the second key was answered; the connector pinned it")
		}
		return nil
	}()
	// The connector is paired again, whatever happened, for the cases after this one.
	if err := rePair(t); err != nil && problem == nil {
		return err
	}
	return problem
}

// ---------------------------------------------------------------- both transports

// restartKeepsItsKey restarts the connector and checks it answers under the key it was
// paired with.
func restartKeepsItsKey(t *T) error {
	before := t.Console.ConnectorKey()
	announces := t.Console.Announces()
	if err := t.Driver.Restart(t.Ctx); err != nil {
		return err
	}
	if t.Config.Transport == Push {
		deadline := time.Now().Add(15 * time.Second)
		var rep *Reply
		var err error
		for {
			rep, err = t.ReadBack("", t.Console.ReadBackLimit())
			if err == nil || time.Now().After(deadline) {
				break
			}
			t.Console.Settle(t.Ctx, 100*time.Millisecond)
		}
		if err != nil {
			return fmt.Errorf("after a restart the connector no longer answers under the key it was paired with: %w", err)
		}
		if rep.Outcome == decode.PairCodeProvedTwice {
			return t.fail(rep, "after a restart the connector no longer holds the console's key")
		}
	} else if !t.Console.Await(t.Ctx, 15*time.Second, func([]Event) bool { return t.Console.Announces() > announces }) {
		return fmt.Errorf("after a restart the connector made no call the console accepts under its key")
	}
	if after := t.Console.ConnectorKey(); !after.Equal(before) {
		return fmt.Errorf("the connector's key changed")
	}
	return nil
}

// storeLostPairedAgain deletes the connector's key and store, pairs it again onto the
// same connection and checks its read-back reports the same held counts, with nothing
// taken out before the last page of the full read. Every recipient is held to the same
// read-back, save a person whose account an operator gave a connector that makes none, which
// may answer `unlinked` with the account unchanged (spec/obligations.md, "The store, and a loss
// of it").
func storeLostPairedAgain(t *T) error {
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
	var made []*v0_1.Recipient
	records := map[string]*v0_1.Record{}
	listed := map[string]bool{key: true, km.limit: km.limit != ""}
	for i := 0; i < 2; i++ {
		r := t.recipient(kind)
		entries := []*v0_1.Entry{onSwitch(key)}
		if km.limit != "" && kind == decode.RecipientWorkspace {
			l := int64(2)
			entries = append(entries, &v0_1.Entry{Kind: decode.KindLimit, Key: km.limit, Limit: &l})
		}
		rec := t.record(r, 1, entries...)
		if _, err := t.Apply(rec); err != nil {
			return err
		}
		made = append(made, r)
		records[r.Kind+"/"+r.Id] = rec
	}
	before, _, err := t.ReadBackAll()
	if err != nil {
		return err
	}
	for _, r := range made {
		if before[r.Kind+"/"+r.Id] == nil {
			return fmt.Errorf("the read-back does not list a recipient the connector applied a record for")
		}
	}

	// A person whose account an operator gave may be left `unlinked` by the loss, with the
	// account and what it holds unchanged; every other recipient is linked again.
	given := func(k string) bool { return t.mayStayUnlinked(k) }
	counter, counts := t.givenCounts(records, key)

	// The full read has two pages, and the second is held while the read-back is read.
	asked, release := make(chan struct{}), make(chan struct{})
	t.Console.mu.Lock()
	oldSize := t.Console.PageSize
	t.Console.PageSize = 1
	t.Console.mu.Unlock()
	defer func() {
		t.Console.mu.Lock()
		t.Console.PageSize = oldSize
		t.Console.mu.Unlock()
		t.Console.SetScript(Script{})
	}()
	var once = make(chan struct{}, 1)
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
		case <-time.After(20 * time.Second):
		}
	}})
	if err := t.Driver.LoseStore(t.Ctx); err != nil {
		return err
	}
	if err := pairAgain(t); err != nil {
		close(release)
		return err
	}
	select {
	case <-asked:
	case <-time.After(15 * time.Second):
		close(release)
		return fmt.Errorf("the connector, paired again with its store deleted, did not read the records of the connection")
	}
	mid, pages, err := t.ReadBackAll()
	if err != nil {
		close(release)
		return err
	}
	for key, item := range mid {
		if given(key) {
			continue
		}
		// A key the record of the recipient lists is read as the record gave it; a key a
		// record omits is read as not held only once a record for the kind of holder has
		// listed it, which the store that was lost remembered.
		keys := listed
		if rec := t.Console.Booked(key); rec != nil {
			keys = map[string]bool{}
			for _, e := range rec.GetEntitlements() {
				keys[e.Key] = true
			}
		}
		want := before[key]
		// A recipient the connector was sent a newer record of than the one the console holds
		// is not compared: the read serves the older one, so that the two differ whatever the
		// connector does.
		if rec := t.Console.Booked(key); rec != nil && want != nil && want.BegunGeneration != rec.GetGeneration() {
			continue
		}
		// Every recipient the connector has had a record for is listed, so one it has read
		// and not carried out yet is here with nothing applied and its switches off.
		if item.AppliedGeneration == 0 {
			continue
		}
		if want == nil || !proto.Equal(listedOnly(want, keys), listedOnly(item, keys)) {
			close(release)
			return t.fail(pages[len(pages)-1], "before the last page of the full read the read-back of %s differs from what it reported before the store was lost: nothing is taken out before then, and %s", key, madeAccountsAreFound)
		}
	}
	close(release)
	deadline := time.Now().Add(15 * time.Second)
	for {
		after, pages, err := t.ReadBackAll()
		if err != nil {
			return err
		}
		complete := true
		for _, r := range made {
			k := r.Kind + "/" + r.Id
			if given(k) {
				continue
			}
			if after[k] == nil || after[k].AppliedGeneration == 0 {
				complete = false
			} else if !proto.Equal(listedOnly(before[k], listed), listedOnly(after[k], listed)) {
				return t.fail(pages[len(pages)-1], "the read-back of %s after the full read differs from what it reported before the store was lost: %s", k, madeAccountsAreFound)
			}
		}
		if complete {
			return t.givenAfterALoss(records, before, listed, key, counter, counts)
		}
		if time.Now().After(deadline) {
			return t.fail(pages[len(pages)-1], "the connector did not apply the records of the full read: %s", madeAccountsAreFound)
		}
		t.Console.Settle(t.Ctx, 100*time.Millisecond)
	}
}

// givenCounts counts, where the driver can, what the application holds for each recipient of
// the records whose account an operator gave.
func (t *T) givenCounts(records map[string]*v0_1.Record, key string) (HeldCounter, map[string]int64) {
	counter, ok := t.Driver.(HeldCounter)
	if !ok {
		return nil, nil
	}
	counts := map[string]int64{}
	for k, rec := range records {
		if !t.mayStayUnlinked(k) {
			continue
		}
		if n, err := counter.CountHeld(t.dctx(rec.Recipient), rec.Recipient, rec.Email, key); err == nil {
			counts[k] = n
		}
	}
	return counter, counts
}

// givenAfterALoss sends again the record of each recipient whose account an operator gave: it is
// answered `applied`, and reads back as before the loss, or `unlinked`, with the account and its
// count unchanged.
func (t *T) givenAfterALoss(records map[string]*v0_1.Record, before map[string]*v0_1.ReadBackItem, listed map[string]bool, key string, counter HeldCounter, counts map[string]int64) error {
	for k, rec := range records {
		if !t.mayStayUnlinked(k) {
			continue
		}
		rep, err := t.applyUnbooked(rec)
		if err != nil {
			return err
		}
		if n, ok := counts[k]; ok {
			now, err := counter.CountHeld(t.dctx(rec.Recipient), rec.Recipient, rec.Email, key)
			if err != nil {
				return t.fail(rep, "the driver could not count what the application holds for %s: %v", k, err)
			}
			if now != n {
				return t.fail(rep, "after the lost store the application holds %d things for %s under %s, where it held %d before: the account an operator gave stays as it was", now, k, key, n)
			}
		}
		if rep.Outcome == decode.OutcomeUnlinked {
			t.noteGivenUnlinked()
			continue
		}
		if err := t.wantOutcome(rep, decode.OutcomeApplied, "a record pushed again after the store was lost"); err != nil {
			return err
		}
		item, last, err := readBackOf(t, rec.Recipient)
		if err != nil {
			return err
		}
		if item == nil || !proto.Equal(listedOnly(before[k], listed), listedOnly(item, listed)) {
			return t.fail(last, "the read-back of %s after the store was lost differs from what it reported before", k)
		}
	}
	return nil
}

// listedOnly is a read-back item with the entries of the keys the case's records listed
// alone: a key some other record declared is kept by a connector's store, which the loss
// of the store ends.
func listedOnly(item *v0_1.ReadBackItem, keys map[string]bool) *v0_1.ReadBackItem {
	out := proto.Clone(item).(*v0_1.ReadBackItem)
	out.Entitlements = nil
	for _, e := range item.Entitlements {
		if keys[e.Key] {
			out.Entitlements = append(out.Entitlements, e)
		}
	}
	return out
}

// secondConnection pairs the connector to a second connection identifier and checks
// it applies nothing from the first. It is the last case of the group: the suite
// plays the second connection afterwards.
func secondConnection(t *T) error {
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
	if _, err := t.Apply(t.record(r, 1, onSwitch(key))); err != nil {
		return err
	}
	if err := t.reconnect(); err != nil {
		return err
	}
	t.Console.Settle(t.Ctx, 700*time.Millisecond)
	items, pages, err := t.ReadBackAll()
	if err != nil {
		return err
	}
	if len(items) != 0 {
		return t.fail(pages[len(pages)-1], "a connector paired to a second connection identifier reports %d recipients, none of which that connection gave it", len(items))
	}
	return nil
}

// ---------------------------------------------------------------- pull cases

// pairingEvents counts the calls to the pairing endpoint after the first n events.
func pairingEvents(t *T, n int) []Event {
	var out []Event
	for _, e := range t.Console.EventsFrom(n) {
		if strings.Contains(e.Path, v0_1.PathPair) {
			out = append(out, e)
		}
	}
	return out
}

// callsOtherThanPairing are the requests after the first n events that are not the
// pairing's own, made more than quiet after the first pairing call.
func callsOtherThanPairing(t *T, n int, quiet time.Duration) []Event {
	events := t.Console.EventsFrom(n)
	var first time.Time
	for _, e := range events {
		if strings.Contains(e.Path, v0_1.PathPair) {
			first = e.At
			break
		}
	}
	var out []Event
	for _, e := range events {
		if !strings.Contains(e.Path, v0_1.PathPair) && !first.IsZero() && e.At.After(first.Add(quiet)) {
			out = append(out, e)
		}
	}
	return out
}

// codeFormsPair gives a pull connector the code with its secret in each form an
// operator may type it, and checks each pairs.
func codeFormsPair(t *T) error {
	if err := pullOnly(t); err != nil {
		return err
	}
	vs, err := loadVectors()
	if err != nil {
		return err
	}
	for _, f := range vs.pairing.SecretForms {
		if f.Verdict != "verifies" {
			continue
		}
		before := t.Console.Pairings()
		code, err := t.Console.PullCodeEntered(f.Entered)
		if err != nil {
			return err
		}
		if err := t.Driver.GivePullCode(t.Ctx, code); err != nil {
			return fmt.Errorf("the connector refused the code with its secret entered as %q (%s): %w", f.Entered, f.Name, err)
		}
		if !t.Console.Await(t.Ctx, 15*time.Second, func([]Event) bool { return t.Console.Pairings() > before }) {
			return fmt.Errorf("the connector did not pair with its secret entered as %q (%s)", f.Entered, f.Name)
		}
	}
	return awaitPairing(t, t.Console.Pairings()-1)
}

// shortCodeSendsNoProof gives a pull connector codes whose secret is nine characters or
// holds a U, and checks it makes no call. Each code is watched while the next is made, long
// enough to tell a connector that sends at once which form it did not refuse, and then every
// code is watched together for as long as the case waits for the call of a code that is
// good, the arrival patience, so that a connector that sends late, or on a schedule of its
// own, does not pass. The long watch is paid once and not for each code: a connector that
// holds one code at a time, and sends late, sends the proof of the code it holds then.
func shortCodeSendsNoProof(t *T) error {
	if err := pullOnly(t); err != nil {
		return err
	}
	vs, err := loadVectors()
	if err != nil {
		return err
	}
	start, began := t.Console.EventCount(), time.Now()
	var entered []string
	for _, f := range vs.pairing.SecretForms {
		if f.Verdict == "verifies" {
			continue
		}
		n := t.Console.EventCount()
		code, err := t.Console.PullCodeEntered(f.Entered)
		if err != nil {
			return err
		}
		_ = t.Driver.GivePullCode(t.Ctx, code) // a connector may refuse the code outright
		entered = append(entered, f.Entered)
		t.Console.Settle(t.Ctx, 800*time.Millisecond)
		if got := pairingEvents(t, n); len(got) > 0 {
			return &Failure{Message: fmt.Sprintf("the connector sent a proof for a code whose secret is entered as %q (%s)", f.Entered, f.Name), Sent: got[0].Body}
		}
	}
	if t.Console.Await(t.Ctx, t.patienceForArrival(), func([]Event) bool { return len(pairingEvents(t, start)) > 0 }) {
		got := pairingEvents(t, start)[0]
		return &Failure{Message: fmt.Sprintf("the connector sent a proof %v after it was given the first of the codes whose secrets are entered as %q", got.At.Sub(began).Round(time.Second), entered), Sent: got.Body}
	}
	return pairPullAgain(t)
}

// pullFailure gives an unpaired pull connector a code and an answer that must not pair
// it, and checks it makes no call after the pairing call.
func pullFailure(t *T, script Script, code func() (string, error), what string) error {
	if err := pullOnly(t); err != nil {
		return err
	}
	if err := t.Driver.LoseStore(t.Ctx); err != nil {
		return err
	}
	t.Console.Settle(t.Ctx, 300*time.Millisecond)
	text, err := code()
	if err != nil {
		return err
	}
	t.Console.SetScript(script)
	n := t.Console.EventCount()
	problem := func() error {
		if err := t.Driver.GivePullCode(t.Ctx, text); err != nil {
			return fmt.Errorf("the connector refused the code: %w", err)
		}
		if !t.Console.Await(t.Ctx, 10*time.Second, func(events []Event) bool { return len(pairingEvents(t, n)) > 0 }) {
			return fmt.Errorf("the connector made no pairing call")
		}
		t.Console.Settle(t.Ctx, 1500*time.Millisecond)
		if extra := callsOtherThanPairing(t, n, 0); len(extra) > 0 {
			return &Failure{Message: fmt.Sprintf("the connector went on to call %s after %s", extra[0].Path, what), Sent: extra[0].Body}
		}
		if calls := pairingEvents(t, n); len(calls) > 1 {
			return &Failure{Message: fmt.Sprintf("the connector sent the pairing call again after %s", what), Sent: calls[1].Body}
		}
		// A connector that pinned the console and is slow to call has not shown it yet; one
		// that is restarted announces its manifest at once if it holds a pin.
		if err := t.Driver.Restart(t.Ctx); err != nil {
			return err
		}
		t.Console.Settle(t.Ctx, 3*time.Second)
		if extra := callsOtherThanPairing(t, n, 0); len(extra) > 0 {
			return &Failure{Message: fmt.Sprintf("the connector, restarted after %s, called %s: it pinned the console", what, extra[0].Path), Sent: extra[0].Body}
		}
		return nil
	}()
	t.Console.SetScript(Script{})
	if err := pairPullAgain(t); err != nil && problem == nil {
		return err
	}
	return problem
}

func wrongProofPinsNothing(t *T) error {
	return pullFailure(t, Script{}, t.Console.PullCodeWithSecret, "an answer that said the proof failed")
}

func proofUnderOtherKey(t *T) error {
	other := randomKey().Public().(ed25519.PublicKey)
	return pullFailure(t, Script{}, func() (string, error) { return t.Console.PullCodeWithKey(other) },
		"a pairing answer signed by another key than the code's")
}

func wrongAnswerProof(t *T) error {
	script := Script{PairResult: func(_ *v0_1.Pair, res *v0_1.PairResult) {
		res.AnswerProof = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	}}
	return pullFailure(t, script, t.Console.NewPullCode, "a paired answer whose answer_proof is wrong")
}

// secondKeyFirst answers a pull connector's pairing call as the console would when
// another key proved the code first.
func secondKeyFirst(t *T) error {
	if err := pullOnly(t); err != nil {
		return err
	}
	code, err := t.Console.NewPullCode()
	if err != nil {
		return err
	}
	t.Console.SetScript(Script{PairResult: func(_ *v0_1.Pair, res *v0_1.PairResult) {
		res.Outcome, res.AnswerKey, res.AnswerProof, res.Manifest = decode.PairCodeProvedTwice, "", "", nil
	}})
	n := t.Console.EventCount()
	problem := func() error {
		if err := t.Driver.GivePullCode(t.Ctx, code); err != nil {
			return fmt.Errorf("the connector refused the code: %w", err)
		}
		if !t.Console.Await(t.Ctx, 10*time.Second, func([]Event) bool { return len(pairingEvents(t, n)) > 0 }) {
			return fmt.Errorf("the connector made no pairing call")
		}
		t.Console.Settle(t.Ctx, t.Console.FeedWait+800*time.Millisecond)
		if extra := callsOtherThanPairing(t, n, 400*time.Millisecond); len(extra) > 0 {
			return &Failure{Message: fmt.Sprintf("the connector went on to call %s after the answer code_proved_twice", extra[0].Path), Sent: extra[0].Body}
		}
		if calls := pairingEvents(t, n); len(calls) > 1 {
			return &Failure{Message: "the connector tried the code again after the answer code_proved_twice", Sent: calls[1].Body}
		}
		return nil
	}()
	t.Console.SetScript(Script{})
	if err := pairPullAgain(t); err != nil && problem == nil {
		return err
	}
	return problem
}

// signedAfresh is how far apart two attempts arrive, at least, for their timestamps to
// differ: a timestamp has one-second resolution, so two attempts signed within the same
// second carry the same one, and the margin is for the time a request takes to arrive.
const signedAfresh = 1500 * time.Millisecond

// lostAnswerRetried loses the answers to the first calls and checks each retry carries the
// same key and proof under the same identifier, and is signed afresh: a retry that arrives
// at least 1.5 seconds after the first attempt carries another timestamp and signature,
// which a connector that sends the stored bytes of its first attempt does not.
func lostAnswerRetried(t *T) error {
	if err := pullOnly(t); err != nil {
		return err
	}
	code, err := t.Console.NewPullCode()
	if err != nil {
		return err
	}
	before := t.Console.Pairings()
	n := t.Console.EventCount()
	// Three answers are lost, so that a connector that waits as little as the rules allow,
	// half a second and then one, sends a call that arrives 1.5 seconds after the first.
	const lost = 3
	t.Console.SetScript(Script{DropPairAnswers: lost})
	defer t.Console.SetScript(Script{})
	if err := t.Driver.GivePullCode(t.Ctx, code); err != nil {
		return fmt.Errorf("the connector refused the code: %w", err)
	}
	calls := func() []Event { return pairingEvents(t, n) }
	if !t.Console.Await(t.Ctx, t.patienceForArrival(), func([]Event) bool { return len(calls()) > 0 }) {
		return fmt.Errorf("the connector made no pairing call with the code it was given")
	}
	for i := 1; i <= lost; i++ {
		if !t.Console.Await(t.Ctx, retry.Floor(i, 0)+t.patienceForRetry(), func([]Event) bool { return len(calls()) > i }) {
			return fmt.Errorf("the connector did not call again after %d of its answers were lost", i)
		}
	}
	got := calls()
	var first v0_1.Pair
	if err := decode.Unmarshal(got[0].Body, &first); err != nil {
		return err
	}
	fresh := 0
	for _, c := range got[1:] {
		var again v0_1.Pair
		if err := decode.Unmarshal(c.Body, &again); err != nil {
			return err
		}
		if again.CallerKey != first.CallerKey || again.Proof != first.Proof {
			return &Failure{Message: "a call after a lost answer carries another key or proof than the first", Sent: c.Body}
		}
		if c.ID != got[0].ID {
			return &Failure{Message: "a call after a lost answer carries another message identifier than the first", Sent: c.Body}
		}
		if c.At.Sub(got[0].At) < signedAfresh {
			continue
		}
		fresh++
		if c.Timestamp == got[0].Timestamp || c.Signature == got[0].Signature {
			return &Failure{Message: fmt.Sprintf("a call after a lost answer, sent %v after the first, carries the timestamp or the signature of the first: every retry is signed afresh, with a new timestamp", c.At.Sub(got[0].At).Round(100*time.Millisecond)), Sent: c.Body}
		}
	}
	if fresh == 0 {
		return fmt.Errorf("no pairing call came %v after the first, to show whether a retry is signed afresh", signedAfresh)
	}
	return awaitPairing(t, before)
}

// codeGivenAgainAfterARestart loses every answer to the connector's first call with a code
// and restarts the connector, which gives its pairing up, and then gives it the same code
// again, as its operator does when nothing paired it. The console has the first key
// proved by then, and a second key proving the code ends it with `code_proved_twice`: the
// connector keeps one key for one code across every process that runs it
// (spec/pairing.md), so the call it makes now carries the key and proof of the first, and
// the console answers it `paired`.
func codeGivenAgainAfterARestart(t *T) error {
	if err := pullOnly(t); err != nil {
		return err
	}
	code, err := t.Console.NewPullCode()
	if err != nil {
		return err
	}
	n := t.Console.EventCount()
	// Every answer to a call is lost, though the console took the call.
	t.Console.SetScript(Script{DropPairAnswers: 1 << 20})
	if err := t.Driver.GivePullCode(t.Ctx, code); err != nil {
		t.Console.SetScript(Script{})
		return fmt.Errorf("the connector refused the code: %w", err)
	}
	if !t.Console.Await(t.Ctx, t.patienceForArrival(), func([]Event) bool { return len(pairingEvents(t, n)) >= 1 }) {
		t.Console.SetScript(Script{})
		return fmt.Errorf("the connector made no call with the code it was given")
	}
	first := pairingEvents(t, n)[0]
	// The restart ends the connector's attempts at the code. Its operator gives the code
	// again once the console answers.
	err = t.Driver.Restart(t.Ctx)
	t.Console.SetScript(Script{})
	if err != nil {
		return err
	}
	again := len(pairingEvents(t, n))
	before := t.Console.Pairings()
	if err := t.Driver.GivePullCode(t.Ctx, code); err != nil {
		return fmt.Errorf("the connector refused the code it was given again: %w", err)
	}
	if !t.Console.Await(t.Ctx, t.patienceForArrival(), func([]Event) bool { return len(pairingEvents(t, n)) > again }) {
		return afterRefusals(t, fmt.Errorf("the connector made no call with the code it was given again after it restarted"))
	}
	var firstCall, secondCall v0_1.Pair
	if err := decode.Unmarshal(first.Body, &firstCall); err != nil {
		return err
	}
	second := pairingEvents(t, n)[again]
	if err := decode.Unmarshal(second.Body, &secondCall); err != nil {
		return err
	}
	if secondCall.CallerKey != firstCall.CallerKey || secondCall.Proof != firstCall.Proof {
		return afterRefusals(t, &Failure{Message: "the connector proved a code it was given again after a restart under another key than the one it first proved it under: the console, which took the first proof, answers the second key code_proved_twice and ends the code", Sent: second.Body})
	}
	return awaitPairing(t, before)
}

// pairingCallPastSixAttempts gives a pull connector a new code and answers the first six
// attempts of its call 503: the seventh comes under the first identifier, with the key and
// proof of the first, and the console answers it `paired`. A request that got no answer is
// sent again under its first identifier until it is answered (spec/transports.md, "No
// answer, and what a sender does"), and a code lapses only an hour after it is shown, when
// the console answers the call as one for an ended code (spec/pairing.md), so a connector
// that gives the call up after six attempts leaves its operator's code unused.
func pairingCallPastSixAttempts(t *T) error {
	if err := pullOnly(t); err != nil {
		return err
	}
	const unanswered = 6
	code, err := t.Console.NewPullCode()
	if err != nil {
		return err
	}
	var (
		mu      sync.Mutex
		id      string
		refused int
	)
	t.Console.SetScript(Script{Intercept: func(path, got string) *Canned {
		if !strings.Contains(path, v0_1.PathPair) {
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		if id == "" {
			id = got
		}
		if got != id || refused >= unanswered {
			return nil
		}
		refused++
		return &Canned{Status: http.StatusServiceUnavailable}
	}})
	before := t.Console.Pairings()
	n := t.Console.EventCount()
	return afterRefusals(t, func() error {
		if err := t.Driver.GivePullCode(t.Ctx, code); err != nil {
			return fmt.Errorf("the connector refused the code: %w", err)
		}
		calls := func() []Event { return pairingEvents(t, n) }
		if !t.Console.Await(t.Ctx, t.patienceForArrival(), func([]Event) bool { return len(calls()) > 0 }) {
			return fmt.Errorf("the connector made no pairing call with the code it was given")
		}
		// Each attempt is waited for from the one before it, by the floor of the backoff and
		// a patience.
		for i := 1; i <= unanswered; i++ {
			if !t.Console.Await(t.Ctx, retry.Floor(i, 0)+t.patienceForRetry(), func([]Event) bool { return len(calls()) > i }) {
				got := calls()
				return &Failure{Message: fmt.Sprintf("the connector sent its pairing call %d times, each answered 503, and not a %dth time: a request that got no answer is sent again until it is answered", len(got), i+1), Sent: got[len(got)-1].Body}
			}
		}
		got := calls()
		var first v0_1.Pair
		if err := decode.Unmarshal(got[0].Body, &first); err != nil {
			return err
		}
		for _, e := range got[1:] {
			if e.ID != got[0].ID {
				return &Failure{Message: fmt.Sprintf("the connector sent its pairing call again under the identifier %q, not the first attempt's %q", e.ID, got[0].ID), Sent: e.Body}
			}
			var again v0_1.Pair
			if err := decode.Unmarshal(e.Body, &again); err != nil {
				return err
			}
			if again.CallerKey != first.CallerKey || again.Proof != first.Proof {
				return &Failure{Message: "a pairing call sent again carries another key or proof than the first", Sent: e.Body}
			}
		}
		return awaitPairing(t, before)
	}())
}

// unacceptedAuthority makes the console present a certificate from an authority the
// connector was not told to trust and checks the connector sends nothing to it: under pull
// it pairs with nothing, and under push it calls nothing (spec/pairing.md, "https").
func unacceptedAuthority(t *T) error {
	if t.Config.Transport == Push {
		return unacceptedAuthorityPush(t)
	}
	code, err := t.Console.NewPullCode()
	if err != nil {
		return err
	}
	// The connections open now were made under the certificate the console served before,
	// and are closed by the switch, so that the proof must be sent over a handshake that
	// meets the certificate of the authority the connector does not accept.
	t.Console.ServeUntrusted(true)
	defer t.Console.ServeUntrusted(false)
	n := t.Console.EventCount()
	if err := t.Driver.GivePullCode(t.Ctx, code); err != nil {
		return fmt.Errorf("the connector refused the code: %w", err)
	}
	// The connector is watched for as long as the case waits for the call of a code that
	// is good: a connector on a schedule of its own, or one that sends late, sends then.
	if t.Console.Await(t.Ctx, t.patienceForArrival(), func([]Event) bool { return len(pairingEvents(t, n)) > 0 }) {
		// The call is answered and the connector goes on before the next case begins.
		t.Console.Settle(t.Ctx, 1500*time.Millisecond)
		return &Failure{Message: "the connector sent a proof over a connection whose certificate no authority it trusts issued", Sent: pairingEvents(t, n)[0].Body}
	}
	t.Console.ServeUntrusted(false)
	return pairPullAgain(t)
}

// unacceptedAuthorityPush restarts a paired push connector while the console presents a
// certificate from an authority the connector does not accept, and checks that no request
// reaches the console, which the connector sends to `console_base` first: a push connector
// "verifies the certificate of `console_base` on every call it makes there and sends
// nothing to a base whose certificate it cannot verify" (spec/pairing.md, "https"). The
// console then serves the certificate it accepts and the connector's call must arrive, so
// that a connector that sends nothing at all does not pass.
func unacceptedAuthorityPush(t *T) error {
	// What the connector has in flight from the cases before is over, so that no request of
	// it is taken for one made under the certificate that is not accepted.
	t.Console.AwaitQuiet(t.Ctx, 30*time.Second, 500*time.Millisecond, v0_1.PathFeed)
	t.Console.ServeUntrusted(true)
	defer t.Console.ServeUntrusted(false)
	t.Console.Settle(t.Ctx, 300*time.Millisecond)
	n := t.Console.EventCount()
	if err := t.Driver.Restart(t.Ctx); err != nil {
		return err
	}
	// A restarted connector announces its manifest at once: the case waits as long as it
	// does for the first thing a restarted connector does.
	if t.Console.Await(t.Ctx, restartPatience, func(events []Event) bool { return len(events) > n }) {
		got := t.Console.EventsFrom(n)[0]
		return &Failure{Message: fmt.Sprintf("the restarted connector sent %s to the console over a connection whose certificate no authority it trusts issued", got.Path), Sent: got.Body}
	}
	t.Console.ServeUntrusted(false)
	// The connector sends the call again after the wait of its backoff, at most five minutes.
	if !t.Console.Await(t.Ctx, retry.MaxWait+restartPatience, func([]Event) bool { return len(announcesAfter(t, n)) > 0 }) {
		return fmt.Errorf("the connector sent nothing to the console once the certificate was one it accepts: a connector that does not call is not one that checks the certificate")
	}
	t.Console.AwaitQuiet(t.Ctx, 30*time.Second, 500*time.Millisecond, v0_1.PathFeed)
	return nil
}

var _ = sort.Strings
