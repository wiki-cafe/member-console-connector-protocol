// SPDX-License-Identifier: Apache-2.0

package pairing_test

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"membcons.dev/connector/pairing"
	"membcons.dev/connector/sign"
)

const cid = "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"

// base is the `console_base` of a push `pair` where a test does not care which.
const base = "https://console.example.org"

var t0 = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// caller makes a pair's members from a secret as a console that enters it would.
func callOf(t *testing.T, secret string, key ed25519.PublicKey) (id, k, proof string) {
	t.Helper()
	kk, err := pairing.DeriveKey(secret, cid)
	if err != nil {
		t.Fatal(err)
	}
	return cid, pairing.EncodeKey(key), pairing.CallerProof(kk, key, cid)
}

// A push connector shows its own code.
func newVerifier(t *testing.T) (*pairing.Verifier, string, ed25519.PublicKey) {
	t.Helper()
	pub, priv := newKey(t)
	v, err := pairing.NewVerifier(priv, pairing.Pairing{})
	if err != nil {
		t.Fatal(err)
	}
	shown, err := v.NewCode(t0, "")
	if err != nil {
		t.Fatal(err)
	}
	secret, err := pairing.NormaliseSecret(shown)
	if err != nil {
		t.Fatal(err)
	}
	return v, secret, pub
}

func TestACorrectProofPinsAndIsAnsweredWithProofAndKey(t *testing.T) {
	v, secret, answerPub := newVerifier(t)
	callerPub, _ := newKey(t)
	id, key, proof := callOf(t, secret, callerPub)
	r := v.Handle(t0.Add(time.Minute), id, key, proof, "https://console.example.org")
	if r.Outcome != pairing.OutcomePaired || !r.IncludeManifest || r.AnswerKey != pairing.EncodeKey(answerPub) {
		t.Fatalf("%+v", r)
	}
	k, _ := pairing.DeriveKey(secret, cid)
	if !pairing.VerifyAnswerProof(k, callerPub, answerPub, cid, r.AnswerProof) {
		t.Error("answer_proof does not verify")
	}
	if string(r.Pin) != string(callerPub) || r.ConnectionID != cid || r.ConsoleBase != "https://console.example.org" {
		t.Errorf("pin %+v", r)
	}
	p := v.Pairing()
	if len(p.Pinned) != 1 || p.ConnectionID != cid || p.ConsoleBase != "https://console.example.org" {
		t.Errorf("kept %+v", p)
	}
	if len(v.PinnedKeys()) != 1 {
		t.Error("pinned keys")
	}
	if v.Live(t0.Add(time.Minute)) || v.Why(t0.Add(time.Minute)) != pairing.EndProved {
		t.Errorf("a proved code is not live: %q", v.Why(t0.Add(time.Minute)))
	}
}

func TestAWrongProofIsProofFailedWithNothingAndSpendsAnAttempt(t *testing.T) {
	v, secret, _ := newVerifier(t)
	callerPub, _ := newKey(t)
	id, key, _ := callOf(t, secret, callerPub)
	_, _, wrong := callOf(t, "A0CDE1GHJK", callerPub)
	r := v.Handle(t0, id, key, wrong, "https://console.example.org")
	if r.Outcome != pairing.OutcomeProofFailed || r.AnswerKey != "" || r.AnswerProof != "" || r.IncludeManifest || r.Pin != nil {
		t.Fatalf("%+v", r)
	}
	if v.FailedProofs() != 1 || len(v.Pairing().Pinned) != 0 {
		t.Errorf("failed %d, pinned %d", v.FailedProofs(), len(v.Pairing().Pinned))
	}
}

// Five failed proofs end the code; the sixth, even a right one, is no_code.
func TestFiveFailedProofsEndTheCode(t *testing.T) {
	v, secret, _ := newVerifier(t)
	callerPub, _ := newKey(t)
	id, key, good := callOf(t, secret, callerPub)
	_, _, wrong := callOf(t, "A0CDE1GHJK", callerPub)
	for i := 1; i <= 5; i++ {
		r := v.Handle(t0, id, key, wrong, base)
		if r.Outcome != pairing.OutcomeProofFailed {
			t.Fatalf("attempt %d: %v", i, r.Outcome)
		}
		if (i == 5) != (r.Ended == pairing.EndFailedProofs) {
			t.Errorf("attempt %d ended %q", i, r.Ended)
		}
	}
	if r := v.Handle(t0, id, key, good, base); r.Outcome != pairing.OutcomeNoCode || r.Pin != nil {
		t.Errorf("sixth: %+v", r)
	}
	if v.Why(t0) != pairing.EndFailedProofs {
		t.Errorf("why %q", v.Why(t0))
	}
}

// Four wrong proofs after a malformed call leave the code live: the malformed call
// spent no attempt and the secret was not stretched.
func TestAMalformedCallSpendsNothing(t *testing.T) {
	v, secret, _ := newVerifier(t)
	callerPub, _ := newKey(t)
	id, key, good := callOf(t, secret, callerPub)
	_, _, wrong := callOf(t, "A0CDE1GHJK", callerPub)
	for _, c := range []struct{ id, key, proof string }{
		{"0B8C7A14-5D3E-4F60-9A1B-2C4D6E8F0A12", key, good},
		{id, key + "=", good},
		{id, key, good[:42]},
		{id, "whpk_" + key, good},
	} {
		if r := v.Handle(t0, c.id, c.key, c.proof, base); !r.Malformed || r.Outcome != pairing.OutcomeUnknown || r.AnswerKey != "" {
			t.Fatalf("%+v: %+v", c, r)
		}
	}
	if v.FailedProofs() != 0 {
		t.Fatalf("a malformed call spent %d attempts", v.FailedProofs())
	}
	for i := 0; i < 4; i++ {
		v.Handle(t0, id, key, wrong, base)
	}
	if r := v.Handle(t0, id, key, good, base); r.Outcome != pairing.OutcomePaired {
		t.Errorf("code ended: %+v", r)
	}
}

func TestACodeLapsesAfterAnHour(t *testing.T) {
	v, secret, _ := newVerifier(t)
	callerPub, _ := newKey(t)
	id, key, good := callOf(t, secret, callerPub)
	if r := v.Handle(t0.Add(time.Hour+time.Second), id, key, good, base); r.Outcome != pairing.OutcomeNoCode {
		t.Errorf("after an hour: %+v", r)
	}
	if v.Why(t0.Add(time.Hour)) != pairing.EndLapsed {
		t.Error("lapse at the hour")
	}
	if !v.Live(t0.Add(time.Hour - time.Second)) {
		t.Error("live before the hour")
	}
	// A verifier with no code holds none.
	_, priv := newKey(t)
	empty, _ := pairing.NewVerifier(priv, pairing.Pairing{})
	if r := empty.Handle(t0, id, key, good, base); r.Outcome != pairing.OutcomeNoCode {
		t.Errorf("no code: %+v", r)
	}
}

// A repeat of the first call after a lost answer is answered again and spends no
// attempt, and does not end the code.
func TestARepeatIsAnsweredAgainFree(t *testing.T) {
	v, secret, _ := newVerifier(t)
	callerPub, _ := newKey(t)
	id, key, good := callOf(t, secret, callerPub)
	first := v.Handle(t0, id, key, good, "https://console.example.org")
	again := v.Handle(t0.Add(time.Minute), id, key, good, "https://console.example.org")
	if again.Outcome != pairing.OutcomePaired || again.AnswerProof != first.AnswerProof || again.AnswerKey != first.AnswerKey {
		t.Fatalf("%+v", again)
	}
	if again.Pin != nil {
		t.Error("a repeat pins again")
	}
	if v.FailedProofs() != 0 || len(v.Pairing().Pinned) != 1 || v.Why(t0.Add(time.Minute)) != pairing.EndProved {
		t.Error("a repeat changed the state")
	}
}

// A valid proof under a second key ends the code, pins neither key, drops the pinned
// one, spends no attempt, and every later proof is code_proved_twice.
func TestASecondKeyEndsTheCode(t *testing.T) {
	v, secret, _ := newVerifier(t)
	a, aPriv := newKey(t)
	b, bPriv := newKey(t)
	id, keyA, proofA := callOf(t, secret, a)
	_, keyB, proofB := callOf(t, secret, b)
	if r := v.Handle(t0, id, keyA, proofA, "https://console.example.org"); r.Outcome != pairing.OutcomePaired {
		t.Fatal(r)
	}
	r := v.Handle(t0.Add(time.Second), id, keyB, proofB, "https://console.example.org")
	if r.Outcome != pairing.OutcomeCodeProvedTwice || r.Pin != nil || r.AnswerKey != "" || r.AnswerProof != "" || r.IncludeManifest || !r.Dropped || r.Ended != pairing.EndSecondKey {
		t.Fatalf("%+v", r)
	}
	if v.FailedProofs() != 0 {
		t.Error("a second key spent an attempt")
	}
	p := v.Pairing()
	if len(p.Pinned) != 0 || len(p.Dropped) != 1 {
		t.Errorf("pinned %d dropped %d", len(p.Pinned), len(p.Dropped))
	}
	// Every later proof of that code, under either key, is code_proved_twice.
	for _, c := range [][2]string{{keyA, proofA}, {keyB, proofB}} {
		if r := v.Handle(t0.Add(time.Minute), id, c[0], c[1], base); r.Outcome != pairing.OutcomeCodeProvedTwice || r.Pin != nil || r.Malformed {
			t.Errorf("later proof: %+v", r)
		}
	}
	if v.Why(t0.Add(time.Minute)) != pairing.EndSecondKey {
		t.Error("why")
	}
	// A message signed by the dropped key is answered code_proved_twice, and one by a
	// stranger is refused with no outcome.
	body := []byte(`{"op":"apply"}`)
	hA, _ := sign.SignMessage([]ed25519.PrivateKey{aPriv}, id, "push_1", t0.Add(time.Minute), body)
	m := sign.Message{ConnectionID: id, WebhookID: hA.ID, Timestamp: hA.Timestamp, Signature: hA.Signature, Body: body}
	if g, err := v.Classify(m, t0.Add(time.Minute)); g != pairing.GateCodeProvedTwice || err != nil {
		t.Errorf("dropped key: %v %v", g, err)
	}
	hB, _ := sign.SignMessage([]ed25519.PrivateKey{bPriv}, id, "push_2", t0.Add(time.Minute), body)
	m = sign.Message{ConnectionID: id, WebhookID: hB.ID, Timestamp: hB.Timestamp, Signature: hB.Signature, Body: body}
	if g, _ := v.Classify(m, t0.Add(time.Minute)); g != pairing.GateUnknown {
		t.Errorf("second key was never pinned or dropped: %v", g)
	}
	// Until it is paired again: a new code, once the old one lapses, whose proof
	// verifies pins the key again and the dropped list is forgotten.
	later := t0.Add(2 * time.Hour)
	shown, err := v.NewCode(later, "")
	if err != nil {
		t.Fatal(err)
	}
	s2, _ := pairing.NormaliseSecret(shown)
	_, k2, p2 := callOf(t, s2, b)
	if r := v.Handle(later, id, k2, p2, base); r.Outcome != pairing.OutcomePaired {
		t.Fatal(r)
	}
	if p := v.Pairing(); len(p.Dropped) != 0 || len(p.Pinned) != 1 {
		t.Errorf("after pairing again: %+v", p)
	}
}

func TestNewCodeWaitsForTheLastToEnd(t *testing.T) {
	v, secret, _ := newVerifier(t)
	if _, err := v.NewCode(t0.Add(time.Minute), ""); err != pairing.ErrCodeStillChecked {
		t.Errorf("a live code replaced: %v", err)
	}
	a, _ := newKey(t)
	id, key, proof := callOf(t, secret, a)
	v.Handle(t0, id, key, proof, base)
	if _, err := v.NewCode(t0.Add(time.Minute), ""); err != pairing.ErrCodeStillChecked {
		t.Errorf("a proved code replaced before it lapsed: %v", err)
	}
	if _, err := v.NewCode(t0.Add(time.Hour), ""); err != nil {
		t.Errorf("after the lapse: %v", err)
	}
	if _, err := v.NewCode(t0.Add(2*time.Hour), "short"); err == nil {
		t.Error("a short secret accepted")
	}
}

// Keys pinned before survive a restart through what the connector kept.
func TestPairingSurvivesARestart(t *testing.T) {
	v, secret, _ := newVerifier(t)
	a, _ := newKey(t)
	id, key, proof := callOf(t, secret, a)
	v.Handle(t0, id, key, proof, "https://console.example.org")
	_, priv := newKey(t)
	w, err := pairing.NewVerifier(priv, v.Pairing())
	if err != nil {
		t.Fatal(err)
	}
	if len(w.PinnedKeys()) != 1 || w.Pairing().ConsoleBase != "https://console.example.org" {
		t.Error("kept pairing lost")
	}
	// The secret and the counts are in memory: the restarted connector holds no code.
	if r := w.Handle(t0, id, key, proof, base); r.Outcome != pairing.OutcomeNoCode {
		t.Errorf("%+v", r)
	}
}

// The pull side, against an answerer that is a console: the helper's Verifier plays
// the console, holding the code's secret and key.
type pullRig struct {
	consolePub  ed25519.PublicKey
	consolePriv ed25519.PrivateKey
	console     *pairing.Verifier
	code        pairing.PullCode
	puller      *pairing.Puller
	connPub     ed25519.PublicKey
}

func newPullRig(t *testing.T) *pullRig {
	t.Helper()
	r := &pullRig{}
	r.consolePub, r.consolePriv = newKey(t)
	var err error
	r.console, err = pairing.NewVerifier(r.consolePriv, pairing.Pairing{})
	if err != nil {
		t.Fatal(err)
	}
	shown, err := r.console.NewCode(t0, "")
	if err != nil {
		t.Fatal(err)
	}
	text := pairing.FormatPullCode("https://console.example.org", cid, r.consolePub, shown)
	r.code, err = pairing.ParsePullCode(text)
	if err != nil {
		t.Fatal(err)
	}
	var priv ed25519.PrivateKey
	r.connPub, priv = newKey(t)
	r.puller, err = pairing.NewPuller(r.code, priv)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// answer signs a console answer for the request id, under the key given.
func (r *pullRig) answer(t *testing.T, key ed25519.PrivateKey, inReplyTo string, outcome *string, proof string) (sign.Message, pairing.Answer) {
	t.Helper()
	body := []byte(`{"op":"pair_result"}`)
	h, err := sign.SignMessage([]ed25519.PrivateKey{key}, cid, "ans_1", t0, body)
	if err != nil {
		t.Fatal(err)
	}
	return sign.Message{WebhookID: h.ID, Timestamp: h.Timestamp, Signature: h.Signature, Body: body},
		pairing.Answer{Outcome: outcome, AnswerProof: proof, InReplyTo: inReplyTo}
}

func str(s string) *string { return &s }

func TestAPullConnectorPinsOnlyAVerifiedPairedAnswer(t *testing.T) {
	r := newPullRig(t)
	call, err := r.puller.Call()
	if err != nil {
		t.Fatal(err)
	}
	// The console answers the call.
	reply := r.console.HandlePull(t0, call.ConnectionID, call.CallerKey, call.Proof)
	if reply.Outcome != pairing.OutcomePaired {
		t.Fatal(reply)
	}
	// A retry carries the same key and proof.
	again, _ := r.puller.Call()
	if again.CallerKey != call.CallerKey || again.Proof != call.Proof || again.WebhookID != call.WebhookID {
		t.Error("a retry changed the call")
	}
	msg, ans := r.answer(t, r.consolePriv, call.WebhookID, str("paired"), reply.AnswerProof)
	got := r.puller.Receive(msg, ans, t0)
	if !got.Paired || string(got.PinKey) != string(r.consolePub) || got.Show || !r.puller.Paired() || r.puller.CanCall() {
		t.Errorf("%+v", got)
	}
}

func TestAPullConnectorRefusesWhatItCannotVerify(t *testing.T) {
	good := func(t *testing.T) (*pullRig, pairing.CallMembers, string) {
		r := newPullRig(t)
		call, _ := r.puller.Call()
		reply := r.console.HandlePull(t0, call.ConnectionID, call.CallerKey, call.Proof)
		return r, call, reply.AnswerProof
	}
	t.Run("answer_proof that does not verify", func(t *testing.T) {
		r, call, proof := good(t)
		bad := proof[:42] + "A"
		if bad == proof {
			bad = proof[:42] + "B"
		}
		msg, ans := r.answer(t, r.consolePriv, call.WebhookID, str("paired"), bad)
		got := r.puller.Receive(msg, ans, t0)
		if got.Paired || got.PinKey != nil || !got.Show || !got.NoFurtherCalls || r.puller.CanCall() || r.puller.Paired() {
			t.Errorf("%+v", got)
		}
	})
	t.Run("no answer_proof", func(t *testing.T) {
		r, call, _ := good(t)
		msg, ans := r.answer(t, r.consolePriv, call.WebhookID, str("paired"), "")
		if got := r.puller.Receive(msg, ans, t0); got.Paired || r.puller.Paired() {
			t.Errorf("%+v", got)
		}
	})
	t.Run("signed by another key", func(t *testing.T) {
		r, call, proof := good(t)
		_, other := newKey(t)
		msg, ans := r.answer(t, other, call.WebhookID, str("paired"), proof)
		got := r.puller.Receive(msg, ans, t0)
		if got.Paired || got.PinKey != nil || got.Rejected || !got.Show || !got.NoFurtherCalls || r.puller.Paired() || r.puller.CanCall() {
			t.Errorf("%+v", got)
		}
		if _, err := r.puller.Call(); err == nil {
			t.Error("a call was made after an answer signed by another key")
		}
	})
	t.Run("naming another request", func(t *testing.T) {
		r, _, proof := good(t)
		msg, ans := r.answer(t, r.consolePriv, "other_request", str("paired"), proof)
		if got := r.puller.Receive(msg, ans, t0); got.Paired || !got.Rejected || !r.puller.CanCall() {
			t.Errorf("%+v", got)
		}
	})
	t.Run("a stale signature", func(t *testing.T) {
		r, call, proof := good(t)
		msg, ans := r.answer(t, r.consolePriv, call.WebhookID, str("paired"), proof)
		if got := r.puller.Receive(msg, ans, t0.Add(time.Hour)); got.Paired || !got.Rejected || !r.puller.CanCall() {
			t.Errorf("%+v", got)
		}
	})
}

// An outcome the receiver does not know, absent or null reads as not paired: pin
// nothing, show it, and make no further call with that code.
func TestUnknownOutcomesReadAsNotPaired(t *testing.T) {
	for name, outcome := range map[string]*string{
		"pending": str("pending"), "absent or null": nil, "empty": str(""), "other": str("approved"),
		"proof_failed": str("proof_failed"), "no_code": str("no_code"),
	} {
		t.Run(name, func(t *testing.T) {
			r := newPullRig(t)
			call, _ := r.puller.Call()
			msg, ans := r.answer(t, r.consolePriv, call.WebhookID, outcome, "")
			got := r.puller.Receive(msg, ans, t0)
			if got.Paired || got.PinKey != nil || !got.Show || !got.NoFurtherCalls || r.puller.CanCall() {
				t.Errorf("%+v", got)
			}
			if _, err := r.puller.Call(); err == nil {
				t.Error("a call was made with an ended code")
			}
		})
	}
	if pairing.ReadOutcome(nil) != pairing.OutcomeUnknown || pairing.ReadOutcome(str("pending")) != pairing.OutcomeUnknown ||
		pairing.ReadOutcome(str("paired")) != pairing.OutcomePaired {
		t.Error("ReadOutcome")
	}
}

func TestARefusedManifestIsCalledAgainWhenItChanges(t *testing.T) {
	r := newPullRig(t)
	call, _ := r.puller.Call()
	msg, ans := r.answer(t, r.consolePriv, call.WebhookID, str("refused"), "")
	ans.Problem, ans.Field = "not_allowed", "/provider"
	got := r.puller.Receive(msg, ans, t0)
	if got.Paired || !got.Show || got.Problem != "not_allowed" || got.Field != "/provider" || got.NoFurtherCalls || !got.AfterManifestChange {
		t.Fatalf("%+v", got)
	}
	if r.puller.CanCall() {
		t.Error("called again before the manifest changed")
	}
	if _, err := r.puller.Call(); err == nil {
		t.Error("call before the manifest changed")
	}
	r.puller.ManifestChanged()
	again, err := r.puller.Call()
	if err != nil || again.CallerKey != call.CallerKey || again.Proof != call.Proof {
		t.Errorf("same key and proof: %+v %v", again, err)
	}
	if again.WebhookID == call.WebhookID {
		t.Error("a call with another manifest keeps the old identifier")
	}
	// Changing the manifest of a pairing that is not refused does nothing.
	r2 := newPullRig(t)
	r2.puller.ManifestChanged()
	if !r2.puller.CanCall() {
		t.Error("ready pairing disturbed")
	}
}

func TestCodeProvedTwiceIsShownAndDropsThePinnedKey(t *testing.T) {
	r := newPullRig(t)
	call, _ := r.puller.Call()
	msg, ans := r.answer(t, r.consolePriv, call.WebhookID, str("code_proved_twice"), "")
	got := r.puller.Receive(msg, ans, t0)
	if got.Paired || !got.Show || !got.DropPinned || !got.NoFurtherCalls || r.puller.CanCall() {
		t.Errorf("%+v", got)
	}
}

func TestA400IsNotPairedAndNotSentAgain(t *testing.T) {
	r := newPullRig(t)
	got := r.puller.ReceiveStatus(400, nil)
	if got.Paired || !got.Show || !got.NoFurtherCalls || r.puller.CanCall() {
		t.Errorf("%+v", got)
	}
	// A 429, a 503 and no answer are retried and change nothing.
	r2 := newPullRig(t)
	for _, c := range []struct {
		s int
		e error
	}{{429, nil}, {503, nil}, {0, errors.New("deadline exceeded")}} {
		if g := r2.puller.ReceiveStatus(c.s, c.e); !g.Retry || !r2.puller.CanCall() {
			t.Errorf("%d: %+v", c.s, g)
		}
	}
}

// Any other status than 200 and 400 ends no pairing: the same call is sent again.
func TestAnotherStatusIsShownAndTheSameCallSentAgain(t *testing.T) {
	r := newPullRig(t)
	first, err := r.puller.Call()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []int{302, 403, 404, 500, 502} {
		g := r.puller.ReceiveStatus(s, nil)
		if !g.Retry || !g.Show || g.NoFurtherCalls || !r.puller.CanCall() {
			t.Errorf("%d: %+v", s, g)
		}
		if again, err := r.puller.Call(); err != nil || again != first {
			t.Errorf("%d: the call sent again is %+v, not %+v: %v", s, again, first, err)
		}
	}
}

// A 401 and a 413 end no pairing: the same call is shown and sent again, under the same
// message identifier, key and proof, a 401 as one that got no answer is and a 413 at the
// backoff's cap, whether or not the refusal's body could be read.
func TestA401AndA413AreShownAndTheSameCallSentAgain(t *testing.T) {
	r := newPullRig(t)
	first, err := r.puller.Call()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		s                 int
		e                 error
		refused, tooLarge bool
	}{{401, nil, true, false}, {401, errors.New("the body is larger than 1 MiB"), true, false}, {413, nil, false, true}, {413, errors.New("unreadable"), false, true}} {
		g := r.puller.ReceiveStatus(c.s, c.e)
		if !g.Retry || !g.Show || g.Refused != c.refused || g.TooLarge != c.tooLarge || g.NoFurtherCalls || !r.puller.CanCall() {
			t.Errorf("%d, %v: %+v", c.s, c.e, g)
		}
		again, err := r.puller.Call()
		if err != nil || again != first {
			t.Errorf("%d: the call sent again is %+v, not %+v: %v", c.s, again, first, err)
		}
	}
}

func TestNewPullerRefusesAWrongKey(t *testing.T) {
	r := newPullRig(t)
	if _, err := pairing.NewPuller(r.code, ed25519.PrivateKey("short")); err == nil {
		t.Error("short key accepted")
	}
	if _, err := pairing.NewVerifier(ed25519.PrivateKey("short"), pairing.Pairing{}); err == nil {
		t.Error("short key accepted")
	}
	if r.puller.Base() != "https://console.example.org" {
		t.Error("base")
	}
}

// Wrong proofs sent after a proof verified do not end the code: it is checked until
// it lapses, so a valid proof under a second key is still code_proved_twice.
func TestWrongProofsAfterAProofDoNotSwitchOffTheSecondKeyRule(t *testing.T) {
	v, secret, _ := newVerifier(t)
	a, _ := newKey(t)
	b, _ := newKey(t)
	id, keyA, proofA := callOf(t, secret, a)
	_, keyB, proofB := callOf(t, secret, b)
	_, _, wrong := callOf(t, "A0CDE1GHJK", a)
	if r := v.Handle(t0, id, keyA, proofA, "https://console.example.org"); r.Outcome != pairing.OutcomePaired {
		t.Fatal(r)
	}
	for i := 0; i < pairing.MaxFailedProofs+1; i++ {
		if r := v.Handle(t0, id, keyA, wrong, base); r.Outcome != pairing.OutcomeProofFailed || r.Ended != pairing.EndNone {
			t.Fatalf("wrong proof %d after a proof: %+v", i, r)
		}
	}
	if v.Why(t0) != pairing.EndProved {
		t.Fatalf("a proved code ended as %q", v.Why(t0))
	}
	r := v.Handle(t0.Add(time.Second), id, keyB, proofB, base)
	if r.Outcome != pairing.OutcomeCodeProvedTwice || !r.Dropped || r.Ended != pairing.EndSecondKey {
		t.Fatalf("a second key after wrong proofs: %+v", r)
	}
	if p := v.Pairing(); len(p.Pinned) != 0 || len(p.Dropped) != 1 {
		t.Errorf("pinned %d, dropped %d", len(p.Pinned), len(p.Dropped))
	}
	if r := v.Handle(t0.Add(2*time.Second), id, keyA, proofA, base); r.Outcome != pairing.OutcomeCodeProvedTwice {
		t.Errorf("the first key's repeat: %+v", r)
	}
}

func TestAWrongProofAfterAVerifiedOneSpendsAnAttemptAndIsProofFailed(t *testing.T) {
	v, secret, _ := newVerifier(t)
	a, _ := newKey(t)
	id, keyA, proofA := callOf(t, secret, a)
	_, _, wrong := callOf(t, "A0CDE1GHJK", a)
	if r := v.Handle(t0, id, keyA, proofA, "https://console.example.org"); r.Outcome != pairing.OutcomePaired {
		t.Fatal(r)
	}
	for i := 1; i <= pairing.MaxFailedProofs+1; i++ {
		if r := v.Handle(t0, id, keyA, wrong, base); r.Outcome != pairing.OutcomeProofFailed {
			t.Fatalf("wrong proof %d: %+v", i, r)
		}
		if got := v.FailedProofs(); got != i {
			t.Fatalf("after wrong proof %d the count is %d", i, got)
		}
	}
}

// otherID is a second connection identifier.
const otherID = "1c9d8b25-6e4f-4071-8b2c-3d5e7f901b23"

func callUnder(t *testing.T, id, secret string, key ed25519.PublicKey) (string, string) {
	t.Helper()
	k, err := pairing.DeriveKey(secret, id)
	if err != nil {
		t.Fatal(err)
	}
	return pairing.EncodeKey(key), pairing.CallerProof(k, key, id)
}

// A connector keeps its store under one connection identifier and uses it for no
// other: a proof under a second identifier replaces the pairing.
func TestAProofUnderASecondConnectionReplacesThePairing(t *testing.T) {
	v, secret, _ := newVerifier(t)
	a, _ := newKey(t)
	id, keyA, proofA := callOf(t, secret, a)
	first := v.Handle(t0, id, keyA, proofA, "https://one.example")
	if first.Outcome != pairing.OutcomePaired || first.Replaced {
		t.Fatalf("%+v", first)
	}
	later := t0.Add(2 * time.Hour)
	shown, err := v.NewCode(later, "")
	if err != nil {
		t.Fatal(err)
	}
	s2, _ := pairing.NormaliseSecret(shown)
	b, _ := newKey(t)
	keyB, proofB := callUnder(t, otherID, s2, b)
	r := v.Handle(later, otherID, keyB, proofB, "https://two.example")
	if r.Outcome != pairing.OutcomePaired || !r.Replaced || r.ConnectionID != otherID {
		t.Fatalf("%+v", r)
	}
	p := v.Pairing()
	if p.ConnectionID != otherID || p.ConsoleBase != "https://two.example" || len(p.Pinned) != 1 || string(p.Pinned[0]) != string(b) || len(p.Dropped) != 0 {
		t.Errorf("kept %+v", p)
	}
}

// The same key proving one code under a second identifier is not answered paired
// with nothing pinned: it is a code seen twice.
func TestOneKeyProvingOneCodeUnderTwoIdentifiersEndsTheCode(t *testing.T) {
	v, secret, _ := newVerifier(t)
	a, _ := newKey(t)
	id, keyA, proofA := callOf(t, secret, a)
	if r := v.Handle(t0, id, keyA, proofA, base); r.Outcome != pairing.OutcomePaired {
		t.Fatal(r)
	}
	keyA2, proofA2 := callUnder(t, otherID, secret, a)
	r := v.Handle(t0.Add(time.Second), otherID, keyA2, proofA2, base)
	if r.Outcome != pairing.OutcomeCodeProvedTwice || r.AnswerKey != "" || r.Ended != pairing.EndSecondKey {
		t.Fatalf("%+v", r)
	}
}

func TestClassifySaysWhatToDoWithAMessageByTheKeyThatSignedIt(t *testing.T) {
	_, priv := newKey(t)
	pinned, pinnedPriv := newKey(t)
	dropped, droppedPriv := newKey(t)
	_, strangerPriv := newKey(t)
	body := []byte(`{"op":"apply"}`)
	msg := func(key ed25519.PrivateKey, at time.Time) sign.Message {
		h, err := sign.SignMessage([]ed25519.PrivateKey{key}, cid, "push_1", at, body)
		if err != nil {
			t.Fatal(err)
		}
		return sign.Message{ConnectionID: cid, WebhookID: h.ID, Timestamp: h.Timestamp, Signature: h.Signature, Body: body}
	}
	check := func(name string, v *pairing.Verifier, m sign.Message, wantGate pairing.Gate, wantErr error) {
		t.Helper()
		g, err := v.Classify(m, t0)
		if g != wantGate || !errors.Is(err, wantErr) && (wantErr != nil || err != nil) {
			t.Errorf("%s: %v, %v; want %v, %v", name, g, err, wantGate, wantErr)
		}
	}
	held, err := pairing.NewVerifier(priv, pairing.Pairing{ConnectionID: cid, Pinned: [][]byte{pinned}})
	if err != nil {
		t.Fatal(err)
	}
	check("a pinned key", held, msg(pinnedPriv, t0), pairing.GateAccept, nil)
	check("a stranger with a key pinned", held, msg(strangerPriv, t0), pairing.GateUnknown, sign.ErrSignature)
	check("a pinned key with a stale timestamp", held, msg(pinnedPriv, t0.Add(-time.Hour)), pairing.GateUnknown, sign.ErrTimestamp)
	check("a dropped key with nothing dropped", held, msg(droppedPriv, t0), pairing.GateUnknown, sign.ErrSignature)

	both, _ := pairing.NewVerifier(priv, pairing.Pairing{ConnectionID: cid, Pinned: [][]byte{pinned}, Dropped: [][]byte{dropped}})
	check("a pinned key beside a dropped one", both, msg(pinnedPriv, t0), pairing.GateAccept, nil)
	check("a dropped key beside a pinned one", both, msg(droppedPriv, t0), pairing.GateCodeProvedTwice, nil)
	check("a stranger beside both", both, msg(strangerPriv, t0), pairing.GateUnknown, sign.ErrSignature)

	never, _ := pairing.NewVerifier(priv, pairing.Pairing{})
	check("a connector that never paired", never, msg(pinnedPriv, t0), pairing.GateUnknown, sign.ErrSignature)
}

// A `pair` whose console_base is not an https URL with a host and no user information,
// query, fragment or trailing slash is malformed: refused at no cost, with no attempt spent and the code live, so that the call is not one that a
// console sends and a connector pairs to.
func TestAConsoleBaseThatIsNotHTTPSIsMalformedAndSpendsNothing(t *testing.T) {
	v, secret, _ := newVerifier(t)
	callerPub, _ := newKey(t)
	id, key, good := callOf(t, secret, callerPub)
	_, _, wrong := callOf(t, "A0CDE1GHJK", callerPub)
	for _, bad := range []string{
		"http://console.example.org", "HTTP://console.example.org", "", "console.example.org", "//console.example.org",
		"ftp://console.example.org", "wss://console.example.org", "https://", "https:///console", "https://:443", "https:console.example.org",
		"http://console.example.org/https://x", " https://console.example.org", "https://console.example.org\n",
		// A trailing slash, a query, a fragment and user information: the console's base has none.
		"https://console.example.org/", "https://console.example.org/forum/", "https://console.example.org?x=1", "https://console.example.org?",
		"https://console.example.org/forum?", "https://console.example.org#f", "https://console.example.org#", "https://console.example.org/forum#",
		"https://user@console.example.org", "https://user:secret@console.example.org", "https://@console.example.org", "https://:@console.example.org",
		"https://console.example.org:65536", "https://console.example.org:0", "https://console.example.org:", "https://console.example.org:99999999999999999999",
		"https://[::1]:65536", "https://[::1]:", "https://console.example.org:65536/forum",
	} {
		r := v.Handle(t0, id, key, good, bad)
		if !r.Malformed || r.Outcome != pairing.OutcomeUnknown || r.Pin != nil || r.AnswerKey != "" {
			t.Errorf("console_base %q: %+v", bad, r)
		}
		// Even a wrong proof is not counted: the call is refused before it is read.
		if r := v.Handle(t0, id, key, wrong, bad); !r.Malformed {
			t.Errorf("console_base %q with a wrong proof: %+v", bad, r)
		}
	}
	if v.FailedProofs() != 0 || !v.Live(t0) || len(v.Pairing().Pinned) != 0 {
		t.Fatalf("a refused call changed the verifier: %d failed proofs, live %v, pairing %+v", v.FailedProofs(), v.Live(t0), v.Pairing())
	}
	// The same proof under an https base, even in capitals, is paired.
	if r := v.Handle(t0, id, key, good, "HTTPS://Console.example.org/forum"); r.Outcome != pairing.OutcomePaired || r.Malformed {
		t.Errorf("an https base: %+v", r)
	}
}

func TestCheckConsoleBase(t *testing.T) {
	for _, ok := range []string{"https://console.example.org", "https://console.example.org:8443/console", "https://127.0.0.1:9", "https://[::1]:9", "HTTPS://c.example", "https://c.example/a/b", "https://u.example/%2F", "https://c.example:1", "https://c.example:65535", "https://[::1]:8443/forum"} {
		if err := pairing.CheckConsoleBase(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "http://c.example", "c.example", "https://", "https://:1", "mailto:a@b", "https://c.example\x7f",
		"https://c.example/", "https://c.example/a/", "https://c.example//", "https://c.example?", "https://c.example?x=1", "https://c.example/a?x=1",
		"https://c.example#", "https://c.example#f", "https://c.example/a#f", "https://c.example?x=1#f", "https://u@c.example", "https://u:p@c.example",
		"https://@c.example", "https://:@c.example",
		"https://c.example:65536", "https://c.example:0", "https://c.example:", "https://c.example:70000/a", "https://[::1]:65536", "https://[::1]:"} {
		if err := pairing.CheckConsoleBase(bad); err != pairing.ErrMalformed {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// The console that verifies a pull connector's pair carries no console_base: it checks
// none and keeps none, and answers as before.
func TestHandlePullChecksNoConsoleBaseAndKeepsNone(t *testing.T) {
	v, secret, _ := newVerifier(t)
	callerPub, _ := newKey(t)
	id, key, good := callOf(t, secret, callerPub)
	r := v.HandlePull(t0, id, key, good)
	if r.Malformed || r.Outcome != pairing.OutcomePaired || r.ConsoleBase != "" || v.Pairing().ConsoleBase != "" {
		t.Errorf("%+v, pairing %+v", r, v.Pairing())
	}
	// It still refuses what makes a pair malformed.
	if r := v.HandlePull(t0, strings.ToUpper(id), key, good); !r.Malformed {
		t.Errorf("an upper-case identifier: %+v", r)
	}
}

// Pairing again ends the console's old key: a message it signed is refused as any whose
// signature does not verify.
func TestPairingAgainEndsTheConsolesOldKey(t *testing.T) {
	v, secret, _ := newVerifier(t)
	old, oldPriv := newKey(t)
	id, key, proof := callOf(t, secret, old)
	if r := v.Handle(t0, id, key, proof, "https://one.example"); r.Outcome != pairing.OutcomePaired {
		t.Fatalf("%+v", r)
	}
	later := t0.Add(2 * time.Hour)
	shown, err := v.NewCode(later, "")
	if err != nil {
		t.Fatal(err)
	}
	s2, _ := pairing.NormaliseSecret(shown)
	renewed, renewedPriv := newKey(t)
	_, key2, proof2 := callOf(t, s2, renewed)
	if r := v.Handle(later, id, key2, proof2, "https://one.example"); r.Outcome != pairing.OutcomePaired || r.Replaced {
		t.Fatalf("%+v", r)
	}
	if p := v.Pairing(); len(p.Pinned) != 1 || string(p.Pinned[0]) != string(renewed) || len(p.Dropped) != 0 {
		t.Errorf("kept %+v", p)
	}
	body := []byte(`{"op":"forget"}`)
	for name, c := range map[string]struct {
		priv ed25519.PrivateKey
		want pairing.Gate
	}{"old": {oldPriv, pairing.GateUnknown}, "new": {renewedPriv, pairing.GateAccept}} {
		h, err := sign.SignMessage([]ed25519.PrivateKey{c.priv}, id, "push_"+name, later, body)
		if err != nil {
			t.Fatal(err)
		}
		m := sign.Message{ConnectionID: id, WebhookID: h.ID, Timestamp: h.Timestamp, Signature: h.Signature, Body: body}
		if g, _ := v.Classify(m, later); g != c.want {
			t.Errorf("%s key: %v", name, g)
		}
	}
}
