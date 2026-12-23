// SPDX-License-Identifier: Apache-2.0

package pairing

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"sync"
	"time"

	"membcons.dev/connector/sign"
)

const (
	// CodeLifetime is how long a code lasts from the time it was made.
	CodeLifetime = time.Hour
	// MaxFailedProofs is the number of failed proofs that end a code.
	MaxFailedProofs = 5
)

// EndReason is why a code is no longer live, as a console records it where the two
// meet; "proved" is not an end but the state of a code that is still checked.
type EndReason string

const (
	// EndNone: the code is live and no proof has verified.
	EndNone EndReason = ""
	// EndProved: a proof verified. The code is checked until it lapses.
	EndProved EndReason = "proved"
	// EndLapsed: one hour passed since the code was made.
	EndLapsed EndReason = "lapsed"
	// EndFailedProofs: five failed proofs ended it.
	EndFailedProofs EndReason = "failed_proofs"
	// EndSecondKey: a valid proof under a second key ended it.
	EndSecondKey EndReason = "second_key"
)

// ErrCodeStillChecked is returned by NewCode while the code made before has not lapsed
// and has not been ended by five failed proofs or a second key. A new code would end
// the checking of the old one, which a connector keeps up until it lapses.
var ErrCodeStillChecked = errors.New("pairing: the last code is still checked")

// Pairing is what a push connector keeps for good about the console that paired it.
// The caller persists it under the connection's identifier. The secret and the
// code's counts are not part of it: they live in memory, and a restart ends the code.
type Pairing struct {
	// ConnectionID is the identifier the first valid call carried.
	ConnectionID string `json:"connection_id,omitempty"`
	// ConsoleBase is the `console_base` of that call.
	ConsoleBase string `json:"console_base,omitempty"`
	// Pinned are the console keys whose proof verified and whose messages are accepted:
	// the key of the latest pairing, and no key of an earlier one.
	Pinned [][]byte `json:"pinned,omitempty"`
	// Dropped are console keys dropped after a second key proved a code. A message
	// signed by one is answered `code_proved_twice` until the connector is paired
	// again.
	Dropped [][]byte `json:"dropped,omitempty"`
}

// Reply is the verifying side's answer to a `pair`.
type Reply struct {
	// Malformed is true for a refusal at no cost: HTTP status 400 and no body. All
	// other members are then empty.
	Malformed bool
	Outcome   Outcome
	// AnswerKey and AnswerProof are set on `paired` only, and so is IncludeManifest.
	AnswerKey       string
	AnswerProof     string
	IncludeManifest bool
	// Pin is the console key to pin, ConnectionID and ConsoleBase what to keep with
	// it. They are set the first time a proof verifies, not on a repeat: a caller that
	// could not keep them keeps what Pairing() shows when a repeat is answered `paired`
	// and its store does not hold it, and drops its keys in the same way when a repeat is
	// answered `code_proved_twice`.
	Pin          ed25519.PublicKey
	ConnectionID string
	ConsoleBase  string
	// Replaced is true when the proof verified under a connection identifier other
	// than the one the connector kept: Pairing() then holds the new identifier and
	// only the new key, and the caller starts a new store and applies nothing of the
	// first connection (spec/pairing.md, "The identifiers a connector keeps for good").
	Replaced bool
	// Dropped is true when this answer dropped pinned keys: a second key proved the
	// code. Pairing() already shows it.
	Dropped bool
	// Ended is the reason the code ended with this call, when it did.
	Ended EndReason
}

// Gate is the verdict on a message signed by a console key.
type Gate int

const (
	// GateUnknown: the key was never pinned or dropped; the message is refused with
	// no outcome.
	GateUnknown Gate = iota
	// GateAccept: the key is pinned.
	GateAccept
	// GateCodeProvedTwice: the key was dropped. The connector applies nothing and
	// answers `code_proved_twice`.
	GateCodeProvedTwice
)

// Verifier is the verifying side of a pairing that shows a code: a push connector that
// shows its own code (Handle) and a console that made the code of a pull connector
// (HandlePull). It is safe for concurrent use by the goroutines of one process. It
// holds the code's secret, its failed-proof count and the key that proved it in the
// memory of that process, and reads the pinned keys once, in NewVerifier. A connector that runs
// several processes under push therefore shows its code and answers `pair` in one
// of them, and gives the others the keys that process pins (PinnedKeys), so that
// every process knows which key proved the code (`spec/obligations.md`).
type Verifier struct {
	mu      sync.Mutex
	priv    ed25519.PrivateKey
	pairing Pairing
	code    *codeState
}

type codeState struct {
	secret     string
	madeAt     time.Time
	failed     int
	firstKey   ed25519.PublicKey
	firstID    string
	endedTwice bool
}

// NewVerifier makes the verifying side from the connector's key and what it kept.
func NewVerifier(key ed25519.PrivateKey, kept Pairing) (*Verifier, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("pairing: the connector's key is an Ed25519 private key")
	}
	return &Verifier{priv: key, pairing: clonePairing(kept)}, nil
}

func clonePairing(p Pairing) Pairing {
	return Pairing{
		ConnectionID: p.ConnectionID, ConsoleBase: p.ConsoleBase,
		Pinned: cloneKeys(p.Pinned), Dropped: cloneKeys(p.Dropped),
	}
}

func cloneKeys(in [][]byte) [][]byte {
	var out [][]byte
	for _, k := range in {
		out = append(out, append([]byte(nil), k...))
	}
	return out
}

// Pairing returns what the connector keeps for good, a copy.
func (v *Verifier) Pairing() Pairing {
	v.mu.Lock()
	defer v.mu.Unlock()
	return clonePairing(v.pairing)
}

// NewCode makes a code, from the secret given or a generated one when secret is
// empty, and returns the secret shown as two groups of five. It fails with
// ErrCodeStillChecked while the last code has neither lapsed nor been ended by five
// failed proofs or a second key.
func (v *Verifier) NewCode(now time.Time, secret string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.code != nil {
		switch v.why(now) {
		case EndLapsed, EndFailedProofs, EndSecondKey:
		default:
			return "", ErrCodeStillChecked
		}
	}
	if secret == "" {
		s, err := GenerateSecret()
		if err != nil {
			return "", err
		}
		secret = s
	}
	norm, err := NormaliseSecret(secret)
	if err != nil {
		return "", err
	}
	v.code = &codeState{secret: norm, madeAt: now}
	return ShowSecret(norm), nil
}

// Why reports the state of the code: EndNone while it is live, EndProved while a
// proof has verified and it is still checked, and otherwise why it ended. With no
// code it is EndLapsed.
func (v *Verifier) Why(now time.Time) EndReason {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.why(now)
}

// Live reports whether a code is shown and no proof has verified.
func (v *Verifier) Live(now time.Time) bool { return v.Why(now) == EndNone }

// FailedProofs is the count of failed proofs of the current code.
func (v *Verifier) FailedProofs() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.code == nil {
		return 0
	}
	return v.code.failed
}

func (v *Verifier) why(now time.Time) EndReason {
	c := v.code
	switch {
	case c == nil, !now.Before(c.madeAt.Add(CodeLifetime)):
		return EndLapsed
	case c.endedTwice:
		return EndSecondKey
	case c.firstKey != nil:
		// A proved code is checked until it lapses. Wrong proofs after a proof are
		// counted but do not end it, or whoever proved first could switch off the
		// second-key rule; this case comes before the failed-proof ending.
		return EndProved
	case c.failed >= MaxFailedProofs:
		return EndFailedProofs
	}
	return EndNone
}

// Handle answers a `pair` that a push connector receives from a console: connectionID,
// callerKey and proof are its members as received and consoleBase its `console_base`.
// It refuses a malformed call at no cost, and a call whose `console_base` is not an
// `https` URL with a host and with no user information, query, fragment or trailing
// slash is malformed (CheckConsoleBase); answers `no_code` for a code
// that lapsed, that five failed proofs ended or that the connector does not hold;
// answers `code_proved_twice` for every call after a second key ended the code;
// verifies the proof before it pins any key; and answers `paired` with its key, its
// proof and its manifest only on a proof that verifies, `proof_failed` with none of
// them on one that does not. A repeat of the first call with the same key is answered
// again and spends no attempt. A valid proof under a second key ends the code, pins
// neither key, drops every pinned key and is answered `code_proved_twice`, spending no
// attempt.
//
// The console that verifies the proofs of a pull connector's `pair` uses HandlePull,
// because that call carries no `console_base`.
func (v *Verifier) Handle(now time.Time, connectionID, callerKey, proof, consoleBase string) Reply {
	if CheckConsoleBase(consoleBase) != nil {
		return Reply{Malformed: true}
	}
	return v.handle(now, connectionID, callerKey, proof, consoleBase)
}

// HandlePull answers a pull connector's `pair` at the console, which holds the code
// under pull and so verifies its proofs as Handle does for a push connector. The call
// carries no `console_base`, and none is checked or kept: the answer is Handle's in
// every other respect.
func (v *Verifier) HandlePull(now time.Time, connectionID, callerKey, proof string) Reply {
	return v.handle(now, connectionID, callerKey, proof, "")
}

func (v *Verifier) handle(now time.Time, connectionID, callerKey, proof, consoleBase string) Reply {
	call, err := CheckPair(connectionID, callerKey, proof)
	if err != nil {
		return Reply{Malformed: true}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	c := v.code
	switch why := v.why(now); why {
	case EndLapsed, EndFailedProofs:
		return Reply{Outcome: OutcomeNoCode}
	case EndSecondKey:
		return Reply{Outcome: OutcomeCodeProvedTwice}
	}
	k, err := DeriveKey(c.secret, call.ConnectionID)
	if err != nil {
		return Reply{Outcome: OutcomeNoCode}
	}
	if !VerifyCallerProof(k, call.CallerKey, call.ConnectionID, proof) {
		r := Reply{Outcome: OutcomeProofFailed}
		c.failed++
		if c.firstKey == nil && c.failed >= MaxFailedProofs {
			// Only a code no proof has verified is ended by failed proofs: a proved
			// code is checked until it lapses, so a second key still ends it.
			r.Ended = EndFailedProofs
		}
		return r
	}
	pub := v.priv.Public().(ed25519.PublicKey)
	paired := Reply{
		Outcome:         OutcomePaired,
		AnswerKey:       EncodeKey(pub),
		AnswerProof:     AnswerProof(k, call.CallerKey, pub, call.ConnectionID),
		IncludeManifest: true,
	}
	switch {
	case c.firstKey == nil:
		c.firstKey, c.firstID = call.CallerKey, call.ConnectionID
		paired.Replaced = v.pair(call, consoleBase)
		paired.Pin, paired.ConnectionID, paired.ConsoleBase = call.CallerKey, call.ConnectionID, consoleBase
		return paired
	case bytes.Equal(c.firstKey, call.CallerKey) && c.firstID == call.ConnectionID:
		return paired
	default:
		// A valid proof under a second key, or by the first key under another
		// identifier, is a code seen by another party.
		c.endedTwice = true
		v.pairing.Dropped = append(v.pairing.Dropped, v.pairing.Pinned...)
		dropped := len(v.pairing.Pinned) > 0
		v.pairing.Pinned = nil
		return Reply{Outcome: OutcomeCodeProvedTwice, Dropped: dropped, Ended: EndSecondKey}
	}
}

// pair pins the first valid key of a code, alone. Every console key pinned before is
// forgotten, so that pairing again ends a key someone else may hold: a message it
// signed is refused as any whose signature does not verify. The dropped keys are
// forgotten too: the connector is paired again. A proof under another identifier
// replaces the whole pairing, and replaced is true: a connector applies nothing from
// the first connection.
func (v *Verifier) pair(call Call, consoleBase string) (replaced bool) {
	if v.pairing.ConnectionID != "" && v.pairing.ConnectionID != call.ConnectionID {
		v.pairing, replaced = Pairing{}, true
	}
	if v.pairing.ConnectionID == "" {
		v.pairing.ConnectionID = call.ConnectionID
	}
	v.pairing.ConsoleBase = consoleBase
	v.pairing.Dropped = nil
	v.pairing.Pinned = [][]byte{append([]byte(nil), call.CallerKey...)}
	return replaced
}

// Classify verifies a message signed by a console key and says what the connector does
// with it. A message that verifies under a pinned key is accepted. One that verifies
// only under a dropped key gets GateCodeProvedTwice: the connector applies nothing and
// answers `code_proved_twice` until it is paired again. Any other message is
// GateUnknown, refused with no outcome, and err says which check refused it.
func (v *Verifier) Classify(m sign.Message, now time.Time) (Gate, error) {
	v.mu.Lock()
	pinned := keysOf(v.pairing.Pinned)
	dropped := keysOf(v.pairing.Dropped)
	v.mu.Unlock()
	if len(pinned) > 0 {
		err := pinned.Verify(m, now)
		if err == nil {
			return GateAccept, nil
		}
		if len(dropped) == 0 {
			return GateUnknown, err
		}
	}
	if len(dropped) > 0 {
		if err := dropped.Verify(m, now); err != nil {
			return GateUnknown, err
		}
		return GateCodeProvedTwice, nil
	}
	return GateUnknown, sign.ErrSignature
}

func keysOf(in [][]byte) sign.Keys {
	var out sign.Keys
	for _, k := range in {
		out = append(out, ed25519.PublicKey(append([]byte(nil), k...)))
	}
	return out
}

// PinnedKeys is the list of console keys a message is verified under.
func (v *Verifier) PinnedKeys() sign.Keys {
	v.mu.Lock()
	defer v.mu.Unlock()
	return keysOf(v.pairing.Pinned)
}
