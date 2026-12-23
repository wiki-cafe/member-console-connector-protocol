// SPDX-License-Identifier: Apache-2.0

package pairing

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"membcons.dev/connector/sign"
)

// Outcome is the `outcome` of a `pair_result`.
type Outcome string

// The outcomes of the pairing answer, and OutcomeUnknown for a value a receiver does
// not know and for an absent, empty or `null` one.
const (
	OutcomePaired          Outcome = "paired"
	OutcomeProofFailed     Outcome = "proof_failed"
	OutcomeNoCode          Outcome = "no_code"
	OutcomeCodeProvedTwice Outcome = "code_proved_twice"
	OutcomeRefused         Outcome = "refused"
	OutcomeUnknown         Outcome = ""
)

// ReadOutcome reads an outcome as the receiver holds it: a pointer to the string, nil
// for an absent member or a JSON `null`. An outcome the receiver does not know,
// `pending` among them, and an absent, empty or `null` one read as OutcomeUnknown,
// which means not paired: pin nothing, show the answer, and make no further call with
// that code.
func ReadOutcome(s *string) Outcome {
	if s == nil {
		return OutcomeUnknown
	}
	switch o := Outcome(*s); o {
	case OutcomePaired, OutcomeProofFailed, OutcomeNoCode, OutcomeCodeProvedTwice, OutcomeRefused:
		return o
	}
	return OutcomeUnknown
}

// Answer is a `pair_result` as the calling side holds it, its members as plain
// values.
type Answer struct {
	// Outcome is nil when the member is absent or `null`.
	Outcome *string
	// AnswerProof is the answerer's proof, carried by `paired` alone.
	AnswerProof string
	// Problem and Field are carried by `refused`.
	Problem, Field string
	// InReplyTo is the `webhook-id` of the request the answer names.
	InReplyTo string
}

// CallMembers are the members of the `pair` a pull connector sends.
type CallMembers struct {
	// WebhookID is the message identifier; every send of the same pairing carries it.
	WebhookID    string
	ConnectionID string
	CallerKey    string // unpadded base64url of 32 bytes
	Proof        string // unpadded base64url of 32 bytes
}

// Reading is what a calling side does with an answer.
type Reading struct {
	Outcome Outcome
	// Paired is true only for a `paired` answer signed by the console's key from the
	// code whose answer_proof verifies; PinKey is then the key to pin.
	Paired bool
	PinKey ed25519.PublicKey
	// Show is true for everything that is not Paired: the answer goes to the
	// connector's operator, with Problem and Field for a refusal.
	Show           bool
	Problem, Field string
	// DropPinned is true for `code_proved_twice`: a console key pinned before is
	// dropped and the connector stays unpaired until it is paired again.
	DropPinned bool
	// NoFurtherCalls is true when no further call with this code is made.
	NoFurtherCalls bool
	// AfterManifestChange is true for `refused`: the same key and proof are sent
	// again once the connector's manifest changes (Puller.ManifestChanged).
	AfterManifestChange bool
	// Rejected is true when the answer is not an answer: unsigned, stale, or naming
	// another request. Nothing is pinned and nothing changes, and the call is counted
	// as not done and sent again. An answer signed by another key is not Rejected: it
	// is shown, and no further call is sent.
	Rejected bool
	// Retry is true when the request got no answer or any status but 200 and 400: the
	// same call is sent again, under the same message identifier, key and proof, signed
	// afresh.
	Retry bool
	// Refused is true for a 401: the call was not accepted. It is shown and sent again
	// as one that got no answer is (spec/transports.md, "A refused request, and what a
	// sender does").
	Refused bool
	// TooLarge is true for a 413, which only something in front of the console sets for
	// a call this small: it is shown and sent again at the backoff's cap.
	TooLarge bool
	// Reason names why a paired answer was not taken, for the operator.
	Reason string
}

// Puller is the calling side of a pull connector. It keeps one key across every
// retry of one pairing, takes the console's key only from the code, and pins it only
// after a `paired` answer signed by it whose answer_proof verifies.
type Puller struct {
	code      PullCode
	key       ed25519.PrivateKey
	k         []byte
	webhookID string
	state     pullState
}

type pullState int

const (
	pullReady pullState = iota
	pullAwaitingManifest
	pullPaired
	pullStopped
)

// NewPuller starts a pairing from a pull code and the connector's key, which the
// connector made once, before the first proof, and keeps with its store. The secret
// is stretched here, once.
func NewPuller(code PullCode, key ed25519.PrivateKey) (*Puller, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("pairing: the connector's key is an Ed25519 private key")
	}
	k, err := DeriveKey(code.Secret, code.ConnectionID)
	if err != nil {
		return nil, err
	}
	return &Puller{code: code, key: key, k: k, webhookID: newWebhookID()}, nil
}

func newWebhookID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return "pair_" + base64.RawURLEncoding.EncodeToString(b[:])
}

// Base is the console's base from the code.
func (p *Puller) Base() string { return p.code.Base }

// CanCall reports whether the pairing may send its call: not after a final answer,
// after a refusal until the manifest changes, nor once paired.
func (p *Puller) CanCall() bool { return p.state == pullReady }

// Paired reports whether a `paired` answer was taken.
func (p *Puller) Paired() bool { return p.state == pullPaired }

// Call returns the members of the `pair` to send. Every call of one pairing carries
// the same key and proof, so a retry after a lost answer is answered again and spends
// no attempt. It fails when CanCall is false.
func (p *Puller) Call() (CallMembers, error) {
	if !p.CanCall() {
		return CallMembers{}, errors.New("pairing: no further call with this code")
	}
	pub := p.key.Public().(ed25519.PublicKey)
	return CallMembers{
		WebhookID:    p.webhookID,
		ConnectionID: p.code.ConnectionID,
		CallerKey:    EncodeKey(pub),
		Proof:        CallerProof(p.k, pub, p.code.ConnectionID),
	}, nil
}

// ManifestChanged lets a refused pairing call again, under the same key and proof,
// with the changed manifest. The new call carries a new message identifier.
func (p *Puller) ManifestChanged() {
	if p.state == pullAwaitingManifest {
		p.state = pullReady
		p.webhookID = newWebhookID()
	}
}

// ReceiveStatus reads an HTTP answer that carries no message. A 400 says the call is
// malformed: it is read as not paired and the call is not sent again. A 429, a 503 and
// a failure to answer are retried (package retry); a 401 is shown and retried as they
// are, since a refusal never ends a key; a 413 is shown and retried at the backoff's
// cap; any other status, such as 404 or 502, is shown and retried as a 503 is. A
// status counts whether or not the answer's body could be read.
func (p *Puller) ReceiveStatus(status int, err error) Reading {
	switch {
	case status == http.StatusUnauthorized:
		return Reading{Retry: true, Refused: true, Show: true}
	case status == http.StatusRequestEntityTooLarge:
		return Reading{Retry: true, TooLarge: true, Show: true}
	case status == http.StatusBadRequest:
		p.state = pullStopped
		return Reading{Outcome: OutcomeUnknown, Show: true, NoFurtherCalls: true}
	case err != nil || status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable:
		return Reading{Retry: true}
	}
	return Reading{Retry: true, Show: true}
}

// Receive reads a `pair_result`. msg is the answer as received: its headers and its
// body bytes, whose ConnectionID Receive sets from the code. The answer is signed
// by the console's key from the code, and names the request it answers.
func (p *Puller) Receive(msg sign.Message, a Answer, now time.Time) Reading {
	msg.ConnectionID = p.code.ConnectionID
	if err := (sign.Keys{p.code.ConsoleKey}).Verify(msg, now); err != nil {
		if errors.Is(err, sign.ErrSignature) {
			// An answer signed by a key other than the code's pins nothing, is
			// shown, and no further call is sent with this code.
			p.state = pullStopped
			return Reading{Show: true, NoFurtherCalls: true, Reason: "signature: " + err.Error()}
		}
		return Reading{Rejected: true, Reason: "signature: " + err.Error()}
	}
	if a.InReplyTo != p.webhookID {
		return Reading{Rejected: true, Reason: "in_reply_to names another request"}
	}
	out := ReadOutcome(a.Outcome)
	r := Reading{Outcome: out, Show: true, NoFurtherCalls: true}
	switch out {
	case OutcomePaired:
		pub := p.key.Public().(ed25519.PublicKey)
		if !VerifyAnswerProof(p.k, pub, p.code.ConsoleKey, p.code.ConnectionID, a.AnswerProof) {
			p.state = pullStopped
			r.Reason = "answer_proof does not verify"
			return r
		}
		p.state = pullPaired
		return Reading{Outcome: out, Paired: true, PinKey: p.code.ConsoleKey}
	case OutcomeRefused:
		p.state = pullAwaitingManifest
		r.NoFurtherCalls = false
		r.AfterManifestChange = true
		r.Problem, r.Field = a.Problem, a.Field
		return r
	case OutcomeCodeProvedTwice:
		p.state = pullStopped
		r.DropPinned = true
		return r
	default:
		p.state = pullStopped
		return r
	}
}
