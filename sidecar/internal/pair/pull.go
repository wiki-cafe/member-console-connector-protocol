// SPDX-License-Identifier: Apache-2.0

package pair

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"membcons.dev/connector/pairing"
	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/retry"
	"membcons.dev/connector/sidecar/internal/console"
	"membcons.dev/connector/sidecar/internal/eventlog"
	"membcons.dev/connector/sidecar/internal/flags"
	"membcons.dev/connector/sidecar/internal/manifestfile"
	"membcons.dev/connector/sidecar/internal/operator"
	"membcons.dev/connector/sidecar/internal/store"
	"membcons.dev/connector/sign"
)

// ErrNotPaired is returned by Pull.Run when the pairing ended without pairing: the
// answer was shown to the operator and nothing was pinned.
var ErrNotPaired = errors.New("the pairing was not made")

// Pull is the pairing of a pull sidecar: the first call with a pull code.
type Pull struct {
	Client *console.Client
	Store  *store.Store
	Source *manifestfile.Source
	Show   operator.Show
	// Log is the sidecar's log; it may be nil.
	Log *eventlog.Logger
	// ManifestChanged receives a value each time the manifest file changes; a refused
	// pairing waits on it.
	ManifestChanged <-chan struct{}
}

// Run pairs with the console the code names. The call carries the manifest; the
// sidecar's key is the pending key the store keeps for this code, the same across every
// retry and every process of the code's pairing, and a new one for a new code. The
// console's key comes from the code and is pinned only after a `paired` answer signed
// by it whose `answer_proof` verifies. A 400, an outcome the sidecar does not know or an
// absent or `null` one is shown, pins nothing and ends the pairing with no further call.
// A `refused` answer is shown with its `problem` and `field`, and the call is made again
// under the same key and proof once the manifest file changes. It returns nil when
// paired.
func (p *Pull) Run(ctx context.Context, code pairing.PullCode) error {
	// A new code is proved under a new key, kept across every retry and every process of
	// that code's pairing.
	digest := sha256.Sum256([]byte(code.ConnectionID + "\x00" + code.Secret))
	name := "pull:" + hex.EncodeToString(digest[:])
	key, err := p.Store.PendingKeyFor(name)
	if err != nil {
		return err
	}
	puller, err := pairing.NewPuller(code, key)
	if err != nil {
		return err
	}
	attempt := 0
	for puller.CanCall() {
		call, err := puller.Call()
		if err != nil {
			return err
		}
		body, err := decode.Marshal(&v0_1.Pair{
			ProtocolVersion: v0_1.Version, ConnectionId: call.ConnectionID, Op: decode.OpPair,
			CallerKey: call.CallerKey, Proof: call.Proof, Manifest: p.Source.Current().Manifest,
		})
		if err != nil {
			return err
		}
		req := &retry.Request{ConnectionID: code.ConnectionID, WebhookID: call.WebhookID, Body: body}
		attempt++
		r := p.Client.Post(ctx, code.Base+v0_1.PairPath(code.ConnectionID), req, key)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(r.Err, console.ErrTooLarge) {
			return fmt.Errorf("the pairing call is %d bytes with the manifest, larger than 1 MiB, and is not sent", len(body))
		}
		p.Client.NoteFailure(r)
		var reading pairing.Reading
		switch {
		case r.Status != 0 && r.Status != http.StatusOK:
			// A status counts whether or not the answer's body could be read.
			reading = puller.ReceiveStatus(r.Status, r.Err)
		case retry.NoAnswer(r.Status, r.Err):
			reading = pairing.Reading{Retry: true}
		default:
			reading = p.read(puller, r)
		}
		switch {
		case reading.Paired:
			err := p.pin(code, name, key, reading.PinKey)
			if err == nil {
				p.Log.Event(code.ConnectionID, "pair", "paired", 0)
			}
			return err
		case reading.Retry || reading.Rejected:
			// The same call is sent again, under its identifier, key and proof, signed
			// afresh: a 401 as a call that got no answer is, a 413 at the backoff's cap.
			retryAfter := console.RetryAfter(r)
			switch {
			case reading.Refused:
				p.Show("the pairing call was refused with HTTP status 401: %s; it is sent again", refusalMessage(r.Body))
			case reading.TooLarge:
				p.Show("the pairing call was refused with HTTP status 413, for a body of %d bytes; it is sent again in five minutes", len(body))
				retryAfter = retry.MaxWait
			case reading.Show:
				p.Show("the pairing call was answered with HTTP status %d; it is sent again", r.Status)
			}
			if !console.Sleep(ctx, p.Client.WaitFor(attempt, retryAfter)) {
				return ctx.Err()
			}
		case reading.AfterManifestChange:
			p.Log.Event(code.ConnectionID, "pair", "refused", 0)
			p.Show("the console refused the manifest: %s at %s; the call is made again when the manifest file changes",
				shownText(reading.Problem), shownText(reading.Field))
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-p.ManifestChanged:
			}
			puller.ManifestChanged()
			attempt = 0
		default:
			if reading.DropPinned {
				p.dropConsoleKeys(code.ConnectionID)
			}
			p.Log.Event(code.ConnectionID, "pair", "not_paired", 0)
			p.Show("the pairing was not made: %s", describeReading(reading))
			return ErrNotPaired
		}
	}
	return ErrNotPaired
}

func (p *Pull) read(puller *pairing.Puller, r console.Reply) pairing.Reading {
	decoded, err := sign.DecodeBody(r.Header.Get("Content-Encoding"), r.Body)
	if err != nil {
		return puller.ReceiveStatus(http.StatusBadRequest, nil)
	}
	var ans v0_1.PairResult
	if err := decode.Unmarshal(decoded, &ans); err != nil {
		return puller.ReceiveStatus(http.StatusBadRequest, nil)
	}
	var outcome *string
	if ans.Outcome != "" {
		outcome = &ans.Outcome
	}
	return puller.Receive(sign.Message{
		WebhookID: r.Header.Get("webhook-id"), Timestamp: r.Header.Get("webhook-timestamp"),
		Signature: r.Header.Get("webhook-signature"), Body: decoded,
	}, pairing.Answer{
		Outcome: outcome, AnswerProof: ans.AnswerProof, Problem: ans.Problem, Field: ans.Field, InReplyTo: ans.InReplyTo,
	}, time.Now())
}

// pin keeps the console's key and base and makes the key the code was proved under, named
// to the store, the connection's own.
func (p *Pull) pin(code pairing.PullCode, name string, key ed25519.PrivateKey, consoleKey ed25519.PublicKey) error {
	return p.Store.Promote(code.ConnectionID, name, key.Public().(ed25519.PublicKey), flags.Pull, code.Base, [][]byte{consoleKey})
}

// dropConsoleKeys ends a connection's console keys after a second key proved the code:
// the sidecar stays unpaired to it until it is paired again.
func (p *Pull) dropConsoleKeys(id string) {
	if _, ok := p.Store.Connection(id); !ok {
		return
	}
	_ = p.Store.Update(id, func(c *store.Connection) error {
		c.DroppedKeys = append(c.DroppedKeys, c.ConsoleKeys...)
		c.ConsoleKeys = nil
		return nil
	})
}

func describeReading(r pairing.Reading) string {
	switch r.Outcome {
	case pairing.OutcomeUnknown:
		if r.Reason != "" {
			return "the answer says nothing the sidecar knows (" + shownText(r.Reason) + ")"
		}
		return "the console's answer says nothing the sidecar knows, or was refused with no message"
	default:
		s := fmt.Sprintf("the console answered %s", r.Outcome)
		if r.Reason != "" {
			s += " (" + shownText(r.Reason) + ")"
		}
		return s
	}
}

// refusalMessage is the `message` of a Connect error answer, for the operator to read;
// nothing acts on it.
func refusalMessage(body []byte) string {
	var e struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &e) != nil || e.Message == "" {
		return "no message"
	}
	return e.Message
}
