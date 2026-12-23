// SPDX-License-Identifier: Apache-2.0

// Package pair carries out the sidecar's pairing under each transport. Under push the
// sidecar makes the code, answers the console's `pair` and pins the console's key
// only after the proof verified. Under pull it makes the first call with the code an
// operator gave it, and pins the console's key from the code only after a `paired`
// answer whose proof verified.
//
// The secret of a push code lives in the memory of the process and nowhere else: it is
// never written to the store and never to a log.
package pair

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"connectrpc.com/connect"

	"membcons.dev/connector/pairing"
	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/connectapi"
	"membcons.dev/connector/sidecar/internal/eventlog"
	"membcons.dev/connector/sidecar/internal/flags"
	"membcons.dev/connector/sidecar/internal/store"
)

// The states of a View, and the reason given when this run made no code.
const (
	// StateLive: a code is live.
	StateLive = "live"
	// StateEnded: no code is live; Ended says why the last one ended.
	StateEnded = "ended"
	// StatePaired: the sidecar is paired and was not started with --repair, so it makes
	// no code.
	StatePaired = "paired"
	// NoneMade is the reason when this run of the sidecar has made no code.
	NoneMade = "none_made"
)

// View is what `/pairing` and `membcons-sidecar code` show. A live code carries its
// secret as two groups of five and the time it lapses; without one, Ended says why the
// last one ended.
type View struct {
	State string `json:"state"`
	// Code is the secret as two groups of five, present only while the code is live.
	Code string `json:"code,omitempty"`
	// LapsesAt is when the live code lapses, RFC 3339 in UTC.
	LapsesAt string `json:"lapses_at,omitempty"`
	// Ended is why the last code ended: `lapsed`, `failed_proofs`, `second_key`,
	// `proved` (a proof verified; the code is still checked until it lapses) or
	// `none_made`.
	Ended string `json:"ended,omitempty"`
}

// Push is the pairing of a push sidecar.
type Push struct {
	// Store holds the keys.
	Store *store.Store
	// Now is the clock; it defaults to time.Now.
	Now func() time.Time
	// Secret makes a code's secret; it defaults to the cryptographic generator.
	Secret func() (string, error)
	// Manifest returns the manifest a `paired` answer carries.
	Manifest func() *v0_1.Manifest
	// OnPaired is called in its own goroutine when a proof verified, with the
	// connection's identifier and the console's base.
	OnPaired func(connectionID, consoleBase string)
	// Log is the sidecar's log; it may be nil.
	Log *eventlog.Logger

	mu       sync.Mutex
	verifier *pairing.Verifier
	vkey     ed25519.PrivateKey
	// vcode names the code the verifier's key was made for, empty for a key made before
	// any code; the store binds the key to it.
	vcode string
	// mayMake is true while the sidecar may make a code: it is unpaired, or was started
	// with --repair and no proof has verified since.
	mayMake bool
	shown   string
	madeAt  time.Time
	made    bool
	// endedBy is why the last code ended, kept after a second key unpaired the sidecar
	// and until it makes a code again.
	endedBy string
}

// Start builds the verifying side from what the store keeps. repair is `--repair`: with
// it the sidecar makes a code though it is paired, and answers with a key of its own
// that becomes the connection's key only when a proof verifies.
func (p *Push) Start(repair bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	// A connection whose console keys a second key dropped is unpaired until it is
	// paired again, but its dropped keys are still answered `code_proved_twice`.
	active, hasConn := p.Store.Active()
	var kept pairing.Pairing
	var key ed25519.PrivateKey
	paired := false
	if hasConn {
		conn, _ := p.Store.Connection(active)
		kept = pairing.Pairing{ConnectionID: active, ConsoleBase: conn.ConsoleBase, Pinned: conn.ConsoleKeys, Dropped: conn.DroppedKeys}
		paired = len(conn.ConsoleKeys) > 0
		if paired {
			if len(conn.OwnKey) != ed25519.PrivateKeySize {
				return errors.New("the store holds no key for the connection it is paired to")
			}
			key = ed25519.PrivateKey(conn.OwnKey)
		}
	}
	if !paired || repair {
		k, err := p.Store.PendingKey()
		if err != nil {
			return err
		}
		key = k
	}
	v, err := pairing.NewVerifier(key, kept)
	if err != nil {
		return err
	}
	p.verifier, p.vkey, p.vcode, p.mayMake = v, key, "", !paired || repair
	return nil
}

func (p *Push) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// Verifier is the verifying side the push endpoints answer with.
func (p *Push) Verifier() *pairing.Verifier {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.verifier
}

// Verifying returns the verifier that handles a call and the key it answers with, read
// together, so that a code made since, which gives the Push another verifier and key,
// does not give the call the key of a verifier it was not handled by.
func (p *Push) Verifying() (*pairing.Verifier, ed25519.PrivateKey) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.verifier, p.vkey
}

// SigningKey returns the key that signs an answer: for `pair`, the key the answer
// names as `answer_key`, which is the key of the code being proved; for any other
// message the connection's own key, the one the pairing bound (spec/pairing.md, "The
// first call and its answer"). A connection with no key of its own has none that signs
// such an answer: the key of a code not yet proved is bound to no connection, and
// signing with it would put an answer under a key the console never pinned. SigningKey
// then returns nil, the answer is not signed, and the call is answered with HTTP status 503.
func (p *Push) SigningKey(forPair bool) ed25519.PrivateKey {
	p.mu.Lock()
	defer p.mu.Unlock()
	if forPair {
		return p.vkey
	}
	if active, ok := p.Store.Active(); ok {
		if c, _ := p.Store.Connection(active); len(c.OwnKey) == ed25519.PrivateKeySize {
			return ed25519.PrivateKey(c.OwnKey)
		}
	}
	return nil
}

// KeyEnded says whether `key_replaced` ended the key the connection answers with: it
// signs no answer, and a restart keeps it so.
func (p *Push) KeyEnded() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	active, ok := p.Store.Active()
	if !ok {
		return false
	}
	c, _ := p.Store.Connection(active)
	return c.KeyEnded
}

// View shows the code now.
func (p *Push) View() View {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.viewLocked()
}

func (p *Push) viewLocked() View {
	if !p.made {
		if p.mayMake {
			if p.endedBy != "" {
				return View{State: StateEnded, Ended: p.endedBy}
			}
			return View{State: StateEnded, Ended: NoneMade}
		}
		return View{State: StatePaired}
	}
	if why := p.verifier.Why(p.now()); why != pairing.EndNone {
		return View{State: StateEnded, Ended: string(why)}
	}
	return View{State: StateLive, Code: p.shown, LapsesAt: p.madeAt.Add(pairing.CodeLifetime).UTC().Format(time.RFC3339)}
}

// MakeCode makes a code when no code is live and the sidecar is unpaired or was started
// with --repair, and shows it. A second call while the code is live shows the same
// code. A paired sidecar not started with --repair makes no secret and its view holds
// none.
func (p *Push) MakeCode() (View, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if v := p.viewLocked(); v.State == StateLive || !p.mayMake {
		return v, nil
	}
	secret := ""
	if p.Secret != nil {
		s, err := p.Secret()
		if err != nil {
			return View{}, err
		}
		secret = s
	}
	// A new code is proved under a new key: the verifier that shows it answers with a key
	// made for it, which becomes the connection's key when a proof verifies.
	if err := p.newCodeKeyLocked(); err != nil {
		return View{}, err
	}
	now := p.now()
	shown, err := p.verifier.NewCode(now, secret)
	if err != nil {
		if errors.Is(err, pairing.ErrCodeStillChecked) {
			return p.viewLocked(), nil
		}
		return View{}, err
	}
	p.shown, p.madeAt, p.made, p.endedBy = shown, now, true, ""
	return p.viewLocked(), nil
}

// Pair answers the console's `pair`. The envelope's checks have run: the call is
// well formed and its signature verified under the key it carries.
func (p *Push) Pair(_ context.Context, req *connect.Request[v0_1.Pair]) (*connect.Response[v0_1.PairResult], error) {
	m := req.Msg
	if !ValidConsoleBase(m.ConsoleBase) {
		// Every call to the console is over HTTPS: a base that is no https URL is
		// refused as a malformed call is, spending no attempt and pinning nothing.
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("the console base is not an https URL"))
	}
	// The verifier, the key it answers with and the code the key was made for are read
	// together: a code made while this call is handled replaces all three, and the key
	// this call proved is kept, not the new code's.
	p.mu.Lock()
	v, vkey, vcode := p.verifier, p.vkey, p.vcode
	p.mu.Unlock()
	r := v.Handle(p.now(), m.ConnectionId, m.CallerKey, m.Proof, m.ConsoleBase)
	p.Log.Event(m.ConnectionId, "pair", string(r.Outcome), 0)
	out := &v0_1.PairResult{Outcome: string(r.Outcome)}
	if r.Outcome == pairing.OutcomePaired {
		out.AnswerKey, out.AnswerProof = r.AnswerKey, r.AnswerProof
		if p.Manifest != nil {
			out.Manifest = p.Manifest()
		}
	}
	if r.Outcome == pairing.OutcomePaired && r.Pin == nil {
		// A repeat of a proof whose pairing the store could not keep: it is kept now.
		if kept := v.Pairing(); !p.keptInStore(kept) {
			r.Pin, r.ConnectionID, r.ConsoleBase = kept.Pinned[0], kept.ConnectionID, kept.ConsoleBase
		}
	}
	if r.Outcome == pairing.OutcomeCodeProvedTwice && !r.Dropped {
		// A repeat after a drop the store could not keep: it is kept now.
		kept := v.Pairing()
		c, ok := p.Store.Connection(kept.ConnectionID)
		r.Dropped = ok && len(kept.Pinned) == 0 && len(c.ConsoleKeys) > 0
	}
	switch {
	case r.Pin != nil:
		kept := v.Pairing()
		if err := p.Store.Promote(r.ConnectionID, vcode, vkey.Public().(ed25519.PublicKey), flags.Push, r.ConsoleBase, kept.Pinned); err != nil {
			return nil, connect.NewError(connect.CodeInternal, errors.New("the pairing cannot be kept"))
		}
		p.mu.Lock()
		p.mayMake = false
		p.mu.Unlock()
		if p.OnPaired != nil {
			go p.OnPaired(r.ConnectionID, r.ConsoleBase)
		}
	case r.Dropped:
		kept := v.Pairing()
		err := p.Store.Update(kept.ConnectionID, func(c *store.Connection) error {
			c.ConsoleKeys, c.DroppedKeys = kept.Pinned, kept.Dropped
			return nil
		})
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, errors.New("the pairing cannot be kept"))
		}
		if err := p.unpaired(kept); err != nil {
			return nil, connect.NewError(connect.CodeInternal, errors.New("the pairing cannot be kept"))
		}
	}
	return connect.NewResponse(out), nil
}

func (p *Push) keptInStore(kept pairing.Pairing) bool {
	c, ok := p.Store.Connection(kept.ConnectionID)
	return ok && len(c.ConsoleKeys) == 1 && len(kept.Pinned) == 1 && string(c.ConsoleKeys[0]) == string(kept.Pinned[0])
}

// newCodeKeyLocked gives the verifier a new key for the next code: the code's pairing
// is proved under it, and every retry of the code's call is answered under it. MakeCode
// calls it only when no code is live and no proof has verified since, so the verifier
// it replaces holds nothing a new code would keep but the pairing, which it copies.
func (p *Push) newCodeKeyLocked() error {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return err
	}
	code := "push:" + hex.EncodeToString(b[:])
	key, err := p.Store.PendingKeyFor(code)
	if err != nil {
		return err
	}
	v, err := pairing.NewVerifier(key, p.verifier.Pairing())
	if err != nil {
		return err
	}
	p.verifier, p.vkey, p.vcode = v, key, code
	return nil
}

// unpaired makes the sidecar what a restart would make it after a second key dropped the
// console keys: unpaired, with the dropped keys still answered `code_proved_twice`, and
// able to make a code, which pairs with a pending key of its own.
func (p *Push) unpaired(kept pairing.Pairing) error {
	key, err := p.Store.PendingKey()
	if err != nil {
		return err
	}
	v, err := pairing.NewVerifier(key, kept)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.verifier, p.vkey, p.vcode, p.mayMake, p.made, p.shown, p.endedBy = v, key, "", true, false, "", string(pairing.EndSecondKey)
	return nil
}

// ValidConsoleBase reports whether base is what a console's base is: an absolute `https`
// URL with a host and a path, if any, and no user information, query, fragment or
// trailing slash. It is the check every push connector makes (pairing.CheckConsoleBase).
func ValidConsoleBase(base string) bool { return pairing.CheckConsoleBase(base) == nil }

// Service is the connect-go service of the push endpoints this version serves: `pair`.
// Embed it in a service that adds the other operations.
type Service struct {
	connectapi.UnimplementedService
	Push *Push
}

// Pair answers `pair` through the Push.
func (s Service) Pair(ctx context.Context, req *connect.Request[v0_1.Pair]) (*connect.Response[v0_1.PairResult], error) {
	return s.Push.Pair(ctx, req)
}
