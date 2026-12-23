// SPDX-License-Identifier: Apache-2.0

// Package announce sends the connector's manifest to the console. The sidecar announces
// the manifest file after it pairs, after each restart and whenever the file changes. A
// refused announcement is shown with its `problem` and `field`, and the same file is not
// announced again until it changes, except by a restart: the specification has a
// connector that restarts announce its manifest again before any other request, so the
// first announcement after a restart is sent though the store holds the refusal of the
// file. The refusal is kept in the store beside the hash of the file it refused. A pairing
// again clears it, so the same file is announced again then. Any other answer to a
// manifest the console gave clears or replaces it, so it holds back an announcement only
// when the file returns to the refused bytes before the console answered other content.
package announce

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"unicode"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sidecar/internal/console"
	"membcons.dev/connector/sidecar/internal/eventlog"
	"membcons.dev/connector/sidecar/internal/manifestfile"
	"membcons.dev/connector/sidecar/internal/operator"
	"membcons.dev/connector/sidecar/internal/store"
)

// Announcer announces one connection's manifest.
type Announcer struct {
	Client *console.Client
	Store  *store.Store
	Source *manifestfile.Source
	Show   operator.Show
	// Log is the sidecar's log; it may be nil.
	Log *eventlog.Logger
	// Peer returns the connection's console base, identifier and keys as the store holds
	// them now.
	Peer func() (console.Peer, error)
	// ConnectionID is the identifier of the connection the refusal is kept under.
	ConnectionID string
	// AfterRestart is set when the connection was paired before this run began: its first
	// announcement is sent whatever the store holds of an earlier refusal.
	AfterRestart bool

	mu       sync.Mutex
	changed  chan struct{}
	announce int
	ready    chan struct{}
	readyOne sync.Once
	// interrupt ends the announcement being sent again after a 400, so that a changed
	// file is announced instead of the one the console would not read.
	interrupt context.CancelFunc
}

// Ready is closed once the first announcement was answered, refused for good, left
// unsent because the store holds a refusal of the file, or answered with HTTP status
// 400: it is then sent again only after five minutes, and the other requests go on
// meanwhile.
func (a *Announcer) Ready() <-chan struct{} { return a.readyChan() }

func (a *Announcer) readyChan() chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ready == nil {
		a.ready = make(chan struct{})
	}
	return a.ready
}

func (a *Announcer) markReady() {
	ch := a.readyChan()
	a.readyOne.Do(func() { close(ch) })
}

// Announced counts the announcements that were sent and answered.
func (a *Announcer) Announced() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.announce
}

// Changed tells the announcer that the manifest file changed. The announcer announces
// the new manifest, and a refusal of the old one no longer holds.
func (a *Announcer) Changed() {
	a.mu.Lock()
	if a.changed == nil {
		a.changed = make(chan struct{}, 1)
	}
	ch := a.changed
	if a.interrupt != nil {
		a.interrupt()
	}
	a.mu.Unlock()
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (a *Announcer) wake() <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.changed == nil {
		a.changed = make(chan struct{}, 1)
	}
	return a.changed
}

// Run announces the manifest and then waits for the file to change, until ctx ends. A
// file that changes back to a manifest the store holds a refusal for is not announced;
// the first announcement after a restart is sent whatever the store holds.
func (a *Announcer) Run(ctx context.Context) {
	wake := a.wake()
	for {
		a.once(ctx)
		a.markReady()
		select {
		case <-ctx.Done():
			return
		case <-wake:
		}
	}
}

// once announces the current manifest unless the store holds its refusal, and the first
// time after a restart whatever the store holds.
func (a *Announcer) once(ctx context.Context) {
	ignoreRefusal := a.AfterRestart
	a.AfterRestart = false
	// A refusal that names the version the manifest is written in, signed by a key the
	// sidecar pinned, is announced again in that version, a few times at most; any
	// other refusal waits for the file to change.
	for round := 0; round < maxRounds; round++ {
		if !a.announceOnce(ctx, round == maxRounds-1, ignoreRefusal) {
			return
		}
	}
}

// maxRounds bounds how many times one run announces the same manifest on a refusal that
// asks for it to be announced again.
const maxRounds = 3

// announceOnce announces the manifest once and returns true when the console's refusal
// asks for the same manifest to be announced again. last is true for the final round,
// which keeps the refusal like any other. ignoreRefusal sends the announcement though the
// store holds a refusal of the file.
func (a *Announcer) announceOnce(ctx context.Context, last, ignoreRefusal bool) (again bool) {
	snap := a.Source.Current()
	if c, ok := a.Store.Connection(a.ConnectionID); ok && !ignoreRefusal && c.Refused != nil && c.Refused.ManifestHash == snap.Hash {
		a.Log.Event(a.ConnectionID, "announce", "not_sent", 0)
		a.Show("the console refused this manifest earlier: %s at %s; it is not announced again until the file holds other content",
			c.Refused.Problem, c.Refused.Field)
		return false
	}
	peer, err := a.Peer()
	if err != nil {
		a.Show("the manifest cannot be announced: %v", err)
		return false
	}
	sending, stop := context.WithCancel(ctx)
	defer stop()
	seen := func(status int) {
		if status != http.StatusBadRequest {
			return
		}
		a.markReady()
		a.mu.Lock()
		a.interrupt = stop
		// A file that changed while the request was out is announced at once.
		if a.Source.Current().Hash != snap.Hash {
			stop()
		}
		a.mu.Unlock()
	}
	body, _, err := a.Client.ExchangeSeen(sending, peer, v0_1.PathManifest, decode.OpAnnounce, &v0_1.Announce{
		ProtocolVersion: v0_1.Version, ConnectionId: peer.ConnectionID, Op: decode.OpAnnounce, Manifest: snap.Manifest,
	}, "", seen)
	a.mu.Lock()
	a.interrupt = nil
	a.mu.Unlock()
	switch {
	case errors.Is(err, console.ErrKeyReplaced):
		a.Log.Event(peer.ConnectionID, "announce", "key_replaced", 0)
		a.Show("the announcement was answered key_replaced: the key it was signed by was replaced, and it is not sent again")
		return false
	case sending.Err() != nil:
		return false
	case err != nil:
		a.Show("the manifest was not announced: %v", err)
		return false
	}
	var res v0_1.AnnounceResult
	if err := decode.Unmarshal(body, &res); err != nil {
		a.Show("the announcement's answer does not decode")
		return false
	}
	a.mu.Lock()
	a.announce++
	a.mu.Unlock()
	a.Log.Event(peer.ConnectionID, "announce", word(res.Outcome), 0)
	if res.Outcome != decode.AnnounceRefused {
		a.clearRefusal()
		if res.Outcome == decode.AnnounceUnchanged {
			a.keepApproved(snap.Manifest)
		}
		return false
	}
	// A refusal of a known class and of one this version does not know are treated
	// alike: shown, kept with the file's hash, and not announced again within the run
	// until the file changes (spec/manifest.md, "What a console refuses"); a restart
	// announces it once.
	a.Show("the console refused the manifest: %s", describe(res.Problem, res.Field))
	refusal := decode.ReadManifestRefusal(res.Problem, res.Field, res.Versions)
	if refusal.Action == decode.AnnounceInLowerVersion && !last && slices.Contains(res.Versions, snap.Manifest.GetProtocolVersion()) {
		return true
	}
	_ = a.Store.Update(a.ConnectionID, func(c *store.Connection) error {
		c.Refused = &store.Refusal{ManifestHash: snap.Hash, Problem: res.Problem, Field: res.Field}
		return nil
	})
	return false
}

// keepApproved keeps the steps of the manifest the console answered `unchanged`: it is
// the approved manifest, and a record names a step of it while a changed file waits
// to be approved or was refused.
func (a *Announcer) keepApproved(m *v0_1.Manifest) {
	_ = a.Store.Update(a.ConnectionID, func(c *store.Connection) error {
		c.ApprovedSteps = decode.DeclaredSteps(m)
		return nil
	})
}

func (a *Announcer) clearRefusal() {
	if c, ok := a.Store.Connection(a.ConnectionID); ok && c.Refused != nil {
		_ = a.Store.Update(a.ConnectionID, func(c *store.Connection) error { c.Refused = nil; return nil })
	}
}

// describe writes a refusal's members for the operator. They come from the console, so
// control characters are dropped and the length is bounded.
func describe(problem, field string) string {
	return fmt.Sprintf("%s at %s", clean(problem), clean(field))
}

func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// word is an outcome of the console's answer as the log writes it: the console chose
// it, so only the outcomes this version defines are named.
func word(outcome string) string {
	switch outcome {
	case decode.AnnounceStaged, decode.AnnounceUnchanged, decode.AnnounceRefused:
		return outcome
	}
	return "unknown"
}
