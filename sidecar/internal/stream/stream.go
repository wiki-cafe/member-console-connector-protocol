// SPDX-License-Identifier: Apache-2.0

// Package stream is what the sidecar does with the console's records on its own
// initiative: the paged full read under either transport and, under pull, the feed.
// A paired sidecar reads every record once after each pairing, carries each out through
// the apply loop, and under pull then polls the feed and answers each item it holds:
// an apply, a page of the read-back or a forget.
//
// The feed is read from the position the first page of a full read gives, and it keeps
// being read while the pages are, so that a record that lowers after its page was
// served reaches the sidecar before the last page is asked for. A record of the full
// read for a recipient the sidecar's store has never heard of is carried out only after
// the last page: a sidecar whose store was lost knows no recipient until then, and what
// no record covers is taken out by nothing in the meantime. On `position_lost`, from the
// feed or the full read, every record is read again from the first page.
//
// Every request goes through console.Client.Exchange, which sends a request that got no
// answer (429, 503, no reply) again under its first identifier, signed afresh, after
// the wait the specification gives.
package stream

import (
	"context"
	"errors"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/applyloop"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sidecar/internal/apply"
	"membcons.dev/connector/sidecar/internal/console"
	"membcons.dev/connector/sidecar/internal/operator"
	"membcons.dev/connector/sidecar/internal/store"
)

// Runner reads one connection's records.
type Runner struct {
	Client *console.Client
	// Peer returns the connection as the store holds it now.
	Peer func() (console.Peer, error)
	// Applier returns the Applier that carries records out, made afresh for each use so
	// that it reads the manifest as it is now.
	Applier func() (*apply.Applier, error)
	Ledger  applyloop.Store
	Store   *store.Store
	// ConnectionID is the connection's identifier.
	ConnectionID string
	Show         operator.Show
	// Pull is true under pull, which reads the feed.
	Pull bool
	// Ready, when set, is waited for before the first request: the first announcement.
	Ready <-chan struct{}
	// Idle is how long the feed waits after an answer with no item before it asks
	// again; it defaults to 250 ms.
	Idle time.Duration

	mu     sync.Mutex
	cancel context.CancelFunc // the read in progress
	wg     sync.WaitGroup
}

func (r *Runner) idle() time.Duration {
	if r.Idle > 0 {
		return r.Idle
	}
	return 250 * time.Millisecond
}

// Run reads every record when the connection has not been read since it was paired, and
// under pull reads the feed, until ctx ends.
func (r *Runner) Run(ctx context.Context) {
	defer r.wg.Wait()
	if r.Ready != nil {
		select {
		case <-r.Ready:
		case <-ctx.Done():
			return
		}
	}
	position := ""
	if c, ok := r.Store.Connection(r.ConnectionID); !ok || !c.Read {
		if r.Pull {
			position = r.startRead(ctx)
		} else {
			r.fullRead(ctx, nil)
		}
	}
	if r.Pull {
		r.feed(ctx, position)
	}
}

// startRead begins a full read in the background, ending the one in progress, and
// returns the feed position its first page gave, or "" when it ended before that.
func (r *Runner) startRead(ctx context.Context) string {
	rctx, cancel := context.WithCancel(ctx)
	r.mu.Lock()
	if r.cancel != nil {
		r.cancel()
	}
	r.cancel = cancel
	r.mu.Unlock()
	first := make(chan string, 1)
	send := func(p string) {
		select {
		case first <- p:
		default:
		}
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer cancel()
		r.fullRead(rctx, send)
		send("")
	}()
	select {
	case p := <-first:
		return p
	case <-ctx.Done():
		return ""
	}
}

// exchange sends one message to the console and returns the answer's body and `op`.
func (r *Runner) exchange(ctx context.Context, path, op string, msg proto.Message, id string) ([]byte, string, error) {
	peer, err := r.Peer()
	if err != nil {
		return nil, "", err
	}
	return r.Client.Exchange(ctx, peer, path, op, msg, id)
}

// fullRead reads every record, page by page, and carries each out. onFirst, when set, is
// told the feed position the first page of each read gives. It returns true when the last
// page was read, and then keeps in the store that the connection was read.
func (r *Runner) fullRead(ctx context.Context, onFirst func(position string)) bool {
	for attempt := 1; ctx.Err() == nil; attempt++ {
		done, lost := r.readPages(ctx, onFirst)
		if done {
			_ = r.Store.Update(r.ConnectionID, func(c *store.Connection) error { c.Read = true; return nil })
			return true
		}
		if !lost {
			return false
		}
		if !console.Sleep(ctx, r.Client.WaitFor(attempt, 0)) {
			return false
		}
	}
	return false
}

// readPages reads the pages from the first. lost is true when the console answered
// `position_lost` and the read has to begin again.
func (r *Runner) readPages(ctx context.Context, onFirst func(string)) (done, lost bool) {
	var held []*v0_1.Record
	cursor, first := "", true
	for ctx.Err() == nil {
		body, op, err := r.exchange(ctx, v0_1.PathRecords, decode.OpFullRead, &v0_1.FullRead{
			ProtocolVersion: v0_1.Version, ConnectionId: r.ConnectionID, Op: decode.OpFullRead, Cursor: cursor,
		}, "")
		if err != nil {
			r.fail(ctx, "the full read", err)
			return false, false
		}
		if op == decode.OpPositionLost {
			return false, true
		}
		var page v0_1.FullReadPage
		if err := decode.Unmarshal(body, &page); err != nil {
			r.Show("a page of the full read does not decode")
			return false, false
		}
		if first {
			first = false
			if onFirst != nil {
				onFirst(page.FeedPosition)
			}
		}
		for _, rec := range page.Records {
			if r.heardOf(ctx, rec) {
				r.carryOut(ctx, rec)
			} else {
				held = append(held, rec)
			}
		}
		if page.Last {
			for _, rec := range held {
				r.carryOut(ctx, rec)
			}
			return true, false
		}
		if page.NextCursor == "" {
			r.Show("a page of the full read is not the last and names no next cursor")
			return false, false
		}
		cursor = page.NextCursor
	}
	return false, false
}

// heardOf reports whether the store holds anything of the record's recipient.
func (r *Runner) heardOf(ctx context.Context, rec *v0_1.Record) bool {
	who := rec.GetRecipient()
	st, err := r.Ledger.Load(ctx, applyloop.Key{Kind: who.GetKind(), ID: who.GetId()})
	return err != nil || st.Begun != 0 || st.Whole != 0 || st.Forgotten
}

// carryOut applies one record of the full read. A record that is refused applies nothing,
// and one the connector's code could not carry out is offered again by the console.
func (r *Runner) carryOut(ctx context.Context, rec *v0_1.Record) {
	a, err := r.Applier()
	if err != nil {
		r.Show("a record of the full read was not carried out: %v", err)
		return
	}
	if _, err := a.Apply(ctx, rec); err != nil {
		var ref *decode.Refusal
		if errors.As(err, &ref) {
			r.Show("a record of the full read is refused: %s", ref.Reason)
		} else if ctx.Err() == nil {
			r.Show("a record of the full read was not carried out")
		}
	}
}

// fail shows why a request ended without an answer that can be used.
func (r *Runner) fail(ctx context.Context, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	r.Show("%s was not answered: %v", what, err)
}

// feed polls the feed from position and answers each item, until ctx ends.
func (r *Runner) feed(ctx context.Context, position string) {
	failures := 0
	for ctx.Err() == nil {
		body, op, err := r.exchange(ctx, v0_1.PathFeed, decode.OpFeed, &v0_1.Feed{
			ProtocolVersion: v0_1.Version, ConnectionId: r.ConnectionID, Op: decode.OpFeed, Position: position,
		}, "")
		if err != nil {
			r.fail(ctx, "the feed", err)
			if errors.Is(err, console.ErrKeyReplaced) {
				// The key is ended: nothing more is sent under it until a pairing again.
				return
			}
			failures++
			console.Sleep(ctx, r.Client.WaitFor(min(failures, 3), 0))
			continue
		}
		failures = 0
		if op == decode.OpPositionLost {
			position = r.startRead(ctx)
			continue
		}
		var items v0_1.FeedItems
		if err := decode.Unmarshal(body, &items); err != nil {
			r.Show("a feed answer does not decode")
			console.Sleep(ctx, r.idle())
			continue
		}
		for _, item := range items.Items {
			r.answerItem(ctx, item)
		}
		position = items.Position
		if len(items.Items) == 0 {
			console.Sleep(ctx, r.idle())
		}
	}
}

// answerItem carries out one item of the feed and posts the answer. An item that is
// refused, that is not done or whose operation this version does not define gets no
// answer, and is shown.
func (r *Runner) answerItem(ctx context.Context, item *v0_1.FeedItem) {
	a, err := r.Applier()
	if err != nil {
		r.Show("the feed item %s was not carried out: %v", item.Id, err)
		return
	}
	ans := &v0_1.FeedAnswer{
		ProtocolVersion: v0_1.Version, ConnectionId: r.ConnectionID, Op: decode.OpFeedAnswer, InReplyTo: item.Id,
	}
	switch item.Op {
	case decode.OpApply:
		got, err := a.Apply(ctx, item.Record)
		if err != nil {
			r.itemFailed(ctx, item, err)
			return
		}
		ans.Outcome, ans.NextAction, ans.Recipient = got.Outcome, got.NextAction, got.Recipient
		ans.AppliedGeneration, ans.BegunGeneration, ans.AppliedContentHash = got.AppliedGeneration, got.BegunGeneration, got.AppliedContentHash
		ans.Entitlements = got.Entries
	case decode.OpReadBack:
		items, next, err := a.ReadBack(ctx, item.Cursor, int(item.Limit), func(items []*v0_1.ReadBackItem, next string) proto.Message {
			page := proto.Clone(ans).(*v0_1.FeedAnswer)
			page.Items, page.NextCursor = items, next
			return page
		})
		if err != nil {
			r.itemFailed(ctx, item, err)
			return
		}
		ans.Items, ans.NextCursor = items, next
	case decode.OpForget:
		if err := a.Forget(ctx, item.Recipient); err != nil {
			r.itemFailed(ctx, item, err)
			return
		}
		ans.Outcome = decode.OutcomeForgotten
	default:
		r.Show("the feed item %s names an operation this version does not define", item.Id)
		return
	}
	if _, _, err := r.exchange(ctx, v0_1.PathFeedAnswers, decode.OpFeedAnswer, ans, console.NewMessageID("ans_")); err != nil {
		r.fail(ctx, "the answer to a feed item", err)
	}
}

func (r *Runner) itemFailed(ctx context.Context, item *v0_1.FeedItem, err error) {
	if ctx.Err() != nil {
		return
	}
	var ref *decode.Refusal
	if errors.As(err, &ref) {
		r.Show("the feed item %s is refused: %s", item.Id, ref.Reason)
		return
	}
	r.Show("the feed item %s is not done", item.Id)
}
