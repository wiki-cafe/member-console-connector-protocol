// SPDX-License-Identifier: Apache-2.0

// Package stream is what the sidecar does with the console's records on its own
// initiative: the paged full read under either transport and, under pull, the feed.
// A paired sidecar reads every record once after each pairing, carries each out through
// the apply loop, and under pull then polls the feed and answers each item it holds:
// an apply, a page of the read-back or a forget.
//
// The feed is read from the position the first page of a full read gives, and it keeps
// being read while the pages are, so that a record that lowers after its page was
// served reaches the sidecar before the last page is asked for. A console that answers
// the first request of the full read with 503 serves no record until its operator
// approves the connection, and the approval's probe reaches the sidecar through the
// feed: the sidecar then reads the feed from no position at once, and when the first
// page arrives it goes on from the position the feed last gave it, and when the read
// ends it saves no position the feed has not reached with every item before it settled,
// since it cannot tell whether a position is past the first page's. The sidecar keeps the
// position it has reached in its store, and a poll after a restart names it. It saves a
// position only once it has answered every item before it, with two exceptions: an item
// whose `op` is outside the list, which it answers nothing for, and an apply item that a
// later apply item of the same record settles, by an answer the console took. An item the
// sidecar did not answer (the code refused it or did not finish it, the sidecar was
// stopped, or the console refused the answer) stays owed across polls and holds the
// position back until a later answer settles it, a full read after `position_lost`
// ends, or the sidecar restarts. When a full read ends while an item is owed, the
// position it saves is the one the feed began from, not the one its last first page gave,
// which may be past the owed item. A record of the full
// read for a recipient the sidecar's store has never heard of is carried out only after
// the last page: a sidecar whose store was lost knows no recipient until then, and what
// no record covers is taken out by nothing in the meantime. On `position_lost`, from the
// feed or the full read, every record is read again from the first page.
//
// Every request goes through console.Client.Exchange, which sends a request that got no
// answer, any status but 200 included, again under its first identifier, signed afresh,
// after the wait the specification gives. The one request it gives up on is an answer to
// a feed item refused with 400: the item stays owed and the console offers it again.
// What is said above of a 503 to the first request of the full read holds for a 400 and
// for every other status but 401, 413 and 429 too, so that the feed is read meanwhile.
package stream

import (
	"context"
	"errors"
	"net/http"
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

	// owedMu guards owed and the writes of the feed position to the store that depend on
	// it, which the feed and the end of a full read both make.
	owedMu sync.Mutex
	// owed holds the feed items served and not answered, by owedKey, across polls.
	owed map[string]int
	// served counts the items served, so that an answer taken late settles no later item.
	served int
	// reached is the last feed position the feed has reached with every item before it
	// settled, "" when it has reached none: the position a full read that began after
	// a 503 saves when it ends. It is guarded by owedMu.
	reached string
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
			position = r.startRead(ctx, false)
		} else {
			r.fullRead(ctx, nil, nil)
		}
	} else {
		position = c.FeedPosition
	}
	if r.Pull {
		r.feed(ctx, position)
	}
}

// notServed says that the status of the first request of a full read leaves the read
// waiting while the console's other requests go on: a 503, any status read as one, and a
// 400, which is sent again only after five minutes.
func notServed(status int) bool {
	switch status {
	case 0, http.StatusOK, http.StatusUnauthorized, http.StatusRequestEntityTooLarge, http.StatusTooManyRequests:
		return false
	}
	return true
}

// startRead begins a full read in the background, ending the one in progress, and
// returns the feed position its first page gave, or "" when it ended before that or the
// console answered its first request with 503, which the feed is then read from no
// position for until the first page arrives (the package comment). When
// lost is set, the console answered the feed `position_lost`: the store then says the
// connection is not read and keeps no position, until the new read is over. The old read
// is ended before the store is changed, and a read that was ended writes nothing to it
// (fullRead), so that the old read cannot undo this.
func (r *Runner) startRead(ctx context.Context, lost bool) string {
	rctx, cancel := context.WithCancel(ctx)
	r.mu.Lock()
	if r.cancel != nil {
		r.cancel()
	}
	r.cancel = cancel
	if lost {
		_ = r.Store.Update(r.ConnectionID, func(c *store.Connection) error { c.Read, c.FeedPosition = false, ""; return nil })
	}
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
		r.fullRead(rctx, send, func() { send("") })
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
	return r.exchangeSeen(ctx, path, op, msg, id, nil)
}

// exchangeSeen is exchange that tells seen, when it is set, the status of each attempt.
func (r *Runner) exchangeSeen(ctx context.Context, path, op string, msg proto.Message, id string, seen func(status int)) ([]byte, string, error) {
	peer, err := r.Peer()
	if err != nil {
		return nil, "", err
	}
	return r.Client.ExchangeSeen(ctx, peer, path, op, msg, id, seen)
}

// fullRead reads every record, page by page, and carries each out. onFirst, when set, is
// told the feed position the first page of each read gives, and onRefused, when set, is
// told when the console answers the first request of the first read with 503, before any
// first page arrived. It returns true when the last
// page was read and every record carried out, and then keeps in the store that the
// connection was read. A read that ctx ended returns false and writes nothing to the store.
func (r *Runner) fullRead(ctx context.Context, onFirst func(position string), onRefused func()) bool {
	// The feed position the first page of the latest read gave: every record before it
	// is in the read, so it is the position to keep once the read is over. began is the
	// first page's position, the one the feed was first read from. When the console
	// refused the first request with 503 the feed was read before any page arrived, from
	// no position, and fromNone is set: neither position is then the one to keep.
	var gave, began string
	var fromNone, settled bool
	note := func(p string) {
		if !settled {
			settled, began = true, p
		}
		gave = p
		if onFirst != nil {
			onFirst(p)
		}
	}
	refused := func() {
		if !settled {
			settled, fromNone = true, true
			if onRefused != nil {
				onRefused()
			}
		}
	}
	for attempt := 1; ctx.Err() == nil; attempt++ {
		done, lost := r.readPages(ctx, note, refused)
		if done {
			// startRead ends the read it replaces while it holds r.mu, so a read that is
			// still live here is not replaced before it writes.
			r.mu.Lock()
			defer r.mu.Unlock()
			if ctx.Err() != nil {
				return false
			}
			// The feed is polled from the position the first read began from while the pages
			// are read, so it may have served an item that is still owed. The read's own
			// position is past that item when the read began again after position_lost, and
			// saving it would skip the item: the position the feed began from is saved
			// while anything is owed. A feed that began before any first page may not have
			// reached the first page's position, or may be partway through a page whose
			// items are not settled: the position it has reached with every item before it
			// settled is saved, none when it has reached nothing.
			r.owedMu.Lock()
			defer r.owedMu.Unlock()
			_ = r.Store.Update(r.ConnectionID, func(c *store.Connection) error {
				c.Read = true
				if r.Pull {
					switch {
					case fromNone:
						c.FeedPosition = r.reached
					case len(r.owed) > 0:
						c.FeedPosition = began
					default:
						c.FeedPosition = gave
					}
				}
				return nil
			})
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

// readPages reads the pages from the first. onFirst is told the feed position the first
// page gives, and onRefused each time the console answers the first request with 503.
// done is true when the last page was read and every record carried out while ctx was
// live. lost is true when the console answered `position_lost` and the read has to begin
// again.
func (r *Runner) readPages(ctx context.Context, onFirst func(string), onRefused func()) (done, lost bool) {
	var held []*v0_1.Record
	cursor, first, bad := "", true, 0
	for ctx.Err() == nil {
		var seen func(int)
		if cursor == "" {
			seen = func(status int) {
				if notServed(status) {
					onRefused()
				}
			}
		}
		body, op, err := r.exchangeSeen(ctx, v0_1.PathRecords, decode.OpFullRead, &v0_1.FullRead{
			ProtocolVersion: v0_1.Version, ConnectionId: r.ConnectionID, Op: decode.OpFullRead, Cursor: cursor,
		}, "", seen)
		if err != nil {
			r.fail(ctx, "the full read", err)
			return false, false
		}
		if op == decode.OpPositionLost {
			return false, true
		}
		var page v0_1.FullReadPage
		if err := decode.Unmarshal(body, &page); err != nil {
			// A refused answer counts as not done: the page is asked for again.
			r.Show("a page of the full read does not decode; it is asked for again")
			// Until a first page decodes the feed is read all the same: a cut-off must
			// not wait for the pages.
			if first {
				onRefused()
			}
			bad++
			console.Sleep(ctx, r.Client.WaitFor(bad, 0))
			continue
		}
		bad = 0
		if first {
			first = false
			onFirst(page.FeedPosition)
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
			// carryOut is silent when ctx ended, so a read ended meanwhile did not carry
			// every record out.
			return ctx.Err() == nil, false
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
	failures, undecoded := 0, 0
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
			// Every record is read again, and the read carries out what was owed. Until it is
			// over the store says the connection is not read, so that nothing is saved and a
			// restart reads every record again too.
			r.owedMu.Lock()
			clear(r.owed)
			r.reached = ""
			r.owedMu.Unlock()
			position = r.startRead(ctx, true)
			continue
		}
		var items v0_1.FeedItems
		if err := decode.Unmarshal(body, &items); err != nil {
			r.Show("a feed answer does not decode")
			undecoded++
			console.Sleep(ctx, r.Client.WaitFor(undecoded, 0))
			continue
		}
		undecoded = 0
		for _, item := range items.Items {
			r.owedMu.Lock()
			r.served++
			seq := r.served
			r.owedMu.Unlock()
			// Owed until its answer is taken, by this call or beside the feed.
			r.settle(item, seq, false)
			if r.answerItem(ctx, item, seq) {
				r.settle(item, seq, true)
			}
		}
		position = items.Position
		if ctx.Err() == nil {
			r.keepUnlessOwed(position)
		}
		if len(items.Items) == 0 {
			console.Sleep(ctx, r.idle())
		}
	}
}

// owedKey names what an item, once answered, settles: "apply/<kind>/<id>" for an apply
// item, which a later answered apply item of the same recipient settles too,
// "read_back/<item id>" and "forget/<item id>" for the others. known is false for an item
// whose `op` is outside the list, which nothing answers and which is never owed.
func owedKey(item *v0_1.FeedItem) (key string, known bool) {
	switch item.Op {
	case decode.OpApply:
		return "apply/" + item.GetRecord().GetRecipient().GetKind() + "/" + item.GetRecord().GetRecipient().GetId(), true
	case decode.OpReadBack:
		return "read_back/" + item.GetId(), true
	case decode.OpForget:
		return "forget/" + item.GetId(), true
	}
	return "", false
}

// settle records the outcome of one item: an item answered settles what its key names,
// and an item not answered is owed. An item whose `op` is outside the list is never owed.
func (r *Runner) settle(item *v0_1.FeedItem, seq int, answered bool) {
	key, known := owedKey(item)
	if !known {
		return
	}
	r.owedMu.Lock()
	defer r.owedMu.Unlock()
	if answered {
		if r.owed[key] <= seq {
			delete(r.owed, key)
		}
		return
	}
	if r.owed == nil {
		r.owed = map[string]int{}
	}
	r.owed[key] = max(r.owed[key], seq)
}

// keepUnlessOwed notes the feed position the sidecar has reached when no item is owed,
// and saves it once a full read is over: until then a restart reads every record again
// and the position that read keeps is the one saved when it ends.
func (r *Runner) keepUnlessOwed(position string) {
	r.owedMu.Lock()
	defer r.owedMu.Unlock()
	if len(r.owed) > 0 {
		return
	}
	r.reached = position
	_ = r.Store.Update(r.ConnectionID, func(c *store.Connection) error {
		if !c.Read {
			return nil
		}
		c.FeedPosition = position
		return nil
	})
}

// answerItem carries out one item of the feed and posts the answer. It returns true only
// when the answer was posted and the console took it. An item that is refused, that is not
// done or whose operation this version does not define gets no answer and is shown. An
// answer the console refused, or one that ended with the sidecar or a replaced key, is
// not taken either. The caller owes every item this returns false for, except an item
// whose operation this version does not define (owedKey).
func (r *Runner) answerItem(ctx context.Context, item *v0_1.FeedItem, seq int) bool {
	if _, known := owedKey(item); !known {
		r.Show("the feed item %s names an operation this version does not define", item.Id)
		return false
	}
	a, err := r.Applier()
	if err != nil {
		r.Show("the feed item %s was not carried out: %v", item.Id, err)
		return false
	}
	ans := &v0_1.FeedAnswer{
		ProtocolVersion: v0_1.Version, ConnectionId: r.ConnectionID, Op: decode.OpFeedAnswer, InReplyTo: item.Id,
	}
	switch item.Op {
	case decode.OpApply:
		got, err := a.Apply(ctx, item.Record)
		if err != nil {
			r.itemFailed(ctx, item, err)
			return false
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
			return false
		}
		ans.Items, ans.NextCursor = items, next
	case decode.OpForget:
		if err := a.Forget(ctx, item.Recipient); err != nil {
			r.itemFailed(ctx, item, err)
			return false
		}
		ans.Outcome = decode.OutcomeForgotten
	}
	// An answer that is not taken at once is sent again beside the feed, which goes on: the
	// item is owed until the answer is taken.
	done, waits := make(chan bool, 1), make(chan struct{}, 1)
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		_, _, err := r.exchangeSeen(ctx, v0_1.PathFeedAnswers, decode.OpFeedAnswer, ans, console.NewMessageID("ans_"), func(status int) {
			if status != http.StatusOK && status != http.StatusBadRequest {
				select {
				case waits <- struct{}{}:
				default:
				}
			}
		})
		if err != nil {
			r.fail(ctx, "the answer to a feed item", err)
		}
		select {
		case done <- err == nil:
		default:
		}
		if err == nil {
			r.settle(item, seq, true)
		}
	}()
	select {
	case ok := <-done:
		return ok
	case <-waits:
		return false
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
