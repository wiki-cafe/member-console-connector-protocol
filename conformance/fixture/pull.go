// SPDX-License-Identifier: Apache-2.0

package fixture

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"membcons.dev/connector/pairing"
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/retry"
	"membcons.dev/connector/sign"
)

// codeRefused is the error of a code the connector refused before any call, as the suite's
// Driver says it.
type codeRefused struct{ error }

func (codeRefused) CodeRefused() bool { return true }

// GivePullCode gives a pull connector the code its console shows, as its operator
// does. A code the connector reads as malformed is refused here and no call is made;
// otherwise the connector makes its first call in the background, with the key it
// keeps, and carries on as an answer allows. A code given while the connector is
// paired pairs it again: onto the same connection it keeps its store, and onto
// another it starts a new one.
func (c *Connector) GivePullCode(ctx context.Context, code string) error {
	if c.opts.Transport != Pull {
		return errors.New("fixture: a push connector is given no pull code")
	}
	pc, err := pairing.ParsePullCode(code)
	late := false
	if err != nil && c.opts.Faults.ProvesAMalformedCodeLate {
		// The form of the secret is not checked: the code is read with a secret that is
		// well formed, and the proof is made over that.
		if pc, err = pairing.ParsePullCode(withASecretOfTheRightForm(code)); err == nil {
			late = true
		}
	}
	if err != nil {
		return codeRefused{err}
	}
	// A connector that is paired stays paired, and keeps reading its feed, until a
	// pairing with the new code succeeds.
	rt := c.current()
	if rt == nil {
		return errors.New("fixture: the connector is stopped")
	}
	rt.wg.Add(1)
	go func() {
		defer rt.wg.Done()
		if late {
			select {
			case <-time.After(3 * time.Second):
			case <-rt.ctx.Done():
				return
			}
		}
		c.pullPair(rt, pc)
	}()
	return nil
}

// withASecretOfTheRightForm gives a code the secret `0123456789`, for the fault that does
// not check the form of the secret it is given.
func withASecretOfTheRightForm(code string) string {
	head, frag, found := strings.Cut(strings.TrimSpace(code), "#")
	if !found {
		return code
	}
	parts := strings.Split(frag, "&")
	for i, part := range parts {
		if strings.HasPrefix(part, "s=") {
			parts[i] = "s=0123456789"
		}
	}
	return head + "#" + strings.Join(parts, "&")
}

func (c *Connector) keyNow() ed25519.PrivateKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.st.key
}

// pullPair makes the first call with a code and takes the console's key only from
// the code, pinning it only after a `paired` answer signed by it whose answer_proof
// verifies.
func (c *Connector) pullPair(rt *runtime, pc pairing.PullCode) {
	// A new code is proved under a new key, kept across every retry of the call and across a
	// restart, and so for a code given again; it becomes the connector's key once the
	// pairing succeeds.
	key, err := c.keyForACode(pc.ConnectionID + "/" + pc.Secret)
	if err != nil {
		c.show("no key for the code: %v", err)
		return
	}
	puller, err := pairing.NewPuller(pc, key)
	if err != nil {
		c.show("the code is refused: %v", err)
		return
	}
	// attempt counts every call, for the backoff; unanswered counts the calls that got no
	// answer, for the fault that gives the call up after some of them: a correct connector
	// sends the call again, under its first identifier, until it is answered or the console
	// answers that the code has ended. A refusal is shown and sent again.
	attempt, unanswered := 0, 0
	limit := c.opts.Faults.attemptsBeforeGivingUp(decode.OpPair)
	for puller.CanCall() && rt.ctx.Err() == nil {
		call, err := puller.Call()
		if err != nil {
			return
		}
		body, err := decode.Marshal(&v0_1.Pair{
			ProtocolVersion: v0_1.Version, ConnectionId: call.ConnectionID, Op: decode.OpPair,
			CallerKey: call.CallerKey, Proof: call.Proof, Manifest: c.opts.Manifest,
		})
		if err != nil {
			return
		}
		if len(body) > sign.MaxBodyBytes {
			// A body above the bound is never sent.
			c.show("the pairing call is %d bytes, larger than 1 MiB, and is not sent", len(body))
			return
		}
		req := &retry.Request{ConnectionID: pc.ConnectionID, WebhookID: call.WebhookID, Body: body}
		r := c.post(rt.ctx, pc.Base+v0_1.PairPath(pc.ConnectionID), req, key)
		attempt++
		if rt.ctx.Err() != nil {
			return
		}
		var reading pairing.Reading
		if r.status != 0 && r.status != http.StatusOK {
			// A status counts whether or not the answer's body could be read.
			reading = puller.ReceiveStatus(r.status, r.err)
			if c.opts.Faults.TakesAnotherStatusAsFinal && reading.Retry && reading.Show && !reading.Refused && !reading.TooLarge {
				reading = pairing.Reading{Show: true, NoFurtherCalls: true}
			}
		} else if retry.NoAnswer(r.status, r.err) {
			reading = pairing.Reading{Retry: true}
		} else {
			reading = c.readPairAnswer(puller, r)
		}
		if c.opts.Faults.PinsWithoutAnswerProof && reading.Outcome == pairing.OutcomePaired {
			reading.Paired = true
		}
		if c.opts.Faults.PinsAnswerSignedByAnotherKey && !reading.Paired && strings.HasPrefix(reading.Reason, "signature: ") && answeredPaired(r) {
			reading.Paired = true
		}
		if c.opts.Faults.RetriesAnEndedCode && !reading.Paired && !reading.Retry && attempt == 1 {
			c.post(rt.ctx, pc.Base+v0_1.PairPath(pc.ConnectionID), req, key)
		}
		switch {
		case reading.Paired:
			pc.Secret = ""
			c.mu.Lock()
			c.st.pull = &pc
			c.st.key = key
			c.st.had = append(c.st.had, key)
			c.st.ended = nil
			c.mu.Unlock()
			if c.opts.Faults.PausesBeforeFirstCall {
				select {
				case <-time.After(2 * time.Second):
				case <-rt.ctx.Done():
					return
				}
			}
			c.pullRun(c.replaceLoop(rt), pc, true)
			return
		case reading.Retry || reading.Rejected:
			switch {
			case reading.Refused:
				c.show("the pairing call was refused with HTTP status 401: %s", refusalMessage(r.body))
			case reading.TooLarge:
				c.show("the pairing call was refused with HTTP status 413, for a body of %d bytes", len(body))
			default:
				if unanswered++; limit > 0 && unanswered >= limit {
					c.show("the console gave no answer that verified")
					return
				}
			}
			ra, _ := retry.ParseRetryAfter(r.header.Get("Retry-After"), time.Now())
			wait := c.opts.Wait(attempt, ra)
			if reading.TooLarge {
				wait = retry.MaxWait
			}
			select {
			case <-time.After(wait):
			case <-rt.ctx.Done():
				return
			}
		default:
			if reading.DropPinned {
				// A second key proved the code: the console key pinned before is
				// dropped, and the connector stays unpaired until it is paired again.
				c.mu.Lock()
				c.st.pull = nil
				if rt.loopCancel != nil {
					rt.loopCancel()
				}
				c.mu.Unlock()
			}
			c.show("the pairing was not made: outcome %q %s %s %s", reading.Outcome, reading.Problem, reading.Field, reading.Reason)
			return
		}
	}
}

func (c *Connector) readPairAnswer(p *pairing.Puller, r reply) pairing.Reading {
	decoded, err := sign.DecodeBody(r.header.Get("Content-Encoding"), r.body)
	if err != nil {
		return p.ReceiveStatus(http.StatusBadRequest, nil)
	}
	var ans v0_1.PairResult
	if err := decode.Unmarshal(decoded, &ans); err != nil {
		return p.ReceiveStatus(http.StatusBadRequest, nil)
	}
	var outcome *string
	if ans.Outcome != "" {
		outcome = &ans.Outcome
	}
	return p.Receive(sign.Message{
		WebhookID: r.header.Get("webhook-id"), Timestamp: r.header.Get("webhook-timestamp"),
		Signature: r.header.Get("webhook-signature"), Body: decoded,
	}, pairing.Answer{
		Outcome: outcome, AnswerProof: ans.AnswerProof, Problem: ans.Problem, Field: ans.Field, InReplyTo: ans.InReplyTo,
	}, time.Now())
}

// answeredPaired says whether an answer of the console is a `paired` answer, whoever
// signed it.
func answeredPaired(r reply) bool {
	decoded, err := sign.DecodeBody(r.header.Get("Content-Encoding"), r.body)
	return err == nil && outcomeOf(decoded) == decode.PairPaired
}

// replaceLoop ends the feed loop this run had and returns the runtime of a new one.
func (c *Connector) replaceLoop(rt *runtime) *runtime {
	ctx, cancel := context.WithCancel(rt.ctx)
	c.mu.Lock()
	if rt.loopCancel != nil {
		rt.loopCancel()
	}
	rt.loopCancel = cancel
	c.mu.Unlock()
	return &runtime{ctx: ctx, cancel: cancel}
}

// pullRun is what a paired pull connector does: after a pairing, or after a restart
// that came before its first full read finished, it reads every record; after a
// restart it announces its manifest; and it reads the feed and answers each item. A
// restart that came after the first full read finished reads the feed from the position
// the connector kept.
func (c *Connector) pullRun(rt *runtime, pc pairing.PullCode, paired bool) {
	keys := func() sign.Keys { return sign.Keys{pc.ConsoleKey} }
	if !paired {
		c.announce(rt, pc.Base, pc.ConnectionID, keys)
	}
	finished, position := c.feedResume(pc.ConnectionID)
	keep := &feedKeeper{c: c, connection: pc.ConnectionID, owed: map[string]struct{}{}, jump: make(chan string, 1)}
	// reader is the full read under way, which the feed is read beside.
	var reader *fullReader
	defer func() {
		if reader != nil {
			reader.wait()
		}
	}()
	if paired || !finished {
		// The position is kept once the read is over: until then a restart reads every
		// record again, and no position is saved while the read is under way or after it
		// failed.
		gen := c.beginFirstRead(pc.ConnectionID)
		var ok bool
		if reader, position, ok = c.readBesideTheFeed(rt, pc, keys, keep, gen, true); !ok {
			return
		}
	}
	// position is the first page's, which has come, unless the read's first request was
	// refused: the feed is then read from no position until it does.
	if (c.opts.Faults.StopsReadingTheFeedDuringARead || c.opts.OneWorker) && reader != nil && position != "" {
		select {
		case <-reader.done:
		case <-rt.ctx.Done():
			return
		}
	}
	idle := 0
	// afterRead is set from the first page of a full read until the poll that follows it
	// is answered.
	afterRead := position != "" && (paired || !finished)
	// lostPosition is the position the feed declared lost, kept by the fault that goes on
	// polling from it once the read is over.
	lostPosition := ""
	for rt.ctx.Err() == nil {
		select {
		case p := <-keep.jump:
			position = p
		default:
		}
		if lostPosition != "" && reader != nil {
			select {
			case <-reader.done:
				position, lostPosition = lostPosition, ""
			default:
			}
		}
		if c.opts.Faults.SlowPolls {
			select {
			case <-time.After(1500 * time.Millisecond):
			case <-rt.ctx.Done():
				return
			}
		}
		body, op, ok := c.exchange(rt, pc.Base, v0_1.PathFeed, pc.ConnectionID, c.keyNow, keys, decode.OpFeed,
			&v0_1.Feed{ProtocolVersion: v0_1.Version, ConnectionId: pc.ConnectionID, Op: decode.OpFeed, Position: position}, "")
		if !ok {
			idle++
			select {
			case <-time.After(c.opts.Wait(min(idle, 3), 0)):
			case <-rt.ctx.Done():
			}
			continue
		}
		idle = 0
		var items v0_1.FeedItems
		if err := decode.Unmarshal(body, &items); err != nil {
			c.show("a feed answer does not decode")
			select {
			case <-time.After(c.opts.FeedIdle):
			case <-rt.ctx.Done():
			}
			continue
		}
		if op == decode.OpPositionLost {
			// Every record is read again, and the feed is read beside the read as it is beside
			// the first one, from no position until the read's first request is answered. The
			// position saved stays as it was until the read succeeds, and a restart before
			// then polls from it. A read still under way is replaced by the new one.
			keep.lost()
			if c.opts.Faults.KeepsTheLostPosition {
				lostPosition = position
			}
			gen := c.supersedeRead(pc.ConnectionID)
			if reader != nil {
				reader.cancel()
				reader.wait()
			}
			var ok bool
			if reader, position, ok = c.readBesideTheFeed(rt, pc, keys, keep, gen, false); !ok {
				return
			}
			afterRead = position != ""
			if c.opts.Faults.ReadsNoFeedWhileItReadsAgain {
				select {
				case <-reader.done:
				case <-rt.ctx.Done():
					return
				}
			}
			continue
		}
		seen := bytes.Contains(body, reservedMember)
		if c.opts.Faults.RefusesReservedField && seen {
			c.show("a feed answer with a field this connector does not know was refused")
			select {
			case <-time.After(c.opts.FeedIdle):
			case <-rt.ctx.Done():
			}
			continue
		}
		if c.opts.Faults.SavesFeedPositionBeforeAnswering {
			c.saveFeedPosition(pc.ConnectionID, items.Position)
		}
		for _, item := range items.Items {
			if c.pageRefused.Load() {
				continue
			}
			if c.opts.Faults.NeverAnswersAnItemServedDuringARead && item.GetOp() == decode.OpApply && reader != nil && !reader.over() {
				continue
			}
			if afterRead && c.opts.Faults.TakesAForgetItsFirstPollGivesForCarriedOut && item.GetOp() == decode.OpForget {
				continue
			}
			answered := c.answerItem(rt, pc, keys, item, seen, func() { keep.answered(item, true) })
			keep.answered(item, answered || c.opts.Faults.CountsEveryItemAnswered)
		}
		afterRead = false
		if len(items.Items) > 0 || !c.opts.Faults.KeepsItsPositionOnAnEmptyAnswer {
			position = items.Position
		}
		keep.afterPage(rt.ctx, position)
		if len(items.Items) == 0 {
			select {
			case <-time.After(c.opts.FeedIdle):
			case <-rt.ctx.Done():
			}
		}
	}
}

// fullReader is a full read that runs in a goroutine of its own, beside the loop that reads
// the feed.
type fullReader struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// over says whether the read has ended.
func (r *fullReader) over() bool {
	select {
	case <-r.done:
		return true
	default:
		return false
	}
}

// wait returns once the read has ended.
func (r *fullReader) wait() { <-r.done }

// readBesideTheFeed begins a full read in a goroutine of its own, so that the feed is read
// while the pages are, whether the read is the first one after a pairing or the one that
// begins again after `position_lost`: a record that lowers after its page was served then
// reaches the connector before the last page is asked for. It returns once the feed can be
// read, with the position to read it from. A console that answers the first request with
// 503 serves no record yet, and the approval's probe reaches the connector through the
// feed: the feed is then read from no position at once, and goes on from the position it
// last gave when the first page arrives. Otherwise the feed is read from the position the
// first page gives. The read's end then saves the position the feed has reached with every
// item before it settled, none when it has reached nothing. ok is false when the run ended
// first. first is true for the read after a pairing, which the faults of the first read
// belong to.
func (c *Connector) readBesideTheFeed(rt *runtime, pc pairing.PullCode, keys func() sign.Keys, keep *feedKeeper, gen int, first bool) (rd *fullReader, from string, ok bool) {
	ctx, cancel := context.WithCancel(rt.ctx)
	rd = &fullReader{cancel: cancel, done: make(chan struct{})}
	started := make(chan string, 1)
	result := make(chan bool, 1)
	keep.read = result
	go func() {
		defer close(rd.done)
		defer cancel()
		// A full read begun again inside this one, after position_lost, gives a first page
		// again; only the first one, or the first 503, is waited for, and the others must not
		// block the read. began is the position the feed was first read from: the first
		// page's; fromNone is set when the feed was read from no position before a page
		// arrived. Only this goroutine writes settled, began and fromNone, in the order the
		// console answers.
		var began string
		var settled, fromNone bool
		begin := func(from string, none bool) {
			if !settled {
				settled, began, fromNone = true, from, none
				started <- from
			}
		}
		var onRefused func()
		if !(first && c.opts.Faults.WaitsForTheFirstPageBeforeTheFeed) {
			onRefused = func() { begin("", true) }
		}
		onFirst := func(p string) {
			if first && settled && fromNone && c.opts.Faults.JumpsToTheFirstPagesFeedPosition {
				select {
				case keep.jump <- p:
				default:
				}
			}
			begin(p, false)
		}
		rrt := &runtime{ctx: ctx}
		// A connector of one worker polls the feed once after each page, from the position
		// the first page gave, and answers what it is served before it asks for the next.
		var afterPage func()
		if first && c.opts.OneWorker {
			var at string
			var polled bool
			afterPage = func() {
				if !polled {
					at, polled = began, true
				}
				body, op, ok := c.exchange(rrt, pc.Base, v0_1.PathFeed, pc.ConnectionID, c.keyNow, keys, decode.OpFeed,
					&v0_1.Feed{ProtocolVersion: v0_1.Version, ConnectionId: pc.ConnectionID, Op: decode.OpFeed, Position: at}, "")
				var items v0_1.FeedItems
				if !ok || op == decode.OpPositionLost || decode.Unmarshal(body, &items) != nil {
					return
				}
				seen := bytes.Contains(body, reservedMember)
				for _, item := range items.Items {
					keep.answered(item, c.answerItem(rrt, pc, keys, item, seen, func() { keep.answered(item, true) }))
				}
				at = items.Position
			}
		}
		p, ok := c.fullRead(rrt, pc.Base, pc.ConnectionID, keys, onFirst, onRefused, afterPage)
		if ok {
			keep.finishFirstRead(gen, p, began, fromNone)
		}
		result <- ok
		select {
		case started <- "":
		default:
		}
	}()
	select {
	case from = <-started:
		return rd, from, true
	case <-rt.ctx.Done():
		return rd, "", false
	}
}

// feedKeeper decides when pullRun saves the feed position it has reached.
type feedKeeper struct {
	c          *Connector
	connection string
	// jump carries the feed position of the first page to the feed loop, for the fault
	// that polls from it.
	jump chan string
	// read is the result of the full read after a pairing, nil once it ended or when
	// none was made.
	read <-chan bool
	// unread is set when a full read failed or was stopped: no position is saved until
	// a full read succeeds.
	unread bool
	// owed holds the items served and not answered: "apply/<kind>/<id>" for an apply
	// item, which a later answered item of the same record settles, and
	// "read_back/<item id>" or "forget/<item id>" for the others, which only their own
	// answer settles. An item whose op the connector does not know is never owed.
	owed map[string]struct{}
	// reached is the last feed position the feed loop has reached with every item before
	// it settled, "" when it has reached none, noted even while the first full read is
	// under way.
	reached string
	// mu guards owed, reached and the saves that depend on them: the feed loop and the
	// goroutine of the first full read both make them.
	mu sync.Mutex
}

// finishFirstRead keeps that the first full read succeeded, with the position its last
// first page gave when no item is owed, and with the position the feed began from when
// one is: the last first page may be past an item that is owed, when the read began again
// after position_lost. When the feed began from no position, before any first page
// arrived, neither position is kept: the feed may not have reached the first page's, or
// may be partway through a page whose items are not settled, so the position kept is the
// last one the feed reached with every item before it settled, none when it reached
// nothing, and a restart then reads the feed from there.
func (k *feedKeeper) finishFirstRead(gen int, position, began string, fromNone bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case fromNone:
		position = k.reached
	case len(k.owed) > 0:
		position = began
	}
	k.c.finishRead(k.connection, gen, position)
}

// answered records the outcome of one item, in the order the items are served.
func (k *feedKeeper) answered(item *v0_1.FeedItem, ok bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var key string
	switch item.GetOp() {
	case decode.OpApply:
		r := item.GetRecord().GetRecipient()
		key = "apply/" + r.GetKind() + "/" + r.GetId()
		if k.c.opts.Faults.SettlesNoRecordByALaterItem {
			key = "apply/" + item.GetId()
		}
	case decode.OpReadBack:
		key = "read_back/" + item.GetId()
	case decode.OpForget:
		key = "forget/" + item.GetId()
	default:
		if k.c.opts.Faults.HoldsForUnknownOp {
			k.owed["unknown/"+item.GetId()] = struct{}{}
		}
		return
	}
	if ok {
		delete(k.owed, key)
	} else {
		k.owed[key] = struct{}{}
	}
}

// afterPage saves the position a page gave when nothing is owed and no full read is
// pending or failed.
func (k *feedKeeper) afterPage(ctx context.Context, position string) {
	k.mu.Lock()
	if len(k.owed) == 0 && ctx.Err() == nil && !k.c.opts.Faults.NeverAdvancesItsFeedPosition {
		k.reached = position
	}
	k.mu.Unlock()
	if k.read != nil {
		select {
		case ok := <-k.read:
			k.read, k.unread = nil, !ok
		default:
		}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.read == nil && !k.unread && len(k.owed) == 0 && ctx.Err() == nil && !k.c.opts.Faults.NeverAdvancesItsFeedPosition {
		k.c.saveFeedPosition(k.connection, position)
	}
}

// lost follows a position_lost from the feed: nothing the feed reached before it counts.
func (k *feedKeeper) lost() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.reached = ""
}

// answerItem carries out one item of the feed and posts the answer. An item it
// refuses, or whose operation it does not know, gets no answer and is shown. It
// returns false when it gave no answer or the answer was not taken: the item was
// refused or not done, the connector was stopped, or it gave the request up. An answer
// that is not taken at once is sent again beside the feed, which goes on, and late is
// called when it is taken. An item
// whose operation it does not know returns true, since nothing answers it.
func (c *Connector) answerItem(rt *runtime, pc pairing.PullCode, keys func() sign.Keys, item *v0_1.FeedItem, sawReserved bool, late func()) bool {
	loop := c.loopFor(pc.ConnectionID)
	ans := &v0_1.FeedAnswer{
		ProtocolVersion: v0_1.Version, ConnectionId: pc.ConnectionID, Op: decode.OpFeedAnswer, InReplyTo: c.opts.Faults.replyID(item.Id),
	}
	switch item.Op {
	case decode.OpApply:
		if m, ok := c.storedAnswer(item.Id).(*v0_1.FeedAnswer); ok && c.opts.Faults.AnswersARepeatedIdentifierFromItsStore {
			_, _, ok := c.exchange(rt, pc.Base, v0_1.PathFeedAnswers, pc.ConnectionID, c.keyNow, keys, decode.OpFeedAnswer, proto.Clone(m), newMessageID("ans_"))
			return ok
		}
		a, err := c.applyRecord(rt.ctx, pc.ConnectionID, loop, item.Record, sawReserved)
		if err != nil {
			c.show("the item %s is refused", item.Id)
			return false
		}
		ans.Outcome, ans.NextAction, ans.Recipient = a.Outcome, a.NextAction, a.Recipient
		ans.AppliedGeneration, ans.BegunGeneration, ans.AppliedContentHash = a.AppliedGeneration, a.BegunGeneration, a.AppliedContentHash
		ans.Entitlements = a.Entries
		if c.opts.Faults.AnswersARepeatedIdentifierFromItsStore {
			c.storeAnswer(item.Id, ans)
		}
	case decode.OpReadBack:
		items, next, err := c.readBack(rt.ctx, pc.ConnectionID, loop, item.Cursor, int(item.Limit), func(items []*v0_1.ReadBackItem, next string) proto.Message {
			page := proto.Clone(ans).(*v0_1.FeedAnswer)
			page.Items, page.NextCursor = items, next
			return page
		})
		if err != nil {
			c.show("the read-back item %s is refused", item.Id)
			return false
		}
		ans.Items, ans.NextCursor = items, next
	case decode.OpForget:
		who := item.Recipient
		if c.opts.Faults.ForgetsOnAnApplyBody && who == nil {
			who = item.Record.GetRecipient()
		}
		if err := c.forget(rt.ctx, pc.ConnectionID, loop, who); err != nil {
			c.show("the forget item %s is not done", item.Id)
			return false
		}
		ans.Outcome = decode.OutcomeForgotten
	default:
		c.show("the item %s names an operation this version does not define", item.Id)
		return true
	}
	done, waits := make(chan bool, 1), make(chan struct{}, 1)
	returned := make(chan bool, 1)
	rt.wg.Add(1)
	go func() {
		defer rt.wg.Done()
		attempts := 0
		_, _, ok := c.exchangeSeen(rt, pc.Base, v0_1.PathFeedAnswers, pc.ConnectionID, c.keyNow, keys, decode.OpFeedAnswer, ans, newMessageID("ans_"), func(status int) {
			attempts++
			if attempts > 1 || status != http.StatusOK && status != http.StatusBadRequest {
				select {
				case waits <- struct{}{}:
				default:
				}
			}
		})
		done <- ok
		if waited := <-returned; waited && ok {
			late()
		}
	}()
	select {
	case ok := <-done:
		returned <- false
		return ok
	case <-waits:
		returned <- true
		return false
	}
}

// feedResume says whether the first full read of a connection finished and the feed
// position the connector kept, "" when it saved none or keeps none across a restart.
func (c *Connector) feedResume(connection string) (finished bool, position string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.st.feed[connection]
	if c.opts.Faults.ResumesAnUnfinishedFirstRead {
		st.read = true
	}
	if c.opts.Faults.ForgetsItsFeedPosition {
		return st.read, ""
	}
	return st.read, st.position
}

// beginFirstRead starts a full read after a pairing, or after a restart that came before
// the first one finished: nothing is kept of the feed until it succeeds. It returns the
// generation of the read.
func (c *Connector) beginFirstRead(connection string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.st.feed[connection]
	st = feedState{gen: st.gen + 1}
	c.putFeedLocked(connection, st)
	return st.gen
}

// supersedeRead starts a full read after position_lost. It leaves what was saved as it
// was, and ends the claim of an older read to save its position.
func (c *Connector) supersedeRead(connection string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.st.feed[connection]
	st.gen++
	c.putFeedLocked(connection, st)
	return st.gen
}

// finishRead keeps that a full read succeeded and the position its first page gave,
// unless a later read has begun since.
func (c *Connector) finishRead(connection string, gen int, position string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.st.feed[connection]
	if st.gen == gen {
		st.read, st.position = true, position
		c.putFeedLocked(connection, st)
	}
}

// saveFeedPosition keeps the feed position a connection's connector has reached.
func (c *Connector) saveFeedPosition(connection, position string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.st.feed[connection]
	st.position = position
	c.putFeedLocked(connection, st)
}

func (c *Connector) putFeedLocked(connection string, st feedState) {
	if c.st.feed == nil {
		c.st.feed = map[string]feedState{}
	}
	c.st.feed[connection] = st
}
