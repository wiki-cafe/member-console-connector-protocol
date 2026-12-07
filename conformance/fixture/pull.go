// SPDX-License-Identifier: Apache-2.0

package fixture

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"membcons.dev/connector/pairing"
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/retry"
	"membcons.dev/connector/sign"
)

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
	if err != nil {
		return err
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
		c.pullPair(rt, pc)
	}()
	return nil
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
	// A new code is proved under a new key, kept across every retry of the call; it
	// becomes the connector's key once the pairing succeeds.
	key, err := c.keyForACode()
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
	// answer, which alone end the pairing after six. A refusal is shown and sent again.
	attempt, unanswered := 0, 0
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
		if retry.Refused(r.status) || retry.TooLarge(r.status) {
			// A refusal's status counts whether or not its body could be read.
			reading = puller.ReceiveStatus(r.status, r.err)
		} else if retry.NoAnswer(r.status, r.err) {
			reading = pairing.Reading{Retry: true}
		} else if r.status != http.StatusOK {
			reading = puller.ReceiveStatus(r.status, nil)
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
			c.ended = nil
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
				if unanswered++; unanswered >= 6 {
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

// pullRun is what a paired pull connector does: after a first pairing, or when its
// store is new, it reads every record; on a restart it announces its manifest; and
// it reads the feed and answers each item.
func (c *Connector) pullRun(rt *runtime, pc pairing.PullCode, first bool) {
	keys := func() sign.Keys { return sign.Keys{pc.ConsoleKey} }
	position := ""
	if first {
		// The feed is read from the position the first page gives while the pages are
		// read, so that a record that lowers after its page was served reaches the
		// connector before the last page is asked for.
		started := make(chan string, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			// A full read begun again after position_lost gives a first page again; only
			// the first one is waited for, and the others must not block the read.
			c.fullRead(rt, pc.Base, pc.ConnectionID, keys, func(p string) {
				select {
				case started <- p:
				default:
				}
			})
			select {
			case started <- "":
			default:
			}
		}()
		defer func() { <-done }()
		select {
		case position = <-started:
		case <-rt.ctx.Done():
			return
		}
	} else {
		c.announce(rt, pc.Base, pc.ConnectionID, keys)
	}
	key := c.keyNow()
	idle := 0
	for rt.ctx.Err() == nil {
		if c.opts.Faults.SlowPolls {
			select {
			case <-time.After(1500 * time.Millisecond):
			case <-rt.ctx.Done():
				return
			}
		}
		body, op, ok := c.exchange(rt, pc.Base, v0_1.PathFeed, pc.ConnectionID, key, keys, decode.OpFeed,
			&v0_1.Feed{ProtocolVersion: v0_1.Version, ConnectionId: pc.ConnectionID, Op: decode.OpFeed, Position: position}, "", 1)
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
			position = ""
			if p, ok := c.fullRead(rt, pc.Base, pc.ConnectionID, keys, nil); ok {
				position = p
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
		for _, item := range items.Items {
			c.answerItem(rt, pc, keys, item, seen)
		}
		position = items.Position
		if len(items.Items) == 0 {
			select {
			case <-time.After(c.opts.FeedIdle):
			case <-rt.ctx.Done():
			}
		}
	}
}

// answerItem carries out one item of the feed and posts the answer. An item it
// refuses, or whose operation it does not know, gets no answer and is shown.
func (c *Connector) answerItem(rt *runtime, pc pairing.PullCode, keys func() sign.Keys, item *v0_1.FeedItem, sawReserved bool) {
	loop := c.loopFor(pc.ConnectionID)
	ans := &v0_1.FeedAnswer{
		ProtocolVersion: v0_1.Version, ConnectionId: pc.ConnectionID, Op: decode.OpFeedAnswer, InReplyTo: item.Id,
	}
	switch item.Op {
	case decode.OpApply:
		a, err := c.applyRecord(rt.ctx, pc.ConnectionID, loop, item.Record, sawReserved)
		if err != nil {
			c.show("the item %s is refused", item.Id)
			return
		}
		ans.Outcome, ans.NextAction, ans.Recipient = a.Outcome, a.NextAction, a.Recipient
		ans.AppliedGeneration, ans.BegunGeneration, ans.AppliedContentHash = a.AppliedGeneration, a.BegunGeneration, a.AppliedContentHash
		ans.Entitlements = a.Entries
	case decode.OpReadBack:
		items, next, err := c.readBack(rt.ctx, pc.ConnectionID, loop, item.Cursor, int(item.Limit), func(items []*v0_1.ReadBackItem, next string) proto.Message {
			page := proto.Clone(ans).(*v0_1.FeedAnswer)
			page.Items, page.NextCursor = items, next
			return page
		})
		if err != nil {
			c.show("the read-back item %s is refused", item.Id)
			return
		}
		ans.Items, ans.NextCursor = items, next
	case decode.OpForget:
		who := item.Recipient
		if c.opts.Faults.ForgetsOnAnApplyBody && who == nil {
			who = item.Record.GetRecipient()
		}
		if err := c.forget(rt.ctx, pc.ConnectionID, loop, who); err != nil {
			c.show("the forget item %s is not done", item.Id)
			return
		}
		ans.Outcome = decode.OutcomeForgotten
	default:
		c.show("the item %s names an operation this version does not define", item.Id)
		return
	}
	c.exchange(rt, pc.Base, v0_1.PathFeedAnswers, pc.ConnectionID, c.keyNow(), keys, decode.OpFeedAnswer, ans, newMessageID("ans_"), 6)
}
