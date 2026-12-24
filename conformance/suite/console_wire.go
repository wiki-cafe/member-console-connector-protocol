// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"

	"membcons.dev/connector/pairing"
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/protocol/v0_1/envelope"
	"membcons.dev/connector/sign"
)

// Script changes what the console does for a case that needs the console to behave
// in a way the specification allows or forbids it, to see what the connector does.
// Every member is optional.
type Script struct {
	// PairResult may change the answer to a `pair` before it is signed.
	PairResult func(call *v0_1.Pair, res *v0_1.PairResult)
	// AnnounceResult may fill the answer to an announcement; it returns true when it
	// did, and the console then answers with it as it stands.
	AnnounceResult func(res *v0_1.AnnounceResult) bool
	// SignWith signs the console's answers in place of the console's key.
	SignWith ed25519.PrivateKey
	// DropPairAnswers is how many answers to a `pair` are lost after the call was
	// processed: the connection closes with no answer.
	DropPairAnswers int
	// FullReadPage is called before a page of the full read is answered, with its
	// number from 1 and the cursor it was asked for.
	FullReadPage func(page int, cursor string)
	// FullReadLost answers a page of the full read with `position_lost` when it
	// returns true, with the page's number from 1 and the cursor it was asked for.
	FullReadLost func(page int, cursor string) bool
	// FirstPageFeedPosition, under pull, gives the `feed_position` of the first page of a
	// full read in place of the position the console gives, which it is called with.
	FirstPageFeedPosition func(head string) string
	// FeedLost is how many feed polls are answered `position_lost`.
	FeedLost int
	// FeedEmptyAt answers the next feed poll with no item and this position, which the
	// console gave and which is later than the one the poll asked from, once.
	FeedEmptyAt string
	// FeedHold makes the feed answer no item, and give back the position it was asked
	// from, so that items stay kept in it.
	FeedHold bool
	// Intercept may replace the console's answer to a request, before the request is
	// handled, with a canned one. It is called for every request, with its path after
	// the base and its message identifier.
	Intercept func(path, id string) *Canned
	// Rewrite may change the answer the console is about to send to a request: its
	// headers and body are the ones the envelope signed, and the function writes the
	// ones that are sent. It is called for every request that was handled.
	Rewrite func(path string, a *Answer)
	// Delivered is called, for every request whose answer Rewrite saw, once the answer
	// was written and flushed to the connection: the connector can have read it from then
	// on, and not before.
	Delivered func(path string, a *Answer)
}

// Canned is an answer the console gives in place of handling a request.
type Canned struct {
	// Status is the HTTP status; Drop closes the connection with no answer instead.
	Status     int
	RetryAfter string
	Drop       bool
	// Code and Message, when Code is set, make the answer a Connect error answer as a
	// console writes it, a 401 with its challenge.
	Code, Message string
	// Delay holds the answer, or the dropped connection, this long after the request.
	Delay time.Duration
}

// Answer is an answer of the console as it is about to be sent.
type Answer struct {
	// RequestID is the `webhook-id` of the request it answers.
	RequestID string
	Status    int
	Header    http.Header
	Body      []byte
	// Writing is the time just before the console began to write the answer, set once the
	// script's Rewrite has seen it: the connector cannot have read the answer before it.
	// It is not the time the console finished, which a console that is slow to run again
	// takes after the connector has read the answer and sent its next request.
	Writing time.Time
}

// SetScript sets the console's script; the zero Script restores its ordinary
// behaviour.
func (c *Console) SetScript(s Script) {
	c.mu.Lock()
	c.script = s
	c.mu.Unlock()
}

// Event is one request the console received, as it came: its path after the base's
// path, its message identifier and its body with any content coding removed.
type Event struct {
	// At is when the request was read whole, and Began when it began: its headers came.
	At    time.Time
	Began time.Time
	Path  string
	ID    string
	Body  []byte
	// Timestamp and Signature are the request's `webhook-timestamp` and
	// `webhook-signature`.
	Timestamp, Signature string
	// ContentType is the request's `Content-Type`.
	ContentType string
}

// Events returns every request received so far.
func (c *Console) Events() []Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Event(nil), c.events...)
}

// EventCount counts the requests received so far.
func (c *Console) EventCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.events)
}

// EventsFrom returns the requests received after the first n.
func (c *Console) EventsFrom(n int) []Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	if n >= len(c.events) {
		return nil
	}
	return append([]Event(nil), c.events[n:]...)
}

// Await waits until check, which is given the console's events, returns true, or ctx
// ends or the time passes.
func (c *Console) Await(ctx context.Context, within time.Duration, check func(events []Event) bool) bool {
	deadline := time.NewTimer(within)
	defer deadline.Stop()
	for {
		c.mu.Lock()
		events := append([]Event(nil), c.events...)
		wake := c.wake
		c.mu.Unlock()
		if check(events) {
			return true
		}
		select {
		case <-wake:
		case <-deadline.C:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

// Settle waits d, or less when ctx ends, so that what the connector does after an event
// can be seen to stop.
func (c *Console) Settle(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// poke wakes everything that waits for an event. The caller holds mu.
func (c *Console) poke() {
	close(c.wake)
	c.wake = make(chan struct{})
}

type bodyKey struct{}

// capture is a response writer that keeps what was written.
type capture struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newCapture() *capture { return &capture{header: http.Header{}, status: http.StatusOK} }

func (r *capture) Header() http.Header         { return r.header }
func (r *capture) WriteHeader(status int)      { r.status = status }
func (r *capture) Write(p []byte) (int, error) { return r.body.Write(p) }

// observe records each request, reads the `manifest` member of a body from the raw
// bytes as the console must (Connect's reader discards an unknown field, and a
// manifest the console reads is refused for one), and loses the answer to a `pair`
// when the script says so.
func (c *Console) observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		began := time.Now()
		c.begin(r.URL.Path)
		defer c.end(r.URL.Path)
		// A request is met by the script that stood when it arrived, and not by a later
		// one that a case set while the request was being handled.
		intercept := c.interceptFunc()
		// The headers are checked before the body is read, as a console checks them: a
		// request whose headers fail is recorded without its body and refused, and its body
		// is never read.
		if sign.CheckHeaders(r.Header.Get("webhook-id"), r.Header.Get("webhook-timestamp"), r.Header.Get("webhook-signature"), time.Now()) != nil {
			c.mu.Lock()
			c.events = append(c.events, Event{
				At: time.Now(), Began: began, Path: r.URL.Path, ID: r.Header.Get("webhook-id"),
				Timestamp: r.Header.Get("webhook-timestamp"), Signature: r.Header.Get("webhook-signature"),
				ContentType: r.Header.Get("Content-Type"),
			})
			c.poke()
			c.mu.Unlock()
			c.answered(r.URL.Path, http.StatusUnauthorized, nil)
			envelope.Refuse(w, http.StatusUnauthorized, "unauthenticated", "the signature is refused")
			return
		}
		// The body is read with its content coding removed, to the bound of its decoded
		// bytes, as a console reads it.
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(envelope.DefaultReadDeadline))
		body, err := sign.ReadBody(r.Body, r.Header.Get("Content-Encoding"))
		switch {
		case errors.Is(err, sign.ErrTooLarge):
			envelope.Refuse(w, http.StatusRequestEntityTooLarge, "resource_exhausted", envelope.TooLarge)
			return
		case err != nil:
			envelope.Refuse(w, http.StatusBadRequest, "invalid_argument", "the body cannot be read")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Del("Content-Encoding")
		c.mu.Lock()
		c.events = append(c.events, Event{
			At: time.Now(), Began: began, Path: r.URL.Path, ID: r.Header.Get("webhook-id"), Body: body,
			Timestamp: r.Header.Get("webhook-timestamp"), Signature: r.Header.Get("webhook-signature"),
			ContentType: r.Header.Get("Content-Type"),
		})
		// The content type is judged by the case about it and no other: the request is read
		// as the protocol's whatever it says.
		r.Header.Set("Content-Type", "application/json")
		c.poke()
		if c.transport == Pull && strings.Contains(r.URL.Path, v0_1.PathPair) {
			c.pairMark = len(c.events) - 1
			c.fullReading = false
		}
		c.mu.Unlock()
		if member, _ := rawManifest(body); member != nil {
			m, err := decode.Manifest(member)
			r = r.WithContext(context.WithValue(r.Context(), manifestKey{}, manifestReading{m: m, raw: member, err: err}))
		}
		r = r.WithContext(context.WithValue(r.Context(), bodyKey{}, body))
		var canned *Canned
		if intercept != nil {
			canned = intercept(r.URL.Path, r.Header.Get("webhook-id"))
		}
		if canned != nil {
			status := canned.Status
			if canned.Drop {
				status = 0
			}
			c.answered(r.URL.Path, status, c.message(r, body))
			if canned.Delay > 0 {
				select {
				case <-time.After(canned.Delay):
				case <-r.Context().Done():
					return
				}
			}
			if canned.Drop {
				if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
					_ = conn.Close()
				}
				return
			}
			if canned.RetryAfter != "" {
				w.Header().Set("Retry-After", canned.RetryAfter)
			}
			if canned.Code != "" {
				envelope.Refuse(w, canned.Status, canned.Code, canned.Message)
				return
			}
			w.WriteHeader(canned.Status)
			return
		}
		if strings.Contains(r.URL.Path, v0_1.PathPair) && c.takeDrop() {
			// The call is processed and its answer never reaches the connector.
			next.ServeHTTP(newCapture(), r)
			if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
				_ = conn.Close()
			}
			return
		}
		// The answer is looked at once it is made, so that a script set while the
		// request waited, as a feed poll waits, still changes it.
		rec := newCapture()
		next.ServeHTTP(rec, r)
		a := &Answer{RequestID: r.Header.Get("webhook-id"), Status: rec.status, Header: rec.header, Body: rec.body.Bytes()}
		script := c.currentScript()
		if script.Rewrite != nil {
			script.Rewrite(r.URL.Path, a)
		}
		for k, v := range a.Header {
			w.Header()[k] = v
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(a.Body)))
		c.answered(r.URL.Path, a.Status, c.message(r, body))
		c.answerRefused(r.URL.Path, a.Status, body)
		a.Writing = time.Now()
		w.WriteHeader(a.Status)
		_, _ = w.Write(a.Body)
		if script.Delivered != nil {
			_ = http.NewResponseController(w).Flush()
			script.Delivered(r.URL.Path, a)
		}
	})
}

// answerRefused notes the status with which an answer to a feed item was refused.
func (c *Console) answerRefused(path string, status int, body []byte) {
	if status == http.StatusOK || !strings.HasSuffix(path, v0_1.PathFeedAnswers) {
		return
	}
	id, ok := bodyMember(body, "in_reply_to")
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.refusedAnswers == nil {
		c.refusedAnswers = map[string]int{}
	}
	c.refusedAnswers[id] = status
}

// RefusedAnswer is the status with which the console last refused an answer to the item,
// 0 when it refused none.
func (c *Console) RefusedAnswer(id string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.refusedAnswers[id]
}

// message is a request as its signature is checked.
func (c *Console) message(r *http.Request, body []byte) *sign.Message {
	return &sign.Message{
		ConnectionID: c.ConnectionID(),
		WebhookID:    r.Header.Get("webhook-id"),
		Timestamp:    r.Header.Get("webhook-timestamp"),
		Signature:    r.Header.Get("webhook-signature"),
		Body:         body,
	}
}

// answered notes the status an announcement was answered with, and the announcement itself
// where it was answered 401.
func (c *Console) answered(path string, status int, m *sign.Message) {
	if !strings.HasSuffix(path, v0_1.PathManifest) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.announceRefused = status != http.StatusOK
	c.announceUnverified, c.announceReceived = nil, time.Now()
	if status == http.StatusUnauthorized {
		c.announceUnverified = m
	}
	c.poke()
}

// AwaitAnnouncementTaken waits until the console owes no announcement: the last one it
// answered was answered 200, or it answered none, or that one was answered 401 and is not
// signed by the key the console holds now, so that its sender never sends it again. It
// waits until ctx ends or within passes, and reports whether it was so. A request answered
// otherwise is sent again after its sender's wait, with nothing in flight meanwhile: a case
// that set its script before then would take it for the one it looks for.
func (c *Console) AwaitAnnouncementTaken(ctx context.Context, within time.Duration) bool {
	return c.Await(ctx, within, func([]Event) bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		if !c.announceRefused {
			return true
		}
		return c.announceUnverified != nil && c.connectorKey != nil &&
			sign.Verify(*c.announceUnverified, []ed25519.PublicKey{c.connectorKey}, c.announceReceived) != nil
	})
}

func (c *Console) begin(path string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == nil {
		c.active, c.lastBusy = map[string]int{}, map[string]time.Time{}
	}
	c.active[path]++
	c.lastBusy[path] = time.Now()
	c.poke()
}

func (c *Console) end(path string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active[path]--
	c.lastBusy[path] = time.Now()
	c.poke()
}

// AwaitQuiet waits until no request is being handled but those whose path ends in
// except, and none began or ended for quiet, or ctx ends or within passes, and reports
// whether it was so. The exchanges that were in flight are then over, so that a request
// that comes after is not one of them.
func (c *Console) AwaitQuiet(ctx context.Context, within, quiet time.Duration, except string) bool {
	deadline := time.NewTimer(within)
	defer deadline.Stop()
	for {
		c.mu.Lock()
		var last time.Time
		busy := false
		for path, n := range c.active {
			if strings.HasSuffix(path, except) {
				continue
			}
			busy = busy || n > 0
			if c.lastBusy[path].After(last) {
				last = c.lastBusy[path]
			}
		}
		c.mu.Unlock()
		if !busy && time.Since(last) >= quiet {
			return true
		}
		tick := time.NewTimer(50 * time.Millisecond)
		select {
		case <-tick.C:
		case <-deadline.C:
			tick.Stop()
			return false
		case <-ctx.Done():
			tick.Stop()
			return false
		}
	}
}

// AwaitFullReadEnd waits until the last page of the full read that began last has been
// served, or no read began since the console started, or ctx ends or within passes, and
// reports whether it was so. A connector carries a page's records out between its page
// requests, and for as long as it takes, so that a stretch with nothing in flight is no sign
// that the read is over: only its last page is.
func (c *Console) AwaitFullReadEnd(ctx context.Context, within time.Duration) bool {
	deadline := time.NewTimer(within)
	defer deadline.Stop()
	for {
		c.mu.Lock()
		reading, wake := c.fullReading, c.wake
		c.mu.Unlock()
		if !reading {
			return true
		}
		select {
		case <-wake:
		case <-deadline.C:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

// FullReadsEnded counts the full reads whose last page the console has served.
func (c *Console) FullReadsEnded() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fullReadsEnd
}

// AwaitFullReadsEnded waits until the console has served the last page of at least n full
// reads, or ctx ends or within passes, and reports whether it was so. A case that makes the
// connector begin a read waits for the read it began, which a count before the connector
// began it tells apart from one that ended earlier.
func (c *Console) AwaitFullReadsEnded(ctx context.Context, within time.Duration, n int) bool {
	deadline := time.NewTimer(within)
	defer deadline.Stop()
	for {
		c.mu.Lock()
		done, wake := c.fullReadsEnd >= n, c.wake
		c.mu.Unlock()
		if done {
			return true
		}
		select {
		case <-wake:
		case <-deadline.C:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

func (c *Console) interceptFunc() func(path, id string) *Canned {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.script.Intercept
}

func (c *Console) currentScript() Script {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.script
}

func (c *Console) takeDrop() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.script.DropPairAnswers > 0 {
		c.script.DropPairAnswers--
		return true
	}
	return false
}

// ---------------------------------------------------------------- the feed

// feedEntry is one item the console offers a pull connector.
type feedEntry struct {
	seq  int
	id   string
	item *v0_1.FeedItem
	// raw replaces the item's JSON on the wire when set, so that a spelling the
	// definitions cannot hold is served as it is.
	raw json.RawMessage
	// version, when set, is the `protocol_version` of the answer that serves the item.
	version  string
	reply    chan FeedReply
	answered bool
	// servedAt is when the console first put the item into an answer to a poll.
	servedAt time.Time
	// once is set for an item the connector is expected not to read: it is served in one
	// answer, and the next poll is answered at once with no items (OfferUnreadable).
	once bool
}

// FeedReply is a connector's answer to a feed item.
type FeedReply struct {
	Answer *v0_1.FeedAnswer
	// Raw is the answer's body as the connector sent it.
	Raw []byte
}

type feedState struct {
	seq     int
	entries []*feedEntry
	// emptyNext is set when an item offered with OfferUnreadable was served.
	emptyNext bool
}

func (f *feedState) init() { f.seq, f.entries, f.emptyNext = 0, nil, false }

// positionBeforeTheRead is the `feed_position` of the first page of a full read under pull
// (spec/transports.md, "The paged full read"): the head of the feed, or the position before
// the first item of another operation than `apply` that still waits for its answer, since
// the read stands for records only and a connector that reads the feed from the position
// is served that item. An item of an operation the specification does not define holds
// nothing back: no connector answers one. Neither does a forget that was offered again as
// a later item.
func (f *feedState) positionBeforeTheRead() int {
	for i, e := range f.entries {
		if !e.answered && (e.item.Op == decode.OpReadBack || e.item.Op == decode.OpForget && !forgetOfferedAgain(e, f.entries[i+1:])) {
			return e.seq - 1
		}
	}
	return f.seq
}

// offerAgainUnserved moves each `apply` item that no poll was served and that lies at or
// before a position behind the head of the feed, as items offered anew. The suite books a
// record once it was answered, so that a full read does not stand for the record of an item
// that still waits, and a connector that reads the feed from the position of the read's first
// page would never be served it: a connector restarted before its full read ended is one.
// The items after the position that no poll was served move behind them, so that the feed
// keeps its order and an older record of a recipient does not follow a newer one.
func (f *feedState) offerAgainUnserved(position int) {
	var kept, again []*feedEntry
	missed := false
	for _, e := range f.entries {
		switch {
		case e.answered || !e.servedAt.IsZero():
			kept = append(kept, e)
		case e.seq > position:
			again = append(again, e)
		case e.item.Op == decode.OpApply:
			again, missed = append(again, e), true
		default:
			kept = append(kept, e)
		}
	}
	if !missed {
		return
	}
	for _, e := range again {
		f.seq++
		e.seq = f.seq
	}
	f.entries = append(kept, again...)
}

// forgetOfferedAgain says whether a later item of the feed offers the forget again.
func forgetOfferedAgain(e *feedEntry, later []*feedEntry) bool {
	who := e.item.GetRecipient()
	for _, l := range later {
		if l.item.Op == decode.OpForget && who != nil && l.item.GetRecipient().GetKind() == who.GetKind() && l.item.GetRecipient().GetId() == who.GetId() {
			return true
		}
	}
	return false
}

// Offer adds an item to the feed and returns the channel its answer comes on. A raw
// item is served in the bytes given, and a version names the answer's
// `protocol_version` when it is not the console's own.
func (c *Console) Offer(item *v0_1.FeedItem, raw json.RawMessage, version string) <-chan FeedReply {
	return c.offer(item, raw, version, false)
}

// OfferUnreadable is Offer for an item the connector is expected to make nothing of. It
// is served in one answer only, and the poll after that answer is answered at once with
// no items: a connector that waits longer after each answer it cannot read is given one
// it can between two such items, and its wait does not grow from item to item.
func (c *Console) OfferUnreadable(item *v0_1.FeedItem, raw json.RawMessage, version string) <-chan FeedReply {
	return c.offer(item, raw, version, true)
}

func (c *Console) offer(item *v0_1.FeedItem, raw json.RawMessage, version string, once bool) <-chan FeedReply {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.feed.seq++
	e := &feedEntry{seq: c.feed.seq, id: item.Id, item: item, raw: raw, version: version, once: once, reply: make(chan FeedReply, 1)}
	c.feed.entries = append(c.feed.entries, e)
	c.poke()
	return e.reply
}

// Withdraw takes an item out of the feed unanswered, so that it is offered no more.
func (c *Console) Withdraw(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.feed.entries {
		if e.id == id {
			e.answered = true
		}
	}
	c.poke()
}

// PassUnserved moves the head of the feed on by one item that is withdrawn before any
// connector can be served it, and returns the position the feed has then. A connector
// that is polling from the position before it is served nothing and is given that
// position again.
func (c *Console) PassUnserved() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.feed.seq++
	id := fmt.Sprintf("withdrawn-%d", c.feed.seq)
	c.feed.entries = append(c.feed.entries, &feedEntry{
		seq: c.feed.seq, id: id, item: &v0_1.FeedItem{Id: id, Op: decode.OpApply}, answered: true, reply: make(chan FeedReply, 1),
	})
	return strconv.Itoa(c.feed.seq)
}

// PolledAfterServing says whether the connector polled the feed again after the item
// was first served to it: it has then read what the answer held, whatever it made of
// the item.
func (c *Console) PolledAfterServing(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	var served time.Time
	for _, e := range c.feed.entries {
		if e.id == id {
			served = e.servedAt
		}
	}
	if served.IsZero() {
		return false
	}
	for _, ev := range c.events {
		if ev.At.After(served) && strings.HasSuffix(ev.Path, v0_1.PathFeed) {
			return true
		}
	}
	return false
}

// ServedAt is when the item was first put into an answer to a poll: the zero time when it
// has not been.
func (c *Console) ServedAt(id string) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.feed.entries {
		if e.id == id {
			return e.servedAt
		}
	}
	return time.Time{}
}

// FeedHead is the position after the last item offered.
func (c *Console) FeedHead() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strconv.Itoa(c.feed.seq)
}

func (c *Console) feedDue(after int) []*feedEntry {
	var out []*feedEntry
	for _, e := range c.feed.entries {
		if e.seq > after && !e.answered && !(e.once && !e.servedAt.IsZero()) {
			out = append(out, e)
		}
	}
	return out
}

func (s consoleService) Feed(ctx context.Context, req *connect.Request[v0_1.Feed]) (*connect.Response[v0_1.FeedItems], error) {
	c := s.c
	after := 0
	c.mu.Lock()
	lost := c.script.FeedLost > 0
	if lost {
		c.script.FeedLost--
	}
	emptyAt := c.script.FeedEmptyAt
	c.script.FeedEmptyAt = ""
	c.mu.Unlock()
	if lost {
		return connect.NewResponse(&v0_1.FeedItems{Op: decode.OpPositionLost}), nil
	}
	if emptyAt != "" {
		return connect.NewResponse(&v0_1.FeedItems{Position: emptyAt}), nil
	}
	if p := req.Msg.Position; p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > c.feedSeq() {
			// A position the console never gave is not served.
			return connect.NewResponse(&v0_1.FeedItems{Op: decode.OpPositionLost}), nil
		}
		after = n
	}
	// Taken before anything is due is looked at, so that an item offered once this poll
	// arrived waits for the next one.
	c.mu.Lock()
	empty := c.feed.emptyNext
	c.feed.emptyNext = false
	c.mu.Unlock()
	if empty {
		return connect.NewResponse(&v0_1.FeedItems{Position: strconv.Itoa(after)}), nil
	}
	deadline := time.NewTimer(c.FeedWait)
	defer deadline.Stop()
	for {
		c.mu.Lock()
		due := c.feedDue(after)
		wake := c.wake
		// The hold is read at each wake, not once: a poll that was waiting when a case
		// began to hold the feed must not serve the item the case offers next.
		hold := c.script.FeedHold
		c.mu.Unlock()
		if len(due) > 0 && !hold {
			out := &v0_1.FeedItems{Position: strconv.Itoa(due[len(due)-1].seq)}
			c.mu.Lock()
			for _, e := range due {
				out.Items = append(out.Items, e.item)
				c.feed.emptyNext = c.feed.emptyNext || e.once
				if e.servedAt.IsZero() {
					e.servedAt = time.Now()
					// What waits for the item to be served is woken.
					c.poke()
				}
			}
			c.mu.Unlock()
			return connect.NewResponse(out), nil
		}
		select {
		case <-wake:
		case <-deadline.C:
			return connect.NewResponse(&v0_1.FeedItems{Position: strconv.Itoa(after)}), nil
		case <-ctx.Done():
			return connect.NewResponse(&v0_1.FeedItems{Position: strconv.Itoa(after)}), nil
		}
	}
}

func (c *Console) feedSeq() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.feed.seq
}

func (s consoleService) FeedAnswer(ctx context.Context, req *connect.Request[v0_1.FeedAnswer]) (*connect.Response[v0_1.FeedAnswerResult], error) {
	c := s.c
	raw, _ := ctx.Value(bodyKey{}).([]byte)
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.feed.entries {
		if e.id == req.Msg.InReplyTo && !e.answered {
			e.answered = true
			e.reply <- FeedReply{Answer: req.Msg, Raw: raw}
			c.poke()
			return connect.NewResponse(&v0_1.FeedAnswerResult{}), nil
		}
	}
	// An answer to an item the console never offered, or answered already, is refused.
	return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("no such item"))
}

// rewriteFeed serves a raw item, and an answer under another version, in the bytes
// the item gives: it replaces the items of the feed's answer and signs it again.
func (c *Console) rewriteFeed(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, v0_1.PathFeed) {
			next.ServeHTTP(w, r)
			return
		}
		rec := newCapture()
		next.ServeHTTP(rec, r)
		body := rec.body.Bytes()
		out, changed := c.rewriteItems(body)
		if rec.status != http.StatusOK || !changed {
			for k, v := range rec.header {
				w.Header()[k] = v
			}
			w.WriteHeader(rec.status)
			_, _ = w.Write(body)
			return
		}
		c.mu.Lock()
		id := c.ID
		c.mu.Unlock()
		var msgID [12]byte
		_, _ = rand.Read(msgID[:])
		h, err := sign.SignMessage(c.signers(), id, "msg_"+base64.RawURLEncoding.EncodeToString(msgID[:]), time.Now(), out)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("webhook-id", h.ID)
		w.Header().Set("webhook-timestamp", h.Timestamp)
		w.Header().Set("webhook-signature", h.Signature)
		_, _ = w.Write(out)
	})
}

func (c *Console) rewriteItems(body []byte) ([]byte, bool) {
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil {
		return nil, false
	}
	var items []struct {
		ID string `json:"id"`
	}
	if raw, ok := top["items"]; ok {
		_ = json.Unmarshal(raw, &items)
	}
	c.mu.Lock()
	byID := map[string]*feedEntry{}
	for _, e := range c.feed.entries {
		byID[e.id] = e
	}
	c.mu.Unlock()
	changed := false
	var parts []json.RawMessage
	var rawItems []json.RawMessage
	_ = json.Unmarshal(top["items"], &rawItems)
	version := ""
	for i, it := range items {
		e := byID[it.ID]
		if e != nil && e.raw != nil {
			parts = append(parts, e.raw)
			changed = true
		} else {
			parts = append(parts, rawItems[i])
		}
		if e != nil && e.version != "" {
			version, changed = e.version, true
		}
	}
	if !changed {
		return nil, false
	}
	// The members keep the order of the body, which the definitions give.
	var b bytes.Buffer
	b.WriteByte('{')
	first := true
	order := orderOf(body)
	for _, name := range order {
		v := top[name]
		switch name {
		case "items":
			joined, _ := json.Marshal(parts)
			v = joined
		case "protocol_version":
			if version != "" {
				v, _ = json.Marshal(version)
			}
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		k, _ := json.Marshal(name)
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return b.Bytes(), true
}

// orderOf returns the member names of a JSON object in the order they were written.
func orderOf(body []byte) []string {
	dec := json.NewDecoder(bytes.NewReader(body))
	if _, err := dec.Token(); err != nil {
		return nil
	}
	var out []string
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return out
		}
		out = append(out, t.(string))
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return out
		}
	}
	return out
}

// ---------------------------------------------------------------- the full read

func bookKey(r *v0_1.Recipient) string { return r.GetKind() + "/" + r.GetId() }

// Book is the records the console has delivered, by recipient, which the full read
// serves.
func (c *Console) Book(rec *v0_1.Record) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.book[bookKey(rec.GetRecipient())] = rec
}

// Booked returns the record the full read serves for a recipient, by its book key.
func (c *Console) Booked(key string) *v0_1.Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.book[key]
}

// Unbook takes a recipient's record out of the book, so that the full read serves
// nothing for it: the console no longer holds the record, as after a forget or for a
// record the case made only to be answered.
func (c *Console) Unbook(r *v0_1.Recipient) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.book, bookKey(r))
}

// FullReadPages is the number of the page of the full read served last.
func (c *Console) FullReadPages() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fullPages
}

// BookSize counts the records the full read serves.
func (c *Console) BookSize() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.book)
}

// bookKeysLocked lists the recipients of the book in ascending order of recipient
// identifier. The caller holds mu.
func (c *Console) bookKeysLocked() []string {
	keys := make([]string, 0, len(c.book))
	for k := range c.book {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := c.book[keys[i]].GetRecipient(), c.book[keys[j]].GetRecipient()
		if a.GetId() != b.GetId() {
			return a.GetId() < b.GetId()
		}
		return a.GetKind() < b.GetKind()
	})
	return keys
}

// PageCursors returns the cursors a full read in pages of size gives after each page
// but the last, for the records the console holds now.
func (c *Console) PageCursors(size int) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	keys := c.bookKeysLocked()
	var out []string
	for end := size; end < len(keys); end += size {
		out = append(out, base64.RawURLEncoding.EncodeToString([]byte(keys[end-1])))
	}
	return out
}

func (s consoleService) FullRead(ctx context.Context, req *connect.Request[v0_1.FullRead]) (*connect.Response[v0_1.FullReadPage], error) {
	c := s.c
	cursor := req.Msg.Cursor
	c.mu.Lock()
	keys := c.bookKeysLocked()
	size, hook, lostHook := max(c.PageSize, 1), c.script.FullReadPage, c.script.FullReadLost
	positionHook := c.script.FirstPageFeedPosition
	c.fullPages++
	if cursor == "" {
		c.fullPages = 1
		c.fullReading = true
		c.poke()
	}
	page := c.fullPages
	c.mu.Unlock()
	start := 0
	if cursor != "" {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
		found := false
		for i, k := range keys {
			if err == nil && k == string(raw) {
				start, found = i+1, true
			}
		}
		if !found {
			return connect.NewResponse(&v0_1.FullReadPage{Op: decode.OpPositionLost}), nil
		}
	}
	if lostHook != nil && lostHook(page, cursor) {
		return connect.NewResponse(&v0_1.FullReadPage{Op: decode.OpPositionLost}), nil
	}
	if hook != nil {
		hook(page, cursor)
	}
	end := min(start+size, len(keys))
	out := &v0_1.FullReadPage{Last: end >= len(keys)}
	c.mu.Lock()
	for _, k := range keys[start:end] {
		out.Records = append(out.Records, c.book[k])
	}
	if !out.Last {
		out.NextCursor = base64.RawURLEncoding.EncodeToString([]byte(keys[end-1]))
	} else {
		c.fullReading = false
		c.fullReadsEnd++
		c.poke()
	}
	if cursor == "" && c.transport == Pull {
		position := c.feed.positionBeforeTheRead()
		out.FeedPosition = strconv.Itoa(position)
		if positionHook == nil {
			c.feed.offerAgainUnserved(position)
			c.poke()
		} else {
			// The hook is the case's own and does not call the console.
			out.FeedPosition = positionHook(out.FeedPosition)
		}
	}
	c.mu.Unlock()
	return connect.NewResponse(out), nil
}

// ---------------------------------------------------------------- pairing again

// newPullCode makes the pull code live again under the connection's own key, with a
// secret generated or given, and ends the checking of every earlier code.
func (c *Console) newPullCode(secret string) error {
	if secret == "" {
		var err error
		if secret, err = pairing.GenerateSecret(); err != nil {
			return err
		}
	}
	v, err := pairing.NewVerifier(c.key, pairing.Pairing{})
	if err != nil {
		return err
	}
	if _, err := v.NewCode(c.clock(), secret); err != nil {
		return err
	}
	c.secret, c.verifier = secret, v
	c.secrets = append(c.secrets, secret, pairing.ShowSecret(secret))
	return nil
}

// Secrets returns every secret the pull codes of this run carried, as shown or
// entered, so that the report can leave them out.
func (c *Console) Secrets() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.secrets...)
}

// RetiredKeys returns the private keys of the connections the console played before
// the one it plays now.
func (c *Console) RetiredKeys() []ed25519.PrivateKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]ed25519.PrivateKey(nil), c.retired...)
}

// NewPullCode makes a new pull code for the connection, as an operator makes another
// when the first is used or lapsed. It returns the code shown for the connector's
// author to give it.
func (c *Console) NewPullCode() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.newPullCode(""); err != nil {
		return "", err
	}
	return pairing.FormatPullCode(c.Base, c.ID, c.key.Public().(ed25519.PublicKey), c.secret), nil
}

// PullCodeEntered makes a new pull code whose secret is typed as entered: the console
// checks proofs of the secret the entry reads as, and the code's text carries the
// entry as it stands. An entry that reads as no secret makes a code whose console
// holds a secret of its own.
func (c *Console) PullCodeEntered(entered string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.secrets = append(c.secrets, entered)
	secret, err := pairing.NormaliseSecret(entered)
	if err != nil {
		secret = ""
	}
	if err := c.newPullCode(secret); err != nil {
		return "", err
	}
	return c.codeTextLocked(entered, c.key.Public().(ed25519.PublicKey)), nil
}

// PullCodeWithKey is a new pull code that carries another console key than the
// console's own: the connector that follows the code takes that key to be the
// console's, and the console's answers, signed by its own, are not signed by it.
func (c *Console) PullCodeWithKey(other ed25519.PublicKey) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.newPullCode(""); err != nil {
		return "", err
	}
	return c.codeTextLocked(pairing.ShowSecret(c.secret), other), nil
}

func (c *Console) codeTextLocked(entered string, key ed25519.PublicKey) string {
	return c.Base + "/connectors/pair/" + c.ID + "#k=" + pairing.EncodeKey(key) + "&s=" + entered
}

// PullCodeWithSecret is a new pull code whose text carries another secret than the
// one the console checks: the connector's proof of it fails.
func (c *Console) PullCodeWithSecret() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.newPullCode(""); err != nil {
		return "", err
	}
	other, err := pairing.GenerateSecret()
	if err != nil {
		return "", err
	}
	c.secrets = append(c.secrets, other, pairing.ShowSecret(other))
	return c.codeTextLocked(pairing.ShowSecret(other), c.key.Public().(ed25519.PublicKey)), nil
}

// Reconnect makes the console another connection: a new identifier and a new key,
// no connector pinned, no record, no item, and, under pull, a new code. A connector
// that is paired again to it is paired to a second connection identifier.
func (c *Console) Reconnect() error {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.retired = append(c.retired, c.key)
	c.ID, c.key = newUUID(), priv
	c.connectorKey, c.manifest, c.approved, c.manifestRaw = nil, nil, nil, nil
	c.noManifest = ""
	c.keysHad, c.keysPinned = nil, nil
	c.announces = 0
	c.book = map[string]*v0_1.Record{}
	c.feed.init()
	c.paired, c.pairedOnce = make(chan struct{}), sync.Once{}
	c.proved = ""
	if c.transport == Pull {
		return c.newPullCode("")
	}
	return nil
}

// Proved is the secret of the code a push pairing last proved, which the connector
// goes on checking until the code lapses.
func (c *Console) Proved() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.proved
}
