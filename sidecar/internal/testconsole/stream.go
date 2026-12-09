// SPDX-License-Identifier: Apache-2.0

package testconsole

import (
	"crypto/ed25519"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sign"
)

// Stream is the console's feed and full read. Its zero value serves an empty feed and a
// full read of no record.
type Stream struct {
	mu sync.Mutex
	// items are the feed's items; a feed position `pN` means the first N were served.
	items []*v0_1.FeedItem
	// pages are the pages of the full read; a cursor `cN` asks for page N.
	pages [][]*v0_1.Record
	// feedPosition is the position the first page of the full read gives.
	feedPosition string
	// lostFeed and lostRecords make the next feed poll, or the next full-read request,
	// answer `position_lost`.
	lostFeed, lostRecords int
	// events lists, in order, what the console was asked: `feed:<position>`,
	// `records:<cursor>` and `answer:<in_reply_to>`.
	events []string
	// answers are the feed answers taken.
	answers []*v0_1.FeedAnswer
	// verified is false when a request's signature did not verify.
	unverified int
	// statuses are the statuses the console answers the next requests with, in order,
	// before it serves them (429, 503).
	statuses   []int
	retryAfter string
	// refuseRecords makes the console answer every full-read request with 503, as a
	// console does before its operator approves the connection.
	refuseRecords bool
	// delay is how long the console waits before it serves each full-read request after
	// the first.
	delay time.Duration
	// announcedAt holds, for each announcement the console took, how many events the
	// stream had by then.
	announcedAt []int
	// ids are the paths and message identifiers of the requests that verified.
	ids []string
}

// SetFeed sets the items the feed serves.
func (c *Console) SetFeed(items ...*v0_1.FeedItem) {
	c.Stream.mu.Lock()
	defer c.Stream.mu.Unlock()
	c.Stream.items = items
}

// AddFeed adds items to the feed.
func (c *Console) AddFeed(items ...*v0_1.FeedItem) {
	c.Stream.mu.Lock()
	defer c.Stream.mu.Unlock()
	c.Stream.items = append(c.Stream.items, items...)
}

// SetPages sets the pages of the full read and the feed position its first page gives.
func (c *Console) SetPages(feedPosition string, pages ...[]*v0_1.Record) {
	c.Stream.mu.Lock()
	defer c.Stream.mu.Unlock()
	c.Stream.pages, c.Stream.feedPosition = pages, feedPosition
}

// LoseFeedPosition makes the next feed poll answer `position_lost`, and LoseCursor the
// next full-read request.
func (c *Console) LoseFeedPosition() { c.Stream.mu.Lock(); c.Stream.lostFeed++; c.Stream.mu.Unlock() }

// LoseCursor makes the next full-read request answer `position_lost`.
func (c *Console) LoseCursor() { c.Stream.mu.Lock(); c.Stream.lostRecords++; c.Stream.mu.Unlock() }

// RefuseWith makes the console answer the next requests to the stream's endpoints with
// these statuses, one each, before it serves them; a status of 0 serves its request.
func (c *Console) RefuseWith(retryAfter string, statuses ...int) {
	c.Stream.mu.Lock()
	defer c.Stream.mu.Unlock()
	c.Stream.statuses, c.Stream.retryAfter = statuses, retryAfter
}

// RefuseRecords makes the console answer every full-read request with 503 while refuse is
// true, whatever else it was set to answer. Feed polls and answers are served.
func (c *Console) RefuseRecords(refuse bool) {
	c.Stream.mu.Lock()
	defer c.Stream.mu.Unlock()
	c.Stream.refuseRecords = refuse
}

// Events returns what the stream's endpoints were asked, in order.
func (c *Console) Events() []string {
	c.Stream.mu.Lock()
	defer c.Stream.mu.Unlock()
	return append([]string(nil), c.Stream.events...)
}

// AnnouncedAt returns, for each announcement the console took, how many of Events had
// happened by then. A sidecar announces its manifest before any other request, so what
// follows the announcement in Events is the request of the process that sent it.
func (c *Console) AnnouncedAt() []int {
	c.Stream.mu.Lock()
	defer c.Stream.mu.Unlock()
	return append([]int(nil), c.Stream.announcedAt...)
}

// FeedAnswers returns the feed answers taken.
func (c *Console) FeedAnswers() []*v0_1.FeedAnswer {
	c.Stream.mu.Lock()
	defer c.Stream.mu.Unlock()
	return append([]*v0_1.FeedAnswer(nil), c.Stream.answers...)
}

// Unverified counts the stream requests whose signature did not verify.
func (c *Console) Unverified() int {
	c.Stream.mu.Lock()
	defer c.Stream.mu.Unlock()
	return c.Stream.unverified
}

func (c *Console) stream(w http.ResponseWriter, r *http.Request, body []byte) {
	st := &c.Stream
	c.mu.Lock()
	key := c.connectorKey
	c.mu.Unlock()
	verified := key != nil && sign.Verify(sign.Message{
		ConnectionID: c.ConnectionID, WebhookID: r.Header.Get("webhook-id"),
		Timestamp: r.Header.Get("webhook-timestamp"), Signature: r.Header.Get("webhook-signature"), Body: body,
	}, []ed25519.PublicKey{key}, time.Now()) == nil
	id := r.Header.Get("webhook-id")
	st.mu.Lock()
	if !verified {
		st.unverified++
		st.mu.Unlock()
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}
	st.ids = append(st.ids, r.URL.Path+" "+id)
	status := 0
	if len(st.statuses) > 0 {
		status = st.statuses[0]
		st.statuses = st.statuses[1:]
	}
	if status == 0 && st.refuseRecords && r.URL.Path == v0_1.PathRecords {
		status = http.StatusServiceUnavailable
	}
	if status != 0 {
		ra := st.retryAfter
		st.events = append(st.events, "refused:"+strconv.Itoa(status)+":"+r.URL.Path+":"+id)
		st.mu.Unlock()
		if ra != "" {
			w.Header().Set("Retry-After", ra)
		}
		w.WriteHeader(status)
		return
	}
	st.mu.Unlock()
	switch r.URL.Path {
	case v0_1.PathFeed:
		c.feed(w, id, body)
	case v0_1.PathFeedAnswers:
		c.feedAnswer(w, id, body)
	default:
		c.records(w, id, body)
	}
}

func (c *Console) feed(w http.ResponseWriter, id string, body []byte) {
	var req v0_1.Feed
	_ = decode.Unmarshal(body, &req)
	st := &c.Stream
	st.mu.Lock()
	st.events = append(st.events, "feed:"+req.Position)
	if st.lostFeed > 0 {
		st.lostFeed--
		st.mu.Unlock()
		c.answer(w, c.Key, id, &v0_1.FeedItems{
			ProtocolVersion: v0_1.Version, ConnectionId: c.ConnectionID, Op: decode.OpPositionLost, InReplyTo: id,
		})
		return
	}
	from := 0
	if req.Position != "" {
		from, _ = strconv.Atoi(strings.TrimPrefix(req.Position, "p"))
	}
	from = min(from, len(st.items))
	items := append([]*v0_1.FeedItem(nil), st.items[from:]...)
	next := "p" + strconv.Itoa(len(st.items))
	st.mu.Unlock()
	c.answer(w, c.Key, id, &v0_1.FeedItems{
		ProtocolVersion: v0_1.Version, ConnectionId: c.ConnectionID, Op: decode.OpFeedItems, InReplyTo: id,
		Position: next, Items: items,
	})
}

func (c *Console) feedAnswer(w http.ResponseWriter, id string, body []byte) {
	var a v0_1.FeedAnswer
	_ = decode.Unmarshal(body, &a)
	st := &c.Stream
	st.mu.Lock()
	st.events = append(st.events, "answer:"+a.InReplyTo)
	st.answers = append(st.answers, &a)
	st.mu.Unlock()
	c.answer(w, c.Key, id, &v0_1.FeedAnswerResult{
		ProtocolVersion: v0_1.Version, ConnectionId: c.ConnectionID, Op: decode.OpFeedAnswerRes, InReplyTo: id,
	})
}

func (c *Console) records(w http.ResponseWriter, id string, body []byte) {
	var req v0_1.FullRead
	_ = decode.Unmarshal(body, &req)
	st := &c.Stream
	st.mu.Lock()
	delay := st.delay
	st.mu.Unlock()
	if req.Cursor != "" && delay > 0 {
		time.Sleep(delay)
	}
	st.mu.Lock()
	st.events = append(st.events, "records:"+req.Cursor)
	if st.lostRecords > 0 {
		st.lostRecords--
		st.mu.Unlock()
		c.answer(w, c.Key, id, &v0_1.FullReadPage{
			ProtocolVersion: v0_1.Version, ConnectionId: c.ConnectionID, Op: decode.OpPositionLost, InReplyTo: id,
		})
		return
	}
	n := 0
	if req.Cursor != "" {
		n, _ = strconv.Atoi(strings.TrimPrefix(req.Cursor, "c"))
	}
	page := &v0_1.FullReadPage{
		ProtocolVersion: v0_1.Version, ConnectionId: c.ConnectionID, Op: decode.OpFullReadPage, InReplyTo: id, Last: true,
	}
	if n < len(st.pages) {
		page.Records = st.pages[n]
		if n+1 < len(st.pages) {
			page.NextCursor, page.Last = "c"+strconv.Itoa(n+1), false
		}
	}
	if req.Cursor == "" {
		page.FeedPosition = st.feedPosition
	}
	st.mu.Unlock()
	c.answer(w, c.Key, id, page)
}

// DelayRecords makes the console wait before it serves each full-read request after the
// first.
func (c *Console) DelayRecords(d time.Duration) {
	c.Stream.mu.Lock()
	defer c.Stream.mu.Unlock()
	c.Stream.delay = d
}

// RequestIDs returns the path and message identifier of each stream request that
// verified, in order.
func (c *Console) RequestIDs() []string {
	c.Stream.mu.Lock()
	defer c.Stream.mu.Unlock()
	return append([]string(nil), c.Stream.ids...)
}
