// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"connectrpc.com/connect"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// A connector that doubles its wait on each answer it cannot read, and goes back to the
// first wait on one it can, gets through ten such items in a few seconds: were the next
// item offered to the poll that shows the last one was read, its wait would reach tens of
// seconds. Every answer with an item stands for one it cannot read.
func TestItemsAConnectorCannotReadDoNotMakeItsWaitGrow(t *testing.T) {
	const items, first = 10, 100 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := &Console{book: map[string]*v0_1.Record{}, wake: make(chan struct{}), FeedWait: time.Second}
	c.feed.init()

	done := make(chan struct{})
	defer func() { cancel(); <-done }()
	go func() {
		defer close(done)
		position, wait := "0", first
		for ctx.Err() == nil {
			c.mu.Lock()
			c.events = append(c.events, Event{At: time.Now(), Path: v0_1.PathFeed})
			c.poke()
			c.mu.Unlock()
			res, err := consoleService{c: c}.Feed(ctx, connect.NewRequest(&v0_1.Feed{Position: position}))
			if err != nil {
				t.Errorf("a poll: %v", err)
				return
			}
			pause := first
			if len(res.Msg.Items) > 0 {
				pause, wait = wait, 2*wait
			} else {
				position, wait = res.Msg.Position, first
			}
			select {
			case <-time.After(pause):
			case <-ctx.Done():
			}
		}
	}()

	tc := &T{Ctx: ctx, Console: c, Config: Config{Transport: Pull}}
	for i := range items {
		id := newID()
		raw := json.RawMessage(`{"id":"` + id + `","op":"apply"}`)
		if _, err := tc.offerPull(id, decode.OpApply, raw, "", refusing); err != nil {
			t.Fatalf("item %d of %d: %v", i+1, items, err)
		}
	}
}
