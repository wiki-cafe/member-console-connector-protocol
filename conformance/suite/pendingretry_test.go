// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"membcons.dev/connector/conformance/fixture"
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/sign"
)

// slowDriver is a driver that takes a while before it stops the connector, as a driver program
// or an author does: the connector still runs, and sends what it has to send, meanwhile.
type slowDriver struct{ *fixture.Connector }

const slowness = 6 * time.Second

func (d slowDriver) Restart(ctx context.Context) error {
	time.Sleep(slowness)
	return d.Connector.Restart(ctx)
}

func (d slowDriver) LoseStore(ctx context.Context) error {
	time.Sleep(slowness)
	return d.Connector.LoseStore(ctx)
}

// A request the connector was answered with no 200 before a case began, and has still to send
// again, is not the request the case refuses: the process that sends it may be one the case
// then ends, and nothing sends it a second time. A console that has not yet pinned the key of
// a connector paired a moment ago answers its first announcements so.
func TestAnAnnouncementStillToBeSentAgainIsNotTheOneACaseRefuses(t *testing.T) {
	// The console answers the announcement of a restart 503 four times and lets the next one
	// through, which the connector sends four seconds after the fourth.
	leaves := Case{ID: "connector-pairing/leaves-an-announcement-to-send-again", Group: ConnectorPairing, Run: func(c *T) error {
		var mu sync.Mutex
		refused := 0
		c.Console.SetScript(Script{Intercept: func(path, _ string) *Canned {
			mu.Lock()
			defer mu.Unlock()
			if !strings.HasSuffix(path, v0_1.PathManifest) || refused == 4 {
				return nil
			}
			refused++
			return &Canned{Status: http.StatusServiceUnavailable}
		}})
		n := c.Console.EventCount()
		if err := c.Driver.(slowDriver).Connector.Restart(c.Ctx); err != nil {
			return err
		}
		c.Console.Await(c.Ctx, 20*time.Second, func([]Event) bool { return len(announcesAfter(c, n)) >= 4 })
		return nil
	}}
	// Under push only: the reference connector under pull answers no feed item, the case's own
	// among them, until its announcement is taken.
	for _, id := range []string{refusedAnnouncementCase, otherStatusCase} {
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			cfg, o, conn := startReference(t, Push, func(string) bool { return false }, fixture.Faults{})
			c, ok := Default.Lookup(id)
			if !ok {
				t.Fatalf("%s is not registered", id)
			}
			o.Registry, o.Driver = registryOf(t, leaves, c), slowDriver{conn}
			rep, err := Run(context.Background(), cfg, o)
			if err != nil {
				t.Fatal(err)
			}
			if got := outcomes(rep)[id]; got.Outcome != Passed {
				t.Errorf("%s: %s", got.Outcome, got.Message)
			}
		})
	}
}

// The case waits for the announcement of the connector's pairing before it sets what it
// refuses: one still on its way from a process the case then ends is the same request.
func TestAnAnnouncementNotYetSentIsNotTheOneACaseRefuses(t *testing.T) {
	cfg, o, conn := startReference(t, Push, func(string) bool { return false }, fixture.Faults{},
		func(o *fixture.Options) { o.AnnouncesBesideItsRead, o.AnnouncementDelay = true, 3*time.Second })
	c, ok := Default.Lookup(refusedAnnouncementCase)
	if !ok {
		t.Fatalf("%s is not registered", refusedAnnouncementCase)
	}
	o.Registry, o.Driver = registryOf(t, c), slowDriver{conn}
	rep, err := Run(context.Background(), cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	if got := rep.Results[0]; got.Outcome != Passed {
		t.Errorf("%s: %s", got.Outcome, got.Message)
	}
}

// An announcement answered 401 that is signed with a key the connector has since replaced is
// never sent again: no case waits for it. One signed with the key the console holds now is
// sent again, and so is one answered otherwise.
func TestAnAnnouncementUnderAReplacedKeyIsNotWaitedFor(t *testing.T) {
	old, held := newPullPeer(t).key(), newPullPeer(t).key()
	for _, tc := range []struct {
		name   string
		status int
		key    ed25519.PrivateKey
		taken  bool
	}{
		{"401 under the replaced key", http.StatusUnauthorized, old, true},
		{"401 under the key held", http.StatusUnauthorized, held, false},
		{"503 under the replaced key", http.StatusServiceUnavailable, old, false},
	} {
		c := newPullPeer(t).c
		c.mu.Lock()
		c.connectorKey = held.Public().(ed25519.PublicKey)
		c.mu.Unlock()
		body := []byte(`{}`)
		h, err := sign.SignMessage([]ed25519.PrivateKey{tc.key}, c.ConnectionID(), "msg_announcement", time.Now(), body)
		if err != nil {
			t.Fatal(err)
		}
		c.answered(v0_1.PathManifest, tc.status, &sign.Message{ConnectionID: c.ConnectionID(), WebhookID: h.ID, Timestamp: h.Timestamp, Signature: h.Signature, Body: body})
		if got := c.AwaitAnnouncementTaken(context.Background(), 100*time.Millisecond); got != tc.taken {
			t.Errorf("%s: taken = %v", tc.name, got)
		}
	}
}

// A full read begun before the case that refuses the second page, still carrying out its
// records, is waited for to its last page: its next page is otherwise the request the case
// takes for the second one of its own read.
func TestAReadBegunBeforeTheRefusedPageCaseIsWaitedFor(t *testing.T) {
	unfinished := Case{ID: "connector-pairing/leaves-a-read-unfinished", Group: ConnectorPairing, Run: func(c *T) error {
		if err := bookRecipients(c, 6); err != nil {
			return err
		}
		if err := c.Driver.Restart(c.Ctx); err != nil {
			return err
		}
		c.Console.Await(c.Ctx, 20*time.Second, func([]Event) bool { return len(announcesAfter(c, 0)) > 0 })
		c.Console.Settle(c.Ctx, 4*time.Second)
		defer withPageSize(c, 1)()
		n, err := readAgain(c)
		if err != nil {
			return err
		}
		c.Console.Await(c.Ctx, 20*time.Second, func(e []Event) bool {
			return len(eventsOn(e[min(n, len(e)):], v0_1.PathRecords)) > 1
		})
		return nil
	}}
	c, ok := Default.Lookup(refusedFullReadCase)
	if !ok {
		t.Fatalf("%s is not registered", refusedFullReadCase)
	}
	cfg, o, _ := startReference(t, Pull, func(string) bool { return false }, fixture.Faults{},
		func(o *fixture.Options) { o.SlowPages = 1500 * time.Millisecond })
	o.Registry = registryOf(t, unfinished, c)
	rep, err := Run(context.Background(), cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	for id, got := range outcomes(rep) {
		if got.Outcome != Passed {
			t.Errorf("%s: %s: %s", id, got.Outcome, got.Message)
		}
	}
}
