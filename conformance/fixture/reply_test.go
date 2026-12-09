// SPDX-License-Identifier: Apache-2.0

package fixture

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"

	"membcons.dev/connector/retry"
	"membcons.dev/connector/sign"
)

// A refusal's status is kept when its own body cannot be read: a 413 whose error page
// passes the bound is a 413, which the connector meets at the backoff's cap, and not an
// answer that never came.
func TestARefusalsStatusIsKeptWhenItsBodyCannotBeRead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		_, _ = w.Write(make([]byte, sign.MaxBodyBytes+1))
	}))
	defer srv.Close()
	c, err := New(Options{Transport: Pull})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	req := &retry.Request{ConnectionID: "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12", WebhookID: "msg_1", Body: []byte("{}")}
	r := c.post(context.Background(), srv.URL, req, key)
	if r.status != http.StatusRequestEntityTooLarge || !errors.Is(r.err, sign.ErrTooLarge) || !retry.TooLarge(r.status) {
		t.Fatalf("status %d, %v", r.status, r.err)
	}
}

// A request refused with 401 stays pending across the outages between refusals: after six
// refusals, one 503 does not end it, and the request is sent again under its identifier.
func TestARefusedRequestStaysPendingAcrossAnOutage(t *testing.T) {
	var n atomic.Int32
	ids := make(chan string, 16)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ids <- r.Header.Get("webhook-id")
		switch got := n.Add(1); {
		case got == 7:
			w.WriteHeader(http.StatusServiceUnavailable)
		case got >= 9:
			cancel()
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()
	c, err := New(Options{Transport: Pull, Wait: func(int, time.Duration) time.Duration { return time.Millisecond }})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	conn := "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"
	msg := &v0_1.Announce{ProtocolVersion: v0_1.Version, ConnectionId: conn, Op: decode.OpAnnounce, Manifest: Manifest()}
	c.exchange(&runtime{ctx: ctx}, srv.URL, v0_1.PathManifest, conn, func() ed25519.PrivateKey { return key }, nil, decode.OpAnnounce, msg, "")
	if got := n.Load(); got < 9 {
		t.Fatalf("the request was sent %d times: it ended at the outage after its refusals", got)
	}
	first := <-ids
	for len(ids) > 0 {
		if id := <-ids; id != first {
			t.Fatalf("an attempt carries %q, not the first attempt's %q", id, first)
		}
	}
}

// A key that `key_replaced` ended signs nothing more: a request under it is not sent, on
// any endpoint.
func TestAnEndedKeySignsNothing(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	c, err := New(Options{Transport: Pull})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	c.endKey(key)
	conn := "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"
	for _, r := range []struct {
		path, op string
		msg      proto.Message
	}{
		{v0_1.PathFeed, decode.OpFeed, &v0_1.Feed{ProtocolVersion: v0_1.Version, ConnectionId: conn, Op: decode.OpFeed}},
		{v0_1.PathRecords, decode.OpFullRead, &v0_1.FullRead{ProtocolVersion: v0_1.Version, ConnectionId: conn, Op: decode.OpFullRead}},
	} {
		path := r.path
		if _, _, ok := c.exchange(&runtime{ctx: context.Background()}, srv.URL, r.path, conn, func() ed25519.PrivateKey { return key }, nil, r.op, r.msg, ""); ok {
			t.Errorf("%s: answered", path)
		}
	}
	if got := n.Load(); got != 0 {
		t.Fatalf("%d requests were sent under an ended key", got)
	}
}

// Once `key_replaced` ended the connection's key, a push connector signs no answer: a call
// whose signature verifies reaches no handler and is answered 503 with no signature (the
// suite's case sends such a call; here the calls are signed by a key the connector does not
// trust, which are refused 401 as on any connector, and are answered 503 only by the fault
// that checks the ended key first), and it is so after a restart, which keeps the ended key
// with the connection's key. A `pair` is still answered, under the key of its code.
func TestAnEndedKeyAnswersNoPushAndStaysEndedAcrossARestart(t *testing.T) {
	for _, tc := range []struct {
		name   string
		faults Faults
		want   int
	}{
		{"a connector that verifies first", Faults{}, http.StatusUnauthorized},
		{"a connector that checks the ended key before the signature", Faults{ChecksAnEndedKeyBeforeTheSignature: true}, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(Options{Transport: Push, Faults: tc.faults})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			status := func(path string) int {
				t.Helper()
				got, body, err := postPair(t, c, path, "")
				if err != nil {
					t.Fatal(err)
				}
				if got == http.StatusServiceUnavailable && len(body) > 0 && !bytes.Contains(body, []byte(`"code":"unavailable"`)) {
					t.Fatalf("%s: 503 with %s", path, body)
				}
				return got
			}
			if got := status(v0_1.PathApply); got != http.StatusUnauthorized {
				t.Fatalf("a call before the key ended: status %d, want 401", got)
			}
			c.mu.Lock()
			key := c.st.key
			c.mu.Unlock()
			c.endKey(key)
			for _, step := range []string{"after the key ended", "after a restart"} {
				for _, path := range []string{v0_1.PathApply, v0_1.PathReadBack, v0_1.PathForget} {
					if got := status(path); got != tc.want {
						t.Fatalf("%s, %s: status %d, want %d", path, step, got, tc.want)
					}
				}
				if got := status(v0_1.PathPair); got == http.StatusServiceUnavailable {
					t.Fatalf("a pair %s was met as a call to an ended key", step)
				}
				if err := c.Restart(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// A request that got no answer is sent again under its first identifier until the run ends,
// however many attempts it takes; the faults that give a request up do so at the attempt
// each names, and no other request of the connector.
func TestARequestIsSentAgainUntilTheRunEndsAndTheFaultsGiveItUpAtTheirOwnAttempt(t *testing.T) {
	conn := "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"
	for _, tc := range []struct {
		name   string
		faults Faults
		path   string
		op     string
		msg    proto.Message
		// sent is how many attempts the request gets before it ends: 0 for the run's end.
		sent int32
	}{
		{"an announcement", Faults{}, v0_1.PathManifest, decode.OpAnnounce, &v0_1.Announce{ProtocolVersion: v0_1.Version, ConnectionId: conn, Op: decode.OpAnnounce, Manifest: Manifest()}, 0},
		{"a poll of the feed", Faults{}, v0_1.PathFeed, decode.OpFeed, &v0_1.Feed{ProtocolVersion: v0_1.Version, ConnectionId: conn, Op: decode.OpFeed}, 0},
		{"a page of the full read", Faults{}, v0_1.PathRecords, decode.OpFullRead, &v0_1.FullRead{ProtocolVersion: v0_1.Version, ConnectionId: conn, Op: decode.OpFullRead}, 0},
		{"an announcement given up after six", Faults{GivesUpAnAnnouncementAfterSixUnansweredAttempts: true}, v0_1.PathManifest, decode.OpAnnounce, &v0_1.Announce{ProtocolVersion: v0_1.Version, ConnectionId: conn, Op: decode.OpAnnounce, Manifest: Manifest()}, 6},
		{"a poll of the feed given up after one", Faults{GivesUpAFeedPollAfterOneUnansweredAttempt: true}, v0_1.PathFeed, decode.OpFeed, &v0_1.Feed{ProtocolVersion: v0_1.Version, ConnectionId: conn, Op: decode.OpFeed}, 1},
		{"a page of the full read given up after eight", Faults{GivesUpItsFullReadAfterEightUnansweredAttempts: true}, v0_1.PathRecords, decode.OpFullRead, &v0_1.FullRead{ProtocolVersion: v0_1.Version, ConnectionId: conn, Op: decode.OpFullRead}, 8},
		{"an announcement under the fault of the full read", Faults{GivesUpItsFullReadAfterEightUnansweredAttempts: true}, v0_1.PathManifest, decode.OpAnnounce, &v0_1.Announce{ProtocolVersion: v0_1.Version, ConnectionId: conn, Op: decode.OpAnnounce, Manifest: Manifest()}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var n atomic.Int32
			ids := make(chan string, 64)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ids <- r.Header.Get("webhook-id")
				if n.Add(1) == 20 {
					cancel()
				}
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			defer srv.Close()
			c, err := New(Options{Transport: Pull, Faults: tc.faults, Wait: func(int, time.Duration) time.Duration { return time.Millisecond }})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_, key, _ := ed25519.GenerateKey(rand.Reader)
			if _, _, ok := c.exchange(&runtime{ctx: ctx}, srv.URL, tc.path, conn, func() ed25519.PrivateKey { return key }, nil, tc.op, tc.msg, ""); ok {
				t.Fatal("a request that got no answer was answered")
			}
			want := tc.sent
			if want == 0 {
				want = 20
			}
			if got := n.Load(); got != want {
				t.Fatalf("the request was sent %d times, want %d", got, want)
			}
			first := <-ids
			for len(ids) > 0 {
				if id := <-ids; id != first {
					t.Fatalf("an attempt carries %q, not the first attempt's %q", id, first)
				}
			}
		})
	}
}
