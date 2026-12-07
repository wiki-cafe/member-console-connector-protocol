// SPDX-License-Identifier: Apache-2.0

package fixture

import (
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
// refusals, one 503 does not end it, as it would end a request of six attempts that got no
// answer, and the request is sent again under its identifier.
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
	c.exchange(&runtime{ctx: ctx}, srv.URL, v0_1.PathManifest, conn, func() ed25519.PrivateKey { return key }, nil, decode.OpAnnounce, msg, "", 6)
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
		if _, _, ok := c.exchange(&runtime{ctx: context.Background()}, srv.URL, r.path, conn, func() ed25519.PrivateKey { return key }, nil, r.op, r.msg, "", 1); ok {
			t.Errorf("%s: answered", path)
		}
	}
	if got := n.Load(); got != 0 {
		t.Fatalf("%d requests were sent under an ended key", got)
	}
}
