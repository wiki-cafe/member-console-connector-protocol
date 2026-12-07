// SPDX-License-Identifier: Apache-2.0

package console

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"membcons.dev/connector/retry"
	"membcons.dev/connector/sign"
)

// The client offers no HTTP/2 in its handshakes, so that a connection that closes with no
// answer is an error and not an empty answer.
func TestTheClientOffersNoHTTP2(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	offered := make(chan []string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_ = tls.Server(c, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			offered <- h.SupportedProtos
			return nil, net.ErrClosed
		}}).Handshake()
	}()
	_, _ = NewHTTP().Get("https://" + ln.Addr().String())
	for _, p := range <-offered {
		if p == "h2" {
			t.Error("the client offered h2")
		}
	}
}

// A console whose certificate does not verify is sent no request, and the operator is told
// why; so is an address that is not https.
func TestACertificateThatDoesNotVerifyAndAnAddressThatIsNoHTTPSURLAreShown(t *testing.T) {
	var hits int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer srv.Close()
	var mu sync.Mutex
	var shown []string
	c := &Client{Show: func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		shown = append(shown, format)
	}}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	req := &retry.Request{ConnectionID: "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12", WebhookID: "msg_1", Body: []byte("{}")}

	r := c.Post(context.Background(), srv.URL, req, key)
	if !CertificateFailure(r.Err) || hits != 0 {
		t.Fatalf("%v, %d requests", r.Err, hits)
	}
	c.NoteFailure(r)
	r = c.Post(context.Background(), strings.Replace(srv.URL, "https", "http", 1), req, key)
	if !errors.Is(r.Err, ErrNotHTTPS) || hits != 0 {
		t.Fatalf("%v, %d requests", r.Err, hits)
	}
	c.NoteFailure(r)
	c.NoteFailure(Reply{Err: errors.New("connection refused")})
	if len(shown) != 2 || !strings.Contains(shown[0], "certificate does not verify") || !strings.Contains(shown[1], "not an https URL") {
		t.Errorf("%q", shown)
	}
}

// An answer of exactly 1 MiB is read whole, and one byte longer is refused whole and not
// read cut short at the bound, so it counts as no answer.
func TestAnAnswerLongerThan1MiBIsRefusedWholeAndNotCutShort(t *testing.T) {
	var size atomic.Int64
	size.Store(sign.MaxBodyBytes)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, size.Load()))
	}))
	defer srv.Close()
	c := &Client{HTTP: srv.Client()}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	req := &retry.Request{ConnectionID: "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12", WebhookID: "msg_1", Body: []byte("{}")}
	if r := c.Post(context.Background(), srv.URL, req, key); r.Err != nil || len(r.Body) != sign.MaxBodyBytes {
		t.Fatalf("an answer of exactly 1 MiB: %d bytes, %v", len(r.Body), r.Err)
	}
	size.Add(1)
	r := c.Post(context.Background(), srv.URL, req, key)
	if !errors.Is(r.Err, sign.ErrTooLarge) || r.Body != nil || !retry.NoAnswer(r.Status, r.Err) {
		t.Fatalf("an answer one byte longer: %d bytes, %v", len(r.Body), r.Err)
	}
}

// A refusal's status is kept when its own body cannot be read: a proxy's 413 whose error
// page passes the bound is a 413, and so is one whose coding does not decode.
func TestARefusalsStatusIsKeptWhenItsBodyCannotBeRead(t *testing.T) {
	var coded atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if coded.Load() {
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_, _ = w.Write([]byte("not gzip"))
			return
		}
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		_, _ = w.Write(make([]byte, sign.MaxBodyBytes+1))
	}))
	defer srv.Close()
	c := &Client{HTTP: srv.Client()}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	req := &retry.Request{ConnectionID: "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12", WebhookID: "msg_1", Body: []byte("{}")}
	if r := c.Post(context.Background(), srv.URL, req, key); r.Status != http.StatusRequestEntityTooLarge || !errors.Is(r.Err, sign.ErrTooLarge) {
		t.Fatalf("a 413 with a page past the bound: status %d, %v", r.Status, r.Err)
	}
	coded.Store(true)
	if r := c.Post(context.Background(), srv.URL, req, key); r.Status != http.StatusRequestEntityTooLarge || r.Err == nil {
		t.Fatalf("a 413 whose coding does not decode: status %d, %v", r.Status, r.Err)
	}
}

// A body longer than 1 MiB is never sent, by any path that sends: the console hears
// nothing, and a body of exactly 1 MiB is sent.
func TestABodyLongerThan1MiBIsNeverSent(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	c := &Client{HTTP: srv.Client()}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	req := &retry.Request{ConnectionID: "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12", WebhookID: "msg_1", Body: make([]byte, sign.MaxBodyBytes+1)}
	if r := c.Post(context.Background(), srv.URL, req, key); !errors.Is(r.Err, ErrTooLarge) || hits.Load() != 0 {
		t.Fatalf("a body one byte past 1 MiB: %v, %d requests heard", r.Err, hits.Load())
	}
	req.Body = req.Body[:sign.MaxBodyBytes]
	if r := c.Post(context.Background(), srv.URL, req, key); r.Status != http.StatusServiceUnavailable || hits.Load() != 1 {
		t.Fatalf("a body of exactly 1 MiB: status %d, %v, %d requests heard", r.Status, r.Err, hits.Load())
	}
}
