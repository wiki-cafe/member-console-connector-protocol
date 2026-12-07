// SPDX-License-Identifier: Apache-2.0

package fixture

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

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
