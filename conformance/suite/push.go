// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"google.golang.org/protobuf/proto"

	"membcons.dev/connector/pairing"
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/protocol/v0_1/envelope"
	"membcons.dev/connector/sign"
)

func canonicalBytes(m proto.Message) ([]byte, error) { return decode.Marshal(m) }

// Exchange is one request the suite sent and the answer it got, as bytes.
type Exchange struct {
	Sent     []byte
	Received []byte
}

// Pusher sends the console's requests to a push connector. It verifies the
// connector's certificate against Go's system pool, whose default locations
// SSL_CERT_FILE and SSL_CERT_DIR override, and a certificate that does not verify
// fails the handshake before any request is sent.
type Pusher struct {
	c       *Console
	address string
	client  *http.Client
	now     func() time.Time
}

// NewPusher makes the client of a push connector at address.
func NewPusher(c *Console, address string, now func() time.Time) (*Pusher, error) {
	pool, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("the system certificate pool cannot be read: %w", err)
	}
	if now == nil {
		now = time.Now
	}
	return &Pusher{
		c: c, address: address, now: now,
		client: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
				DisableKeepAlives: true,
			},
			// An answer that redirects is not an answer.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Response is what a connector answered.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
	// RequestID is the `webhook-id` the request carried.
	RequestID string
	Exchange  Exchange
}

// Send signs msg under the console's key and posts it to the connector's path,
// after the whole address. The signature covers the body's bytes as sent.
func (p *Pusher) Send(ctx context.Context, path string, msg proto.Message) (Response, error) {
	body, err := decode.Marshal(msg)
	if err != nil {
		return Response{}, err
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return Response{}, err
	}
	reqID := "msg_" + base64.RawURLEncoding.EncodeToString(id[:])
	return p.SendRaw(ctx, path, reqID, body)
}

// SendRaw posts body, signed under the console's key with the message identifier
// given.
func (p *Pusher) SendRaw(ctx context.Context, path, reqID string, body []byte) (Response, error) {
	return p.SendRawAs(ctx, path, reqID, body, p.c.PrivateKey())
}

// SendRawAs is SendRaw signed under another key than the console's.
func (p *Pusher) SendRawAs(ctx context.Context, path, reqID string, body []byte, key ed25519.PrivateKey) (Response, error) {
	return p.sendSigned(ctx, path, reqID, body, key)
}

// sendSigned sends the body signed with each of the keys, in their order.
func (p *Pusher) sendSigned(ctx context.Context, path, reqID string, body []byte, keys ...ed25519.PrivateKey) (Response, error) {
	h, err := sign.SignMessage(keys, p.c.ConnectionID(), reqID, p.now(), body)
	if err != nil {
		return Response{}, err
	}
	return p.Post(ctx, path, h, "", body, body)
}

// Post sends a request with the headers given as they are, whatever they say, and
// the body as it is put on the wire; sent is the body the exchange reports. A case
// that sends a message the specification refuses builds its headers itself.
func (p *Pusher) Post(ctx context.Context, path string, h sign.Headers, contentEncoding string, body, sent []byte) (Response, error) {
	reqID := h.ID
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.address+path, bytes.NewReader(body))
	if err != nil {
		return Response{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if contentEncoding != "" {
		req.Header.Set("Content-Encoding", contentEncoding)
	}
	req.Header.Set("webhook-id", h.ID)
	req.Header.Set("webhook-timestamp", h.Timestamp)
	req.Header.Set("webhook-signature", h.Signature)
	resp, err := p.client.Do(req)
	if err != nil {
		return Response{Exchange: Exchange{Sent: sent}, RequestID: reqID}, err
	}
	defer resp.Body.Close()
	// An answer longer than the bound is refused whole, as a console refuses it. The body
	// is read with its content coding removed, and the header no longer names it.
	got, err := sign.ReadBody(resp.Body, resp.Header.Get("Content-Encoding"))
	if err != nil {
		return Response{Exchange: Exchange{Sent: sent}, RequestID: reqID}, err
	}
	if resp.StatusCode == http.StatusOK && resp.Header.Get("webhook-signature") != "" {
		p.c.noteAnswerType(path, resp.Header.Get("Content-Type"))
	}
	header := resp.Header.Clone()
	header.Del("Content-Encoding")
	return Response{
		Status: resp.StatusCode, Header: header, Body: got, RequestID: reqID,
		Exchange: Exchange{Sent: sent, Received: got},
	}, nil
}

// PairResultOf is what the console takes from the answer to a push `pair`.
type PairResultOf struct {
	Outcome pairing.Outcome
	// Paired is true only for a `paired` answer signed under the `answer_key` it
	// carries, whose `answer_proof` verifies and which names the request.
	Paired    bool
	Key       ed25519.PublicKey
	Manifest  *v0_1.Manifest
	Reason    string
	Exchange  Exchange
	RequestID string
	// Status is the HTTP status of the answer, 0 when none came.
	Status int
}

// ErrNotPaired is returned by Pair when the connector did not pair.
var ErrNotPaired = errors.New("the connector did not pair")

// Pair makes the console's first call to a push connector with the secret of its
// code: `pair` with the console's key, its proof and its base. It takes the
// connector's key only from a `paired` answer signed under that key whose proof
// verifies, and then pins it.
func (p *Pusher) Pair(ctx context.Context, secret string) (PairResultOf, error) {
	id := p.c.ConnectionID()
	k, err := pairing.DeriveKey(secret, id)
	if err != nil {
		return PairResultOf{}, err
	}
	pub := p.c.PublicKey()
	call := &v0_1.Pair{
		ProtocolVersion: v0_1.Version,
		ConnectionId:    id,
		Op:              decode.OpPair,
		CallerKey:       pairing.EncodeKey(pub),
		Proof:           pairing.CallerProof(k, pub, id),
		ConsoleBase:     p.c.Base,
	}
	// The connector may call the console as soon as it answers: those calls wait until
	// the answer is read (Console.serve).
	reading := make(chan struct{})
	p.c.mu.Lock()
	p.c.reading = reading
	p.c.mu.Unlock()
	defer func() {
		p.c.mu.Lock()
		p.c.reading = nil
		p.c.mu.Unlock()
		close(reading)
	}()
	resp, err := p.Send(ctx, v0_1.PathPair, call)
	out := PairResultOf{Exchange: resp.Exchange, RequestID: resp.RequestID, Status: resp.Status}
	if err != nil {
		out.Reason = err.Error()
		return out, fmt.Errorf("%w: %v", ErrNotPaired, err)
	}
	if resp.Status != http.StatusOK {
		out.Reason = fmt.Sprintf("HTTP status %d", resp.Status)
		return out, fmt.Errorf("%w: %s", ErrNotPaired, out.Reason)
	}
	body, err := sign.DecodeBody(resp.Header.Get("Content-Encoding"), resp.Body)
	if err != nil {
		out.Reason = "the answer's content coding is refused: " + err.Error()
		return out, fmt.Errorf("%w: %s", ErrNotPaired, out.Reason)
	}
	var ans v0_1.PairResult
	if err := decode.Unmarshal(body, &ans); err != nil {
		out.Reason = "the answer does not decode: " + err.Error()
		return out, fmt.Errorf("%w: %s", ErrNotPaired, out.Reason)
	}
	var outcome *string
	if ans.Outcome != "" {
		outcome = &ans.Outcome
	}
	out.Outcome = pairing.ReadOutcome(outcome)
	if out.Outcome != pairing.OutcomePaired {
		out.Reason = fmt.Sprintf("outcome %q", ans.Outcome)
		return out, fmt.Errorf("%w: %s", ErrNotPaired, out.Reason)
	}
	answerKey, err := pairing.DecodeKey(ans.AnswerKey)
	if err != nil {
		out.Reason = "answer_key is not a key"
		return out, fmt.Errorf("%w: %s", ErrNotPaired, out.Reason)
	}
	// The answer is checked as every answer is: signed under the answer_key it
	// carries, and naming this connection, the operation, this version's major and
	// the request.
	answers := envelope.Answers{
		ConnectionID: id, Keys: func() sign.Keys { return sign.Keys{answerKey} }, Now: p.now,
	}
	if _, _, err := answers.VerifyAnswer(decode.OpPair, resp.RequestID, resp.Header, resp.Body); err != nil {
		out.Reason = "the answer is refused under its answer_key: " + err.Error()
		return out, fmt.Errorf("%w: %s", ErrNotPaired, out.Reason)
	}
	var manifest *v0_1.Manifest
	var raw []byte
	if raw, err = rawManifest(body); err == nil && raw != nil {
		manifest, err = decode.Manifest(raw)
	}
	switch {
	case err != nil:
		out.Reason = "the manifest is refused: " + err.Error()
	case !pairing.VerifyAnswerProof(k, pub, answerKey, id, ans.AnswerProof):
		out.Reason = "answer_proof does not verify"
	case manifest == nil:
		out.Reason = "the paired answer carries no manifest"
	}
	if out.Reason != "" {
		return out, fmt.Errorf("%w: %s", ErrNotPaired, out.Reason)
	}
	out.Paired, out.Key, out.Manifest = true, answerKey, manifest
	p.c.pin(answerKey, manifest, raw)
	p.c.mu.Lock()
	p.c.proved = secret
	p.c.pairAnswer = &PairAnswer{Key: answerKey, Proof: ans.AnswerProof}
	p.c.mu.Unlock()
	return out, nil
}

// rawManifest returns the `manifest` member of a body as it was written, nil when the
// member is absent or `null`: the console reads a manifest strictly, from these bytes.
func rawManifest(body []byte) ([]byte, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return nil, err
	}
	m, ok := top["manifest"]
	if !ok || string(bytes.TrimSpace(m)) == "null" {
		return nil, nil
	}
	return m, nil
}
