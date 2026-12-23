// SPDX-License-Identifier: Apache-2.0

// Package testconsole is a console for the sidecar's tests. It serves, over HTTPS from
// a certificate of its own, the endpoints a sidecar calls, answers each as the test
// sets it, records what it was sent, and makes the signed calls a console makes to a
// push sidecar.
package testconsole

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"membcons.dev/connector/pairing"
	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sign"
)

// Announced is one announcement the console took.
type Announced struct {
	WebhookID string
	Manifest  *v0_1.Manifest
	Raw       []byte
	// Verified is true when the signature verified under the connector's key.
	Verified bool
}

// PairCall is one pull `pair` the console took.
type PairCall struct {
	WebhookID string
	Body      []byte
	Manifest  *v0_1.Manifest
	CallerKey string
	Proof     string
	Verified  bool
}

// Console is a console under test.
type Console struct {
	// Key is the console's private key; ConnectionID the connection's identifier.
	Key          ed25519.PrivateKey
	ConnectionID string
	// Server serves the console's endpoints over HTTPS; HTTP is a client that trusts it.
	Server *httptest.Server
	HTTP   *http.Client

	mu       sync.Mutex
	verifier *pairing.Verifier
	// connectorKey is the key announcements are verified under.
	connectorKey ed25519.PublicKey
	announces    []Announced
	pairs        []PairCall
	hits         int

	// The knobs below are set before the sidecar starts, or through Set.

	// AnnounceAnswer answers the nth announcement (from 1). It defaults to `staged`.
	AnnounceAnswer func(n int, m *v0_1.Manifest) *v0_1.AnnounceResult
	// PullOutcome, when set, replaces the outcome of a pull `pair` answer; PullStatus,
	// when not 0, answers the call with that status and no body. WrongAnswerProof gives
	// a `paired` answer a proof that does not verify.
	PullOutcome      func(n int, c PairCall) string
	PullStatus       int
	WrongAnswerProof bool
	// SignWith signs the answers of pull `pair` in place of Key.
	SignWith ed25519.PrivateKey
	// RefuseFirst answers RefuseStatus, 429 with a Retry-After of 0 when it is 0, to this
	// many requests first.
	RefuseFirst  int
	RefuseStatus int
	// RefuseAnnouncementsFirst answers AnnouncementStatus, 429 with a Retry-After of 0 when
	// it is 0, to this many announcements first, and counts no other request.
	RefuseAnnouncementsFirst int
	AnnouncementStatus       int

	// Stream is the feed and the full read the console serves.
	Stream Stream

	open atomic.Int64
}

// New starts a console on a connection.
func New(connectionID string) (*Console, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	c := &Console{Key: key, ConnectionID: connectionID}
	c.Server = httptest.NewUnstartedServer(http.HandlerFunc(c.serve))
	c.Server.Config.ConnState = c.connState
	c.Server.StartTLS()
	pool := x509.NewCertPool()
	pool.AddCert(c.Server.Certificate())
	c.HTTP = &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:    &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			DisableCompression: true,
		},
	}
	return c, nil
}

// SetConnectorKey sets the key announcements are verified under.
func (c *Console) SetConnectorKey(k ed25519.PublicKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.connectorKey = k
}

// connState counts the connections the console has accepted and not yet closed.
func (c *Console) connState(_ net.Conn, state http.ConnState) {
	switch state {
	case http.StateNew:
		c.open.Add(1)
	case http.StateClosed, http.StateHijacked:
		c.open.Add(-1)
	}
}

// Drain waits until the console has closed every connection, and reports whether it did
// within limit. A request of a sidecar that was closed can still be on its way to the
// console; after Drain none is.
func (c *Console) Drain(limit time.Duration) bool {
	for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		c.HTTP.CloseIdleConnections()
		if c.open.Load() == 0 {
			return true
		}
	}
	return false
}

// Close stops the console.
func (c *Console) Close() { c.Server.Close() }

// Pub is the console's public key.
func (c *Console) Pub() ed25519.PublicKey { return c.Key.Public().(ed25519.PublicKey) }

// Base is the console's base: its address, which the sidecar sends every path after.
func (c *Console) Base() string { return c.Server.URL }

// PullCode shows the code a pull console makes for a secret, and keeps the secret to
// verify proofs against.
func (c *Console) PullCode(secret string) (string, error) {
	v, err := pairing.NewVerifier(c.Key, pairing.Pairing{})
	if err != nil {
		return "", err
	}
	if _, err := v.NewCode(time.Now(), secret); err != nil {
		return "", err
	}
	c.mu.Lock()
	c.verifier = v
	c.mu.Unlock()
	return pairing.FormatPullCode(c.Base(), c.ConnectionID, c.Pub(), secret), nil
}

// Announces returns what the console took at /connectors/manifest.
func (c *Console) Announces() []Announced {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Announced(nil), c.announces...)
}

// Pairs returns the pull `pair` calls the console took.
func (c *Console) Pairs() []PairCall {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]PairCall(nil), c.pairs...)
}

// Requests counts every request the console took.
func (c *Console) Requests() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits
}

// Refuse sets RefuseFirst and RefuseStatus while the console is serving.
func (c *Console) Refuse(n, status int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.RefuseFirst, c.RefuseStatus = n, status
}

// RefuseAnnouncements sets RefuseAnnouncementsFirst and AnnouncementStatus while the
// console is serving.
func (c *Console) RefuseAnnouncements(n, status int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.RefuseAnnouncementsFirst, c.AnnouncementStatus = n, status
}

func (c *Console) serve(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	c.hits++
	refuse := c.RefuseFirst > 0
	status := c.RefuseStatus
	if refuse {
		c.RefuseFirst--
	}
	if !refuse && r.URL.Path == v0_1.PathManifest && c.RefuseAnnouncementsFirst > 0 {
		refuse, status = true, c.AnnouncementStatus
		c.RefuseAnnouncementsFirst--
	}
	c.mu.Unlock()
	if refuse {
		if status == 0 {
			w.Header().Set("Retry-After", "0")
			status = http.StatusTooManyRequests
		}
		w.WriteHeader(status)
		return
	}
	body, _ := io.ReadAll(r.Body)
	switch {
	case r.URL.Path == v0_1.PathManifest:
		c.announce(w, r, body)
	case r.URL.Path == v0_1.PathFeed || r.URL.Path == v0_1.PathFeedAnswers || r.URL.Path == v0_1.PathRecords:
		c.stream(w, r, body)
	case strings.HasPrefix(r.URL.Path, v0_1.PathPair+"/"):
		c.pair(w, r, body)
	default:
		http.NotFound(w, r)
	}
}

func (c *Console) answer(w http.ResponseWriter, key ed25519.PrivateKey, requestID string, m proto.Message) {
	body, err := decode.Marshal(m)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	h, err := sign.SignMessage([]ed25519.PrivateKey{key}, c.ConnectionID, "ans_"+requestID, time.Now(), body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("webhook-id", h.ID)
	w.Header().Set("webhook-timestamp", h.Timestamp)
	w.Header().Set("webhook-signature", h.Signature)
	_, _ = w.Write(body)
}

func (c *Console) announce(w http.ResponseWriter, r *http.Request, body []byte) {
	var msg v0_1.Announce
	_ = decode.Unmarshal(body, &msg)
	var raw struct {
		Manifest json.RawMessage `json:"manifest"`
	}
	_ = json.Unmarshal(body, &raw)
	m, _ := decode.Manifest(raw.Manifest)
	c.mu.Lock()
	key := c.connectorKey
	verified := key != nil && sign.Verify(sign.Message{
		ConnectionID: c.ConnectionID, WebhookID: r.Header.Get("webhook-id"),
		Timestamp: r.Header.Get("webhook-timestamp"), Signature: r.Header.Get("webhook-signature"), Body: body,
	}, []ed25519.PublicKey{key}, time.Now()) == nil
	c.announces = append(c.announces, Announced{WebhookID: r.Header.Get("webhook-id"), Manifest: m, Raw: raw.Manifest, Verified: verified})
	n := len(c.announces)
	answer := c.AnnounceAnswer
	c.mu.Unlock()
	c.Stream.mu.Lock()
	c.Stream.announcedAt = append(c.Stream.announcedAt, len(c.Stream.events))
	c.Stream.mu.Unlock()
	if !verified {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}
	res := &v0_1.AnnounceResult{Outcome: decode.AnnounceStaged}
	if answer != nil {
		res = answer(n, m)
	}
	res.ProtocolVersion, res.ConnectionId, res.Op = v0_1.Version, c.ConnectionID, decode.OpAnnounceResult
	res.InReplyTo = r.Header.Get("webhook-id")
	c.answer(w, c.Key, r.Header.Get("webhook-id"), res)
}

func (c *Console) pair(w http.ResponseWriter, r *http.Request, body []byte) {
	var msg v0_1.Pair
	if err := decode.Unmarshal(body, &msg); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var raw struct {
		Manifest json.RawMessage `json:"manifest"`
	}
	_ = json.Unmarshal(body, &raw)
	m, _ := decode.Manifest(raw.Manifest)
	call := PairCall{WebhookID: r.Header.Get("webhook-id"), Body: body, Manifest: m, CallerKey: msg.CallerKey, Proof: msg.Proof}
	if key, err := pairing.DecodeKey(msg.CallerKey); err == nil {
		call.Verified = sign.Verify(sign.Message{
			ConnectionID: msg.ConnectionId, WebhookID: call.WebhookID,
			Timestamp: r.Header.Get("webhook-timestamp"), Signature: r.Header.Get("webhook-signature"), Body: body,
		}, []ed25519.PublicKey{key}, time.Now()) == nil
	}
	c.mu.Lock()
	c.pairs = append(c.pairs, call)
	n := len(c.pairs)
	v := c.verifier
	status, outcomeFn, wrong, signKey := c.PullStatus, c.PullOutcome, c.WrongAnswerProof, c.SignWith
	c.mu.Unlock()
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	if signKey == nil {
		signKey = c.Key
	}
	res := &v0_1.PairResult{
		ProtocolVersion: v0_1.Version, ConnectionId: c.ConnectionID, Op: decode.OpPairResult,
		InReplyTo: call.WebhookID, Outcome: decode.PairNoCode,
	}
	if v != nil && call.Verified {
		reply := v.HandlePull(time.Now(), msg.ConnectionId, msg.CallerKey, msg.Proof)
		res.Outcome = string(reply.Outcome)
		if reply.Outcome == pairing.OutcomePaired {
			res.AnswerProof = reply.AnswerProof
			if wrong {
				res.AnswerProof = reply.AnswerProof[:len(reply.AnswerProof)-1] + "A"
				if res.AnswerProof == reply.AnswerProof {
					res.AnswerProof = reply.AnswerProof[:len(reply.AnswerProof)-1] + "B"
				}
			}
		}
	}
	if outcomeFn != nil {
		res.Outcome = outcomeFn(n, call)
		if res.Outcome == decode.PairRefused {
			res.Problem, res.Field = decode.ProblemNotAllowed, "/provider"
		}
	}
	c.answer(w, signKey, call.WebhookID, res)
}

// Call makes a signed call to a push sidecar as the console does and returns the
// answer. url is the full address of the endpoint, id the connection identifier the
// signature covers, and key the key that signs.
func (c *Console) Call(ctx context.Context, url, id string, key ed25519.PrivateKey, msg proto.Message) (status int, header http.Header, body []byte, err error) {
	raw, err := decode.Marshal(msg)
	if err != nil {
		return 0, nil, nil, err
	}
	return c.CallRaw(ctx, url, id, key, raw)
}

// CallRaw is Call with the bytes of the body.
func (c *Console) CallRaw(ctx context.Context, url, id string, key ed25519.PrivateKey, raw []byte) (int, http.Header, []byte, error) {
	var idb [12]byte
	_, _ = rand.Read(idb[:])
	h, err := sign.SignMessage([]ed25519.PrivateKey{key}, id, "msg_"+sign.EncodeKey(idb[:]), time.Now(), raw)
	if err != nil {
		return 0, nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("webhook-id", h.ID)
	req.Header.Set("webhook-timestamp", h.Timestamp)
	req.Header.Set("webhook-signature", h.Signature)
	// A push sidecar's certificate is the test's own and is not what is under test here.
	resp, err := (&http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12},
	}}).Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, out, err
}

// PairBody makes the body of a push `pair` call.
func PairBody(id, callerKey, proof, consoleBase string) *v0_1.Pair {
	return &v0_1.Pair{
		ProtocolVersion: v0_1.Version, ConnectionId: id, Op: decode.OpPair,
		CallerKey: callerKey, Proof: proof, ConsoleBase: consoleBase,
	}
}

// VerifyAnswer reports an error unless the answer a push sidecar gave, with its headers,
// verifies under key as the answer of connection connectionID.
func VerifyAnswer(connectionID string, key ed25519.PublicKey, h http.Header, body []byte) error {
	decoded, err := sign.DecodeBody(h.Get("Content-Encoding"), body)
	if err != nil {
		return err
	}
	return sign.Verify(sign.Message{
		ConnectionID: connectionID, WebhookID: h.Get("webhook-id"),
		Timestamp: h.Get("webhook-timestamp"), Signature: h.Get("webhook-signature"), Body: decoded,
	}, []ed25519.PublicKey{key}, time.Now())
}
