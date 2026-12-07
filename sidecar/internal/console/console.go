// SPDX-License-Identifier: Apache-2.0

// Package console sends the sidecar's signed requests to the console. Every request is
// signed afresh at each attempt under its first identifier, a request that gets no
// answer is sent again after the wait the specification gives, and the console's
// certificate is verified against Go's system pool, whose default locations
// `SSL_CERT_FILE` and `SSL_CERT_DIR` override: the client sets no pool of its own, so a
// console whose certificate does not verify is sent no request.
package console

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
	"math/big"
	"net"
	"net/http"
	"net/url"
	"time"

	"google.golang.org/protobuf/proto"

	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/protocol/v0_1/envelope"
	"membcons.dev/connector/retry"
	"membcons.dev/connector/sidecar/internal/operator"
	"membcons.dev/connector/sign"
)

// ErrKeyReplaced is the console's answer `key_replaced`: the key the request was signed
// under was replaced by pairing again. The operator is shown it and the request is not
// sent again.
var ErrKeyReplaced = errors.New("the console answered key_replaced: the key this message was signed by was replaced")

// RefusedError is an answer that is no message of the protocol, such as HTTP status
// 401. A refusal is not sent again.
type RefusedError struct{ Status int }

func (e *RefusedError) Error() string {
	return fmt.Sprintf("the console refused the request with HTTP status %d", e.Status)
}

// ErrNotHTTPS is the refusal to send a request to an address that is not an `https` URL:
// every call to the console is made over HTTPS, and no request is sent.
var ErrNotHTTPS = errors.New("the console's address is not an https URL")

// Reply is one attempt's answer: its status and headers, and its body with its content
// coding removed, so Header holds no Content-Encoding. Err is set when no answer came or
// its body could not be read; the status of an answer whose body could not be read is
// kept, so a refusal counts whatever its body.
type Reply struct {
	Status int
	Header http.Header
	Body   []byte
	Err    error
}

// Client sends requests to the console.
type Client struct {
	// HTTP is the HTTP client. It defaults to NewHTTP().
	HTTP *http.Client
	// Wait is the delay before an unanswered request is sent again, given the number of
	// attempts and the Retry-After the answer gave. It defaults to the specification's
	// wait with a random spread (retry.Wait).
	Wait func(attempt int, retryAfter time.Duration) time.Duration
	// Now is the clock requests are signed with. It defaults to time.Now.
	Now func() time.Time
	// Show shows the operator why requests get no answer when the cause is the
	// console's certificate or its address, which no wait mends; it may be nil.
	Show operator.Show
}

// CertificateFailure reports whether err is a console certificate that does not verify.
func CertificateFailure(err error) bool {
	var (
		cv *tls.CertificateVerificationError
		ua x509.UnknownAuthorityError
		he x509.HostnameError
		ci x509.CertificateInvalidError
	)
	return errors.As(err, &cv) || errors.As(err, &ua) || errors.As(err, &he) || errors.As(err, &ci)
}

// NoteFailure shows the operator why an attempt got no answer when the cause is the
// console's certificate or an address that is not https, once for each attempt, so
// that the wait between attempts spaces the lines. Any other failure is shown by the
// caller that ends on it, and a transient one is not shown.
func (c *Client) NoteFailure(r Reply) {
	if c.Show == nil {
		return
	}
	switch {
	case CertificateFailure(r.Err):
		c.Show("the console's certificate does not verify; SSL_CERT_FILE and SSL_CERT_DIR name the authorities trusted, and no request is sent to it")
	case errors.Is(r.Err, ErrNotHTTPS):
		c.Show("the console's address is not an https URL, and no request is sent to it")
	}
}

// NewHTTP makes the client that talks to the console. Its trust is Go's system pool and
// nothing else, it speaks HTTP/1.1 only, it follows no redirect, and it reads an answer as it came, so that its
// content coding is the sidecar's to remove before the signature is checked.
func NewHTTP() *http.Client {
	// A transport made here and not cloned from the default one: cloning it carries the
	// protocols it offered in its TLS handshakes, HTTP/2 among them.
	t := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         (&net.Dialer{Timeout: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		DisableCompression:  true,
		// One request on one connection, and the connection's end is the end of the
		// answer: a connection that closes with no answer is an error here, not an empty
		// answer, as it can be under HTTP/2.
		DisableKeepAlives: true,
		Protocols:         new(http.Protocols),
	}
	t.Protocols.SetHTTP1(true)
	return &http.Client{
		Timeout:       30 * time.Second,
		Transport:     t,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return NewHTTP()
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) wait(attempt int, retryAfter time.Duration) time.Duration {
	if c.Wait != nil {
		return c.Wait(attempt, retryAfter)
	}
	n, err := rand.Int(rand.Reader, big.NewInt(1000))
	jitter := 0.0
	if err == nil {
		jitter = float64(n.Int64()) / 1000
	}
	return retry.Wait(attempt, retryAfter, jitter)
}

// NewMessageID makes a message identifier with a prefix, of the shape `webhook-id`
// takes.
func NewMessageID(prefix string) string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("console: no randomness: " + err.Error())
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b[:])
}

// Post sends one attempt of req to address, signed afresh with key.
func (c *Client) Post(ctx context.Context, address string, req *retry.Request, key ed25519.PrivateKey) Reply {
	if u, err := url.Parse(address); err != nil || u.Scheme != "https" || u.Host == "" {
		return Reply{Err: ErrNotHTTPS}
	}
	h, err := req.Sign([]ed25519.PrivateKey{key}, c.now())
	if err != nil {
		return Reply{Err: err}
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(req.Body))
	if err != nil {
		return Reply{Err: err}
	}
	hr.Header.Set("Content-Type", "application/json")
	hr.Header.Set("webhook-id", h.ID)
	hr.Header.Set("webhook-timestamp", h.Timestamp)
	hr.Header.Set("webhook-signature", h.Signature)
	resp, err := c.http().Do(hr)
	if err != nil {
		return Reply{Err: err}
	}
	defer resp.Body.Close()
	// An answer longer than the bound is refused whole, never read cut short: it counts
	// as no answer and is sent again.
	r := Reply{Status: resp.StatusCode, Header: resp.Header.Clone()}
	r.Header.Del("Content-Encoding")
	r.Body, r.Err = sign.ReadBody(resp.Body, resp.Header.Get("Content-Encoding"))
	return r
}

// RetryAfter reads the Retry-After of a reply, capped at five minutes.
func RetryAfter(r Reply) time.Duration {
	if r.Header == nil {
		return 0
	}
	d, _ := retry.ParseRetryAfter(r.Header.Get("Retry-After"), time.Now())
	return d
}

// Sleep waits for d or until ctx ends, and reports whether the wait ran out.
func Sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// Peer is the connection a request is made on.
type Peer struct {
	// Base is the console's base, without a trailing slash.
	Base string
	// ConnectionID is the connection's identifier.
	ConnectionID string
	// Key is the sidecar's private key for the connection.
	Key ed25519.PrivateKey
	// Keys returns the console keys an answer is verified under.
	Keys func() sign.Keys
}

// Exchange sends a message of operation op to path and returns the answer's body, with
// its content coding removed, and the `op` it names. A request that gets no answer (429,
// 503, no reply, or an answer that fails a check every answer passes) is sent again
// under its first identifier, signed afresh, until ctx ends. An answer that is no
// message is a *RefusedError, and `key_replaced` is ErrKeyReplaced; neither is sent
// again. id is the identifier of the request, made when empty.
func (c *Client) Exchange(ctx context.Context, p Peer, path, op string, msg proto.Message, id string) (body []byte, answerOp string, err error) {
	raw, err := decode.Marshal(msg)
	if err != nil {
		return nil, "", err
	}
	if id == "" {
		id = NewMessageID("msg_")
	}
	req := &retry.Request{ConnectionID: p.ConnectionID, WebhookID: id, Body: raw}
	answers := envelope.Answers{ConnectionID: p.ConnectionID, Keys: p.Keys, Now: c.now}
	for attempt := 1; ; attempt++ {
		r := c.Post(ctx, p.Base+path, req, p.Key)
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		c.NoteFailure(r)
		if !retry.NoAnswer(r.Status, r.Err) {
			if r.Status != http.StatusOK {
				return nil, "", &RefusedError{Status: r.Status}
			}
			decoded, got, verr := answers.VerifyAnswer(op, id, r.Header, r.Body)
			if verr == nil {
				if outcomeOf(decoded) == decode.OutcomeKeyReplaced {
					return nil, "", ErrKeyReplaced
				}
				return decoded, got, nil
			}
			// An answer that fails a check counts as not done and is sent again.
		}
		if !Sleep(ctx, c.wait(attempt, RetryAfter(r))) {
			return nil, "", ctx.Err()
		}
	}
}

func outcomeOf(body []byte) string {
	var o struct {
		Outcome string `json:"outcome"`
	}
	_ = json.Unmarshal(body, &o) // an answer that is no object has no outcome
	return o.Outcome
}

// WaitFor is the delay before a request that got no answer is sent again.
func (c *Client) WaitFor(attempt int, retryAfter time.Duration) time.Duration {
	return c.wait(attempt, retryAfter)
}
