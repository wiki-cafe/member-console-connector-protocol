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
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/protocol/v0_1/envelope"
	"membcons.dev/connector/retry"
	"membcons.dev/connector/sidecar/internal/operator"
	"membcons.dev/connector/sign"
)

// ErrKeyReplaced is the console's answer `key_replaced`: the key the request was signed
// under was replaced by pairing again. It ends the key for the whole connection: the
// request is not sent again, and the client sends nothing more under that key.
var ErrKeyReplaced = errors.New("the console answered key_replaced: the connection was paired again with another key, and nothing more is sent under this one")

// ErrTooLarge is the refusal to send a body longer than 1 MiB: it is never sent.
var ErrTooLarge = errors.New("the message is larger than 1 MiB and is not sent")

// RefusedError is HTTP status 400 for an answer to a feed item, which is not sent
// again: the console offers the item again.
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
	// console's certificate or its address, which no wait mends, and each refusal with
	// 401 or 413; it may be nil.
	Show operator.Show

	mu sync.Mutex
	// ended holds the keys a `key_replaced` answer ended, which sign nothing more.
	ended map[string]bool
}

func (c *Client) show(format string, args ...any) {
	if c.Show != nil {
		c.Show(format, args...)
	}
}

func (c *Client) endKey(key ed25519.PrivateKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended == nil {
		c.ended = map[string]bool{}
	}
	c.ended[string(key.Public().(ed25519.PublicKey))] = true
}

// KeyEnded reports whether a `key_replaced` answer ended key.
func (c *Client) KeyEnded(key ed25519.PrivateKey) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ended[string(key.Public().(ed25519.PublicKey))]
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

// Post sends one attempt of req to address, signed afresh with key. A body longer than
// 1 MiB is never sent: the reply's Err is ErrTooLarge.
func (c *Client) Post(ctx context.Context, address string, req *retry.Request, key ed25519.PrivateKey) Reply {
	if u, err := url.Parse(address); err != nil || u.Scheme != "https" || u.Host == "" {
		return Reply{Err: ErrNotHTTPS}
	}
	if len(req.Body) > sign.MaxBodyBytes {
		return Reply{Err: ErrTooLarge}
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
	// Ended, when set, says whether the connection's key was ended by `key_replaced` in
	// this process or an earlier one, and End records that it was, durably. A request is
	// signed by no key that is ended.
	Ended func() bool
	End   func()
}

// Exchange sends a message of operation op to path and returns the answer's body, with
// its content coding removed, and the `op` it names. Every attempt carries the first
// attempt's identifier and is signed afresh, and the request's state is kept between
// them (spec/transports.md, "A refused request, and what a sender does"):
//
//   - a request that gets no answer (no reply, an answer that fails a check every answer
//     passes, or any status but 200 and those below, such as 429, 502 or 503) is sent
//     again after the backoff, until ctx ends, and a status other than 429 and 503 is
//     shown;
//   - one answered 400 is shown and sent again at the backoff's cap of five minutes,
//     but for an answer to a feed item, which is then not sent again (*RefusedError);
//   - one refused with 401 is shown, with the console's `message`, and sent again the
//     same way, since a refusal never ends a key;
//   - one refused with 413 is shown with the body's size and sent again at the backoff's
//     cap of five minutes, since only something in front of the console refuses a body
//     within the bound.
//
// A status counts whether or not the answer's body could be read. A body longer than
// 1 MiB is never sent (ErrTooLarge), and `key_replaced` is ErrKeyReplaced, which ends
// the key: no request is sent under it again. id is the identifier of the request, made
// when empty.
func (c *Client) Exchange(ctx context.Context, p Peer, path, op string, msg proto.Message, id string) (body []byte, answerOp string, err error) {
	return c.ExchangeSeen(ctx, p, path, op, msg, id, nil)
}

// ExchangeSeen is Exchange that tells seen, when it is set, the HTTP status of each
// attempt as soon as the attempt is answered, before the wait that follows it.
func (c *Client) ExchangeSeen(ctx context.Context, p Peer, path, op string, msg proto.Message, id string, seen func(status int)) (body []byte, answerOp string, err error) {
	raw, err := decode.Marshal(msg)
	if err != nil {
		return nil, "", err
	}
	if len(raw) > sign.MaxBodyBytes {
		c.show("%s is %d bytes, larger than 1 MiB, and is not sent", op, len(raw))
		return nil, "", ErrTooLarge
	}
	if id == "" {
		id = NewMessageID("msg_")
	}
	req := &retry.Request{ConnectionID: p.ConnectionID, WebhookID: id, Body: raw, EndsOn400: op == decode.OpFeedAnswer}
	answers := envelope.Answers{ConnectionID: p.ConnectionID, Keys: p.Keys, Now: c.now}
	for attempt := 1; ; attempt++ {
		if c.KeyEnded(p.Key) || (p.Ended != nil && p.Ended()) {
			return nil, "", ErrKeyReplaced
		}
		r := c.Post(ctx, p.Base+path, req, p.Key)
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		c.NoteFailure(r)
		if seen != nil {
			seen(r.Status)
		}
		retryAfter := RetryAfter(r)
		switch {
		case retry.Refused(r.Status):
			c.show("%s was refused with HTTP status 401: %s; it is sent again", op, refusalMessage(r.Body))
		case retry.TooLarge(r.Status):
			c.show("%s was refused with HTTP status 413, for a body of %d bytes; it is sent again in five minutes", op, len(raw))
			retryAfter = retry.MaxWait
		case r.Status == http.StatusBadRequest:
			if req.EndsOn400 {
				return nil, "", &RefusedError{Status: r.Status}
			}
			c.show("%s was answered with HTTP status 400: %s; it is sent again in five minutes", op, refusalMessage(r.Body))
			retryAfter = retry.MaxWait
		case r.Status == http.StatusTooManyRequests || r.Status == http.StatusServiceUnavailable:
		case r.Status != 0 && r.Status != http.StatusOK:
			c.show("%s was answered with HTTP status %d; it is sent again", op, r.Status)
		case !retry.NoAnswer(r.Status, r.Err):
			decoded, got, verr := answers.VerifyAnswer(op, id, r.Header, r.Body)
			if verr == nil {
				if outcomeOf(decoded) == decode.OutcomeKeyReplaced {
					c.endKey(p.Key)
					if p.End != nil {
						p.End()
					}
					return nil, "", ErrKeyReplaced
				}
				return decoded, got, nil
			}
			// An answer that fails a check counts as not done and is sent again.
		}
		if !Sleep(ctx, c.wait(attempt, retryAfter)) {
			return nil, "", ctx.Err()
		}
	}
}

// refusalMessage is the `message` of a Connect error answer, for the operator to read;
// nothing acts on it.
func refusalMessage(body []byte) string {
	var e struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &e) != nil || e.Message == "" {
		return "no message"
	}
	return e.Message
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
