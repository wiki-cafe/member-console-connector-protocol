// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"

	"membcons.dev/connector/pairing"
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/connectapi"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/protocol/v0_1/envelope"
	"membcons.dev/connector/sign"
)

// Console is the console the suite plays toward one connector. It has no database
// and no deployment: one connection, one ed25519 key, and the endpoints a
// connector calls, served over HTTPS from a test authority made for the run.
type Console struct {
	// ID is the connection's identifier, a lowercase UUID.
	ID string
	// Base is the console's base the connector reaches, without a trailing slash.
	Base string
	// Trusted is the authority the connector's author is told to trust. Rogue is one
	// the connector is not told about.
	Trusted, Rogue *Authority

	transport string
	key       ed25519.PrivateKey
	prefix    string
	cert      tls.Certificate
	rogueCert tls.Certificate
	useRogue  atomic.Bool

	srv *http.Server
	ln  net.Listener

	clock func() time.Time

	mu           sync.Mutex
	secret       string            // pull: the code's secret
	verifier     *pairing.Verifier // pull: checks the proofs of the code, as pairing.md says
	connectorKey ed25519.PublicKey
	manifest     *v0_1.Manifest
	manifestRaw  []byte
	announces    int
	paired       chan struct{}
	pairedOnce   sync.Once
}

// ConsoleOptions are what NewConsole needs.
type ConsoleOptions struct {
	Transport string
	// PublicURL is the console's base.
	PublicURL string
	// Listener is where the console is served; the suite listens on the --listen
	// address when it is nil.
	Listener net.Listener
	Listen   string
	Now      time.Time
	// Clock tells the time the pull code's hour is counted by; it defaults to
	// time.Now.
	Clock func() time.Time
}

// NewConsole makes the console's key, its connection identifier and its two
// authorities, and serves it. Close stops it.
func NewConsole(o ConsoleOptions) (*Console, error) {
	u, err := url.Parse(o.PublicURL)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("the public URL does not parse")
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	trusted, err := NewAuthority("membcons conformance test authority", o.Now)
	if err != nil {
		return nil, err
	}
	rogue, err := NewAuthority("membcons conformance untrusted authority", o.Now)
	if err != nil {
		return nil, err
	}
	cert, err := trusted.Issue(u.Hostname(), o.Now)
	if err != nil {
		return nil, err
	}
	rogueCert, err := rogue.Issue(u.Hostname(), o.Now)
	if err != nil {
		return nil, err
	}
	clock := o.Clock
	if clock == nil {
		clock = time.Now
	}
	c := &Console{
		clock: clock, ID: newUUID(), Base: o.PublicURL, Trusted: trusted, Rogue: rogue,
		transport: o.Transport, key: priv, prefix: u.Path, cert: cert, rogueCert: rogueCert,
		paired: make(chan struct{}),
	}
	if o.Transport == Pull {
		if c.secret, err = pairing.GenerateSecret(); err != nil {
			return nil, err
		}
		if c.verifier, err = pairing.NewVerifier(priv, pairing.Pairing{}); err != nil {
			return nil, err
		}
		if _, err = c.verifier.NewCode(clock(), c.secret); err != nil {
			return nil, err
		}
	}
	ln := o.Listener
	if ln == nil {
		if ln, err = net.Listen("tcp", o.Listen); err != nil {
			return nil, err
		}
	}
	c.ln = ln
	mux := http.NewServeMux()
	envelope.Mount(mux, envelope.Config{
		ConnectionID: c.ID,
		Keys:         c.connectorKeys,
		SigningKeys:  func() []ed25519.PrivateKey { return []ed25519.PrivateKey{c.key} },
	}, consoleService{c: c})
	var h http.Handler = readManifests(mux)
	if c.prefix != "" {
		root := http.NewServeMux()
		root.Handle(c.prefix+"/", http.StripPrefix(c.prefix, h))
		h = root
	}
	c.srv = &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		// A handshake a connector refuses, as it must refuse the untrusted
		// authority's certificate, is not an error of the run.
		ErrorLog: log.New(io.Discard, "", 0),
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				if c.useRogue.Load() {
					return &c.rogueCert, nil
				}
				return &c.cert, nil
			},
		},
	}
	go func() { _ = c.srv.ServeTLS(ln, "", "") }() // ends with Close; the error says so
	return c, nil
}

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("suite: no randomness: " + err.Error())
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// Close stops serving.
func (c *Console) Close() error { return c.srv.Close() }

// Addr is where the console listens.
func (c *Console) Addr() net.Addr { return c.ln.Addr() }

// PublicKey is the console's key for the connection.
func (c *Console) PublicKey() ed25519.PublicKey { return c.key.Public().(ed25519.PublicKey) }

// PrivateKey is the console's private key. A case signs with it; the report never
// carries it.
func (c *Console) PrivateKey() ed25519.PrivateKey { return c.key }

// ServeUntrusted makes the console serve the certificate of the authority the
// connector was not told to trust, for a case that checks the connector pairs with
// nothing under it, until it is called again with false.
func (c *Console) ServeUntrusted(on bool) { c.useRogue.Store(on) }

// PullCode is the code a pull connector's author gives it.
func (c *Console) PullCode() string {
	return pairing.FormatPullCode(c.Base, c.ID, c.PublicKey(), c.secret)
}

// PullSecret is the pull code's secret; the report leaves it out.
func (c *Console) PullSecret() string { return c.secret }

// ManifestRaw is the manifest as the connector wrote it, in the answer or call that
// carried it last, nil before one did.
func (c *Console) ManifestRaw() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.manifestRaw
}

// ConnectorKey is the connector's key once pinned.
func (c *Console) ConnectorKey() ed25519.PublicKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.connectorKey
}

func (c *Console) connectorKeys() sign.Keys {
	if k := c.ConnectorKey(); k != nil {
		return sign.Keys{k}
	}
	return nil
}

// Manifest is the manifest the connector announced, nil before it did.
func (c *Console) Manifest() *v0_1.Manifest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.manifest
}

// Announces is how many announcements the console has received.
func (c *Console) Announces() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.announces
}

func (c *Console) pin(key ed25519.PublicKey, m *v0_1.Manifest, raw []byte) {
	c.mu.Lock()
	c.connectorKey = key
	if m != nil {
		c.manifest, c.manifestRaw = m, raw
	}
	c.mu.Unlock()
	c.pairedOnce.Do(func() { close(c.paired) })
}

// WaitPaired waits until a pull connector has paired.
func (c *Console) WaitPaired(ctx context.Context) error {
	select {
	case <-c.paired:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// consoleService is what a connector calls on the console: the pairing endpoint
// under pull, the manifest endpoint, the feed, the feed answers and the full read.
type consoleService struct {
	connectapi.UnimplementedService
	c *Console
}

// manifestKey carries what readManifests found in a request's `manifest` member.
type manifestKey struct{}

// manifestReading is the strict reading of a request's manifest; it is in the
// context only when the member is present and not `null`.
type manifestReading struct {
	m   *v0_1.Manifest
	raw []byte
	err error
}

// readManifests reads the `manifest` member of a request from the raw body, as the
// console must: Connect's reader discards an unknown field, and a manifest the
// console reads is refused for one. The reading goes to the handler in the context,
// and the body is passed on as it came.
func readManifests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, sign.MaxBodyBytes))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		if body, err := sign.DecodeBody(r.Header.Get("Content-Encoding"), raw); err == nil {
			if member, _ := rawManifest(body); member != nil {
				m, err := decode.Manifest(member)
				r = r.WithContext(context.WithValue(r.Context(), manifestKey{}, manifestReading{m: m, raw: member, err: err}))
			}
		}
		next.ServeHTTP(w, r)
	})
}

// refusal is the problem and field of a manifest the console refuses.
func refusal(err error) (problem, field string) {
	var me *decode.ManifestError
	if errors.As(err, &me) {
		return me.Problem, me.Field
	}
	return decode.ProblemInvalidValue, "/manifest"
}

func (s consoleService) Pair(ctx context.Context, req *connect.Request[v0_1.Pair]) (*connect.Response[v0_1.PairResult], error) {
	c, m := s.c, req.Msg
	res := func(outcome string) *connect.Response[v0_1.PairResult] {
		return connect.NewResponse(&v0_1.PairResult{Outcome: outcome})
	}
	if c.transport != Pull || m.ConnectionId != c.ID {
		return res(decode.PairNoCode), nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// The proofs are checked as pairing.md has the verifying side check them: five
	// failed proofs end a code no proof verified, a valid proof under a second key
	// ends it, and it lapses an hour after it was made.
	r := c.verifier.Handle(c.clock(), m.ConnectionId, m.CallerKey, m.Proof, "")
	switch {
	case r.Malformed:
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("the pair call is malformed"))
	case r.Outcome == pairing.OutcomeCodeProvedTwice:
		// The console stops delivering to the connection.
		c.connectorKey = nil
		return res(decode.PairCodeProvedTwice), nil
	case r.Outcome != pairing.OutcomePaired:
		return res(string(r.Outcome)), nil
	}
	key, err := pairing.DecodeKey(m.CallerKey)
	if err != nil {
		return res(decode.PairNoCode), nil
	}
	// The key that proved the code stays held by the verifier whatever follows, so a
	// refused manifest does not bind it.
	reading, ok := ctx.Value(manifestKey{}).(manifestReading)
	if !ok || reading.err != nil {
		out := res(decode.PairRefused)
		out.Msg.Problem, out.Msg.Field = decode.ProblemMissing, "/manifest"
		if ok {
			out.Msg.Problem, out.Msg.Field = refusal(reading.err)
		}
		return out, nil
	}
	c.connectorKey, c.manifest, c.manifestRaw = key, reading.m, reading.raw
	c.pairedOnce.Do(func() { close(c.paired) })
	out := res(decode.PairPaired)
	out.Msg.AnswerKey, out.Msg.AnswerProof = r.AnswerKey, r.AnswerProof
	return out, nil
}

func (s consoleService) Announce(ctx context.Context, req *connect.Request[v0_1.Announce]) (*connect.Response[v0_1.AnnounceResult], error) {
	c := s.c
	c.mu.Lock()
	defer c.mu.Unlock()
	c.announces++
	reading, ok := ctx.Value(manifestKey{}).(manifestReading)
	if ok && reading.err != nil {
		out := connect.NewResponse(&v0_1.AnnounceResult{Outcome: decode.AnnounceRefused})
		out.Msg.Problem, out.Msg.Field = refusal(reading.err)
		return out, nil
	}
	announced := req.Msg.Manifest
	if ok {
		announced = reading.m
	}
	outcome := decode.AnnounceStaged
	if c.manifest != nil && sameManifest(c.manifest, announced) {
		outcome = decode.AnnounceUnchanged
	}
	if announced != nil {
		c.manifest = announced
		if ok {
			c.manifestRaw = reading.raw
		}
	}
	return connect.NewResponse(&v0_1.AnnounceResult{Outcome: outcome}), nil
}

func (s consoleService) Feed(context.Context, *connect.Request[v0_1.Feed]) (*connect.Response[v0_1.FeedItems], error) {
	return connect.NewResponse(&v0_1.FeedItems{}), nil
}

func (s consoleService) FeedAnswer(context.Context, *connect.Request[v0_1.FeedAnswer]) (*connect.Response[v0_1.FeedAnswerResult], error) {
	return connect.NewResponse(&v0_1.FeedAnswerResult{}), nil
}

func (s consoleService) FullRead(context.Context, *connect.Request[v0_1.FullRead]) (*connect.Response[v0_1.FullReadPage], error) {
	return connect.NewResponse(&v0_1.FullReadPage{Last: true}), nil
}

func sameManifest(a, b *v0_1.Manifest) bool {
	if b == nil {
		return false
	}
	x, errA := canonicalBytes(a)
	y, errB := canonicalBytes(b)
	return errA == nil && errB == nil && string(x) == string(y)
}
