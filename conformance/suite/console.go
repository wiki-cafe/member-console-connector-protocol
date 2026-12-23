// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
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
	// conns are the connections the server holds open, so that a switch of the certificate
	// can close them.
	connMu sync.Mutex
	conns  map[net.Conn]struct{}

	srv *http.Server
	ln  net.Listener

	clock func() time.Time

	script Script
	events []Event
	wake   chan struct{} // closed and replaced when something happens, so a waiter looks again
	// active counts the requests being handled now, by path.
	active   map[string]int
	lastBusy map[string]time.Time
	// announceRefused is set while the last announcement the console answered was not
	// answered 200, which its sender has still to send again.
	announceRefused bool
	// announceUnverified is that announcement where it was answered 401, with when it
	// arrived, nil otherwise: one signed with a key the connector has since replaced is never
	// sent again.
	announceUnverified *sign.Message
	announceReceived   time.Time
	// refusedAnswers holds, by the item it answered, the status with which the console last
	// refused an answer to a feed item.
	refusedAnswers map[string]int
	feed           feedState
	book           map[string]*v0_1.Record
	// PageSize is how many records a page of the full read holds; it defaults to 200,
	// the most the specification allows.
	PageSize int
	// FeedWait is how long the feed holds a poll that finds no item; it defaults to 2
	// seconds, under the five the specification allows.
	FeedWait time.Duration

	mu           sync.Mutex
	secret       string            // pull: the code's secret
	verifier     *pairing.Verifier // pull: checks the proofs of the code, as pairing.md says
	connectorKey ed25519.PublicKey
	manifest     *v0_1.Manifest
	// approved is the manifest the console approved for the connection, the one it was
	// paired with: only an announcement equal to it is answered `unchanged`.
	approved *v0_1.Manifest
	// recordIdentities holds the identity the last record for each person carried.
	recordIdentities map[string]ctxIdentity
	manifestRaw      []byte
	announces        int
	pairMark         int      // the index of the first event of the pairing the connector holds
	announceLog      []string // the outcome of each announcement the console answered itself
	fullPages        int
	fullReading      bool // a full read began and its last page was not yet served
	fullReadsEnd     int  // how many full reads served their last page
	seq              int
	noManifest       string               // why the connector holds no manifest, when a case left it unpaired
	identities       map[string][2]string // a person's identifier to the email address and subject made for it
	accountNotes     map[string]bool      // an email address to whether the driver made, or was to make no, account for it
	// noIdentityField is set once the driver answered none to make-account.
	noIdentityField bool
	// givenAccounts is the recipients an operator gave an account, by kind and identifier.
	givenAccounts map[string]bool
	secrets       []string             // every secret a code of this run carried, in the forms shown or entered
	retired       []ed25519.PrivateKey // keys of connections the console played before
	answerTypes   []answerType         // push: the content type of each signed answer
	pairings      int                  // pull: how many calls were answered `paired`
	pairAnswer    *PairAnswer
	proved        string // push: the secret of the code the last pairing proved
	paired        chan struct{}
	pairedOnce    sync.Once
	// reading is open while the console reads a push connector's answer to its pairing
	// call, and nil otherwise.
	reading chan struct{}

	// keysHad is every key the connector held for this connection, in the order the console
	// pinned them: the connection's own history, which a new connection starts again.
	keysHad []ed25519.PublicKey
	// keysPinned is when the console pinned each key of keysHad.
	keysPinned []time.Time
	// pins counts the keys the console pinned, a key it pinned again for the same connection
	// included.
	pins int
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
	// Authority signs the console's certificate, and is the one the author trusts. It
	// defaults to an authority made for the run.
	Authority *Authority
	Now       time.Time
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
	trusted := o.Authority
	if trusted == nil {
		if trusted, err = NewAuthority("membcons conformance test authority", o.Now); err != nil {
			return nil, err
		}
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
		paired: make(chan struct{}), wake: make(chan struct{}), book: map[string]*v0_1.Record{},
		PageSize: 200, FeedWait: 2 * time.Second,
	}
	c.feed.init()
	if o.Transport == Pull {
		if err := c.newPullCode(""); err != nil {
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
	c.srv = &http.Server{
		Handler:           http.HandlerFunc(c.serve),
		ReadHeaderTimeout: 10 * time.Second,
		// A handshake a connector refuses, as it must refuse the untrusted
		// authority's certificate, is not an error of the run.
		ErrorLog:  log.New(io.Discard, "", 0),
		ConnState: c.trackConn,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// No session is resumed, so that a connector that was served one certificate
			// meets the one the console serves now at its next handshake.
			SessionTicketsDisabled: true,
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

// serve answers a request with the checks of the envelope package under the identity
// the console has now. A request that comes while the console reads a push connector's
// answer to its pairing call waits for that answer to be read, so that a connector that
// calls as soon as it answers is judged under the key the answer pins and is not refused
// for a race of the console's own.
func (c *Console) serve(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	reading := c.reading
	c.mu.Unlock()
	if reading != nil {
		select {
		case <-reading:
		case <-time.After(10 * time.Second):
		case <-r.Context().Done():
			return
		}
	}
	c.mu.Lock()
	id := c.ID
	c.mu.Unlock()
	mux := http.NewServeMux()
	envelope.Mount(mux, envelope.Config{
		ConnectionID: id,
		Keys:         c.connectorKeys,
		SigningKeys:  c.signers,
		PullConsole:  true,
	}, consoleService{c: c})
	var h http.Handler = c.observe(c.rewriteFeed(mux))
	if c.prefix != "" {
		root := http.NewServeMux()
		root.Handle(c.prefix+"/", http.StripPrefix(c.prefix, h))
		h = root
	}
	h.ServeHTTP(w, r)
}

// signers are the keys that sign the console's answers.
func (c *Console) signers() []ed25519.PrivateKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.script.SignWith != nil {
		return []ed25519.PrivateKey{c.script.SignWith}
	}
	return []ed25519.PrivateKey{c.key}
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

// Tag is a short string that tells this run's recipients from any other run's, and
// NextSeq a number no earlier call returned: a case names a recipient from them, so
// that no two cases share one.
func (c *Console) Tag() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ID[:8]
}

// NoteNoManifest records that the console holds no manifest since the case caseID made it a
// new connection, and what happened to the connector on it, in words that follow "and": that
// it could not be paired to it, or that it paired and announced nothing. A later Reconnect
// clears it.
func (c *Console) NoteNoManifest(caseID, what string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.noManifest = fmt.Sprintf("the case %s made the console a new connection and %s", caseID, what)
}

// NoManifestCause is what NoteNoManifest recorded, and "" when the console holds a manifest or
// nothing was recorded.
func (c *Console) NoManifestCause() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.manifest != nil {
		return ""
	}
	return c.noManifest
}

// Token returns a string of random characters that no earlier call returned and no other
// call can predict. A case makes an identity from it where the identity must not be
// readable from anything the connector is told, such as a recipient's identifier.
func (c *Console) Token() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("suite: no randomness: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

// IdentityOf returns the email address and the OIDC subject the suite gives the person
// with the identifier id when a case names no others. Each is made at random from the
// first call and is the same for that identifier afterwards in this run, so that a
// connector cannot work either out from the identifier: the address is not
// `<identifier>@...`, and nothing but the records it was sent tells it which address a
// recipient has.
func (c *Console) IdentityOf(id string) (email, sub string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if got, ok := c.identities[id]; ok {
		return got[0], got[1]
	}
	if c.identities == nil {
		c.identities = map[string][2]string{}
	}
	got := [2]string{"m" + c.Token() + "@conformance.invalid", "s" + c.Token()}
	c.identities[id] = got
	return got[0], got[1]
}

// NoteRecordIdentity notes the identity a record for the person with the identifier carries: the
// address and the provider identity a request to the driver about the person passes with it.
func (c *Console) NoteRecordIdentity(id, email string, oidc *v0_1.OidcSubject) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.recordIdentities == nil {
		c.recordIdentities = map[string]ctxIdentity{}
	}
	c.recordIdentities[id] = ctxIdentity{email: email, oidc: oidc}
}

// RecordIdentity returns the identity NoteRecordIdentity noted for the person.
func (c *Console) RecordIdentity(id string) (email string, oidc *v0_1.OidcSubject, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	got, ok := c.recordIdentities[id]
	return got.email, got.oidc, ok
}

// NoteAccount notes that the person with the email address has an account the driver made
// by hand, or is to have none, and AccountNoted says whether it was noted.
func (c *Console) NoteAccount(email string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.accountNotes == nil {
		c.accountNotes = map[string]bool{}
	}
	c.accountNotes[email] = true
}

// NoteGiven notes that an operator gave the recipient an account (give-account), and Given says
// whether one did: only such an account a connector may answer `unlinked` for after it loses its
// store (spec/obligations.md, "The store, and a loss of it").
func (c *Console) NoteGiven(recipient string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.givenAccounts == nil {
		c.givenAccounts = map[string]bool{}
	}
	c.givenAccounts[recipient] = true
}

// Given says whether NoteGiven noted the recipient.
func (c *Console) Given(recipient string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.givenAccounts[recipient]
}

// NoteNoIdentityField notes that the driver answered none to make-account, so that the connector
// would find no account made by hand, and NoIdentityField says whether it did.
func (c *Console) NoteNoIdentityField() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.noIdentityField = true
}

// NoIdentityField says whether NoteNoIdentityField noted it.
func (c *Console) NoIdentityField() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.noIdentityField
}

// AccountNoted says whether NoteAccount noted the email address.
func (c *Console) AccountNoted(email string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.accountNotes[email]
}

// NextSeq returns a number one above the last.
func (c *Console) NextSeq() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seq++
	return c.seq
}

// Pairings counts the pull calls the console has answered `paired`.
func (c *Console) Pairings() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pairings
}

// PairAnswer is what the console took from the push connector's `paired` answer: the
// key it was signed under and the proof it carried.
type PairAnswer struct {
	Key   ed25519.PublicKey
	Proof string
}

// LastPairAnswer is the answer the last push pairing took, nil before one did.
func (c *Console) LastPairAnswer() *PairAnswer {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pairAnswer
}

// answerType is the content type of one signed answer a push connector gave.
type answerType struct{ path, contentType string }

func (c *Console) noteAnswerType(path, contentType string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.answerTypes = append(c.answerTypes, answerType{path: path, contentType: contentType})
}

func (c *Console) signedAnswerTypes() []answerType {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]answerType(nil), c.answerTypes...)
}

// Rekey gives the console a new key for the connection it plays, as a console may take one
// when the connection is paired again.
func (c *Console) Rekey() error {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.retired = append(c.retired, c.key)
	c.key = priv
	return nil
}

// ConnectionID is the identifier of the connection the console plays now.
func (c *Console) ConnectionID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ID
}

// Addr is where the console listens.
func (c *Console) Addr() net.Addr { return c.ln.Addr() }

// PublicKey is the console's key for the connection.
func (c *Console) PublicKey() ed25519.PublicKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.key.Public().(ed25519.PublicKey)
}

// PrivateKey is the console's private key. A case signs with it; the report never
// carries it.
func (c *Console) PrivateKey() ed25519.PrivateKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.key
}

// ServeUntrusted makes the console serve the certificate of the authority the
// connector was not told to trust, for a case that checks the connector pairs with
// nothing under it, until it is called again with false.
//
// The connections open when the console begins to serve the certificate of that authority
// are closed, idle and in use, so that the connector's next call is made over a handshake
// that meets the certificate served now, and a connector that kept a connection alive from
// before the switch has none to send over. A connection made under the certificate the
// connector accepts is left to the requests it carries when the console returns to it.
func (c *Console) ServeUntrusted(on bool) {
	c.useRogue.Store(on)
	if !on {
		return
	}
	c.connMu.Lock()
	open := make([]net.Conn, 0, len(c.conns))
	for conn := range c.conns {
		open = append(open, conn)
	}
	c.connMu.Unlock()
	for _, conn := range open {
		_ = conn.Close()
	}
}

// trackConn keeps the connections the server holds, for ServeUntrusted.
func (c *Console) trackConn(conn net.Conn, state http.ConnState) {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	switch state {
	case http.StateNew:
		if c.conns == nil {
			c.conns = map[net.Conn]struct{}{}
		}
		c.conns[conn] = struct{}{}
	case http.StateClosed, http.StateHijacked:
		delete(c.conns, conn)
	}
}

// PullCode is the code a pull connector's author gives it.
func (c *Console) PullCode() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return pairing.FormatPullCode(c.Base, c.ID, c.key.Public().(ed25519.PublicKey), c.secret)
}

// PullSecret is the pull code's secret; the report leaves it out.
func (c *Console) PullSecret() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.secret
}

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

// KeysHad returns every key the connector has held for the connection the console plays,
// in the order the console pinned them, the key it holds now last.
func (c *Console) KeysHad() []ed25519.PublicKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]ed25519.PublicKey(nil), c.keysHad...)
}

// KeyPin is a key the console pinned for the connection and when it pinned it.
type KeyPin struct {
	Key ed25519.PublicKey
	At  time.Time
}

// KeyPins returns every key the connector has held for the connection the console plays,
// with the time the console pinned each, in the order it pinned them.
func (c *Console) KeyPins() []KeyPin {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]KeyPin, len(c.keysHad))
	for i, k := range c.keysHad {
		out[i] = KeyPin{Key: k, At: c.keysPinned[i]}
	}
	return out
}

// Pins counts the keys the console pinned for the connection, a key pinned again included.
func (c *Console) Pins() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pins
}

// noteKeyLocked adds a key the console pinned to the connection's history, once in a row.
func (c *Console) noteKeyLocked(key ed25519.PublicKey) {
	c.pins++
	if n := len(c.keysHad); n > 0 && c.keysHad[n-1].Equal(key) {
		return
	}
	c.keysHad = append(c.keysHad, key)
	c.keysPinned = append(c.keysPinned, time.Now())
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

// AnnounceOutcomes returns the outcome of each announcement the console answered, in
// order.
func (c *Console) AnnounceOutcomes() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.announceLog...)
}

// SinceLastPairing returns the requests received since the connector last paired: under
// pull from the call that paired it, under push from the pairing.
func (c *Console) SinceLastPairing() []Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Event(nil), c.events[min(c.pairMark, len(c.events)):]...)
}

// Announces is how many announcements the console has received.
func (c *Console) Announces() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.announces
}

// ReadBackLimit is the page limit the console asks the read-back for: the smaller of
// 200 and the largest page the manifest says the connector serves, and 200 while the
// console holds no manifest (spec/transports.md, "The read-back").
func (c *Console) ReadBackLimit() int {
	m := c.Manifest()
	if m == nil || m.MaxReadBackPage < 1 {
		return 200
	}
	return int(min(int64(200), int64(m.MaxReadBackPage)))
}

func (c *Console) pin(key ed25519.PublicKey, m *v0_1.Manifest, raw []byte) {
	c.mu.Lock()
	if c.transport == Push {
		c.pairMark = len(c.events)
		c.fullReading = false
	}
	c.connectorKey = key
	c.noteKeyLocked(key)
	if m != nil {
		c.manifest, c.approved, c.manifestRaw = m, m, raw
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

// refusal is the problem and field of a manifest the console refuses.
func refusal(err error) (problem, field string) {
	var me *decode.ManifestError
	if errors.As(err, &me) {
		return me.Problem, me.Field
	}
	return decode.ProblemInvalidValue, "/manifest"
}

func (s consoleService) Pair(ctx context.Context, req *connect.Request[v0_1.Pair]) (*connect.Response[v0_1.PairResult], error) {
	out, err := s.pair(ctx, req)
	if err != nil || out == nil {
		return out, err
	}
	s.c.mu.Lock()
	hook := s.c.script.PairResult
	s.c.mu.Unlock()
	if hook != nil {
		hook(req.Msg, out.Msg)
	}
	return out, nil
}

func (s consoleService) pair(ctx context.Context, req *connect.Request[v0_1.Pair]) (*connect.Response[v0_1.PairResult], error) {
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
	r := c.verifier.HandlePull(c.clock(), m.ConnectionId, m.CallerKey, m.Proof)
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
	c.connectorKey, c.manifest, c.approved, c.manifestRaw = key, reading.m, reading.m, reading.raw
	c.noteKeyLocked(key)
	c.pairings++
	c.poke()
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
	if c.script.AnnounceResult != nil {
		out := connect.NewResponse(&v0_1.AnnounceResult{})
		if c.script.AnnounceResult(out.Msg) {
			return out, nil
		}
	}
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
	if c.approved != nil && sameManifest(c.approved, announced) {
		outcome = decode.AnnounceUnchanged
	}
	if announced != nil {
		// The first manifest the connection announces is the one approved.
		if c.approved == nil {
			c.approved = announced
		}
		c.manifest = announced
		if ok {
			c.manifestRaw = reading.raw
		}
	}
	c.announceLog = append(c.announceLog, outcome)
	return connect.NewResponse(&v0_1.AnnounceResult{Outcome: outcome}), nil
}

func sameManifest(a, b *v0_1.Manifest) bool {
	if b == nil {
		return false
	}
	x, errA := canonicalBytes(a)
	y, errB := canonicalBytes(b)
	return errA == nil && errB == nil && string(x) == string(y)
}
