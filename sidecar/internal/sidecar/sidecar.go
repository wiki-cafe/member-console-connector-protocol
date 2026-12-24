// SPDX-License-Identifier: Apache-2.0

// Package sidecar puts the sidecar's parts together and runs them. Start checks the
// command line against the files it names before it binds or sends anything, then
// binds the local interface and, under push, the push listener, pairs, and announces the
// manifest.
//
// Each concern lives in a package of its own under internal/: flags, loopback, store,
// manifestfile, console, pair, announce, pushserver, localapi, localjson and connector.
// The per-connection work (announcing, the full read, the feed) starts in
// startConnection, which runs once a connection is paired and again after a pairing
// again.
package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"connectrpc.com/connect"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sidecar/internal/announce"
	"membcons.dev/connector/sidecar/internal/apply"
	"membcons.dev/connector/sidecar/internal/connector"
	"membcons.dev/connector/sidecar/internal/console"
	"membcons.dev/connector/sidecar/internal/eventlog"
	"membcons.dev/connector/sidecar/internal/flags"
	"membcons.dev/connector/sidecar/internal/localapi"
	"membcons.dev/connector/sidecar/internal/loopback"
	"membcons.dev/connector/sidecar/internal/manifestfile"
	"membcons.dev/connector/sidecar/internal/operator"
	"membcons.dev/connector/sidecar/internal/pair"
	"membcons.dev/connector/sidecar/internal/pushserver"
	"membcons.dev/connector/sidecar/internal/store"
	"membcons.dev/connector/sidecar/internal/stream"
	"membcons.dev/connector/sign"
)

// Options are what Start needs besides the command line. Every member but Config is
// for a test and defaults to what a running sidecar uses.
type Options struct {
	Config flags.Config
	// Show shows the operator a line; it defaults to a discard.
	Show operator.Show
	// Log is the sidecar's log, which names the connection, the operation, the outcome
	// and the generation; it defaults to none.
	Log *eventlog.Logger
	// Console is the client that talks to the console; it defaults to one that verifies
	// the console's certificate against Go's system pool.
	Console *console.Client
	// Now is the clock of the push code's lifetime.
	Now func() time.Time
	// Secret makes a push code's secret.
	Secret func() (string, error)
	// ManifestPoll is how often the manifest file is read for a change; it defaults to
	// two seconds.
	ManifestPoll time.Duration
	// FeedIdle is how long a pull sidecar waits after an empty feed answer.
	FeedIdle time.Duration
}

// Sidecar is a running sidecar.
type Sidecar struct {
	// LocalAddrs are the addresses of the local interface, one for each loopback
	// address it is bound to.
	LocalAddrs []string
	// PushAddr is the address of the push listener, empty under pull.
	PushAddr string

	opts     Options
	cfg      flags.Config
	show     operator.Show
	store    *store.Store
	source   *manifestfile.Source
	client   *console.Client
	push     *pair.Push
	local    []*http.Server
	pushSrv  *pushserver.Server
	cancel   context.CancelFunc
	ctx      context.Context
	wg       sync.WaitGroup
	done     chan struct{}
	err      error
	changed  chan struct{} // manifest file changes, for a pairing that waits on them
	mu       sync.Mutex
	conn     context.CancelFunc // the running connection's announcer
	announce *announce.Announcer
	// Connector calls the connector's own code.
	Connector *connector.Client
}

// Start checks the configuration, then binds and starts the sidecar. Every refusal
// happens before anything is bound or sent. The sidecar runs until ctx ends or Close is
// called; Wait returns what ended it.
func Start(ctx context.Context, o Options) (sc *Sidecar, err error) {
	cfg := o.Config
	s := &Sidecar{opts: o, cfg: cfg, show: o.Show, done: make(chan struct{}), changed: make(chan struct{}, 1)}
	if s.show == nil {
		s.show = operator.Discard
	}
	s.client = o.Console
	if s.client == nil {
		s.client = &console.Client{}
	}
	if s.client.Show == nil {
		s.client.Show = s.show
	}
	// A manifest above the build refuses the start, naming both versions.
	src, err := manifestfile.Open(cfg.Manifest)
	if err != nil {
		return nil, err
	}
	s.source = src
	var cert *tls.Certificate
	if cfg.TLSCert != "" {
		if cert, err = pushserver.LoadPair(cfg.TLSCert, cfg.TLSKey); err != nil {
			return nil, err
		}
	}
	if s.store, err = store.Open(cfg.Store); err != nil {
		return nil, err
	}
	// The lock on the store ends with this sidecar, whatever ends it.
	defer func() {
		if err != nil {
			_ = s.store.Close()
		}
	}()
	pairedID, paired := s.pairedConnection()
	if cfg.Transport == flags.Pull {
		switch {
		case cfg.PullParsed == nil && !paired:
			return nil, errors.New("the sidecar is not paired: give --transport pull the pull code the console shows")
		case cfg.PullParsed != nil && paired && !cfg.Repair:
			return nil, errors.New("the sidecar is paired already: start it with --repair and a new pull code to pair again")
		}
	}

	if paired && !cfg.Repair {
		// A connection runs under the transport it was paired under.
		if c, _ := s.store.Connection(pairedID); c.Transport != "" && c.Transport != cfg.Transport {
			return nil, fmt.Errorf("connection %s was paired under %s: start the sidecar with --transport %s, or with --repair to pair it again", pairedID, c.Transport, c.Transport)
		}
	}

	s.ctx, s.cancel = context.WithCancel(ctx)
	s.Connector = &connector.Client{Base: cfg.Connector, Manifest: func() *v0_1.Manifest { return s.source.Current().Manifest }}
	if cfg.Transport == flags.Push {
		s.push = &pair.Push{
			Log: o.Log, Store: s.store, Now: o.Now, Secret: o.Secret,
			Manifest: func() *v0_1.Manifest { return s.source.Current().Manifest },
			OnPaired: func(id, _ string) { s.startConnection(id, false) },
		}
		if err := s.push.Start(cfg.Repair); err != nil {
			s.cancel()
			return nil, err
		}
	}
	if err := s.bind(cert); err != nil {
		s.cancel()
		return nil, err
	}
	poll := o.ManifestPoll
	if poll <= 0 {
		poll = 2 * time.Second
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.source.Watch(s.ctx, poll, s.manifestChanged, func(err error) {
			s.show("the manifest file changed and was not read, and the manifest announced before stays: %v", err)
		})
	}()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.run(pairedID, paired)
	}()
	go func() {
		s.wg.Wait()
		close(s.done)
	}()
	return s, nil
}

// pairedConnection returns the connection the sidecar is paired to: the active one with
// a console key.
func (s *Sidecar) pairedConnection() (string, bool) {
	id, ok := s.store.Active()
	if !ok {
		return "", false
	}
	c, ok := s.store.Connection(id)
	return id, ok && len(c.ConsoleKeys) > 0
}

// bind opens the local interface on the loopback addresses and, under push, the push
// listener.
func (s *Sidecar) bind(cert *tls.Certificate) error {
	lns, err := loopback.Listen(s.cfg.Listen)
	if err != nil {
		return err
	}
	var pairing localapi.Pairing
	if s.push != nil {
		pairing = s.push
	}
	h := localapi.Handler(localapi.Config{Pairing: pairing})
	for _, ln := range lns {
		srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: time.Minute, IdleTimeout: time.Minute}
		s.local = append(s.local, srv)
		s.LocalAddrs = append(s.LocalAddrs, ln.Addr().String())
		go func(ln net.Listener) { _ = srv.Serve(ln) }(ln) // ends with Close
	}
	if s.cfg.Transport == flags.Push {
		svc := pushService{Service: pair.Service{Push: s.push}, s: s}
		ps, err := pushserver.Listen(s.cfg.PushListen, pushserver.Handler(s.push, svc), pushserver.Files{Cert: s.cfg.TLSCert, Key: s.cfg.TLSKey}, cert)
		if err != nil {
			s.closeLocal()
			return err
		}
		s.pushSrv, s.PushAddr = ps, ps.Addr()
	}
	return nil
}

func (s *Sidecar) closeLocal() {
	for _, srv := range s.local {
		_ = srv.Close()
	}
}

// run pairs when a pull code was given, and starts the paired connection.
func (s *Sidecar) run(pairedID string, paired bool) {
	defer s.cancel()
	// A connection paired before this run began is one that restarted.
	restarted := paired
	if s.cfg.Transport == flags.Pull && s.cfg.PullParsed != nil {
		p := &pair.Pull{Log: s.opts.Log, Client: s.client, Store: s.store, Source: s.source, Show: s.show, ManifestChanged: s.changed}
		if err := p.Run(s.ctx, *s.cfg.PullParsed); err != nil {
			if s.ctx.Err() == nil {
				s.err = err
			}
			return
		}
		pairedID, paired, restarted = s.cfg.PullParsed.ConnectionID, true, false
	}
	if paired {
		s.startConnection(pairedID, restarted)
	}
	<-s.ctx.Done()
}

// manifestChanged is told of each change of the manifest file.
func (s *Sidecar) manifestChanged(manifestfile.Snapshot) {
	select {
	case s.changed <- struct{}{}:
	default:
	}
	s.mu.Lock()
	a := s.announce
	s.mu.Unlock()
	if a != nil {
		a.Changed()
	}
}

// startConnection starts what runs while a connection is paired: it announces the
// manifest, whatever an earlier refusal of it when the connection restarted, and again
// whenever the file changes. A pairing again replaces the running
// announcer with one that signs with the new key. Once the first announcement is
// answered the stream runner reads every record the console holds for the connection
// and, under pull, the feed.
func (s *Sidecar) startConnection(id string, restarted bool) {
	s.mu.Lock()
	if s.conn != nil {
		s.conn()
	}
	ctx, cancel := context.WithCancel(s.ctx)
	s.conn = cancel
	a := &announce.Announcer{
		Client: s.client, Store: s.store, Source: s.source, Show: s.show, Log: s.opts.Log, ConnectionID: id, AfterRestart: restarted,
		Peer: func() (console.Peer, error) { return s.peer(id) },
	}
	s.announce = a
	s.mu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		a.Run(ctx)
	}()
	rd := &stream.Runner{
		Client: s.client, Store: s.store, Ledger: s.store.Recipients(id), ConnectionID: id, Show: s.show,
		Peer:    func() (console.Peer, error) { return s.peer(id) },
		Applier: func() (*apply.Applier, error) { return s.applierFor(id), nil },
		Pull:    s.cfg.Transport == flags.Pull,
		Ready:   a.Ready(),
		Idle:    s.opts.FeedIdle,
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		rd.Run(ctx)
	}()
}

// peer reads the connection the sidecar speaks for from the store: the console's base,
// the sidecar's key and the console keys an answer is verified under.
func (s *Sidecar) peer(id string) (console.Peer, error) {
	c, ok := s.store.Connection(id)
	if !ok || len(c.OwnKey) != ed25519.PrivateKeySize || c.ConsoleBase == "" {
		return console.Peer{}, fmt.Errorf("the store holds no pairing for connection %s", id)
	}
	return console.Peer{
		Base: c.ConsoleBase, ConnectionID: id, Key: ed25519.PrivateKey(c.OwnKey),
		Ended: func() bool { cur, _ := s.store.Connection(id); return cur.KeyEnded },
		End: func() {
			_ = s.store.Update(id, func(cur *store.Connection) error {
				// Only the key that was answered is ended: a pairing since made another.
				if bytes.Equal(cur.OwnKey, c.OwnKey) {
					cur.KeyEnded = true
				}
				return nil
			})
		},
		Keys: func() sign.Keys {
			cur, _ := s.store.Connection(id)
			var keys sign.Keys
			for _, k := range cur.ConsoleKeys {
				keys = append(keys, ed25519.PublicKey(k))
			}
			return keys
		},
	}, nil
}

// Announced counts the announcements the sidecar sent that the console answered.
func (s *Sidecar) Announced() int {
	s.mu.Lock()
	a := s.announce
	s.mu.Unlock()
	if a == nil {
		return 0
	}
	return a.Announced()
}

// Wait blocks until the sidecar has stopped and returns what stopped it: nil for a
// stop that was asked for, an error for a pairing that was not made.
func (s *Sidecar) Wait() error {
	<-s.done
	return s.err
}

// Close stops the sidecar and everything it bound.
func (s *Sidecar) Close() error {
	s.cancel()
	s.closeLocal()
	if s.pushSrv != nil {
		_ = s.pushSrv.Close()
	}
	<-s.done
	return s.store.Close()
}

// pushService answers the endpoints the console sends to under push: `pair` through the
// pairing, and `apply`, `read_back` and `forget` through the apply loop of the
// connection the sidecar is paired to.
type pushService struct {
	pair.Service
	s *Sidecar
}

// applier returns the Applier of the connection the sidecar is paired to, made for each
// call so that it reads the manifest as it is now.
func (s *Sidecar) applier() (*apply.Applier, error) {
	id, ok := s.pairedConnection()
	if !ok {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("not paired"))
	}
	return s.applierFor(id), nil
}

// applierFor returns the Applier of connection id.
func (s *Sidecar) applierFor(id string) *apply.Applier {
	return apply.New(apply.Config{
		Ledger:    s.store.Recipients(id),
		Connector: s.Connector,
		Log:       s.opts.Log, ConnectionID: id,
		Stopping: s.ctx,
		Manifest: func() *v0_1.Manifest { return s.source.Current().Manifest },
		Approved: func() decode.Declared {
			c, _ := s.store.Connection(id)
			return c.ApprovedSteps
		},
	})
}

func (p pushService) Apply(ctx context.Context, req *connect.Request[v0_1.Apply]) (*connect.Response[v0_1.ApplyResult], error) {
	a, err := p.s.applier()
	if err != nil {
		return nil, err
	}
	return a.Service().Apply(ctx, req)
}

func (p pushService) ReadBack(ctx context.Context, req *connect.Request[v0_1.ReadBack]) (*connect.Response[v0_1.ReadBackResult], error) {
	a, err := p.s.applier()
	if err != nil {
		return nil, err
	}
	return a.Service().ReadBack(ctx, req)
}

func (p pushService) Forget(ctx context.Context, req *connect.Request[v0_1.Forget]) (*connect.Response[v0_1.ForgetResult], error) {
	a, err := p.s.applier()
	if err != nil {
		return nil, err
	}
	return a.Service().Forget(ctx, req)
}
