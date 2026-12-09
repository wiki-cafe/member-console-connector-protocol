// SPDX-License-Identifier: Apache-2.0

// Package pushserver serves the endpoints the console sends to under push, on the
// address in `--push-listen`, apart from the local interface. It serves no part of the
// local interface.
package pushserver

import (
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"membcons.dev/connector/protocol/v0_1/connectapi"
	"membcons.dev/connector/protocol/v0_1/envelope"
	"membcons.dev/connector/sidecar/internal/pair"
	"membcons.dev/connector/sign"
)

// operations are the endpoints a push connector serves, by the last segment of the path.
var operations = map[string]bool{"pair": true, "apply": true, "read_back": true, "forget": true}

// Handler answers the console's calls with the checks of the envelope package. It
// answers each operation at any request path that ends in `/connectors/<op>`, so a
// proxy that keeps a push address's path reaches it, and the checks hold each body to
// the operation the path names.
func Handler(push *pair.Push, svc connectapi.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, ok := operationPath(r.URL.Path)
		if !ok {
			http.NotFound(w, r)
			return
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path, r2.URL.RawPath = path, ""
		v, vkey := push.Verifying()
		forPair := path == "/connectors/pair"
		mux := http.NewServeMux()
		envelope.Mount(mux, envelope.Config{
			ConnectionID: v.Pairing().ConnectionID,
			Keys:         func() sign.Keys { return v.PinnedKeys() },
			Gate:         v.Classify,
			// The connection's key was ended by `key_replaced` and signs no answer: a call
			// whose signature verifies reaches no handler and is met as a connector that
			// cannot answer is. One whose signature does not verify is refused as on any
			// connector.
			KeyEnded: func() bool { return !forPair && push.KeyEnded() },
			SigningKeys: func() []ed25519.PrivateKey {
				if forPair {
					// The answer to `pair` is signed by the key of the verifier that handled it,
					// not by the key of a code made since.
					return []ed25519.PrivateKey{vkey}
				}
				// A connection with no key of its own signs no answer: the envelope then answers
				// with HTTP status 503, as for a connector whose key was ended, which the
				// console reads as no answer.
				if key := push.SigningKey(false); key != nil {
					return []ed25519.PrivateKey{key}
				}
				return nil
			},
		}, svc)
		mux.ServeHTTP(w, r2)
	})
}

// operationPath returns `/connectors/<op>` when path ends in it for an operation a
// push connector serves.
func operationPath(path string) (string, bool) {
	i := strings.LastIndex(path, "/connectors/")
	if i < 0 {
		return "", false
	}
	tail := path[i:]
	if !operations[strings.TrimPrefix(tail, "/connectors/")] {
		return "", false
	}
	return tail, true
}

// Server is the push listener.
type Server struct {
	srv *http.Server
	ln  net.Listener
	// TLS is true when the listener serves HTTPS.
	TLS bool
}

// Files name the PEM files of the listener's certificate chain and private key. Both
// are empty for a listener that serves plain HTTP.
type Files struct{ Cert, Key string }

// Listen binds addr and serves h: over HTTPS from the files when they are given, and
// otherwise in plain HTTP to the peers AllowedPeer names. initial is the pair the files
// held when the sidecar started, served until a changed pair loads.
func Listen(addr string, h http.Handler, files Files, initial *tls.Certificate) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return Serve(ln, h, files, initial), nil
}

// Serve serves h on ln. The server ends with Close.
func Serve(ln net.Listener, h http.Handler, files Files, initial *tls.Certificate) *Server {
	s := &Server{ln: ln, TLS: files.Cert != ""}
	s.srv = &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		// A peer that sends a body slowly, or holds a connection idle, does not hold it
		// for good. The console's push waits ten seconds. An apply is answered after the
		// connector's code has answered, which takes up to its 30 second client timeout,
		// so the write timeout is far above it.
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 2 * time.Minute,
		IdleTimeout:  time.Minute,
		ErrorLog:     log.New(io.Discard, "", 0),
	}
	if s.TLS {
		r := &Reloader{Files: files, last: initial}
		s.srv.TLSConfig = &tls.Config{GetCertificate: r.GetCertificate, MinVersion: tls.VersionTLS12}
		go func() { _ = s.srv.ServeTLS(ln, "", "") }() // ends with Close
	} else {
		go func() { _ = s.srv.Serve(PeerListener(ln, AllowedPeer)) }() // ends with Close
	}
	return s
}

// Addr is the address the listener is bound to.
func (s *Server) Addr() string { return s.ln.Addr().String() }

// Close stops the listener.
func (s *Server) Close() error { return s.srv.Close() }

// LoadPair loads the certificate chain and private key of the two PEM files and refuses a
// pair that does not match, before anything is bound.
func LoadPair(certFile, keyFile string) (*tls.Certificate, error) {
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("--tls-cert and --tls-key do not load together: %w", err)
	}
	return &c, nil
}

// Reloader serves the certificate pair of two files, reading both again at each TLS
// handshake that presents a certificate. It serves the last pair that loaded until a
// changed pair loads together: a certificate file renewed before its key, or the other
// way round, leaves the old pair in use. A connection already open keeps the pair it
// began with.
type Reloader struct {
	Files Files

	mu   sync.Mutex
	last *tls.Certificate
}

// GetCertificate is the tls.Config callback.
func (r *Reloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, err := tls.LoadX509KeyPair(r.Files.Cert, r.Files.Key); err == nil {
		r.last = &c
	}
	if r.last == nil {
		return nil, errors.New("pushserver: no certificate pair has loaded")
	}
	return r.last, nil
}

// carrierGradeNAT is the shared address space of RFC 6598.
var carrierGradeNAT = netip.MustParsePrefix("100.64.0.0/10")

// AllowedPeer reports whether a plain HTTP connection from addr is served: a loopback
// address, one private under RFC 1918 or RFC 4193, or one shared under RFC 6598. An
// IPv4-mapped IPv6 address is read as its IPv4 address.
func AllowedPeer(addr net.Addr) bool {
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return false
	}
	ip := ap.Addr().Unmap().WithZone("")
	return ip.IsLoopback() || ip.IsPrivate() || carrierGradeNAT.Contains(ip)
}

// PeerListener wraps ln so that a connection whose peer allow refuses is closed before
// a request is read from it.
func PeerListener(ln net.Listener, allow func(net.Addr) bool) net.Listener {
	return peerListener{Listener: ln, allow: allow}
}

type peerListener struct {
	net.Listener
	allow func(net.Addr) bool
}

func (l peerListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.allow(c.RemoteAddr()) {
			return c, nil
		}
		_ = c.Close()
	}
}
