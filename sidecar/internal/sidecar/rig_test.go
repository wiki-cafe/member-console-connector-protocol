// SPDX-License-Identifier: Apache-2.0

package sidecar_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"membcons.dev/connector/pairing"
	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sidecar/internal/console"
	"membcons.dev/connector/sidecar/internal/eventlog"
	"membcons.dev/connector/sidecar/internal/flags"
	"membcons.dev/connector/sidecar/internal/pair"
	"membcons.dev/connector/sidecar/internal/sidecar"
	"membcons.dev/connector/sidecar/internal/store"
	"membcons.dev/connector/sidecar/internal/testconsole"
)

const connID = "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"

const manifestText = `{
  "protocol_version": "VERSION",
  "provider": "refapp",
  "display_name": "Reference application NAME",
  "classes": [],
  "max_read_back_page": 50,
  "identity": ["email"],
  "keys": [{"key": "refapp_editing", "display_name": "Editing", "recipient": "person", "kind": "switch", "while_off": "Read-only."}],
  "on_forget": {"value": "detach", "sentence": "The account stays without the person's name."}
}`

func manifestBody(version, name string) string {
	return strings.NewReplacer("VERSION", version, "NAME", name).Replace(manifestText)
}

// shown collects what the sidecar shows its operator.
type shown struct {
	mu    sync.Mutex
	lines []string
}

func (s *shown) show(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, strings.TrimSpace(sprintf(format, args...)))
}

func (s *shown) all() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.lines, "\n")
}

// logged collects what the sidecar logs.
type logged struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (l *logged) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logged) all() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// rig is one sidecar's files and the console it talks to.
type rig struct {
	t        *testing.T
	dir      string
	manifest string
	store    string
	console  *testconsole.Console
	shown    *shown
	logged   *logged
	now      time.Time
	secret   string
	sc       *sidecar.Sidecar
	// wait, when set, is the client's wait before a request is sent again.
	wait func(attempt int, retryAfter time.Duration) time.Duration
}

func (r *rig) waitFunc() func(int, time.Duration) time.Duration {
	if r.wait != nil {
		return r.wait
	}
	return func(int, time.Duration) time.Duration { return 10 * time.Millisecond }
}

func newRig(t *testing.T) *rig {
	t.Helper()
	dir := t.TempDir()
	c, err := testconsole.New(connID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	r := &rig{
		t: t, dir: dir, manifest: filepath.Join(dir, "manifest.json"), store: filepath.Join(dir, "store.json"),
		console: c, shown: &shown{}, logged: &logged{}, now: time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC), secret: "A0CDE1GHJK",
	}
	r.writeManifest(manifestBody("0.1", ""))
	return r
}

func (r *rig) writeManifest(body string) {
	r.t.Helper()
	// Replaced by a rename: a file written in place can be read while it is empty.
	tmp := r.manifest + ".tmp"
	if err := os.WriteFile(tmp, []byte(body), 0o600); err != nil {
		r.t.Fatal(err)
	}
	if err := os.Rename(tmp, r.manifest); err != nil {
		r.t.Fatal(err)
	}
}

// args builds a command line for the rig.
func (r *rig) args(transport string, more ...string) []string {
	base := []string{"--transport", transport, "--manifest", r.manifest, "--store", r.store,
		"--listen", "127.0.0.1:0", "--connector", "127.0.0.1:9"}
	if transport == flags.Push {
		base = append(base, "--push-listen", "127.0.0.1:0")
	}
	return append(base, more...)
}

func (r *rig) options(args []string) sidecar.Options {
	r.t.Helper()
	cfg, err := flags.Parse(args, strings.NewReader(""), io.Discard)
	if err != nil {
		r.t.Fatalf("flags: %v", err)
	}
	return sidecar.Options{
		Config: cfg, Show: r.shown.show, Log: eventlog.New(r.logged),
		Console: &console.Client{
			HTTP: r.console.HTTP,
			Wait: r.waitFunc(),
		},
		Now:          func() time.Time { return r.now },
		Secret:       func() (string, error) { return r.secret, nil },
		ManifestPoll: 10 * time.Millisecond,
		FeedIdle:     10 * time.Millisecond,
	}
}

// start runs a sidecar and stops it with the test.
func (r *rig) start(args ...string) *sidecar.Sidecar {
	r.t.Helper()
	sc, err := sidecar.Start(context.Background(), r.options(args))
	if err != nil {
		r.t.Fatalf("start: %v", err)
	}
	r.sc = sc
	r.t.Cleanup(func() { _ = sc.Close() })
	return sc
}

// localURL is the local interface's address.
func localURL(sc *sidecar.Sidecar, path string) string {
	return "http://" + sc.LocalAddrs[0] + path
}

func pushURL(sc *sidecar.Sidecar, path string) string { return "http://" + sc.PushAddr + path }

func getJSON(t *testing.T, method, url string) (int, pair.View, string) {
	t.Helper()
	req, _ := http.NewRequest(method, url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var v pair.View
	_ = json.Unmarshal(raw, &v)
	return resp.StatusCode, v, string(raw)
}

// pairKey is a console key for a push pairing and the proof it makes of a secret.
type pairKey struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

func newPairKey(t *testing.T) pairKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pairKey{priv: priv, pub: pub}
}

func (k pairKey) proof(t *testing.T, secret string) string {
	t.Helper()
	key, err := pairing.DeriveKey(secret, connID)
	if err != nil {
		t.Fatal(err)
	}
	return pairing.CallerProof(key, k.pub, connID)
}

// callPair makes the push `pair` call and returns the status and the answer.
func (r *rig) callPair(sc *sidecar.Sidecar, k pairKey, proof, base string) (int, *v0_1.PairResult) {
	r.t.Helper()
	body := testconsole.PairBody(connID, pairing.EncodeKey(k.pub), proof, base)
	status, _, raw, err := r.console.Call(context.Background(), pushURL(sc, "/connectors/pair"), connID, k.priv, body)
	if err != nil {
		r.t.Fatal(err)
	}
	if len(raw) == 0 {
		return status, nil
	}
	var res v0_1.PairResult
	if err := decode.Unmarshal(raw, &res); err != nil {
		r.t.Fatalf("answer %s: %v", raw, err)
	}
	return status, &res
}

// sidecarKey reads the public key a pairing in progress answers with.
func (r *rig) sidecarKey() ed25519.PublicKey {
	r.t.Helper()
	// A sidecar that runs holds the store: its pending key is read from the file.
	s, err := store.Open(r.store)
	if errors.Is(err, store.ErrLocked) {
		s, err = store.Peek(r.store)
	} else if err == nil {
		defer s.Close()
	}
	if err != nil {
		r.t.Fatal(err)
	}
	k, err := s.PendingKey()
	if err != nil {
		r.t.Fatal(err)
	}
	return k.Public().(ed25519.PublicKey)
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// pairPush makes a code, pairs a console key under it and returns the key.
func (r *rig) pairPush(sc *sidecar.Sidecar) pairKey {
	r.t.Helper()
	if _, _, raw := getJSON(r.t, http.MethodPost, localURL(sc, "/pairing")); !strings.Contains(raw, "live") {
		r.t.Fatalf("no code: %s", raw)
	}
	k := r.consoleKey()
	r.console.SetConnectorKey(r.sidecarKey())
	_, res := r.callPair(sc, k, k.proof(r.t, r.secret), r.console.Base())
	if res == nil || res.Outcome != decode.PairPaired {
		r.t.Fatalf("not paired: %+v", res)
	}
	return k
}

var _ = v0_1.Version

// sidecarKeyAfterRepair makes the pending key a --repair pairing will use and returns
// its public key: the store makes it when it is asked and keeps it until the pairing.
func (r *rig) sidecarKeyAfterRepair() ed25519.PublicKey { return r.sidecarKey() }

// freePort returns a port nothing listens on.
func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	return port
}

// assertFree fails when something listens on the port.
func assertFree(t *testing.T, port string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Errorf("the port %s is bound: %v", port, err)
		return
	}
	ln.Close()
}

// writePair writes a self-signed certificate and its key as PEM files.
func writePair(t *testing.T, dir, name string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	certFile, keyFile = filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// consoleKey is the key the console pairs with, the one it signs its answers by.
func (r *rig) consoleKey() pairKey { return pairKey{priv: r.console.Key, pub: r.console.Pub()} }

// pairBodyFor makes the body of a push `pair` call.
func pairBodyFor(k pairKey, proof, base string) *v0_1.Pair {
	return testconsole.PairBody(connID, pairing.EncodeKey(k.pub), proof, base)
}
