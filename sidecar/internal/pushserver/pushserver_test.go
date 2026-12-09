// SPDX-License-Identifier: Apache-2.0

package pushserver_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"membcons.dev/connector/protocol/v0_1/connectapi"
	"membcons.dev/connector/sidecar/internal/pair"
	"membcons.dev/connector/sidecar/internal/pushserver"
	"membcons.dev/connector/sidecar/internal/store"
	"membcons.dev/connector/sign"
)

type fakeAddr string

func (a fakeAddr) Network() string { return "tcp" }
func (a fakeAddr) String() string  { return string(a) }

// fromPeer is a connection that says it came from addr.
type fromPeer struct {
	net.Conn
	addr string
}

func (c fromPeer) RemoteAddr() net.Addr { return fakeAddr(c.addr) }

// pipeListener hands out the server ends of pipes.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *pipeListener) Close() error   { close(l.done); return nil }
func (l *pipeListener) Addr() net.Addr { return fakeAddr("127.0.0.1:1") }

func TestAPlainConnectionIsServedOnlyFromALoopbackPrivateOrSharedPeer(t *testing.T) {
	cases := map[string]bool{
		"203.0.113.7:5000":          false,
		"127.0.0.1:5000":            true,
		"10.0.0.5:5000":             true,
		"172.16.0.1:5000":           true,
		"192.168.1.2:5000":          true,
		"100.64.0.1:5000":           true,
		"100.128.0.1:5000":          false,
		"[fd00::1]:5000":            true,
		"[::1]:5000":                true,
		"[2001:db8::1]:5000":        false,
		"[::ffff:192.168.1.2]:5000": true,
		"[::ffff:203.0.113.7]:5000": false,
		"not an address":            false,
	}
	for addr, want := range cases {
		if got := pushserver.AllowedPeer(fakeAddr(addr)); got != want {
			t.Errorf("%s: %v, want %v", addr, got, want)
		}
	}
}

func TestAPlainConnectionFromAPublicPeerIsClosedBeforeARequestIsReadAndOthersAreServed(t *testing.T) {
	ln := &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) })
	srv := pushserver.Serve(ln, h, pushserver.Files{}, nil)
	defer srv.Close()

	dial := func(peer string) net.Conn {
		client, server := net.Pipe()
		ln.conns <- fromPeer{Conn: server, addr: peer}
		return client
	}

	// The public peer's connection is closed with no request sent.
	c := dial("203.0.113.7:4000")
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := c.Read(make([]byte, 1)); err != io.EOF && err != io.ErrClosedPipe || n != 0 {
		t.Errorf("a public peer: read %d, %v", n, err)
	}
	c.Close()

	for _, peer := range []string{"127.0.0.1:4000", "10.0.0.5:4000", "100.64.0.1:4000", "[fd00::1]:4000", "[::ffff:192.168.1.2]:4000"} {
		c := dial(peer)
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		go func() {
			_, _ = c.Write([]byte("POST /connectors/pair HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n"))
		}()
		buf := make([]byte, 12)
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "HTTP/1.1 418" {
			t.Errorf("%s: %q, %v", peer, buf, err)
		}
		c.Close()
	}
}

// writeCert writes a certificate named name and its key under files and returns the
// bytes of each, so a test can write them separately.
func makePair(t *testing.T, name string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
}

func served(t *testing.T, addr string) string {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0].Subject.CommonName
}

func TestARenewedPairIsServedAtTheNextHandshakeAndTheOldOneWhileOnlyOneFileChanged(t *testing.T) {
	dir := t.TempDir()
	files := pushserver.Files{Cert: filepath.Join(dir, "c.pem"), Key: filepath.Join(dir, "k.pem")}
	oldC, oldK := makePair(t, "old")
	newC, newK := makePair(t, "new")
	write := func(path string, b []byte) {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(files.Cert, oldC)
	write(files.Key, oldK)
	initial, err := pushserver.LoadPair(files.Cert, files.Key)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := pushserver.Listen("127.0.0.1:0", http.NotFoundHandler(), files, initial)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	if got := served(t, srv.Addr()); got != "old" {
		t.Fatalf("%q", got)
	}
	// Only the certificate file changed: the old pair is served.
	write(files.Cert, newC)
	if got := served(t, srv.Addr()); got != "old" {
		t.Errorf("a certificate that does not match its key was served: %q", got)
	}
	// The key follows, and the new pair is served with no restart.
	write(files.Key, newK)
	if got := served(t, srv.Addr()); got != "new" {
		t.Errorf("the renewed pair is not served: %q", got)
	}
}

func TestAConnectionAlreadyOpenKeepsItsPair(t *testing.T) {
	dir := t.TempDir()
	files := pushserver.Files{Cert: filepath.Join(dir, "c.pem"), Key: filepath.Join(dir, "k.pem")}
	oldC, oldK := makePair(t, "old")
	newC, newK := makePair(t, "new")
	_ = os.WriteFile(files.Cert, oldC, 0o600)
	_ = os.WriteFile(files.Key, oldK, 0o600)
	initial, _ := pushserver.LoadPair(files.Cert, files.Key)
	srv, err := pushserver.Listen("127.0.0.1:0", http.NotFoundHandler(), files, initial)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	open, err := tls.Dial("tcp", srv.Addr(), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	_ = os.WriteFile(files.Cert, newC, 0o600)
	_ = os.WriteFile(files.Key, newK, 0o600)
	if got := open.ConnectionState().PeerCertificates[0].Subject.CommonName; got != "old" {
		t.Errorf("%q", got)
	}
	if got := served(t, srv.Addr()); got != "new" {
		t.Errorf("%q", got)
	}
}

// A certificate file that holds a chain, the leaf and then the intermediate that signed
// it, is served whole, so a client that trusts the root alone verifies it.
func TestACertificateChainFileIsServedWholeToAClientThatTrustsTheRootAlone(t *testing.T) {
	newCA := func(tmpl *x509.Certificate, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if parent == nil {
			parent, parentKey = tmpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	span := func(n int64, ca bool) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: "test"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		}
	}
	root, rootKey, _ := newCA(span(1, true), nil, nil)
	inter, interKey, interPEM := newCA(span(2, true), root, rootKey)
	leafTmpl := span(3, false)
	leafTmpl.Subject = pkix.Name{}
	leafTmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	leafTmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	_, leafKey, leafPEM := newCA(leafTmpl, inter, interKey)
	kb, _ := x509.MarshalECPrivateKey(leafKey)

	dir := t.TempDir()
	files := pushserver.Files{Cert: filepath.Join(dir, "c.pem"), Key: filepath.Join(dir, "k.pem")}
	if err := os.WriteFile(files.Cert, append(leafPEM, interPEM...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(files.Key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
	initial, err := pushserver.LoadPair(files.Cert, files.Key)
	if err != nil {
		t.Fatalf("a chain file does not load: %v", err)
	}
	srv, err := pushserver.Listen("127.0.0.1:0", http.NotFoundHandler(), files, initial)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(root)
	conn, err := tls.Dial("tcp", srv.Addr(), &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("a client that trusts the root alone does not verify the chain: %v", err)
	}
	defer conn.Close()
	if n := len(conn.ConnectionState().PeerCertificates); n != 2 {
		t.Errorf("the listener served %d certificates, want the leaf and the intermediate", n)
	}
}

// A connection with no key of its own that is asked by a console key it dropped does
// not answer `code_proved_twice` under the key of the code it makes: the key of a code
// not yet proved is bound to no connection, and no rule lets it sign such an answer. The
// call is answered 503, as for a connector whose key was ended.
func TestAnAnswerToADroppedKeyIsNotSignedUnderTheKeyOfACodeBeingProved(t *testing.T) {
	const connection = "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"
	dropped, droppedPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Update(connection, func(c *store.Connection) error {
		c.Transport, c.DroppedKeys = "push", [][]byte{dropped}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetActive(connection); err != nil {
		t.Fatal(err)
	}
	push := &pair.Push{Store: s}
	if err := push.Start(false); err != nil {
		t.Fatal(err)
	}
	if _, err := push.MakeCode(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(pushserver.Handler(push, connectapi.UnimplementedService{}))
	defer srv.Close()

	body := `{"protocol_version":"0.1","connection_id":"` + connection + `","op":"read_back"}`
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/connectors/read_back", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	h, err := sign.SignMessage([]ed25519.PrivateKey{droppedPriv}, connection, "msg_1", time.Now(), []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("webhook-id", h.ID)
	req.Header.Set("webhook-timestamp", h.Timestamp)
	req.Header.Set("webhook-signature", h.Signature)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	got, _ := io.ReadAll(res.Body)
	if res.Header.Get("webhook-signature") != "" || strings.Contains(string(got), "code_proved_twice") {
		t.Fatalf("an answer signed under a key bound to no connection: status %d, %s", res.StatusCode, got)
	}
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503, which the console reads as no answer: %s", res.StatusCode, got)
	}
}
