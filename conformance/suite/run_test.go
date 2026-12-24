// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"membcons.dev/connector/pairing"
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/connectapi"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/protocol/v0_1/envelope"
	"membcons.dev/connector/sign"
)

// trustedAuthority is the authority SSL_CERT_FILE names for the whole test run. Go
// reads the variable when it first loads the system pool, so it is set before any
// test runs.
var trustedAuthority *Authority

func TestMain(m *testing.M) {
	if url := os.Getenv(helperDriverEnv); url != "" {
		// The test binary run again as the driver program of a test of --driver.
		os.Exit(helperDriver(url))
	}
	dir, err := os.MkdirTemp("", "membcons-suite-test")
	if err != nil {
		log.Fatal(err)
	}
	trustedAuthority, err = NewAuthority("the author's authority", time.Now())
	if err != nil {
		log.Fatal(err)
	}
	file := filepath.Join(dir, "authority.pem")
	if err := os.WriteFile(file, trustedAuthority.PEM, 0o600); err != nil {
		log.Fatal(err)
	}
	empty := filepath.Join(dir, "none")
	if err := os.Mkdir(empty, 0o700); err != nil {
		log.Fatal(err)
	}
	// A run that names no --ca-dir keeps its authority in the user's data directory,
	// which a test never touches.
	home := filepath.Join(dir, "home")
	os.Setenv("HOME", home)
	os.Setenv("XDG_DATA_HOME", filepath.Join(home, ".local", "share"))
	os.Setenv("LocalAppData", filepath.Join(home, "AppData", "Local"))
	os.Setenv("SSL_CERT_FILE", file)
	os.Setenv("SSL_CERT_DIR", empty)
	// Most of a run against a reference connector is waiting, and two cases wait five
	// minutes, so the runs go side by side: the default of one per processor would queue
	// the last of them past the ten minutes a test binary has by default.
	if err := flag.Set("test.parallel", "32"); err != nil {
		log.Fatal(err)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func sampleManifest(t *testing.T, classes ...string) *v0_1.Manifest {
	t.Helper()
	raw, err := os.ReadFile("../../spec/sample-manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	m, err := decode.Manifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	m.Classes = classes
	return m
}

// testConnector is a push connector built from the repository's helpers.
type testConnector struct {
	srv      *httptest.Server
	key      ed25519.PrivateKey
	v        *pairing.Verifier
	secret   string
	manifest *v0_1.Manifest
	caFile   string
	hits     atomic.Int32

	mu          sync.Mutex
	consoleBase string
	announced   int
}

func newTestConnector(t *testing.T, issuer *Authority, manifest *v0_1.Manifest, caFile string) *testConnector {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v, err := pairing.NewVerifier(priv, pairing.Pairing{})
	if err != nil {
		t.Fatal(err)
	}
	secret, err := pairing.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.NewCode(time.Now(), secret); err != nil {
		t.Fatal(err)
	}
	tc := &testConnector{key: priv, v: v, secret: secret, manifest: manifest, caFile: caFile}
	cert, err := issuer.Issue("127.0.0.1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tc.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tc.hits.Add(1)
		mux := http.NewServeMux()
		envelope.Mount(mux, envelope.Config{
			ConnectionID: v.Pairing().ConnectionID,
			Keys:         v.PinnedKeys,
			Gate:         v.Classify,
			SigningKeys:  func() []ed25519.PrivateKey { return []ed25519.PrivateKey{priv} },
		}, connectorService{tc: tc})
		mux.ServeHTTP(w, r)
	}))
	tc.srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	tc.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	tc.srv.StartTLS()
	t.Cleanup(tc.srv.Close)
	return tc
}

func (tc *testConnector) base() string {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	return tc.consoleBase
}

func (tc *testConnector) announces() int {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	return tc.announced
}

// announce posts the manifest to the console base the pair call carried, as a push
// connector does once paired.
func (tc *testConnector) announce(id, base string) {
	pem, err := waitForFile(tc.caFile)
	if err != nil {
		return
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}, Timeout: 5 * time.Second}
	body, err := decode.Marshal(&v0_1.Announce{
		ProtocolVersion: v0_1.Version, ConnectionId: id, Op: decode.OpAnnounce, Manifest: tc.manifest,
	})
	if err != nil {
		return
	}
	for i := 0; i < 40; i++ {
		h, err := sign.SignMessage([]ed25519.PrivateKey{tc.key}, id, fmt.Sprintf("ann_%d", i), time.Now(), body)
		if err != nil {
			return
		}
		req, err := http.NewRequest(http.MethodPost, base+v0_1.PathManifest, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("webhook-id", h.ID)
		req.Header.Set("webhook-timestamp", h.Timestamp)
		req.Header.Set("webhook-signature", h.Signature)
		resp, err := client.Do(req)
		if err == nil {
			ok := resp.StatusCode == http.StatusOK
			resp.Body.Close()
			if ok {
				tc.mu.Lock()
				tc.announced++
				tc.mu.Unlock()
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func waitForFile(path string) ([]byte, error) {
	for i := 0; i < 100; i++ {
		if b, err := os.ReadFile(path); err == nil && len(b) > 0 {
			return b, nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return nil, errors.New("no file")
}

type connectorService struct {
	connectapi.UnimplementedService
	tc *testConnector
}

func (s connectorService) Pair(_ context.Context, req *connect.Request[v0_1.Pair]) (*connect.Response[v0_1.PairResult], error) {
	m := req.Msg
	r := s.tc.v.Handle(time.Now(), m.ConnectionId, m.CallerKey, m.Proof, m.ConsoleBase)
	out := &v0_1.PairResult{Outcome: string(r.Outcome)}
	if r.Outcome == pairing.OutcomePaired {
		out.AnswerKey, out.AnswerProof, out.Manifest = r.AnswerKey, r.AnswerProof, s.tc.manifest
	}
	if r.Pin != nil {
		s.tc.mu.Lock()
		s.tc.consoleBase = r.ConsoleBase
		s.tc.mu.Unlock()
		go s.tc.announce(r.ConnectionID, r.ConsoleBase)
	}
	return connect.NewResponse(out), nil
}

// consoleAt listens for the console and returns the listener with the public URL
// that reaches it, with a path so the base's path is exercised.
func consoleAt(t *testing.T) (net.Listener, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln, "https://" + ln.Addr().String() + "/console"
}

func pushConfig(t *testing.T, tc *testConnector, public string) Config {
	t.Helper()
	return Config{
		Transport: Push, Address: tc.srv.URL, Code: pairing.ShowSecret(tc.secret), PublicURL: public,
		CAOut: filepath.Join(t.TempDir(), "console-ca.pem"), PairTimeout: 5 * time.Second,
	}
}

func registryOf(t *testing.T, cases ...Case) *Registry {
	t.Helper()
	r := NewRegistry()
	for _, c := range cases {
		if err := r.Add(c); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func outcomes(rep Report) map[string]Result {
	m := map[string]Result{}
	for _, r := range rep.Results {
		m[r.ID] = r
	}
	return m
}

// A push connector whose certificate an authority in SSL_CERT_FILE issued is
// paired; a push connector announces to the console_base the suite sent.
func TestPushConnectorFromTrustedAuthorityPairsAndAnnouncesToTheConsoleBase(t *testing.T) {
	tc := newTestConnector(t, trustedAuthority, sampleManifest(t, "lifecycle"), "")
	ln, public := consoleAt(t)
	cfg := pushConfig(t, tc, public)
	tc.caFile = cfg.CAOut
	var seen string
	reg := registryOf(t, Case{
		ID: "connector-pairing/paired", Group: ConnectorPairing,
		Run: func(c *T) error {
			deadline := time.Now().Add(5 * time.Second)
			for c.Console.Announces() == 0 {
				if time.Now().After(deadline) {
					return errors.New("the connector announced nothing at the console base")
				}
				time.Sleep(10 * time.Millisecond)
			}
			seen = c.Console.Manifest().GetProvider()
			return nil
		},
	})
	rep, err := Run(context.Background(), cfg, Options{Registry: reg, Listener: ln})
	if err != nil {
		t.Fatal(err)
	}
	if got := outcomes(rep)["connector-pairing/paired"]; got.Outcome != Passed {
		t.Fatalf("outcome = %+v", got)
	}
	if rep.ExitCode() != 0 {
		t.Fatalf("exit code = %d", rep.ExitCode())
	}
	if tc.base() != public {
		t.Errorf("the connector took console_base %q, want %q", tc.base(), public)
	}
	if tc.announces() == 0 {
		t.Error("the announcement never reached the console under its base's path")
	}
	if seen == "" || rep.ConnectorVersion != "0.1" || rep.ProtocolVersion != "0.1" || rep.Transport != Push {
		t.Errorf("report = %+v, manifest provider %q", rep, seen)
	}
	if len(tc.v.PinnedKeys()) != 1 {
		t.Error("the connector pinned no console key")
	}
}

// A push connector whose certificate no trusted authority issued is sent no
// request, every case that needs a paired connector is reported failed, and the
// run exits 1.
func TestPushConnectorFromUntrustedAuthorityIsSentNoRequest(t *testing.T) {
	stranger, err := NewAuthority("a stranger", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tc := newTestConnector(t, stranger, sampleManifest(t), "")
	ln, public := consoleAt(t)
	reg := registryOf(t,
		Case{ID: "connector-pairing/needs-pairing", Group: ConnectorPairing, Run: okRun},
		Case{ID: "connector-obligations/needs-a-class", Group: ConnectorObligations, Class: "usage", Run: okRun},
		Case{ID: "protocol-versions/needs-no-pairing", Group: ProtocolVersions, NoPairing: true, Run: okRun},
	)
	rep, err := Run(context.Background(), pushConfig(t, tc, public), Options{Registry: reg, Listener: ln})
	if err != nil {
		t.Fatal(err)
	}
	if n := tc.hits.Load(); n != 0 {
		t.Fatalf("the connector received %d requests", n)
	}
	got := outcomes(rep)
	for _, id := range []string{"connector-pairing/needs-pairing", "connector-obligations/needs-a-class"} {
		if got[id].Outcome != Failed {
			t.Errorf("%s = %+v, want failed and never skipped", id, got[id])
		}
		if got[id].Capability == "" || !strings.Contains(got[id].Message, "pairing") {
			t.Errorf("%s does not say pairing failed: %+v", id, got[id])
		}
	}
	if got["protocol-versions/needs-no-pairing"].Outcome != Passed {
		t.Errorf("a case that needs no pairing = %+v", got["protocol-versions/needs-no-pairing"])
	}
	if rep.ExitCode() != 1 {
		t.Errorf("exit code = %d, want 1", rep.ExitCode())
	}
}

// Under push a case that needs a live code after the code the suite holds has
// ended names the case and reads a further code from standard input, and is
// reported failed when none comes.
func TestPushCaseNeedingALiveCodeReadsFurtherCodeFromStandardInput(t *testing.T) {
	needs := Case{
		ID: "connector-pairing/needs-a-live-code", Group: ConnectorPairing,
		Run: func(c *T) error {
			s, err := c.Codes.Live(c.Ctx, c.ID)
			if err != nil {
				return err
			}
			if s != "A0CDE1GHJK" {
				return fmt.Errorf("secret = %q", s)
			}
			return nil
		},
	}
	t.Run("a further code comes", func(t *testing.T) {
		tc := newTestConnector(t, trustedAuthority, sampleManifest(t), "")
		ln, public := consoleAt(t)
		var prompt bytes.Buffer
		rep, err := Run(context.Background(), pushConfig(t, tc, public), Options{
			Registry: registryOf(t, needs), Listener: ln, Stdin: strings.NewReader("a0cde-1ghjk\n"), Stderr: &prompt,
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := outcomes(rep)[needs.ID]; got.Outcome != Passed {
			t.Fatalf("outcome = %+v", got)
		}
		if !strings.Contains(prompt.String(), needs.ID) {
			t.Errorf("the case was not named when the code was asked for: %q", prompt.String())
		}
	})
	t.Run("an empty line in place of a code", func(t *testing.T) {
		tc := newTestConnector(t, trustedAuthority, sampleManifest(t), "")
		ln, public := consoleAt(t)
		rep, err := Run(context.Background(), pushConfig(t, tc, public), Options{
			Registry: registryOf(t, needs), Listener: ln, Stdin: strings.NewReader("\n"),
		})
		if err != nil {
			t.Fatal(err)
		}
		got := outcomes(rep)[needs.ID]
		if got.Outcome != Failed || !strings.Contains(got.Message, ErrNoCode.Error()) {
			t.Fatalf("outcome = %+v", got)
		}
		if rep.ExitCode() != 1 {
			t.Errorf("exit code = %d", rep.ExitCode())
		}
	})
}

func TestCodesReadOneLineAtATimeAndRefuseAnythingThatIsNoCode(t *testing.T) {
	var prompt bytes.Buffer
	c, err := NewCodes("", strings.NewReader("not a code\nAB0CD-1GHJK\n"), &prompt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Live(context.Background(), "x/one"); !errors.Is(err, ErrNoCode) {
		t.Fatalf("a line that is no code gave %v", err)
	}
	s, err := c.Live(context.Background(), "x/two")
	if err != nil || s != "AB0CD1GHJK" {
		t.Fatalf("Live() = %q, %v", s, err)
	}
	if s2, _ := c.Live(context.Background(), "x/three"); s2 != s {
		t.Error("a live code was read again from standard input")
	}
	c.Ended()
	if _, err := c.Live(context.Background(), "x/four"); !errors.Is(err, ErrNoCode) {
		t.Fatalf("after the end of input: %v", err)
	}
	if _, err := NewCodes("AB0CU-1GHJK", nil, nil); err == nil {
		t.Error("a code with a U was accepted")
	}
}

func TestRunLoopSkipsAnUndeclaredClassAndRunsGroupsToTheEnd(t *testing.T) {
	tc := newTestConnector(t, trustedAuthority, sampleManifest(t, "lifecycle"), "")
	ln, public := consoleAt(t)
	var order []string
	var mu sync.Mutex
	record := func(c *T) error {
		mu.Lock()
		order = append(order, c.ID)
		mu.Unlock()
		return nil
	}
	reg := registryOf(t,
		Case{ID: "protocol-personal-data/last", Group: ProtocolPersonalData, Run: record},
		Case{ID: "connector-pairing/fails", Group: ConnectorPairing, Run: func(c *T) error {
			_ = record(c)
			c.Record([]byte("sent"), []byte("received"))
			return errors.New("accepted what it must refuse")
		}},
		Case{ID: "connector-pairing/panics", Group: ConnectorPairing, Run: func(*T) error { panic("boom") }},
		Case{ID: "connector-pairing/still-runs", Group: ConnectorPairing, Run: record},
		Case{ID: "connector-obligations/usage", Group: ConnectorObligations, Class: "usage", Run: func(*T) error {
			t.Error("a case of an undeclared class ran")
			return nil
		}},
		Case{ID: "connector-obligations/lifecycle", Group: ConnectorObligations, Class: "lifecycle", Run: record},
		Case{ID: "connector-obligations/forget", Group: ConnectorObligations, Run: record},
	)
	rep, err := Run(context.Background(), pushConfig(t, tc, public), Options{Registry: reg, Listener: ln})
	if err != nil {
		t.Fatal(err)
	}
	got := outcomes(rep)
	if g := got["connector-obligations/usage"]; g.Outcome != Skipped || g.Class != "usage" {
		t.Errorf("undeclared class = %+v", g)
	}
	if g := got["connector-pairing/fails"]; g.Outcome != Failed || g.MessageSent != "sent" || g.AnswerReceived != "received" || g.Capability != "connector-pairing" {
		t.Errorf("failure = %+v", g)
	}
	if g := got["connector-pairing/panics"]; g.Outcome != Failed || !strings.Contains(g.Message, "boom") {
		t.Errorf("panic = %+v", g)
	}
	for _, id := range []string{"connector-pairing/still-runs", "connector-obligations/lifecycle", "connector-obligations/forget", "protocol-personal-data/last"} {
		if got[id].Outcome != Passed {
			t.Errorf("%s = %+v, want passed", id, got[id])
		}
	}
	want := "connector-pairing/fails connector-pairing/still-runs connector-obligations/lifecycle connector-obligations/forget protocol-personal-data/last"
	if strings.Join(order, " ") != want {
		t.Errorf("order = %v", order)
	}
	if rep.ExitCode() != 1 {
		t.Errorf("exit code = %d", rep.ExitCode())
	}
}

func TestReportLeavesOutThePairingCodeAndThePrivateKey(t *testing.T) {
	tc := newTestConnector(t, trustedAuthority, sampleManifest(t), "")
	ln, public := consoleAt(t)
	cfg := pushConfig(t, tc, public)
	// The code as the author typed it: lowercase, with the line end it came with.
	cfg.Code = strings.ToLower(pairing.ShowSecret(tc.secret)) + "\n"
	var forms []string
	reg := registryOf(t, Case{
		ID: "connector-pairing/leaks", Group: ConnectorPairing,
		Run: func(c *T) error {
			forms = keyForms(c.Console.PrivateKey())
			c.Record([]byte(forms[0]), []byte(c.Config.Code))
			return fmt.Errorf("code %s key %s", c.Config.Code, strings.Join(forms, " "))
		},
	})
	rep, err := Run(context.Background(), cfg, Options{Registry: reg, Listener: ln})
	if err != nil {
		t.Fatal(err)
	}
	b, err := rep.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if rep.ExitCode() != 1 {
		t.Fatal("the leaking case did not fail")
	}
	checked := append([]string{strings.TrimSpace(cfg.Code), tc.secret, pairing.ShowSecret(tc.secret)}, forms...)
	if len(forms) == 0 {
		t.Fatal("the case recorded no form of the key")
	}
	for _, s := range checked {
		if strings.Contains(string(b), s) {
			t.Errorf("the report holds %q", s)
		}
	}
	if !strings.Contains(string(b), "[redacted]") {
		t.Errorf("the report shows no mark where the secrets were: %s", b)
	}
}

// A case that reports the exchange through the error it returns, however wrapped.
func TestFailureCarriesItsExchangeIntoTheReport(t *testing.T) {
	tc := newTestConnector(t, trustedAuthority, sampleManifest(t), "")
	ln, public := consoleAt(t)
	reg := registryOf(t, Case{
		ID: "connector-pairing/wrapped", Group: ConnectorPairing,
		Run: func(*T) error {
			return fmt.Errorf("while checking: %w", &Failure{Message: "m", Sent: []byte("s"), Received: []byte("r")})
		},
	})
	rep, err := Run(context.Background(), pushConfig(t, tc, public), Options{Registry: reg, Listener: ln})
	if err != nil {
		t.Fatal(err)
	}
	got := outcomes(rep)["connector-pairing/wrapped"]
	if got.Outcome != Failed || got.MessageSent != "s" || got.AnswerReceived != "r" || !strings.Contains(got.Message, "m") {
		t.Fatalf("outcome = %+v", got)
	}
}

func TestConsoleServesAnUntrustedAuthorityOnRequest(t *testing.T) {
	ln, public := consoleAt(t)
	c, err := NewConsole(ConsoleOptions{Transport: Pull, PublicURL: public, Listener: ln, Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	get := func(pool *x509.CertPool) error {
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}, Timeout: 5 * time.Second}
		resp, err := client.Post(public+v0_1.PathPair+"/"+c.ID, "application/json", strings.NewReader("{}"))
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := get(c.Trusted.Pool); err != nil {
		t.Fatalf("the trusted authority's certificate did not verify: %v", err)
	}
	c.ServeUntrusted(true)
	if err := get(c.Trusted.Pool); err == nil {
		t.Fatal("a certificate from the untrusted authority verified under the trusted one")
	}
	if err := get(c.Rogue.Pool); err != nil {
		t.Fatalf("the untrusted authority's certificate does not verify under its own authority: %v", err)
	}
	c.ServeUntrusted(false)
	if err := get(c.Trusted.Pool); err != nil {
		t.Fatalf("after switching back: %v", err)
	}
}

// syncBuffer is a writer a test reads while a run writes to it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// Under pull the suite prints the pull code, serves the pairing endpoint, the
// manifest endpoint, the feed, the feed answers and the full read, and runs its
// cases when the connector pairs.
func TestPullRunPrintsTheCodeAndServesWhatAConnectorCalls(t *testing.T) {
	ln, public := consoleAt(t)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	cfg := Config{Transport: Pull, PublicURL: public, CAOut: caFile, PairTimeout: 10 * time.Second}
	var stderr syncBuffer
	var calls []string
	called := make(chan struct{})
	reg := registryOf(t, Case{
		ID: "connector-pairing/pull-paired", Group: ConnectorPairing,
		Run: func(c *T) error {
			select {
			case <-called:
			case <-time.After(10 * time.Second):
				return errors.New("the connector never finished its calls")
			}
			if !c.Declares("lifecycle") || c.Console.ConnectorKey() == nil {
				return errors.New("the console holds no pairing")
			}
			return nil
		},
	})
	type result struct {
		rep Report
		err error
	}
	done := make(chan result, 1)
	go func() {
		rep, err := Run(context.Background(), cfg, Options{Registry: reg, Listener: ln, Stderr: &stderr})
		done <- result{rep, err}
	}()

	var code string
	for i := 0; i < 500 && code == ""; i++ {
		for _, line := range strings.Split(stderr.String(), "\n") {
			if strings.HasPrefix(line, "https://") {
				code = line
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if code == "" {
		t.Fatalf("no pull code printed: %q", stderr.String())
	}
	pc, err := pairing.ParsePullCode(code)
	if err != nil {
		t.Fatal(err)
	}
	if pc.Base != public {
		t.Fatalf("the code's base = %q, want the public URL %q", pc.Base, public)
	}
	pemBytes, err := waitForFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pemBytes)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}, Timeout: 5 * time.Second}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	post := func(path, id string, msg *connectMessage) (*http.Response, []byte) {
		t.Helper()
		body, err := decode.Marshal(msg.m)
		if err != nil {
			t.Fatal(err)
		}
		h, err := sign.SignMessage([]ed25519.PrivateKey{key}, pc.ConnectionID, id, time.Now(), body)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest(http.MethodPost, pc.Base+path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("webhook-id", h.ID)
		req.Header.Set("webhook-timestamp", h.Timestamp)
		req.Header.Set("webhook-signature", h.Signature)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		got, _ := io.ReadAll(resp.Body)
		return resp, got
	}

	puller, err := pairing.NewPuller(pc, key)
	if err != nil {
		t.Fatal(err)
	}
	call, err := puller.Call()
	if err != nil {
		t.Fatal(err)
	}
	resp, body := post(v0_1.PairPath(pc.ConnectionID), call.WebhookID, &connectMessage{&v0_1.Pair{
		ProtocolVersion: v0_1.Version, ConnectionId: call.ConnectionID, Op: decode.OpPair,
		CallerKey: call.CallerKey, Proof: call.Proof, Manifest: sampleManifest(t, "lifecycle"),
	}})
	var ans v0_1.PairResult
	if err := decode.Unmarshal(body, &ans); err != nil {
		t.Fatal(err)
	}
	outcome := ans.Outcome
	reading := puller.Receive(sign.Message{
		WebhookID: resp.Header.Get("webhook-id"), Timestamp: resp.Header.Get("webhook-timestamp"),
		Signature: resp.Header.Get("webhook-signature"), Body: body,
	}, pairing.Answer{Outcome: &outcome, AnswerProof: ans.AnswerProof, InReplyTo: ans.InReplyTo}, time.Now())
	if !reading.Paired {
		t.Fatalf("the connector was not paired: %+v", reading)
	}

	answers := envelope.Answers{ConnectionID: pc.ConnectionID, Keys: func() sign.Keys { return sign.Keys{pc.ConsoleKey} }}
	for _, c := range []struct {
		path, op, id string
		msg          *connectMessage
	}{
		{v0_1.PathManifest, decode.OpAnnounce, "a1", &connectMessage{&v0_1.Announce{ProtocolVersion: v0_1.Version, ConnectionId: pc.ConnectionID, Op: decode.OpAnnounce, Manifest: sampleManifest(t, "lifecycle")}}},
		{v0_1.PathFeed, decode.OpFeed, "f1", &connectMessage{&v0_1.Feed{ProtocolVersion: v0_1.Version, ConnectionId: pc.ConnectionID, Op: decode.OpFeed}}},
		{v0_1.PathFeedAnswers, decode.OpFeedAnswer, "fa1", &connectMessage{&v0_1.FeedAnswer{ProtocolVersion: v0_1.Version, ConnectionId: pc.ConnectionID, Op: decode.OpFeedAnswer}}},
		{v0_1.PathRecords, decode.OpFullRead, "r1", &connectMessage{&v0_1.FullRead{ProtocolVersion: v0_1.Version, ConnectionId: pc.ConnectionID, Op: decode.OpFullRead}}},
	} {
		resp, body := post(c.path, c.id, c.msg)
		if c.path == v0_1.PathFeedAnswers {
			// The console refuses an answer to an item it never offered.
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s: HTTP status %d for an answer to no item: %s", c.path, resp.StatusCode, body)
			}
			calls = append(calls, c.path)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s: HTTP status %d: %s", c.path, resp.StatusCode, body)
			continue
		}
		if _, err := answers.Verify(c.op, c.id, resp.Header, body); err != nil {
			t.Errorf("%s: the answer does not verify under the console key: %v: %s", c.path, err, body)
		}
		calls = append(calls, c.path)
	}
	if len(calls) != 4 {
		t.Errorf("answered %v", calls)
	}

	close(called)
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	if got := outcomes(r.rep)["connector-pairing/pull-paired"]; got.Outcome != Passed {
		t.Fatalf("outcome = %+v", got)
	}
	if r.rep.Transport != Pull {
		t.Errorf("transport = %q", r.rep.Transport)
	}
}

type connectMessage struct{ m proto.Message }

// A pull run in which no connector pairs reports every case that needs one failed.
func TestPullRunThatNoConnectorPairsFailsItsCases(t *testing.T) {
	ln, public := consoleAt(t)
	cfg := Config{Transport: Pull, PublicURL: public, PairTimeout: 100 * time.Millisecond}
	reg := registryOf(t, Case{ID: "connector-pairing/x", Group: ConnectorPairing, Run: okRun})
	rep, err := Run(context.Background(), cfg, Options{Registry: reg, Listener: ln})
	if err != nil {
		t.Fatal(err)
	}
	if g := outcomes(rep)["connector-pairing/x"]; g.Outcome != Failed {
		t.Fatalf("outcome = %+v", g)
	}
	if rep.ExitCode() != 1 {
		t.Errorf("exit code = %d", rep.ExitCode())
	}
}

func TestMainWritesTheReportAndExits(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := Main(context.Background(), []string{"--transport", "push"}, strings.NewReader(""), &out, &errOut); code != 2 {
		t.Fatalf("a bad command line exits %d", code)
	}
	if out.Len() != 0 {
		t.Errorf("a bad command line wrote a report: %s", out.String())
	}
}
