// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"membcons.dev/connector/pairing"
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sign"
)

// rawPush is a push connector that answers `pair` by hand, so that a test can break
// one thing in an answer the connector protocol's helpers would write correctly.
type rawPush struct {
	srv      *httptest.Server
	secret   string
	answer   ed25519.PrivateKey // the key the answer carries as answer_key
	signer   ed25519.PrivateKey // the key that signs the answer
	manifest *v0_1.Manifest
	// mutate changes the answer's members before it is signed.
	mutate func(m map[string]any)
	// respond, when it returns true, has written the whole answer.
	respond func(w http.ResponseWriter, r *http.Request) bool
}

func newRawPush(t *testing.T, manifest *v0_1.Manifest) *rawPush {
	t.Helper()
	_, answer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := pairing.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	rp := &rawPush{secret: secret, answer: answer, signer: answer, manifest: manifest}
	cert, err := trustedAuthority.Issue("127.0.0.1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rp.srv = httptest.NewUnstartedServer(http.HandlerFunc(rp.serve))
	rp.srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	rp.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	rp.srv.StartTLS()
	t.Cleanup(rp.srv.Close)
	return rp
}

func (rp *rawPush) serve(w http.ResponseWriter, r *http.Request) {
	if rp.respond != nil && rp.respond(w, r) {
		return
	}
	body, _ := io.ReadAll(r.Body)
	var call v0_1.Pair
	if err := decode.Unmarshal(body, &call); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	k, err := pairing.DeriveKey(rp.secret, call.ConnectionId)
	callerKey, err2 := pairing.DecodeKey(call.CallerKey)
	if err != nil || err2 != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	pub := rp.answer.Public().(ed25519.PublicKey)
	out, err := decode.Marshal(&v0_1.PairResult{
		ProtocolVersion: v0_1.Version, ConnectionId: call.ConnectionId, Op: decode.OpPairResult,
		InReplyTo: r.Header.Get("webhook-id"), Outcome: decode.PairPaired,
		AnswerKey: pairing.EncodeKey(pub), AnswerProof: pairing.AnswerProof(k, callerKey, pub, call.ConnectionId),
		Manifest: rp.manifest,
	})
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if rp.mutate != nil {
		rp.mutate(m)
	}
	out, _ = json.Marshal(m)
	h, err := sign.SignMessage([]ed25519.PrivateKey{rp.signer}, call.ConnectionId, "msg_answer1", time.Now(), out)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("webhook-id", h.ID)
	w.Header().Set("webhook-timestamp", h.Timestamp)
	w.Header().Set("webhook-signature", h.Signature)
	_, _ = w.Write(out)
}

// A run against the connector, with one case that needs pairing, one that does not,
// and the key the console pinned.
func runAgainst(t *testing.T, rp *rawPush, extra ...Case) (Report, ed25519.PublicKey) {
	t.Helper()
	ln, public := consoleAt(t)
	var pinned ed25519.PublicKey
	cases := append([]Case{
		{ID: "connector-pairing/needs-pairing", Group: ConnectorPairing, Run: okRun},
		{ID: "protocol-versions/reads-the-key", Group: ProtocolVersions, NoPairing: true, Run: func(c *T) error {
			pinned = c.Console.ConnectorKey()
			return nil
		}},
	}, extra...)
	cfg := Config{
		Transport: Push, Address: rp.srv.URL, Code: pairing.ShowSecret(rp.secret), PublicURL: public,
		CAOut: filepath.Join(t.TempDir(), "ca.pem"), PairTimeout: 5 * time.Second,
	}
	rep, err := Run(context.Background(), cfg, Options{Registry: registryOf(t, cases...), Listener: ln})
	if err != nil {
		t.Fatal(err)
	}
	return rep, pinned
}

// Under push the console takes the connector's key only from a `paired` answer that
// every answer's checks accept, signed under the answer_key it carries, whose
// answer_proof verifies and which carries a manifest read strictly.
func TestPushPairingTakesTheKeyOnlyFromAnAnswerThatPassesEveryCheck(t *testing.T) {
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	zero := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	rows := []struct {
		name   string
		mutate func(m map[string]any)
		signer ed25519.PrivateKey
		reason string // empty: the connector pairs
	}{
		{name: "a correct answer"},
		{name: "signed by another key", signer: other, reason: "answer_key"},
		{name: "a wrong answer_proof", mutate: func(m map[string]any) { m["answer_proof"] = zero }, reason: "answer_proof"},
		{name: "another request named", mutate: func(m map[string]any) { m["in_reply_to"] = "msg_other" }, reason: "another request"},
		{name: "another connection named", mutate: func(m map[string]any) { m["connection_id"] = "00000000-0000-4000-8000-000000000000" }, reason: "another connection"},
		{name: "another operation", mutate: func(m map[string]any) { m["op"] = decode.OpApplyResult }, reason: "op"},
		{name: "another major", mutate: func(m map[string]any) { m["protocol_version"] = "9.9" }, reason: "major"},
		{name: "no manifest", mutate: func(m map[string]any) { delete(m, "manifest") }, reason: "no manifest"},
		{name: "a manifest field no version defines", mutate: func(m map[string]any) {
			m["manifest"].(map[string]any)["clases"] = []any{"usage"}
		}, reason: decode.ProblemUnknownField},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			rp := newRawPush(t, sampleManifest(t))
			rp.mutate = tc.mutate
			if tc.signer != nil {
				rp.signer = tc.signer
			}
			rep, pinned := runAgainst(t, rp)
			got := outcomes(rep)["connector-pairing/needs-pairing"]
			if tc.reason == "" {
				if got.Outcome != Passed || pinned == nil || rep.ExitCode() != 0 {
					t.Fatalf("the correct answer: %+v, key %x, exit %d", got, pinned, rep.ExitCode())
				}
				return
			}
			if got.Outcome != Failed || !strings.Contains(got.Message, tc.reason) {
				t.Errorf("outcome = %+v, want failed naming %q", got, tc.reason)
			}
			if pinned != nil {
				t.Error("the console pinned a key from an answer it must refuse")
			}
			if rep.ExitCode() != 1 || rep.Pairing == nil {
				t.Errorf("exit %d, pairing %+v", rep.ExitCode(), rep.Pairing)
			}
		})
	}
}

// An answer that means not paired ends the code, and a call refused at no cost does
// not.
func TestPushCodeEndsOnAnyAnswerButARefusalAtNoCost(t *testing.T) {
	live := Case{ID: "connector-pairing/needs-a-live-code", Group: ConnectorPairing, NoPairing: true, Run: func(c *T) error {
		_, err := c.Codes.Live(c.Ctx, c.ID)
		return err
	}}
	rows := []struct {
		name    string
		respond func(w http.ResponseWriter, r *http.Request) bool
		mutate  func(m map[string]any)
		ended   bool
	}{
		{name: "an outcome the suite does not know", mutate: func(m map[string]any) { m["outcome"] = "pending" }, ended: true},
		{name: "no outcome", mutate: func(m map[string]any) { delete(m, "outcome") }, ended: true},
		{name: "a null outcome", mutate: func(m map[string]any) { m["outcome"] = nil }, ended: true},
		{name: "a body that does not decode", respond: func(w http.ResponseWriter, r *http.Request) bool {
			_, _ = w.Write([]byte("{"))
			return true
		}, ended: true},
		{name: "status 400 and no body", respond: func(w http.ResponseWriter, r *http.Request) bool {
			w.WriteHeader(http.StatusBadRequest)
			return true
		}},
		{name: "status 503", respond: func(w http.ResponseWriter, r *http.Request) bool {
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			rp := newRawPush(t, sampleManifest(t))
			rp.mutate, rp.respond = tc.mutate, tc.respond
			rep, _ := runAgainst(t, rp, live)
			got := outcomes(rep)[live.ID]
			if tc.ended && (got.Outcome != Failed || !strings.Contains(got.Message, ErrNoCode.Error())) {
				t.Errorf("the code was not ended: %+v", got)
			}
			if !tc.ended && got.Outcome == Failed && strings.Contains(got.Message, ErrNoCode.Error()) {
				t.Errorf("the code was ended: %+v", got)
			}
		})
	}
}

func TestLiveStopsWaitingForALineWhenTheRunEnds(t *testing.T) {
	r, w := io.Pipe()
	defer w.Close()
	c, err := NewCodes("", r, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := c.Live(ctx, "x/waits"); done <- err }()
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("Live() = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Live kept waiting for standard input after the run ended")
	}
}

func TestCodesKeepTheCodeAsTypedWithoutItsLineEnd(t *testing.T) {
	c, err := NewCodes("", strings.NewReader("a0cde-1ghjk\r\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Live(context.Background(), "x/y"); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, s := range c.Secrets() {
		if s == "a0cde-1ghjk" {
			found = true
		}
		if strings.ContainsAny(s, "\r\n") {
			t.Errorf("a form of the code holds a line end: %q", s)
		}
	}
	if !found {
		t.Errorf("the code as typed is not among %q", c.Secrets())
	}
}

// pullPeer plays a pull connector toward a console: it sends signed calls.
type pullPeer struct {
	t      *testing.T
	c      *Console
	client *http.Client
	mu     sync.Mutex
	now    time.Time
}

func newPullPeer(t *testing.T) *pullPeer {
	t.Helper()
	ln, public := consoleAt(t)
	p := &pullPeer{t: t, now: time.Now()}
	c, err := NewConsole(ConsoleOptions{
		Transport: Pull, PublicURL: public, Listener: ln, Now: time.Now(),
		Clock: func() time.Time { p.mu.Lock(); defer p.mu.Unlock(); return p.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	p.c = c
	p.client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: c.Trusted.Pool}}, Timeout: 5 * time.Second}
	return p
}

func (p *pullPeer) advance(d time.Duration) {
	p.mu.Lock()
	p.now = p.now.Add(d)
	p.mu.Unlock()
}

func (p *pullPeer) key() ed25519.PrivateKey {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		p.t.Fatal(err)
	}
	return k
}

// post sends a body signed under key and returns the status and the answer's members.
func (p *pullPeer) post(path string, key ed25519.PrivateKey, body []byte) (int, map[string]any) {
	p.t.Helper()
	h, err := sign.SignMessage([]ed25519.PrivateKey{key}, p.c.ID, "msg_"+base64.RawURLEncoding.EncodeToString(body[:8]), time.Now(), body)
	if err != nil {
		p.t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, p.c.Base+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("webhook-id", h.ID)
	req.Header.Set("webhook-timestamp", h.Timestamp)
	req.Header.Set("webhook-signature", h.Signature)
	resp, err := p.client.Do(req)
	if err != nil {
		p.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return resp.StatusCode, m
}

// pair sends a `pair` proving the console's code with key; secret is the secret the
// proof is made from, and mutate changes the call's members before it is signed.
func (p *pullPeer) pair(key ed25519.PrivateKey, secret string, manifest bool, mutate func(m map[string]any)) (string, map[string]any) {
	p.t.Helper()
	k, err := pairing.DeriveKey(secret, p.c.ID)
	if err != nil {
		p.t.Fatal(err)
	}
	pub := key.Public().(ed25519.PublicKey)
	call := &v0_1.Pair{
		ProtocolVersion: v0_1.Version, ConnectionId: p.c.ID, Op: decode.OpPair,
		CallerKey: pairing.EncodeKey(pub), Proof: pairing.CallerProof(k, pub, p.c.ID),
	}
	if manifest {
		call.Manifest = sampleManifest(p.t, "lifecycle")
	}
	b, err := decode.Marshal(call)
	if err != nil {
		p.t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		p.t.Fatal(err)
	}
	if mutate != nil {
		mutate(m)
	}
	b, _ = json.Marshal(m)
	status, ans := p.post(v0_1.PairPath(p.c.ID), key, b)
	if status != http.StatusOK {
		p.t.Fatalf("pair: HTTP status %d", status)
	}
	outcome, _ := ans["outcome"].(string)
	return outcome, ans
}

func (p *pullPeer) paired() bool {
	select {
	case <-p.c.paired:
		return true
	default:
		return false
	}
}

// Under pull the console the suite plays checks proofs as spec/pairing.md says the
// verifying side does.
func TestPullConsoleChecksProofsAsThePairingPageSays(t *testing.T) {
	t.Run("a wrong proof pins nothing and leaves the code live", func(t *testing.T) {
		p := newPullPeer(t)
		wrong, _ := pairing.GenerateSecret()
		if out, _ := p.pair(p.key(), wrong, true, nil); out != decode.PairProofFailed {
			t.Fatalf("outcome %q", out)
		}
		if p.c.ConnectorKey() != nil || p.paired() {
			t.Fatal("a wrong proof paired the connector")
		}
		if out, _ := p.pair(p.key(), p.c.PullSecret(), true, nil); out != decode.PairPaired {
			t.Fatalf("a right proof after a wrong one: %q", out)
		}
	})
	t.Run("the sixth proof of a code no proof verified is no_code", func(t *testing.T) {
		p := newPullPeer(t)
		wrong, _ := pairing.GenerateSecret()
		for i := 0; i < pairing.MaxFailedProofs; i++ {
			if out, _ := p.pair(p.key(), wrong, true, nil); out != decode.PairProofFailed {
				t.Fatalf("proof %d: %q", i+1, out)
			}
		}
		if out, _ := p.pair(p.key(), p.c.PullSecret(), true, nil); out != decode.PairNoCode {
			t.Fatalf("a right proof after five wrong ones: %q", out)
		}
	})
	t.Run("a repeat under the first key gets the same answer and wrong proofs do not end a proved code", func(t *testing.T) {
		p := newPullPeer(t)
		first := p.key()
		out, ans := p.pair(first, p.c.PullSecret(), true, nil)
		if out != decode.PairPaired || ans["answer_key"] == nil || ans["answer_proof"] == nil {
			t.Fatalf("first proof: %q %v", out, ans)
		}
		wrong, _ := pairing.GenerateSecret()
		for i := 0; i < pairing.MaxFailedProofs+1; i++ {
			p.pair(p.key(), wrong, true, nil)
		}
		if out2, ans2 := p.pair(first, p.c.PullSecret(), true, nil); out2 != decode.PairPaired || ans2["answer_proof"] != ans["answer_proof"] {
			t.Fatalf("the repeat: %q %v", out2, ans2)
		}
		if p.c.ConnectorKey() == nil {
			t.Error("the first key was dropped by wrong proofs")
		}
	})
	t.Run("a second key ends the code and the console stops answering the first", func(t *testing.T) {
		p := newPullPeer(t)
		first, second := p.key(), p.key()
		if out, _ := p.pair(first, p.c.PullSecret(), true, nil); out != decode.PairPaired {
			t.Fatalf("first proof: %q", out)
		}
		announce, _ := decode.Marshal(&v0_1.Feed{ProtocolVersion: v0_1.Version, ConnectionId: p.c.ID, Op: decode.OpFeed})
		if status, _ := p.post(v0_1.PathFeed, first, announce); status != http.StatusOK {
			t.Fatalf("the first key's call before the second: HTTP status %d", status)
		}
		if out, _ := p.pair(second, p.c.PullSecret(), true, nil); out != decode.PairCodeProvedTwice {
			t.Fatalf("second key: %q", out)
		}
		if p.c.ConnectorKey() != nil {
			t.Error("the console still holds a key after a second key proved the code")
		}
		for name, key := range map[string]ed25519.PrivateKey{"the first key": first, "the second key": second} {
			if out, _ := p.pair(key, p.c.PullSecret(), true, nil); out != decode.PairCodeProvedTwice {
				t.Errorf("a later proof under %s: %q", name, out)
			}
		}
		if status, _ := p.post(v0_1.PathFeed, first, announce); status == http.StatusOK {
			t.Error("the console kept answering the first key's calls")
		}
	})
	t.Run("a key answered refused is kept without binding", func(t *testing.T) {
		p := newPullPeer(t)
		if out, ans := p.pair(p.key(), p.c.PullSecret(), false, nil); out != decode.PairRefused || ans["problem"] != decode.ProblemMissing || ans["field"] != "/manifest" {
			t.Fatalf("no manifest: %q %v", out, ans)
		}
		if p.c.ConnectorKey() != nil || p.paired() {
			t.Fatal("a refused proof bound a key")
		}
		if out, _ := p.pair(p.key(), p.c.PullSecret(), true, nil); out != decode.PairCodeProvedTwice {
			t.Fatalf("a valid proof under another key after a refused one: %q", out)
		}
	})
	t.Run("a manifest field no version defines is refused and names its object", func(t *testing.T) {
		p := newPullPeer(t)
		out, ans := p.pair(p.key(), p.c.PullSecret(), true, func(m map[string]any) {
			m["manifest"].(map[string]any)["clases"] = []any{"usage"}
		})
		if out != decode.PairRefused || ans["problem"] != decode.ProblemUnknownField {
			t.Fatalf("outcome %q %v", out, ans)
		}
		if p.c.ConnectorKey() != nil {
			t.Error("a refused manifest paired the connector")
		}
	})
	t.Run("the code lapses an hour after it was made", func(t *testing.T) {
		p := newPullPeer(t)
		p.advance(pairing.CodeLifetime)
		if out, _ := p.pair(p.key(), p.c.PullSecret(), true, nil); out != decode.PairNoCode {
			t.Fatalf("a right proof an hour on: %q", out)
		}
		if p.c.ConnectorKey() != nil {
			t.Error("a lapsed code paired the connector")
		}
	})
}

// An announcement is read strictly too: a field no version defines is refused.
func TestPullConsoleRefusesAnAnnouncedManifestWithAnUnknownField(t *testing.T) {
	p := newPullPeer(t)
	key := p.key()
	if out, _ := p.pair(key, p.c.PullSecret(), true, nil); out != decode.PairPaired {
		t.Fatalf("outcome %q", out)
	}
	body, err := decode.Marshal(&v0_1.Announce{
		ProtocolVersion: v0_1.Version, ConnectionId: p.c.ID, Op: decode.OpAnnounce, Manifest: sampleManifest(t, "lifecycle"),
	})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(body, &m)
	m["manifest"].(map[string]any)["clases"] = []any{"usage"}
	body, _ = json.Marshal(m)
	status, ans := p.post(v0_1.PathManifest, key, body)
	if status != http.StatusOK || ans["outcome"] != decode.AnnounceRefused || ans["problem"] != decode.ProblemUnknownField {
		t.Fatalf("HTTP status %d, answer %v", status, ans)
	}
	if got := p.c.Manifest(); got == nil || len(got.Classes) != 1 || got.Classes[0] != "lifecycle" {
		t.Errorf("a refused announcement changed the manifest: %v", got)
	}
}

// A manifest of another spelling reaches the console as a manifest to refuse with its
// class and field, never as a message the codec refuses with HTTP status 400
// (spec/json-spelling.md, "A receiver refuses any other spelling").
func TestPullConsoleAnswersAnAnnouncedManifestOfAnotherSpellingWithItsClass(t *testing.T) {
	p := newPullPeer(t)
	key := p.key()
	if out, _ := p.pair(key, p.c.PullSecret(), true, nil); out != decode.PairPaired {
		t.Fatalf("outcome %q", out)
	}
	announce := func(change func(manifest map[string]any)) (int, map[string]any) {
		body, err := decode.Marshal(&v0_1.Announce{
			ProtocolVersion: v0_1.Version, ConnectionId: p.c.ID, Op: decode.OpAnnounce, Manifest: sampleManifest(t, "lifecycle"),
		})
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		change(m["manifest"].(map[string]any))
		body, _ = json.Marshal(m)
		return p.post(v0_1.PathManifest, key, body)
	}
	for name, c := range map[string]struct {
		change         func(map[string]any)
		problem, field string
	}{
		"a lowerCamelCase name": {func(m map[string]any) { m["displayName"] = "x" }, decode.ProblemUnknownField, ""},
		"a 32-bit integer as a string": {func(m map[string]any) {
			m["max_read_back_page"] = "200"
		}, decode.ProblemInvalidValue, "/max_read_back_page"},
	} {
		status, ans := announce(c.change)
		if status != http.StatusOK || ans["outcome"] != decode.AnnounceRefused || ans["problem"] != c.problem || ans["field"] != c.field {
			t.Errorf("%s: HTTP status %d, answer %v", name, status, ans)
		}
	}
}

func TestMainPrintsAndWritesTheReportAndExitsFromIt(t *testing.T) {
	pass := Case{ID: "connector-pairing/passes", Group: ConnectorPairing, Run: okRun}
	fail := Case{ID: "connector-pairing/fails", Group: ConnectorPairing, Run: func(*T) error { return &Failure{Message: "accepted"} }}
	for _, tc := range []struct {
		name string
		cs   []Case
		want int
	}{
		{"every case passed", []Case{pass}, 0},
		{"a case failed", []Case{pass, fail}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tconn := newTestConnector(t, trustedAuthority, sampleManifest(t), "")
			ln, public := consoleAt(t)
			file := filepath.Join(t.TempDir(), "report.json")
			var out, errOut bytes.Buffer
			code := runMain(context.Background(), []string{
				"--transport", "push", "--address", tconn.srv.URL, "--code", pairing.ShowSecret(tconn.secret),
				"--public-url", public, "--report", file, "--pair-timeout", "5s",
			}, Options{Registry: registryOf(t, tc.cs...), Listener: ln, Stdout: &out, Stderr: &errOut})
			if code != tc.want {
				t.Fatalf("exit status %d, want %d; stderr: %s", code, tc.want, errOut.String())
			}
			var rep Report
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil || len(rep.Results) != len(tc.cs) {
				t.Fatalf("the report on standard output: %v: %s", err, out.String())
			}
			written, err := os.ReadFile(file)
			if err != nil || !bytes.Equal(written, out.Bytes()) {
				t.Errorf("--report wrote %q (%v), want what was printed", written, err)
			}
		})
	}
}

// A run that could not pair fails whatever the registry holds, and names why.
func TestRunWhosePairingFailedExitsOneWhateverTheRegistryHolds(t *testing.T) {
	stranger, err := NewAuthority("a stranger", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tconn := newTestConnector(t, stranger, sampleManifest(t), "")
	for name, reg := range map[string]*Registry{
		"no case":                           NewRegistry(),
		"only a case that needs no pairing": registryOf(t, Case{ID: "protocol-versions/alone", Group: ProtocolVersions, NoPairing: true, Run: okRun}),
	} {
		t.Run(name, func(t *testing.T) {
			ln, public := consoleAt(t)
			var out, errOut bytes.Buffer
			code := runMain(context.Background(), []string{
				"--transport", "push", "--address", tconn.srv.URL, "--code", pairing.ShowSecret(tconn.secret), "--public-url", public,
			}, Options{Registry: reg, Listener: ln, Stdout: &out, Stderr: &errOut})
			if code != 1 {
				t.Fatalf("exit status %d, want 1", code)
			}
			var rep Report
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil || rep.Pairing == nil || rep.Pairing.Outcome != Failed || rep.Pairing.Message == "" {
				t.Fatalf("the report does not say pairing failed: %v: %s", err, out.String())
			}
			if !strings.Contains(errOut.String(), "pairing did not succeed") {
				t.Errorf("standard error does not name the pairing failure: %q", errOut.String())
			}
		})
	}
}

// Under pull a run that no connector pairs with fails with an empty registry too, and
// leaves the code out of the report in every form it was shown.
func TestPullReportLeavesOutTheCodeInEveryFormItWasShown(t *testing.T) {
	ln, public := consoleAt(t)
	cfg := Config{Transport: Pull, PublicURL: public, PairTimeout: 100 * time.Millisecond}
	var forms []string
	reg := registryOf(t, Case{ID: "protocol-versions/echoes", Group: ProtocolVersions, NoPairing: true, Run: func(c *T) error {
		s := c.Console.PullSecret()
		forms = []string{s, strings.ToLower(s), pairing.ShowSecret(s), strings.ToLower(pairing.ShowSecret(s)), c.Console.PullCode()}
		return &Failure{
			Message: "echoed " + strings.Join(forms, " "), Sent: []byte("s=" + pairing.ShowSecret(s)), Received: []byte(strings.ToLower(pairing.ShowSecret(s))),
		}
	}})
	rep, err := Run(context.Background(), cfg, Options{Registry: reg, Listener: ln})
	if err != nil {
		t.Fatal(err)
	}
	b, err := rep.JSON()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range forms {
		if strings.Contains(string(b), f) {
			t.Errorf("the report holds %q: %s", f, b)
		}
	}
	if rep.ExitCode() != 1 || rep.Pairing == nil {
		t.Errorf("exit %d, pairing %+v", rep.ExitCode(), rep.Pairing)
	}
}

// The console the suite plays takes a body of exactly 1 MiB and answers one byte more
// with HTTP status 413 and the Connect code resource_exhausted, as a console does.
func TestPullConsoleTakesABodyOf1MiBAndAnswersOneByteMore413(t *testing.T) {
	p := newPullPeer(t)
	key := p.key()
	if out, _ := p.pair(key, p.c.PullSecret(), true, nil); out != decode.PairPaired {
		t.Fatalf("outcome %q", out)
	}
	read, err := decode.Marshal(&v0_1.FullRead{ProtocolVersion: v0_1.Version, ConnectionId: p.c.ID, Op: decode.OpFullRead})
	if err != nil {
		t.Fatal(err)
	}
	padded := func(n int) []byte {
		return append([]byte("{"+strings.Repeat(" ", n-len(read))), read[1:]...)
	}
	status, ans := p.post(v0_1.PathRecords, key, padded(sign.MaxBodyBytes))
	if status != http.StatusOK || ans["op"] != decode.OpFullReadPage {
		t.Fatalf("a body of exactly 1 MiB: HTTP status %d, answer %v", status, ans)
	}
	status, ans = p.post(v0_1.PathRecords, key, padded(sign.MaxBodyBytes+1))
	if status != http.StatusRequestEntityTooLarge || ans["code"] != "resource_exhausted" {
		t.Fatalf("a body one byte longer: HTTP status %d, answer %v", status, ans)
	}
	// The headers are checked first: the same body with no headers is answered 401.
	req, _ := http.NewRequest(http.MethodPost, p.c.Base+v0_1.PathRecords, bytes.NewReader(padded(sign.MaxBodyBytes+1)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != "Webhook-Signature" {
		t.Fatalf("a body one byte longer with no headers: HTTP status %d", resp.StatusCode)
	}
}

// untouched is a request body that fails the test when it is read.
type untouched struct{ t *testing.T }

func (u untouched) Read([]byte) (int, error) {
	u.t.Error("the body of a request whose headers fail was read")
	return 0, io.EOF
}

// The console the suite plays checks a request's headers before it reads its body, as a
// console does: a request with no headers, or with a stale timestamp, is answered 401
// with its body never read. A coded body is bounded by its decoded bytes: a body of
// exactly 1 MiB in gzip with no compression, longer than 1 MiB as sent, is taken.
func TestPullConsoleChecksTheHeadersBeforeItReadsTheBody(t *testing.T) {
	p := newPullPeer(t)
	h := p.c.observe(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("a request whose headers fail reached the handler")
	}))
	for name, set := range map[string]func(*http.Request){
		"no headers": func(*http.Request) {},
		"a stale timestamp": func(r *http.Request) {
			r.Header.Set("webhook-id", "msg_1")
			r.Header.Set("webhook-timestamp", sign.Timestamp(time.Now().Add(-6*time.Minute)))
			r.Header.Set("webhook-signature", "v2a,AAAA")
		},
	} {
		r := httptest.NewRequest(http.MethodPost, v0_1.PathRecords, untouched{t})
		set(r)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != "Webhook-Signature" {
			t.Errorf("%s: HTTP status %d", name, w.Code)
		}
	}

	key := p.key()
	if out, _ := p.pair(key, p.c.PullSecret(), true, nil); out != decode.PairPaired {
		t.Fatalf("outcome %q", out)
	}
	read, err := decode.Marshal(&v0_1.FullRead{ProtocolVersion: v0_1.Version, ConnectionId: p.c.ID, Op: decode.OpFullRead})
	if err != nil {
		t.Fatal(err)
	}
	body := append([]byte("{"+strings.Repeat(" ", sign.MaxBodyBytes-len(read))), read[1:]...)
	var coded bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&coded, gzip.NoCompression)
	_, _ = zw.Write(body)
	_ = zw.Close()
	if coded.Len() <= sign.MaxBodyBytes {
		t.Fatalf("the coded body is %d bytes", coded.Len())
	}
	hd, err := sign.SignMessage([]ed25519.PrivateKey{key}, p.c.ID, "msg_coded", time.Now(), body)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, p.c.Base+v0_1.PathRecords, bytes.NewReader(coded.Bytes()))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("webhook-id", hd.ID)
	req.Header.Set("webhook-timestamp", hd.Timestamp)
	req.Header.Set("webhook-signature", hd.Signature)
	resp, err := p.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("a coded body of exactly 1 MiB: HTTP status %d", resp.StatusCode)
	}
}
