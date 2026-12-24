// SPDX-License-Identifier: Apache-2.0

package sidecar_test

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"membcons.dev/connector/pairing"
	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sidecar/internal/flags"
	"membcons.dev/connector/sidecar/internal/pair"
	"membcons.dev/connector/sidecar/internal/sidecar"
	"membcons.dev/connector/sidecar/internal/store"
)

var twoGroups = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$`)

func TestAPushCodeIsMadeByPostPairingAndShownAsTwoGroupsOfFiveWithItsLapseTime(t *testing.T) {
	r := newRig(t)
	r.secret = "" // the real generator
	sc := r.start(r.args(flags.Push)...)

	_, v, raw := getJSON(t, http.MethodGet, localURL(sc, "/pairing"))
	if v.State != pair.StateEnded || v.Ended != pair.NoneMade || v.Code != "" {
		t.Fatalf("before a code is made: %s", raw)
	}
	status, v, raw := getJSON(t, http.MethodPost, localURL(sc, "/pairing"))
	if status != http.StatusOK || v.State != pair.StateLive || !twoGroups.MatchString(v.Code) {
		t.Fatalf("%d %s", status, raw)
	}
	if want := r.now.Add(time.Hour).Format(time.RFC3339); v.LapsesAt != want {
		t.Errorf("lapses at %q, want %q", v.LapsesAt, want)
	}
	// A second request while the code is live gives the same code, and GET says when it
	// lapses without showing it.
	_, again, _ := getJSON(t, http.MethodPost, localURL(sc, "/pairing"))
	_, get, _ := getJSON(t, http.MethodGet, localURL(sc, "/pairing"))
	if again.Code != v.Code || get.State != pair.StateLive || get.Code != "" || get.LapsesAt != v.LapsesAt {
		t.Errorf("%q %q %+v", v.Code, again.Code, get)
	}
	// The secret is in no line shown to the operator and in no file.
	if strings.Contains(r.shown.all(), strings.ReplaceAll(v.Code, "-", "")) || strings.Contains(r.shown.all(), v.Code) {
		t.Error("the secret was shown")
	}
	if raw, _ := os.ReadFile(r.store); strings.Contains(string(raw), strings.ReplaceAll(v.Code, "-", "")) {
		t.Error("the secret reached the store")
	}
}

func TestACodeLapsesAfterAnHourAndSaysWhy(t *testing.T) {
	r := newRig(t)
	sc := r.start(r.args(flags.Push)...)
	getJSON(t, http.MethodPost, localURL(sc, "/pairing"))
	r.now = r.now.Add(time.Hour)
	_, v, raw := getJSON(t, http.MethodGet, localURL(sc, "/pairing"))
	if v.State != pair.StateEnded || v.Ended != "lapsed" || v.Code != "" {
		t.Fatalf("%s", raw)
	}
	// With no code live, a new request makes a new one.
	_, v, _ = getJSON(t, http.MethodPost, localURL(sc, "/pairing"))
	if v.State != pair.StateLive {
		t.Errorf("%+v", v)
	}
}

func TestThePushEndpointsAreApartFromTheLocalInterface(t *testing.T) {
	r := newRig(t)
	sc := r.start(r.args(flags.Push)...)
	getJSON(t, http.MethodPost, localURL(sc, "/pairing"))

	// The console's endpoint answers on the push address, and /pairing does not.
	resp, err := http.Post(pushURL(sc, "/connectors/pair"), "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		t.Errorf("the push address does not serve /connectors/pair: %d", resp.StatusCode)
	}
	for _, path := range []string{"/pairing"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			req, _ := http.NewRequest(method, pushURL(sc, path), nil)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Errorf("%s %s on the push address: %d", method, path, resp.StatusCode)
			}
		}
	}
	// The local interface serves none of the console's endpoints.
	resp, err = http.Post(localURL(sc, "/connectors/pair"), "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("the local interface serves /connectors/pair: %d", resp.StatusCode)
	}
	// The two are different listeners, and the local interface is on loopback only.
	for _, a := range sc.LocalAddrs {
		host, _, _ := net.SplitHostPort(a)
		if !net.ParseIP(host).IsLoopback() {
			t.Errorf("local interface bound %s", a)
		}
	}
	if sc.PushAddr == sc.LocalAddrs[0] {
		t.Error("one address serves both")
	}
}

func TestAPairedPushSidecarMakesNoCodeWithoutRepair(t *testing.T) {
	r := newRig(t)
	sc := r.start(r.args(flags.Push)...)
	r.pairPush(sc)
	sc.Close()

	sc = r.start(r.args(flags.Push)...)
	status, v, raw := getJSON(t, http.MethodPost, localURL(sc, "/pairing"))
	if status != http.StatusOK || v.State != pair.StatePaired || v.Code != "" || strings.Contains(raw, "code") && v.Code != "" {
		t.Fatalf("%d %s", status, raw)
	}
	if strings.Contains(raw, "A0CDE") {
		t.Error("a secret in the answer")
	}
	// A proof of any code is answered no_code.
	k := newPairKey(t)
	_, res := r.callPair(sc, k, k.proof(t, r.secret), r.console.Base())
	if res == nil || res.Outcome != decode.PairNoCode {
		t.Errorf("%+v", res)
	}
}

func TestARestartEndsALiveCodeAndItsProofIsRefused(t *testing.T) {
	r := newRig(t)
	sc := r.start(r.args(flags.Push)...)
	getJSON(t, http.MethodPost, localURL(sc, "/pairing"))
	sc.Close()

	sc = r.start(r.args(flags.Push)...)
	_, v, raw := getJSON(t, http.MethodGet, localURL(sc, "/pairing"))
	if v.State == pair.StateLive || v.Code != "" {
		t.Fatalf("a code outlived the restart: %s", raw)
	}
	k := newPairKey(t)
	_, res := r.callPair(sc, k, k.proof(t, r.secret), r.console.Base())
	if res == nil || res.Outcome != decode.PairNoCode {
		t.Errorf("the old code's proof: %+v", res)
	}
}

func TestAWrongProofGetsNoKeyAndFiveFailedProofsEndTheCode(t *testing.T) {
	r := newRig(t)
	sc := r.start(r.args(flags.Push)...)
	getJSON(t, http.MethodPost, localURL(sc, "/pairing"))
	k := newPairKey(t)
	for i := 0; i < 5; i++ {
		_, res := r.callPair(sc, k, k.proof(t, "0000000000"), r.console.Base())
		if res == nil || res.Outcome != decode.PairProofFailed || res.AnswerKey != "" || res.AnswerProof != "" || res.Manifest != nil {
			t.Fatalf("wrong proof %d: %+v", i, res)
		}
	}
	_, v, raw := getJSON(t, http.MethodGet, localURL(sc, "/pairing"))
	if v.State != pair.StateEnded || v.Ended != "failed_proofs" {
		t.Fatalf("%s", raw)
	}
	// The sixth proof, right or wrong, is no_code.
	_, res := r.callPair(sc, k, k.proof(t, r.secret), r.console.Base())
	if res == nil || res.Outcome != decode.PairNoCode {
		t.Errorf("sixth proof: %+v", res)
	}
	if _, err := os.Stat(r.store); err == nil {
		s, _ := store.Peek(r.store)
		if _, ok := s.Active(); ok {
			t.Error("a key was pinned")
		}
	}
}

func TestAMalformedPairIsAnswered400WithNoBodyAndSpendsNoAttempt(t *testing.T) {
	r := newRig(t)
	sc := r.start(r.args(flags.Push)...)
	getJSON(t, http.MethodPost, localURL(sc, "/pairing"))
	k := newPairKey(t)
	short := pairing.EncodeKey(k.pub)[:42] // a 31-byte key
	body := testconsolePair(short, k.proof(t, r.secret))
	status, _, raw, err := r.console.Call(context.Background(), pushURL(sc, "/connectors/pair"), connID, k.priv, body)
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusBadRequest || len(raw) != 0 {
		t.Fatalf("%d %q", status, raw)
	}
	// Four wrong proofs after it leave the code live, so the right proof pairs.
	for i := 0; i < 4; i++ {
		r.callPair(sc, k, k.proof(t, "0000000000"), r.console.Base())
	}
	r.console.SetConnectorKey(r.sidecarKey())
	_, res := r.callPair(sc, k, k.proof(t, r.secret), r.console.Base())
	if res == nil || res.Outcome != decode.PairPaired {
		t.Errorf("the code was spent: %+v", res)
	}
}

// A `pair` whose console_base is not an https URL of the form a console's base has is
// answered 400 with no body, as every other malformed call is, and spends no attempt and
// pins nothing: the right proof after it pairs. It runs under -short, where the gate does
// not.
func TestAPairWhoseConsoleBaseIsNotHTTPSIsAnswered400WithNoBodyAndSpendsNoAttempt(t *testing.T) {
	r := newRig(t)
	sc := r.start(r.args(flags.Push)...)
	getJSON(t, http.MethodPost, localURL(sc, "/pairing"))
	k := newPairKey(t)
	for _, base := range []string{
		"http://console.example.org", "", "console.example.org", "https://console.example.org/", "https://console.example.org/forum/",
		"https://console.example.org?x=1", "https://console.example.org#f", "https://console.example.org:65536", "https://console.example.org:", "https://user:secret@console.example.org",
	} {
		status, res := r.callPair(sc, k, k.proof(t, r.secret), base)
		if status != http.StatusBadRequest || res != nil {
			t.Errorf("console_base %q: status %d, answer %+v", base, status, res)
		}
	}
	// Four wrong proofs spend four of five attempts; the refusals above spent none.
	for i := 0; i < 4; i++ {
		r.callPair(sc, k, k.proof(t, "0000000000"), r.console.Base())
	}
	r.console.SetConnectorKey(r.sidecarKey())
	status, res := r.callPair(sc, k, k.proof(t, r.secret), r.console.Base())
	if status != http.StatusOK || res == nil || res.Outcome != decode.PairPaired {
		t.Errorf("the right proof after the refusals: status %d, %+v", status, res)
	}
}

func TestAVerifiedProofPairsWithTheVectorsAnswerAndKeepsTheConsoleBase(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "vectors", "0.1", "pairing.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		Code struct {
			ConnectionID string `json:"connection_id"`
			Secret       string `json:"secret"`
			Caller       struct {
				SeedHex string `json:"seed_hex"`
				Key     string `json:"key"`
				Proof   string `json:"proof"`
			} `json:"caller"`
			Answerer struct {
				SeedHex string `json:"seed_hex"`
				Key     string `json:"key"`
			} `json:"answerer"`
			Answer struct {
				Proof string `json:"proof"`
			} `json:"answer"`
		} `json:"code"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	r := newRig(t)
	seed, _ := hex.DecodeString(vec.Code.Answerer.SeedHex)
	own := ed25519.NewKeyFromSeed(seed)
	// The sidecar's pending key is the vector's answerer.
	pending, _ := json.Marshal(map[string]any{"version": 1, "pending_key": []byte(own)})
	if err := os.WriteFile(r.store, pending, 0o600); err != nil {
		t.Fatal(err)
	}
	r.secret = vec.Code.Secret
	sc := r.start(r.args(flags.Push)...)
	getJSON(t, http.MethodPost, localURL(sc, "/pairing"))

	callerSeed, _ := hex.DecodeString(vec.Code.Caller.SeedHex)
	callerPriv := ed25519.NewKeyFromSeed(callerSeed)
	body := consolePair(vec.Code.ConnectionID, vec.Code.Caller.Key, vec.Code.Caller.Proof, "https://console.example.org")
	r.console.SetConnectorKey(own.Public().(ed25519.PublicKey))
	status, _, ansRaw, err := r.console.Call(context.Background(), pushURL(sc, "/connectors/pair"), vec.Code.ConnectionID, callerPriv, body)
	if err != nil || status != http.StatusOK {
		t.Fatalf("%d %v", status, err)
	}
	var res v0_1.PairResult
	if err := decode.Unmarshal(ansRaw, &res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != decode.PairPaired || res.AnswerKey != vec.Code.Answerer.Key || res.AnswerProof != vec.Code.Answer.Proof {
		t.Errorf("%+v", &res)
	}
	// The console reads the answer's manifest from the raw body, as it reads an
	// announcement's.
	var top map[string]json.RawMessage
	if err := json.Unmarshal(ansRaw, &top); err != nil {
		t.Fatal(err)
	}
	if m, err := decode.Manifest(top["manifest"]); err != nil || m.GetProvider() != "refapp" {
		t.Errorf("the manifest: %+v, %v", m, err)
	}
	s, _ := store.Peek(r.store)
	c, ok := s.Connection(vec.Code.ConnectionID)
	if id, _ := s.Active(); !ok || id != vec.Code.ConnectionID || c.ConsoleBase != "https://console.example.org" || len(c.ConsoleKeys) != 1 {
		t.Errorf("kept %+v", c)
	}
	// A verified proof ends the code's liveness; GET says it was proved.
	_, v, gotRaw := getJSON(t, http.MethodGet, localURL(sc, "/pairing"))
	if v.State != pair.StateEnded || v.Ended != "proved" {
		t.Errorf("%s", gotRaw)
	}
}

func TestASecondKeyDropsTheConsoleKeyAndEverythingItSignedIsCodeProvedTwice(t *testing.T) {
	r := newRig(t)
	sc := r.start(r.args(flags.Push)...)
	first := r.pairPush(sc)

	// While the code is still checked, a valid proof under a second key ends it.
	second := newPairKey(t)
	_, res := r.callPair(sc, second, second.proof(t, r.secret), r.console.Base())
	if res == nil || res.Outcome != decode.PairCodeProvedTwice || res.AnswerKey != "" || res.AnswerProof != "" {
		t.Fatalf("second key: %+v", res)
	}
	_, v, raw := getJSON(t, http.MethodGet, localURL(sc, "/pairing"))
	if v.Ended != "second_key" {
		t.Errorf("%s", raw)
	}
	assertProvedTwice := func(sc *sidecar.Sidecar) {
		t.Helper()
		status, _, body, err := r.console.Call(context.Background(), pushURL(sc, "/connectors/apply"), connID, first.priv,
			&v0_1.Apply{ProtocolVersion: v0_1.Version, ConnectionId: connID, Op: decode.OpApply, Record: &v0_1.Record{}})
		if err != nil || status != http.StatusOK {
			t.Fatalf("%d %v %s", status, err, body)
		}
		var ans v0_1.ApplyResult
		if err := decode.Unmarshal(body, &ans); err != nil || ans.Outcome != decode.PairCodeProvedTwice {
			t.Errorf("a record signed by the dropped key: %s", body)
		}
	}
	assertProvedTwice(sc)
	// The drop is kept across a restart.
	sc.Close()
	sc = r.start(r.args(flags.Push)...)
	assertProvedTwice(sc)
	// Neither key is pinned.
	s, _ := store.Peek(r.store)
	if c, _ := s.Connection(connID); len(c.ConsoleKeys) != 0 || len(c.DroppedKeys) != 1 {
		t.Errorf("%+v", c)
	}
	// The sidecar is unpaired again and makes a code on request.
	_, v, raw = getJSON(t, http.MethodPost, localURL(sc, "/pairing"))
	if v.State != pair.StateLive {
		t.Errorf("an unpaired sidecar made no code: %s", raw)
	}
}

func TestRepairKeepsTheStoreAndTheIdentifierAndSignsWithTheNewKeyOnly(t *testing.T) {
	r := newRig(t)
	sc := r.start(r.args(flags.Push)...)
	r.pairPush(sc)
	sc.Close()
	s, _ := store.Peek(r.store)
	before, _ := s.Connection(connID)

	sc = r.start(r.args(flags.Push, "--repair")...)
	_, v, raw := getJSON(t, http.MethodPost, localURL(sc, "/pairing"))
	if v.State != pair.StateLive {
		t.Fatalf("--repair made no code: %s", raw)
	}
	k := r.consoleKey()
	newKey := r.sidecarKey()
	if string(newKey) == string(ed25519.PrivateKey(before.OwnKey).Public().(ed25519.PublicKey)) {
		t.Fatal("--repair kept the old key")
	}
	r.console.SetConnectorKey(newKey)
	_, res := r.callPair(sc, k, k.proof(t, r.secret), r.console.Base())
	if res == nil || res.Outcome != decode.PairPaired || res.AnswerKey != pairing.EncodeKey(newKey) {
		t.Fatalf("%+v", res)
	}
	s, _ = store.Peek(r.store)
	after, _ := s.Connection(connID)
	if id, _ := s.Active(); id != connID {
		t.Errorf("active %q", id)
	}
	if string(after.OwnKey) == string(before.OwnKey) || string(ed25519.PrivateKey(after.OwnKey).Public().(ed25519.PublicKey)) != string(newKey) {
		t.Error("the connection does not sign with the new key only")
	}
	// The manifest is announced again, signed by the new key.
	eventually(t, "the announcement after pairing again", func() bool {
		for _, a := range r.console.Announces() {
			if a.Verified {
				return true
			}
		}
		return false
	})
}

func testconsolePair(callerKey, proof string) *v0_1.Pair {
	return consolePair(connID, callerKey, proof, "")
}

func consolePair(id, callerKey, proof, base string) *v0_1.Pair {
	return &v0_1.Pair{ProtocolVersion: v0_1.Version, ConnectionId: id, Op: decode.OpPair, CallerKey: callerKey, Proof: proof, ConsoleBase: base}
}

func TestAProxyThatKeepsAPushAddressesPathReachesTheOperationItEndsIn(t *testing.T) {
	r := newRig(t)
	sc := r.start(r.args(flags.Push)...)
	k := r.pairPush(sc)

	// The console's apply at a path with a prefix is handled as apply.
	call := func(path string, msg any) (int, string) {
		t.Helper()
		var status int
		var raw []byte
		var err error
		switch m := msg.(type) {
		case *v0_1.Apply:
			status, _, raw, err = r.console.Call(context.Background(), pushURL(sc, path), connID, k.priv, m)
		case *v0_1.Forget:
			status, _, raw, err = r.console.Call(context.Background(), pushURL(sc, path), connID, k.priv, m)
		}
		if err != nil {
			t.Fatal(err)
		}
		return status, string(raw)
	}
	apply := &v0_1.Apply{ProtocolVersion: v0_1.Version, ConnectionId: connID, Op: decode.OpApply, Record: reservedRecord(1, true)}
	forget := &v0_1.Forget{ProtocolVersion: v0_1.Version, ConnectionId: connID, Op: decode.OpForget}

	// The apply passes every check of the envelope and reaches the apply loop.
	status, body := call("/apps/forum/connectors/apply", apply)
	if status != http.StatusOK || !strings.Contains(body, `"outcome":"applied"`) {
		t.Errorf("apply under a prefix: %d %s", status, body)
	}
	// A forget body sent to the apply path is refused by the check of the operation the
	// path names.
	status, body = call("/apps/forum/connectors/apply", forget)
	if status != http.StatusBadRequest || !strings.Contains(body, "invalid_argument") {
		t.Errorf("a forget body at the apply path: %d %s", status, body)
	}
	// A path that does not end in an operation is no endpoint.
	for _, path := range []string{"/apps/forum/connectors/feed", "/apps/forum/connectors/apply/x", "/apply", "/connectors"} {
		if status, _ := call(path, apply); status != http.StatusNotFound {
			t.Errorf("%s: %d", path, status)
		}
	}
}
