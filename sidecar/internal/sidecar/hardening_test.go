// SPDX-License-Identifier: Apache-2.0

package sidecar_test

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"membcons.dev/connector/pairing"
	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sidecar/internal/flags"
	"membcons.dev/connector/sidecar/internal/pair"
	"membcons.dev/connector/sidecar/internal/sidecar"
	"membcons.dev/connector/sidecar/internal/testconsole"
)

// A second key's proof drops the console key of a running sidecar, which is then
// unpaired: it makes a code on request, and a console key pairs under it, with no
// restart between.
func TestASecondKeyLeavesARunningSidecarUnpairedAndAbleToMakeACodeAndPairAgain(t *testing.T) {
	r := newRig(t)
	sc := r.start(r.args(flags.Push)...)
	r.pairPush(sc)
	second := newPairKey(t)
	if _, res := r.callPair(sc, second, second.proof(t, r.secret), r.console.Base()); res == nil || res.Outcome != decode.PairCodeProvedTwice {
		t.Fatalf("second key: %+v", res)
	}
	_, v, raw := getJSON(t, http.MethodPost, localURL(sc, "/pairing"))
	if v.State != pair.StateLive || v.Code == "" {
		t.Fatalf("a running sidecar the second key unpaired made no code: %s", raw)
	}
	third := newPairKey(t)
	newKey := r.sidecarKey()
	r.console.SetConnectorKey(newKey)
	_, res := r.callPair(sc, third, third.proof(t, r.secret), r.console.Base())
	if res == nil || res.Outcome != decode.PairPaired || res.AnswerKey != pairing.EncodeKey(newKey) {
		t.Fatalf("pairing again: %+v", res)
	}
	c, _ := r.storeOpen().Connection(connID)
	if len(c.ConsoleKeys) != 1 || string(c.ConsoleKeys[0]) != string(third.pub) || len(c.DroppedKeys) != 0 {
		t.Errorf("%+v", c)
	}
	if string(ed25519.PrivateKey(c.OwnKey).Public().(ed25519.PublicKey)) != string(newKey) {
		t.Error("the connection does not sign with the key the answer named")
	}
}

// An address that is no https URL is refused as a malformed call is: HTTP 400, no
// attempt spent, no key pinned, and nothing is ever sent to it.
func TestAPairWhoseConsoleBaseIsNoHTTPSURLIsRefusedAndSpendsNoAttempt(t *testing.T) {
	r := newRig(t)
	var hits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer plain.Close()
	sc := r.start(r.args(flags.Push)...)
	getJSON(t, http.MethodPost, localURL(sc, "/pairing"))
	k := newPairKey(t)
	// More refusals than the five failed proofs that end a code, each with a proof that
	// would fail were it checked.
	for _, base := range []string{plain.URL, "", "http://console.example", "ftp://console.example", "https://console.example/", "https://console.example?x=1", "https://user@console.example", "console.example"} {
		status, _, _, err := r.console.Call(context.Background(), pushURL(sc, "/connectors/pair"), connID, k.priv,
			testconsole.PairBody(connID, pairing.EncodeKey(k.pub), k.proof(t, "0000000000"), base))
		if err != nil || status != http.StatusBadRequest {
			t.Errorf("%q: %d %v", base, status, err)
		}
	}
	time.Sleep(100 * time.Millisecond)
	if n := hits.Load(); n != 0 {
		t.Errorf("%d requests reached the address", n)
	}
	if _, ok := r.storeOpen().Active(); ok {
		t.Error("a key was pinned")
	}
	// The code is still live and pairs under an https base.
	r.console.SetConnectorKey(r.sidecarKey())
	if _, res := r.callPair(sc, k, k.proof(t, r.secret), r.console.Base()); res == nil || res.Outcome != decode.PairPaired {
		t.Errorf("%+v", res)
	}
}

// A sidecar that paired during its own run makes no code once the first one lapses,
// unless it was started with --repair; and a --repair sidecar that paired again makes
// none after that.
func TestAPushSidecarThatPairedDuringItsRunMakesNoCodeAfterTheFirstLapses(t *testing.T) {
	r := newRig(t)
	sc := r.start(r.args(flags.Push)...)
	r.pairPush(sc)
	r.now = r.now.Add(61 * time.Minute)
	status, v, raw := getJSON(t, http.MethodPost, localURL(sc, "/pairing"))
	if status != http.StatusOK || v.State == pair.StateLive || v.Code != "" || strings.Contains(raw, "A0CDE") {
		t.Fatalf("a paired sidecar made a code: %d %s", status, raw)
	}
	sc.Close()

	r.now = r.now.Add(time.Minute)
	sc = r.start(r.args(flags.Push, "--repair")...)
	r.pairPush(sc)
	r.now = r.now.Add(61 * time.Minute)
	if _, v, raw = getJSON(t, http.MethodPost, localURL(sc, "/pairing")); v.State == pair.StateLive || v.Code != "" {
		t.Fatalf("a sidecar paired again made a code: %s", raw)
	}
}

// A connection runs under the transport it was paired under.
func TestAPairedSidecarStartedUnderTheOtherTransportRefusesToStart(t *testing.T) {
	r := newRig(t)
	sc := r.start(r.args(flags.Push)...)
	r.pairPush(sc)
	sc.Close()
	if _, err := sidecar.Start(context.Background(), r.options(r.args(flags.Pull))); err == nil ||
		!strings.Contains(err.Error(), "paired under push") || !strings.Contains(err.Error(), "--transport push") {
		t.Fatalf("pull over a push connection: %v", err)
	}

	r = newRig(t)
	r.console.SetConnectorKey(r.sidecarKey())
	sc, _ = r.pullStart()
	eventually(t, "the pairing", func() bool { _, ok := r.storeOpen().Active(); return ok })
	sc.Close()
	if _, err := sidecar.Start(context.Background(), r.options(r.args(flags.Push))); err == nil ||
		!strings.Contains(err.Error(), "paired under pull") || !strings.Contains(err.Error(), "--transport pull") {
		t.Fatalf("push over a pull connection: %v", err)
	}
}

// An answer is signed by the key the connection is paired with until a proof under the new
// key verifies, and by the new key only after it.
func TestAPushAnswerIsSignedByTheOldKeyUntilTheNewOneIsPairedAndByTheNewOneOnlyAfter(t *testing.T) {
	r := newRig(t)
	sc := r.start(r.args(flags.Push)...)
	k := r.pairPush(sc)
	c, _ := r.storeOpen().Connection(connID)
	old := ed25519.PrivateKey(c.OwnKey).Public().(ed25519.PublicKey)

	answer := func(sc *sidecar.Sidecar) (http.Header, []byte) {
		t.Helper()
		status, h, raw, err := r.console.Call(context.Background(), pushURL(sc, "/connectors/read_back"), connID, k.priv,
			&v0_1.ReadBack{ProtocolVersion: v0_1.Version, ConnectionId: connID, Op: decode.OpReadBack, Limit: 10})
		if err != nil || status != http.StatusOK {
			t.Fatalf("%d %v %s", status, err, raw)
		}
		return h, raw
	}
	signedBy := func(h http.Header, raw []byte, key ed25519.PublicKey) bool {
		return testconsole.VerifyAnswer(connID, key, h, raw) == nil
	}
	h, raw := answer(sc)
	if !signedBy(h, raw, old) {
		t.Fatal("an answer is not signed by the key the connection is paired with")
	}
	sc.Close()

	sc = r.start(r.args(flags.Push, "--repair")...)
	getJSON(t, http.MethodPost, localURL(sc, "/pairing"))
	newKey := r.sidecarKey()
	h, raw = answer(sc)
	if !signedBy(h, raw, old) || signedBy(h, raw, newKey) {
		t.Error("while it waits for its new proof, the sidecar signs with a key the console does not hold")
	}
	r.console.SetConnectorKey(newKey)
	if _, res := r.callPair(sc, k, k.proof(t, r.secret), r.console.Base()); res == nil || res.Outcome != decode.PairPaired {
		t.Fatalf("%+v", res)
	}
	h, raw = answer(sc)
	if !signedBy(h, raw, newKey) || signedBy(h, raw, old) {
		t.Error("after it is paired again, the sidecar does not sign with its new key only")
	}
}

// Records of a recipient the store never heard of are held in memory until the last page;
// a restart before it reads every record again.
func TestARestartDuringTheFullReadReadsEveryRecordAgain(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	r.console.SetPages("p0", []*v0_1.Record{switchRecord("p1", 1)}, []*v0_1.Record{switchRecord("p2", 1)})
	r.console.DelayRecords(2 * time.Second)
	sc := r.pullWith(cd)
	eventually(t, "the first page", func() bool { return slices.Contains(r.console.Events(), "records:") })
	sc.Close()
	if n := cd.count("/records"); n != 0 {
		t.Fatalf("%d records reached the code before the last page", n)
	}
	r.console.DelayRecords(0)
	r.start(r.args(flags.Pull, "--connector", cd.address())...)
	eventually(t, "every record", func() bool { return cd.count("/records") == 2 })
	n := 0
	for _, e := range r.console.Events() {
		if e == "records:" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("the first page was read %d times: %v", n, r.console.Events())
	}
}

// A refusal is kept beside the hash of the file it refused; pairing again clears it, so
// the same file is announced again, as after a pairing again the console holds no
// announcement of it. The console refuses the first two announcements, the second being
// the restart's, so that a pairing that kept the refusal sends nothing a third time.
func TestPairingAgainClearsARefusalAndTheSameFileIsAnnouncedAgain(t *testing.T) {
	r := newRig(t)
	r.console.AnnounceAnswer = func(n int, _ *v0_1.Manifest) *v0_1.AnnounceResult {
		if n <= 2 {
			return &v0_1.AnnounceResult{Outcome: decode.AnnounceRefused, Problem: decode.ProblemNotAllowed, Field: "/provider"}
		}
		return &v0_1.AnnounceResult{Outcome: decode.AnnounceStaged}
	}
	sc := r.start(r.args(flags.Push)...)
	r.pairPush(sc)
	eventually(t, "the refusal", func() bool { return len(r.console.Announces()) == 1 })
	time.Sleep(50 * time.Millisecond)
	sc.Close()

	sc = r.start(r.args(flags.Push, "--repair")...)
	eventually(t, "the restart's announcement, refused again", func() bool { return len(r.console.Announces()) == 2 })
	time.Sleep(50 * time.Millisecond)
	r.pairPush(sc)
	eventually(t, "the announcement after pairing again", func() bool { return len(r.console.Announces()) == 3 })
}

// The steps of the manifest the console answered `unchanged` are kept, and a manifest it
// only staged keeps none.
func TestTheStepsOfTheManifestTheConsoleAnsweredUnchangedAreKept(t *testing.T) {
	r := newRig(t)
	r.console.AnnounceAnswer = func(n int, _ *v0_1.Manifest) *v0_1.AnnounceResult {
		if n == 1 {
			return &v0_1.AnnounceResult{Outcome: decode.AnnounceStaged}
		}
		return &v0_1.AnnounceResult{Outcome: decode.AnnounceUnchanged}
	}
	sc := r.start(r.args(flags.Push)...)
	r.pairPush(sc)
	eventually(t, "the first announcement", func() bool { return len(r.console.Announces()) == 1 })
	time.Sleep(50 * time.Millisecond)
	if c, _ := r.storeOpen().Connection(connID); c.ApprovedSteps != nil {
		t.Errorf("a staged manifest was kept as approved: %v", c.ApprovedSteps)
	}
	r.writeManifest(manifestBody("0.1", "second"))
	eventually(t, "the second announcement", func() bool { return len(r.console.Announces()) == 2 })
	eventually(t, "the approved steps", func() bool {
		c, _ := r.storeOpen().Connection(connID)
		_, ok := c.ApprovedSteps["refapp_editing"]
		return ok
	})
}
