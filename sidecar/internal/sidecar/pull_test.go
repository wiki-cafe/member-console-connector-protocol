// SPDX-License-Identifier: Apache-2.0

package sidecar_test

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"membcons.dev/connector/pairing"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sidecar/internal/console"
	"membcons.dev/connector/sidecar/internal/flags"
	"membcons.dev/connector/sidecar/internal/sidecar"
	"membcons.dev/connector/sidecar/internal/store"
	"membcons.dev/connector/sidecar/internal/testconsole"
)

// pullStart gives the sidecar the console's pull code and starts it.
func (r *rig) pullStart(more ...string) (*sidecar.Sidecar, string) {
	r.t.Helper()
	code, err := r.console.PullCode(r.secret)
	if err != nil {
		r.t.Fatal(err)
	}
	args := append(r.args(flags.Pull, more...), code)
	return r.start(args...), code
}

func (r *rig) storeOpen() *store.Store {
	r.t.Helper()
	s, err := store.Peek(r.store)
	if err != nil {
		r.t.Fatal(err)
	}
	return s
}

func TestAPullCodeIsTheOnlyInputAndPinsTheConsoleKeyFromIt(t *testing.T) {
	r := newRig(t)
	// The console verifies announcements under the key the sidecar paired with.
	made := r.sidecarKey()
	r.console.SetConnectorKey(made)
	r.pullStart()
	eventually(t, "the pairing", func() bool { _, ok := r.storeOpen().Active(); return ok })

	s := r.storeOpen()
	c, _ := s.Connection(connID)
	if c.Transport != flags.Pull || c.ConsoleBase != r.console.Base() || len(c.ConsoleKeys) != 1 ||
		string(c.ConsoleKeys[0]) != string(r.console.Pub()) {
		t.Errorf("%+v", c)
	}
	if string(ed25519.PrivateKey(c.OwnKey).Public().(ed25519.PublicKey)) != string(made) {
		t.Error("the sidecar did not pair with the key it made before the first proof")
	}
	pairs := r.console.Pairs()
	if len(pairs) != 1 || !pairs[0].Verified || pairs[0].Manifest.GetProvider() != "refapp" {
		t.Errorf("the pair call: %+v", pairs)
	}
	// The manifest is announced after pairing.
	eventually(t, "the announcement", func() bool { return len(r.console.Announces()) == 1 })
}

func TestAMalformedPullCodeMakesNoCall(t *testing.T) {
	r := newRig(t)
	_, err := flags.Parse(r.args(flags.Pull, "123456789"), strings.NewReader(""), &strings.Builder{})
	if err == nil {
		t.Fatal("accepted")
	}
	if r.console.Requests() != 0 {
		t.Error("a call was made")
	}
}

func TestAPullSidecarGivenACodeWhileItIsPairedNeedsRepair(t *testing.T) {
	r := newRig(t)
	r.console.SetConnectorKey(r.sidecarKey())
	r.pullStart()
	eventually(t, "the pairing", func() bool { _, ok := r.storeOpen().Active(); return ok })
	r.sc.Close()

	code, _ := r.console.PullCode(r.secret)
	_, err := sidecar.Start(context.Background(), r.options(append(r.args(flags.Pull), code)))
	if err == nil || !strings.Contains(err.Error(), "--repair") {
		t.Errorf("%v", err)
	}
	// Without a code, a paired sidecar starts from its store.
	r.start(r.args(flags.Pull)...)
	// An unpaired one, with no code, does not.
	r2 := newRig(t)
	if _, err := sidecar.Start(context.Background(), r2.options(r2.args(flags.Pull))); err == nil {
		t.Error("an unpaired pull sidecar started with no code")
	}
}

func TestAPairedAnswerWithAWrongAnswerProofPinsNothingAndNoFurtherCallIsMade(t *testing.T) {
	r := newRig(t)
	r.console.WrongAnswerProof = true
	sc, _ := r.pullStart()
	if err := sc.Wait(); err == nil {
		t.Error("the pairing ended without an error")
	}
	if _, ok := r.storeOpen().Active(); ok {
		t.Error("a key was pinned")
	}
	time.Sleep(100 * time.Millisecond)
	if n := len(r.console.Pairs()); n != 1 {
		t.Errorf("%d calls", n)
	}
	if !strings.Contains(r.shown.all(), "answer_proof") {
		t.Errorf("not shown: %q", r.shown.all())
	}
	if len(r.console.Announces()) != 0 {
		t.Error("announced")
	}
}

func TestAnOutcomeItDoesNotKnowPinsNothingAndEndsTheCall(t *testing.T) {
	for _, outcome := range []string{"pending", ""} {
		r := newRig(t)
		r.console.PullOutcome = func(int, testconsole.PairCall) string { return outcome }
		sc, _ := r.pullStart()
		if err := sc.Wait(); err == nil {
			t.Errorf("%q: ended without an error", outcome)
		}
		if _, ok := r.storeOpen().Active(); ok {
			t.Errorf("%q: pinned", outcome)
		}
		time.Sleep(50 * time.Millisecond)
		if n := len(r.console.Pairs()); n != 1 {
			t.Errorf("%q: %d calls", outcome, n)
		}
		if r.shown.all() == "" {
			t.Errorf("%q: not shown", outcome)
		}
	}
}

func TestA400IsReadAsNotPairedAndTheCallIsNotSentAgain(t *testing.T) {
	r := newRig(t)
	r.console.PullStatus = 400
	sc, _ := r.pullStart()
	if err := sc.Wait(); err == nil {
		t.Error("ended without an error")
	}
	time.Sleep(50 * time.Millisecond)
	if n := len(r.console.Pairs()); n != 1 {
		t.Errorf("%d calls", n)
	}
	if _, ok := r.storeOpen().Active(); ok {
		t.Error("pinned")
	}
}

func TestARefusedAnswerIsShownAndTheCallIsMadeAgainWhenTheManifestFileChanges(t *testing.T) {
	r := newRig(t)
	r.console.PullOutcome = func(n int, _ testconsole.PairCall) string {
		if n == 1 {
			return decode.PairRefused
		}
		return decode.PairPaired
	}
	r.pullStart()
	eventually(t, "the refusal shown", func() bool { return strings.Contains(r.shown.all(), "not_allowed") })
	if !strings.Contains(r.shown.all(), "/provider") {
		t.Errorf("field not shown: %q", r.shown.all())
	}
	time.Sleep(100 * time.Millisecond)
	if n := len(r.console.Pairs()); n != 1 {
		t.Fatalf("%d calls before the file changed", n)
	}
	r.writeManifest(manifestBody("0.1", "corrected"))
	eventually(t, "the second call", func() bool { return len(r.console.Pairs()) == 2 })
	pairs := r.console.Pairs()
	if pairs[0].CallerKey != pairs[1].CallerKey || pairs[0].Proof != pairs[1].Proof {
		t.Error("the call was not made under the same key and proof")
	}
	if pairs[0].WebhookID == pairs[1].WebhookID {
		t.Error("the new call kept the old message identifier")
	}
	if got := pairs[1].Manifest.GetDisplayName(); !strings.Contains(got, "corrected") {
		t.Errorf("the new call carries %q", got)
	}
	// The same key and proof: with the real verifier behind them the call is paired.
	eventually(t, "the pairing", func() bool { _, ok := r.storeOpen().Active(); return ok })
}

func TestA429IsNoAnswerAndTheCallIsSentAgain(t *testing.T) {
	r := newRig(t)
	r.console.RefuseFirst = 2
	r.pullStart()
	eventually(t, "the pairing", func() bool { _, ok := r.storeOpen().Active(); return ok })
	pairs := r.console.Pairs()
	if len(pairs) == 0 || pairs[0].WebhookID == "" {
		t.Fatal("no call")
	}
}

func TestAConsoleWhoseCertificateDoesNotVerifyIsSentNothing(t *testing.T) {
	r := newRig(t)
	code, _ := r.console.PullCode(r.secret)
	o := r.options(append(r.args(flags.Pull), code))
	// The default client trusts Go's system pool, which holds no authority the console's
	// certificate came from.
	o.Console = &console.Client{Wait: func(int, time.Duration) time.Duration { return 10 * time.Millisecond }}
	sc, err := sidecar.Start(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	time.Sleep(300 * time.Millisecond)
	if n := r.console.Requests(); n != 0 {
		t.Errorf("the console took %d requests", n)
	}
	if _, ok := r.storeOpen().Active(); ok {
		t.Error("paired with it")
	}
}

func TestPairingAgainUnderPullKeepsTheConnectionAndSignsWithTheNewKey(t *testing.T) {
	r := newRig(t)
	r.console.SetConnectorKey(r.sidecarKey())
	r.pullStart()
	eventually(t, "the pairing", func() bool { _, ok := r.storeOpen().Active(); return ok })
	before, _ := r.storeOpen().Connection(connID)
	r.sc.Close()

	r.secret = "B1CDE2GHJK"
	newKey := r.sidecarKeyAfterRepair()
	r.console.SetConnectorKey(newKey)
	r.pullStart("--repair")
	eventually(t, "the second pairing", func() bool {
		c, _ := r.storeOpen().Connection(connID)
		return string(c.OwnKey) != string(before.OwnKey)
	})
	after, _ := r.storeOpen().Connection(connID)
	if id, _ := r.storeOpen().Active(); id != connID {
		t.Errorf("active %q", id)
	}
	if string(ed25519.PrivateKey(after.OwnKey).Public().(ed25519.PublicKey)) != string(newKey) {
		t.Error("the connection does not sign with the new key")
	}
	_ = pairing.CodeLifetime
}

// A code that ended without a pairing, and then a new code: the new code is proved under
// a new key, and every retry of one code's call carries that code's key.
func TestANewCodeIsProvedUnderANewKey(t *testing.T) {
	r := newRig(t)
	r.console.PullStatus = 400
	sc, _ := r.pullStart()
	_ = sc.Wait()
	_ = sc.Close()
	first := r.console.Pairs()
	if len(first) != 1 {
		t.Fatalf("%d calls with the first code", len(first))
	}
	r.console.PullStatus = 0
	r.console.RefuseFirst = 2
	r.secret = "B1CDE2GHJK"
	r.pullStart()
	eventually(t, "the pairing", func() bool { _, ok := r.storeOpen().Active(); return ok })
	pairs := r.console.Pairs()
	if len(pairs) < 2 || pairs[1].CallerKey == first[0].CallerKey {
		t.Fatalf("the new code was proved under the key of the code before it: %+v", pairs)
	}
	for _, p := range pairs[1:] {
		if p.CallerKey != pairs[1].CallerKey {
			t.Errorf("a retry of the new code's call carries another key: %+v", pairs)
		}
	}
}

// A restart with the code that already paired, while it lasts, proves it under the key it
// paired with and not another: the connection keeps its key.
func TestARestartWithTheSameCodeProvesItUnderTheSameKey(t *testing.T) {
	r := newRig(t)
	r.console.SetConnectorKey(r.sidecarKey())
	_, code := r.pullStart()
	eventually(t, "the pairing", func() bool { _, ok := r.storeOpen().Active(); return ok })
	before, _ := r.storeOpen().Connection(connID)
	r.sc.Close()

	r.start(append(r.args(flags.Pull, "--repair"), code)...)
	eventually(t, "the second proof of the code", func() bool { return len(r.console.Pairs()) == 2 })
	pairs := r.console.Pairs()
	if pairs[0].CallerKey != pairs[1].CallerKey {
		t.Errorf("the code was proved under two keys: %s and %s", pairs[0].CallerKey, pairs[1].CallerKey)
	}
	time.Sleep(100 * time.Millisecond)
	after, _ := r.storeOpen().Connection(connID)
	if string(after.OwnKey) != string(before.OwnKey) {
		t.Error("the connection's key changed with a restart under the same code")
	}
}
