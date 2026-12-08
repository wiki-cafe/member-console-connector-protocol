// SPDX-License-Identifier: Apache-2.0

package store_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"membcons.dev/connector/pairing"
	"membcons.dev/connector/protocol/v0_1/applyloop"
	"membcons.dev/connector/sidecar/internal/store"
)

const a = "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"
const b = "1c9d8b25-6e4f-4071-8b2c-3d5e7f901b23"

func TestARestartKeepsKeysAndBase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Active(); ok {
		t.Fatal("a new store is paired")
	}
	pending, err := s.PendingKey()
	if err != nil {
		t.Fatal(err)
	}
	again, _ := s.PendingKey()
	if string(again) != string(pending) {
		t.Error("the pending key changed between two reads")
	}
	if taken, _ := s.PendingKeyFor("push:one"); string(taken) != string(pending) {
		t.Error("the first code did not take the key made before any code")
	}
	if err := s.Promote(a, "push:one", pending.Public().(ed25519.PublicKey), "push", "https://console.example.org", [][]byte{{1, 2, 3}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	id, ok := r.Active()
	c, _ := r.Connection(a)
	if !ok || id != a || string(c.OwnKey) != string(pending) || c.ConsoleBase != "https://console.example.org" || len(c.ConsoleKeys) != 1 {
		t.Errorf("%q %+v", id, c)
	}
	next, _ := r.PendingKey()
	if string(next) == string(pending) {
		t.Error("the pending key outlived the pairing")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
}

func TestConnectionsAreKeptApart(t *testing.T) {
	s, _ := store.Open(filepath.Join(t.TempDir(), "s.json"))
	_ = s.Update(a, func(c *store.Connection) error { c.ConsoleBase = "https://one.example"; return nil })
	_ = s.Update(b, func(c *store.Connection) error { c.ConsoleBase = "https://two.example"; return nil })
	ca, _ := s.Connection(a)
	cb, _ := s.Connection(b)
	if ca.ConsoleBase != "https://one.example" || cb.ConsoleBase != "https://two.example" {
		t.Errorf("%+v %+v", ca, cb)
	}
	if _, ok := s.Connection("2d0e9c36-7f50-4182-9c3d-4e6f80a12c34"); ok {
		t.Error("a connection that was never made exists")
	}
}

func TestAnUpdateThatFailsChangesNothing(t *testing.T) {
	s, _ := store.Open(filepath.Join(t.TempDir(), "s.json"))
	_ = s.Update(a, func(c *store.Connection) error { c.ConsoleBase = "x"; return nil })
	_ = s.Update(a, func(c *store.Connection) error { c.ConsoleBase = "y"; return os.ErrInvalid })
	if c, _ := s.Connection(a); c.ConsoleBase != "x" {
		t.Errorf("%+v", c)
	}
}

func TestAFileThatIsNotAStoreIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	_ = os.WriteFile(path, []byte("not json"), 0o600)
	if _, err := store.Open(path); err == nil {
		t.Error("accepted")
	}
	_ = os.WriteFile(path, []byte(`{"version":99}`), 0o600)
	if _, err := store.Open(path); err == nil {
		t.Error("a later layout was accepted")
	}
}

func person(id string) applyloop.Key { return applyloop.Key{Kind: "person", ID: id} }

func TestAGenerationAndAForgottenIdentifierSurviveARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	ctx := context.Background()
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	led := s.Recipients(a)
	if err := led.Save(ctx, person("p1"), applyloop.State{Begun: 7, Whole: 5, WholeHash: "ab"}); err != nil {
		t.Fatal(err)
	}
	if err := led.Save(ctx, person("p2"), applyloop.State{Forgotten: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := led.AddDeclared(ctx, "person", []applyloop.KeyRef{{Kind: "switch", Key: "editing"}}); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()

	r, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	led = r.Recipients(a)
	got, _ := led.Load(ctx, person("p1"))
	if got.Begun != 7 || got.Whole != 5 || got.WholeHash != "ab" {
		t.Errorf("%+v", got)
	}
	if f, _ := led.Load(ctx, person("p2")); !f.Forgotten {
		t.Errorf("the forgotten identifier was not kept: %+v", f)
	}
	keys, next, _ := led.List(ctx, "", 10)
	if len(keys) != 2 || keys[0].ID != "p1" || next != "" {
		t.Errorf("%v %q", keys, next)
	}
	if d, _ := led.AddDeclared(ctx, "person", nil); len(d) != 1 || d[0].Key != "editing" {
		t.Errorf("declared %v", d)
	}
}

func TestOneConnectionsLedgerIsNotAnothers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	ctx := context.Background()
	s, _ := store.Open(path)
	defer s.Close()
	_ = s.Recipients(a).Save(ctx, person("p1"), applyloop.State{Begun: 3})
	_, _ = s.Recipients(a).AddDeclared(ctx, "person", []applyloop.KeyRef{{Kind: "switch", Key: "editing"}})
	before, _ := os.ReadFile(path)

	other := s.Recipients(b)
	if got, _ := other.Load(ctx, person("p1")); got.Begun != 0 {
		t.Errorf("the second connection read the first's generation: %+v", got)
	}
	if keys, _, _ := other.List(ctx, "", 10); len(keys) != 0 {
		t.Errorf("the second connection lists %v", keys)
	}
	if d, _ := other.AddDeclared(ctx, "person", nil); len(d) != 0 {
		t.Errorf("the second connection holds the first's keys: %v", d)
	}
	_ = other.Save(ctx, person("p9"), applyloop.State{Begun: 1})
	if got, _ := s.Recipients(a).Load(ctx, person("p9")); got.Begun != 0 {
		t.Error("a write for the second connection reached the first")
	}
	if keys, _, _ := s.Recipients(a).List(ctx, "", 10); len(keys) != 1 {
		t.Errorf("%v", keys)
	}
	if after, _ := os.ReadFile(path); string(before) == string(after) {
		t.Error("the second connection's write was not kept")
	}
}

func TestASecondSidecarOnALockedStoreRefusesAndNamesTheStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	first, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Open(path)
	if !errors.Is(err, store.ErrLocked) || !strings.Contains(err.Error(), path) {
		t.Fatalf("%v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := store.Open(path)
	if err != nil {
		t.Fatalf("the lock outlived the store: %v", err)
	}
	_ = again.Close()
}

func TestPeekReadsWhatALockedStoreHoldsAndChangesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	s, _ := store.Open(path)
	defer s.Close()
	_ = s.Update(a, func(c *store.Connection) error { c.ConsoleBase = "https://one.example"; return nil })
	p, err := store.Peek(path)
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := p.Connection(a); c.ConsoleBase != "https://one.example" {
		t.Errorf("%+v", c)
	}
	if err := p.Update(a, func(c *store.Connection) error { return nil }); !errors.Is(err, store.ErrReadOnly) {
		t.Errorf("%v", err)
	}
	if err := p.Recipients(a).Save(context.Background(), person("p"), applyloop.State{Begun: 1}); !errors.Is(err, store.ErrReadOnly) {
		t.Errorf("%v", err)
	}
}

func TestOneRecipientIsLockedAtATime(t *testing.T) {
	s, _ := store.Open(filepath.Join(t.TempDir(), "store.json"))
	defer s.Close()
	led := s.Recipients(a)
	unlock, err := led.Lock(context.Background(), person("p1"))
	if err != nil {
		t.Fatal(err)
	}
	if other, err := led.Lock(context.Background(), person("p2")); err != nil {
		t.Fatal(err)
	} else {
		other()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := led.Lock(ctx, person("p1")); err == nil {
		t.Fatal("a second lock of one recipient was granted")
	}
	unlock()
	again, err := led.Lock(context.Background(), person("p1"))
	if err != nil {
		t.Fatal(err)
	}
	again()
}

// A pairing with a code keeps one key across every retry of the code, in this process
// and the next, and a new code is proved under a new key; a pairing that succeeds ends
// the pending key but keeps the code's own, which a restart with the same code reuses
// while the code lasts.
func TestEachCodeIsProvedUnderAKeyOfItsOwn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.PendingKeyFor("pull:one")
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := s.PendingKeyFor("pull:one"); string(again) != string(first) {
		t.Error("a retry of one code was given another key")
	}
	_ = s.Close()
	s, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := s.PendingKeyFor("pull:one"); string(again) != string(first) {
		t.Error("the next process gave the same code another key")
	}
	second, _ := s.PendingKeyFor("pull:two")
	if string(second) == string(first) {
		t.Error("a new code was given the key of the code before it")
	}
	if err := s.Promote(a, "pull:two", second.Public().(ed25519.PublicKey), "pull", "https://console.example.org", [][]byte{{1}}); err != nil {
		t.Fatal(err)
	}
	if next, _ := s.PendingKey(); string(next) == string(second) {
		t.Error("the pending key outlived the pairing")
	}
	_ = s.Close()
	s, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if after, _ := s.PendingKeyFor("pull:two"); string(after) != string(second) {
		t.Error("a restart with the code that paired, while it lasts, was given another key")
	}
	if c, _ := s.Connection(a); string(c.OwnKey) != string(second) {
		t.Error("the connection's key is not the key of the code that paired")
	}
}

// Two codes are made, A and then B, and A's proof arrives after B was made: the pairing
// keeps the key A was proved under, and a key that is not A's is refused, as is a code
// the store never held.
func TestAPairingKeepsTheKeyOfTheCodeItProvedWhateverCodeWasMadeSince(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ka, _ := s.PendingKeyFor("push:A")
	kb, _ := s.PendingKeyFor("push:B")
	if string(ka) == string(kb) {
		t.Fatal("two codes share a key")
	}
	pub := func(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }
	if err := s.Promote(a, "push:A", pub(kb), "push", "https://console.example.org", [][]byte{{1}}); !errors.Is(err, store.ErrPendingKey) {
		t.Fatalf("A promoted under B's key: %v", err)
	}
	if err := s.Promote(a, "push:C", pub(ka), "push", "https://console.example.org", [][]byte{{1}}); !errors.Is(err, store.ErrPendingKey) {
		t.Fatalf("a code the store never held: %v", err)
	}
	if _, ok := s.Active(); ok {
		t.Fatal("a refused promotion paired the connection")
	}
	if err := s.Promote(a, "push:A", pub(ka), "push", "https://console.example.org", [][]byte{{1}}); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.Connection(a); string(c.OwnKey) != string(ka) {
		t.Fatal("the connection took B's key, not the key A was proved under")
	}
	if cur, _ := s.PendingKey(); string(cur) != string(kb) {
		t.Error("the promotion cleared the pending key of the code made since")
	}
}

// A code's key is kept for the code's lifetime and no longer: the same code, given again
// after an hour, is proved under a new key.
func TestACodeAfterItsLifetimeIsProvedUnderANewKey(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	first, _ := s.PendingKeyFor("pull:one")
	now = now.Add(pairing.CodeLifetime - time.Second)
	if again, _ := s.PendingKeyFor("pull:one"); string(again) != string(first) {
		t.Error("the code was given another key within its lifetime")
	}
	now = now.Add(time.Second)
	if later, _ := s.PendingKeyFor("pull:one"); string(later) == string(first) {
		t.Error("the code was given its key after its lifetime")
	}
}

// A key that key_replaced ended stays ended across a restart, and a pairing, which makes
// the connection another key, ends the end.
func TestAnEndedKeyStaysEndedAcrossARestartUntilAPairing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	own, err := s.PendingKeyFor("push:one")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Promote(a, "push:one", own.Public().(ed25519.PublicKey), "push", "https://console.example.org", [][]byte{{1}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(a, func(c *store.Connection) error { c.KeyEnded = true; return nil }); err != nil {
		t.Fatal(err)
	}
	s.Close()
	r, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if c, _ := r.Connection(a); !c.KeyEnded {
		t.Fatal("the end of the key was lost with a restart")
	}
	again, err := r.PendingKeyFor("push:two")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Promote(a, "push:two", again.Public().(ed25519.PublicKey), "push", "https://console.example.org", [][]byte{{1}}); err != nil {
		t.Fatal(err)
	}
	if c, _ := r.Connection(a); c.KeyEnded {
		t.Fatal("a pairing left the connection's new key ended")
	}
}

func TestAFeedPositionStaysAcrossARestartAndAPairingClearsIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	own, err := s.PendingKeyFor("pull:one")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Promote(a, "pull:one", own.Public().(ed25519.PublicKey), "pull", "https://console.example.org", [][]byte{{1}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(a, func(c *store.Connection) error { c.Read, c.FeedPosition = true, "p7"; return nil }); err != nil {
		t.Fatal(err)
	}
	s.Close()
	r, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if c, _ := r.Connection(a); c.FeedPosition != "p7" {
		t.Fatalf("the feed position after a restart is %q", c.FeedPosition)
	}
	again, err := r.PendingKeyFor("pull:two")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Promote(a, "pull:two", again.Public().(ed25519.PublicKey), "pull", "https://console.example.org", [][]byte{{1}}); err != nil {
		t.Fatal(err)
	}
	if c, _ := r.Connection(a); c.FeedPosition != "" {
		t.Fatalf("a pairing left the feed position %q", c.FeedPosition)
	}
}
