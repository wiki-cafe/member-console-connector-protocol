// SPDX-License-Identifier: Apache-2.0

package pair_test

import (
	"bytes"
	"crypto/ed25519"
	"path/filepath"
	"testing"

	"membcons.dev/connector/sidecar/internal/pair"
	"membcons.dev/connector/sidecar/internal/store"
)

const connection = "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"

func openStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// A message other than `pair` is answered under the connection's own key and under none
// other: the key of a code being proved is bound to no connection, so an answer signed
// by it is under a key the console never pinned (spec/pairing.md, spec/signatures.md).
func TestAnAnswerOtherThanPairIsSignedOnlyUnderTheConnectionsOwnKey(t *testing.T) {
	consoleKey, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("an unpaired sidecar with a code signs no such answer", func(t *testing.T) {
		p := &pair.Push{Store: openStore(t)}
		if err := p.Start(false); err != nil {
			t.Fatal(err)
		}
		if _, err := p.MakeCode(); err != nil {
			t.Fatal(err)
		}
		if k := p.SigningKey(false); k != nil {
			t.Fatalf("signs under a key of %d bytes though the connection has none", len(k))
		}
		if _, vkey := p.Verifying(); !bytes.Equal(p.SigningKey(true), vkey) {
			t.Fatal("the answer to `pair` is not signed by the key of the code")
		}
	})

	t.Run("a connection kept without a key of its own signs no such answer", func(t *testing.T) {
		s := openStore(t)
		err := s.Update(connection, func(c *store.Connection) error {
			c.Transport, c.DroppedKeys = "push", [][]byte{consoleKey}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SetActive(connection); err != nil {
			t.Fatal(err)
		}
		p := &pair.Push{Store: s}
		if err := p.Start(false); err != nil {
			t.Fatal(err)
		}
		if _, err := p.MakeCode(); err != nil {
			t.Fatal(err)
		}
		if k := p.SigningKey(false); k != nil {
			t.Fatalf("signs under a key of %d bytes though the connection has none", len(k))
		}
	})

	t.Run("a paired sidecar signs under its own key, with or without a code made for repair", func(t *testing.T) {
		s := openStore(t)
		key, err := s.PendingKeyFor("code")
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Promote(connection, "code", key.Public().(ed25519.PublicKey), "push", "https://console.example", [][]byte{consoleKey}); err != nil {
			t.Fatal(err)
		}
		for _, repair := range []bool{false, true} {
			p := &pair.Push{Store: s}
			if err := p.Start(repair); err != nil {
				t.Fatal(err)
			}
			if repair {
				if _, err := p.MakeCode(); err != nil {
					t.Fatal(err)
				}
				if _, vkey := p.Verifying(); bytes.Equal(vkey, key) {
					t.Fatal("repair made no key of its own for the code")
				}
			}
			if !bytes.Equal(p.SigningKey(false), key) {
				t.Fatalf("repair %v: the answer is not signed under the connection's own key", repair)
			}
		}
	})
}
