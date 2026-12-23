// SPDX-License-Identifier: Apache-2.0

// Package store is the sidecar's file: what it keeps for each connection across a
// restart. It holds one section per connection identifier and every call names the
// connection it reads or writes, so that serving one connection touches no other's
// section. The file is written whole to a new name and renamed over the old one, so a
// crash leaves the file as it was or as it will be.
//
// Beside the keys, each connection has a ledger: for each recipient the highest
// generation begun and the highest carried out whole, whether it was forgotten, and the
// keys a record for each kind of holder has listed. The ledger of one connection is
// reached only through Recipients(id), which touches no other connection's section.
//
// Open takes an exclusive lock on a file beside the store, held until Close, so that a
// second sidecar on the same store refuses to start (spec/obligations.md, "One
// connector per connection"). The lock is
// on a file of its own because the store file is replaced by a rename at every save.
package store

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"time"

	"membcons.dev/connector/pairing"
	"membcons.dev/connector/protocol/v0_1/applyloop"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// formatVersion is the version of the file's layout.
const formatVersion = 1

// Refusal is the latest refused announcement of a connection: the console refused the
// manifest whose bytes hash to ManifestHash, for Problem at Field. The sidecar
// announces the file again only when its hash differs, but for the first announcement
// after a restart.
type Refusal struct {
	ManifestHash string `json:"manifest_hash"`
	Problem      string `json:"problem"`
	Field        string `json:"field"`
}

// Connection is what the sidecar keeps for one connection identifier.
type Connection struct {
	// Transport is `push` or `pull`, the one the connection was paired under.
	Transport string `json:"transport,omitempty"`
	// OwnKey is the sidecar's private key for the connection.
	OwnKey []byte `json:"own_key,omitempty"`
	// ConsoleKeys are the console keys whose messages are accepted.
	ConsoleKeys [][]byte `json:"console_keys,omitempty"`
	// DroppedKeys are the console keys a second key's proof dropped; a message one
	// signed is answered `code_proved_twice` until the sidecar is paired again.
	DroppedKeys [][]byte `json:"dropped_keys,omitempty"`
	// KeyEnded is true once the console answered `key_replaced` to a message signed by
	// OwnKey: that key signs nothing more, on any endpoint or answer, in this process or
	// the next, until a pairing makes the connection another key.
	KeyEnded bool `json:"key_ended,omitempty"`
	// ConsoleBase is the console's base: from the pull code, or under push the
	// `console_base` the pairing call carried.
	ConsoleBase string `json:"console_base,omitempty"`
	// Refused is the latest refused announcement, nil when there is none.
	Refused *Refusal `json:"refused,omitempty"`
	// ApprovedSteps are the steps of the manifest the console last answered
	// `unchanged`, the one it approved: a record names a step of that manifest, and
	// not of a changed file the console has staged or refused.
	ApprovedSteps decode.Declared `json:"approved_steps,omitempty"`
	// Read is true once the full read of every record reached its last page since the
	// last pairing. A pairing clears it, so a sidecar paired again, or paired with a
	// store it lost, reads every record.
	Read bool `json:"read,omitempty"`
	// FeedPosition is, under pull, the feed position the sidecar has reached, saved once
	// every item before it is answered: the first poll after a restart names it. A pairing
	// clears it, and so does a feed that answers `position_lost`.
	FeedPosition string `json:"feed_position,omitempty"`
}

type file struct {
	Version int `json:"version"`
	// Active is the identifier of the connection the sidecar serves.
	Active string `json:"active,omitempty"`
	// PendingKey is the private key of the latest pairing in progress, or a key made
	// before any code. It is made before the first proof and kept across every process
	// that runs the pairing; the first code takes it, and a pairing that succeeds clears
	// it when it is the pairing's key.
	PendingKey []byte `json:"pending_key,omitempty"`
	// CodeKeys bind each code to the key it is proved under, oldest first: a retry of a
	// code, in this process or the next, carries its key, and a pairing promotes the key of
	// the code it proved, whichever code was made since.
	CodeKeys    []codeKey              `json:"code_keys,omitempty"`
	Connections map[string]*Connection `json:"connections,omitempty"`
	// Ledgers are the generations of each connection, by connection identifier.
	Ledgers map[string]*ledger `json:"ledgers,omitempty"`
}

// codeKey is the key one code is proved under, and when the code was first given to the
// store, which a code's lifetime counts from.
type codeKey struct {
	Code string `json:"code"`
	Key  []byte `json:"key"`
	Made int64  `json:"made"`
}

// maxCodeKeys is the most code-to-key bindings the file keeps, the oldest dropped first.
const maxCodeKeys = 16

// Store is an open store file.
type Store struct {
	path     string
	mu       sync.Mutex
	f        file
	lock     *os.File
	readOnly bool
	// held are the recipients locked by a Lock of a ledger, by connection and key.
	held map[heldKey]chan struct{}
	// now is the clock a code's lifetime is counted by; it is time.Now unless SetClock
	// changed it.
	now func() time.Time
}

// SetClock sets the clock a code's lifetime is counted by.
func (s *Store) SetClock(now func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = now
}

func (s *Store) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

type heldKey struct {
	connection string
	key        applyloop.Key
}

// ErrLocked is the refusal to open a store another sidecar holds.
var ErrLocked = errors.New("the store is in use by another sidecar: stop the old process before starting the new one")

// ErrReadOnly is the refusal to change a store opened with Peek.
var ErrReadOnly = errors.New("store: the store was opened to be read only")

// Open takes the exclusive lock on the store and reads the file at path, or starts an
// empty store when it does not exist. It returns ErrLocked, naming the store, while
// another process or another Open of the same path holds the lock. The file is made
// readable by its owner alone. Close releases the lock.
func Open(path string) (*Store, error) {
	lock, err := acquire(path + ".lock")
	if err != nil {
		if errors.Is(err, ErrLocked) {
			return nil, fmt.Errorf("the store %s: %w", path, ErrLocked)
		}
		return nil, fmt.Errorf("the store %s cannot be locked: %w", path, err)
	}
	s, err := read(path)
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	s.lock = lock
	return s, nil
}

// Peek reads the store without taking the lock and without the right to change it. It
// serves a reader that looks at a store a sidecar holds, such as a test.
func Peek(path string) (*Store, error) {
	s, err := read(path)
	if err != nil {
		return nil, err
	}
	s.readOnly = true
	return s, nil
}

// Close releases the lock. A store is not used after it is closed.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return nil
	}
	err := s.lock.Close()
	s.lock = nil
	return err
}

func read(path string) (*Store, error) {
	s := &Store{path: path, f: file{Version: formatVersion, Connections: map[string]*Connection{}, Ledgers: map[string]*ledger{}}, held: map[heldKey]chan struct{}{}}
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, nil
	case err != nil:
		return nil, fmt.Errorf("the store %s cannot be read: %w", path, err)
	}
	if err := json.Unmarshal(raw, &s.f); err != nil {
		return nil, fmt.Errorf("the store %s is not a store file: %w", path, err)
	}
	if s.f.Version != formatVersion {
		return nil, fmt.Errorf("the store %s is of version %d, which this build does not read", path, s.f.Version)
	}
	if s.f.Connections == nil {
		s.f.Connections = map[string]*Connection{}
	}
	if s.f.Ledgers == nil {
		s.f.Ledgers = map[string]*ledger{}
	}
	return s, nil
}

// Path is the store's file.
func (s *Store) Path() string { return s.path }

// Active returns the identifier of the connection the sidecar serves, ok false when it
// is paired to none.
func (s *Store) Active() (id string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f.Active, s.f.Active != ""
}

// Connection returns a copy of the section of one connection.
func (s *Store) Connection(id string) (Connection, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.f.Connections[id]
	if !ok {
		return Connection{}, false
	}
	return clone(*c), true
}

// Update changes the section of one connection, made when there is none, and saves the
// file. fn gets a copy; nothing changes when it returns an error.
func (s *Store) Update(id string, fn func(*Connection) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := Connection{}
	if c, ok := s.f.Connections[id]; ok {
		cur = clone(*c)
	}
	if err := fn(&cur); err != nil {
		return err
	}
	prev, had := s.f.Connections[id]
	s.f.Connections[id] = &cur
	if err := s.saveLocked(); err != nil {
		if had {
			s.f.Connections[id] = prev
		} else {
			delete(s.f.Connections, id)
		}
		return err
	}
	return nil
}

// SetActive makes id the connection the sidecar serves and saves the file.
func (s *Store) SetActive(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.f.Active
	s.f.Active = id
	if err := s.saveLocked(); err != nil {
		s.f.Active = prev
		return err
	}
	return nil
}

// PendingKey returns the key a pairing in progress uses, making and saving one when
// there is none.
func (s *Store) PendingKey() (ed25519.PrivateKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.f.PendingKey) == ed25519.PrivateKeySize {
		return append(ed25519.PrivateKey(nil), s.f.PendingKey...), nil
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	s.f.PendingKey = key
	if err := s.saveLocked(); err != nil {
		s.f.PendingKey = nil
		return nil, err
	}
	return append(ed25519.PrivateKey(nil), key...), nil
}

// ErrPendingKey is the refusal to promote a key that is not the one the code was proved
// under: no code of that name is held, or it is held under another key.
var ErrPendingKey = errors.New("store: the key is not the one the code was proved under")

// PendingKeyFor returns the key the pairing with a code uses: the same for every retry
// of that code while it lasts, in this process and the next, even after another code was
// made or the code's pairing succeeded, and a new one, made and saved, for another code
// or for one whose lifetime has passed. A pending key made before any code, by
// PendingKey, is taken by the first code. code names the code, such as a digest of it.
func (s *Store) PendingKeyFor(code string) (ed25519.PrivateKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	prevKeys, prevPending := s.f.CodeKeys, s.f.PendingKey
	var kept []codeKey
	for _, e := range s.f.CodeKeys {
		if e.Code == code {
			if now.Before(time.Unix(e.Made, 0).Add(pairing.CodeLifetime)) {
				return append(ed25519.PrivateKey(nil), e.Key...), nil
			}
			continue
		}
		kept = append(kept, e)
	}
	var key ed25519.PrivateKey
	if len(s.f.PendingKey) == ed25519.PrivateKeySize && !s.boundLocked(s.f.PendingKey) {
		key = append(ed25519.PrivateKey(nil), s.f.PendingKey...)
	} else {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		key = k
	}
	kept = append(kept, codeKey{Code: code, Key: append([]byte(nil), key...), Made: now.Unix()})
	if len(kept) > maxCodeKeys {
		kept = kept[len(kept)-maxCodeKeys:]
	}
	s.f.CodeKeys, s.f.PendingKey = kept, append([]byte(nil), key...)
	if err := s.saveLocked(); err != nil {
		s.f.CodeKeys, s.f.PendingKey = prevKeys, prevPending
		return nil, err
	}
	return key, nil
}

// boundLocked says whether a code already holds key.
func (s *Store) boundLocked(key []byte) bool {
	for _, e := range s.f.CodeKeys {
		if bytes.Equal(e.Key, key) {
			return true
		}
	}
	return false
}

// Promote ends a pairing: the key the code code was proved under becomes the own key of
// connection id, the console keys and base are set, the dropped keys, the refusal and the
// end of the old key are cleared and the connection becomes the active one, all in one
// save. key is the public key the proof was made under; it must be the key the store
// holds for code, whatever code was made since, or nothing changes and the error is
// ErrPendingKey. The code keeps its key, so a restart with the same code while it lasts
// proves it under the same key.
func (s *Store) Promote(id, code string, key ed25519.PublicKey, transport, consoleBase string, consoleKeys [][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var own []byte
	for _, e := range s.f.CodeKeys {
		if e.Code == code && len(e.Key) == ed25519.PrivateKeySize && ed25519.PrivateKey(e.Key).Public().(ed25519.PublicKey).Equal(key) {
			own = append([]byte(nil), e.Key...)
		}
	}
	if own == nil {
		return ErrPendingKey
	}
	prevF := s.f
	prevConns := make(map[string]*Connection, len(s.f.Connections))
	for k, v := range s.f.Connections {
		prevConns[k] = v
	}
	c := Connection{}
	if old, ok := s.f.Connections[id]; ok {
		c = clone(*old)
	}
	c.Transport, c.ConsoleBase = transport, consoleBase
	c.OwnKey = own
	c.ConsoleKeys = cloneKeys(consoleKeys)
	c.DroppedKeys, c.Refused, c.Read, c.KeyEnded, c.FeedPosition = nil, nil, false, false, ""
	s.f.Connections[id] = &c
	s.f.Active = id
	if bytes.Equal(s.f.PendingKey, own) {
		s.f.PendingKey = nil
	}
	if err := s.saveLocked(); err != nil {
		s.f, s.f.Connections = prevF, prevConns
		return err
	}
	return nil
}

func clone(c Connection) Connection {
	out := c
	out.OwnKey = append([]byte(nil), c.OwnKey...)
	out.ConsoleKeys = cloneKeys(c.ConsoleKeys)
	out.DroppedKeys = cloneKeys(c.DroppedKeys)
	if c.Refused != nil {
		r := *c.Refused
		out.Refused = &r
	}
	if c.ApprovedSteps != nil {
		out.ApprovedSteps = decode.Declared{}
		for key, steps := range c.ApprovedSteps {
			out.ApprovedSteps[key] = maps.Clone(steps)
		}
	}
	return out
}

func cloneKeys(in [][]byte) [][]byte {
	var out [][]byte
	for _, k := range in {
		out = append(out, append([]byte(nil), k...))
	}
	return out
}

func (s *Store) saveLocked() error {
	if s.readOnly {
		return ErrReadOnly
	}
	raw, err := json.Marshal(s.f)
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, filepath.Base(s.path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("the store %s cannot be written: %w", s.path, err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}
