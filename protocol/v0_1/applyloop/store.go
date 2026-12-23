// SPDX-License-Identifier: Apache-2.0

package applyloop

import (
	"context"
	"strconv"
	"sync"
)

// Key names a recipient in a store: the kind and the identifier the console gave on
// the connection. It means nothing outside the connection.
type Key struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// KeyRef is a key of a record the connector holds for a recipient.
type KeyRef struct {
	Kind string `json:"kind"`
	Key  string `json:"key"`
	// On is set in the keys of a recipient where the latest record lists the key as a
	// switch that is on or a limit above 0.
	On bool `json:"on,omitempty"`
}

// ReservedEntry is what a reserved recipient's record would carry out, kept in the
// store in place of the application.
type ReservedEntry struct {
	Kind    string `json:"kind"`
	Key     string `json:"key"`
	Granted bool   `json:"granted,omitempty"`
	Limit   int64  `json:"limit,omitempty"`
}

// State is what the loop keeps for one recipient. It holds no identity and no data
// item the console sent about the person: after a forget it holds only Forgotten.
type State struct {
	// Begun is the highest generation the connector began to carry out, or answered
	// having carried nothing out: an older record is then `stale`.
	Begun int64 `json:"begun,omitempty"`
	// Whole is the highest generation carried out whole, and WholeHash its content
	// hash. They are 0 and empty until one is.
	Whole     int64  `json:"whole,omitempty"`
	WholeHash string `json:"whole_hash,omitempty"`
	// Forgotten is set by a forget and never cleared: the identifier is kept and
	// nothing else.
	Forgotten bool `json:"forgotten,omitempty"`
	// OrganizationID is a workspace's organization, kept to name the recipient in a
	// read-back.
	OrganizationID string `json:"organization_id,omitempty"`
	// Keys are the keys this recipient's read-back reads from the application: those
	// its highest record begun listed, and every key declared for its kind of holder
	// that the record omitted, where the record was carried out or only answered. The keys declared for a kind are kept apart from any
	// recipient (Store.AddDeclared).
	Keys []KeyRef `json:"keys,omitempty"`
	// Reserved holds what a reserved recipient's record would carry out.
	Reserved []ReservedEntry `json:"reserved,omitempty"`
}

// Store is where the loop keeps its state, and it is what makes one recipient's
// records carried out one at a time across every process that shares it
// (spec/obligations.md, "One connector per connection"). A store that several processes share locks across them,
// for instance with a conditional write or a row lock; MemoryStore locks one
// process.
type Store interface {
	// Lock takes an exclusive lock on one recipient and returns the function that
	// releases it. It blocks until the lock is free or ctx ends.
	Lock(ctx context.Context, k Key) (unlock func(), err error)
	// Load returns a recipient's state, the zero State when there is none.
	Load(ctx context.Context, k Key) (State, error)
	// Save stores a recipient's state.
	Save(ctx context.Context, k Key, s State) error
	// List returns up to limit recipients that have a state, in an order that stays
	// stable, after the position `after`, which is "" at the start. next is "" when
	// there are no more. A position is opaque and names no account.
	List(ctx context.Context, after string, limit int) (keys []Key, next string, err error)
	// AddDeclared adds keys to those declared for a kind of holder, `person` or
	// `workspace`, and returns every key declared for the kind: the keys a record for
	// any recipient of the kind has listed, in the order first listed. A key stays
	// declared for good. The addition is atomic across every process that shares the
	// store, and it is no recipient's state: List never returns it.
	AddDeclared(ctx context.Context, kind string, keys []KeyRef) ([]KeyRef, error)
}

// MemoryStore is a Store held in one process, for tests and for a connector that
// runs as one process. It is not shared across processes.
type MemoryStore struct {
	mu     sync.Mutex
	states map[Key]State
	order  []Key
	locks  map[Key]chan struct{}
	// declared are the keys declared for each kind of holder.
	declared map[string][]KeyRef
}

// NewMemoryStore returns an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{states: map[Key]State{}, locks: map[Key]chan struct{}{}, declared: map[string][]KeyRef{}}
}

// Lock implements Store.
func (m *MemoryStore) Lock(ctx context.Context, k Key) (func(), error) {
	for {
		m.mu.Lock()
		held, busy := m.locks[k]
		if !busy {
			ch := make(chan struct{})
			m.locks[k] = ch
			m.mu.Unlock()
			return func() {
				m.mu.Lock()
				delete(m.locks, k)
				close(ch)
				m.mu.Unlock()
			}, nil
		}
		m.mu.Unlock()
		select {
		case <-held:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Load implements Store.
func (m *MemoryStore) Load(_ context.Context, k Key) (State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloneState(m.states[k]), nil
}

// Save implements Store.
func (m *MemoryStore) Save(_ context.Context, k Key, s State) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.states[k]; !ok {
		m.order = append(m.order, k)
	}
	m.states[k] = cloneState(s)
	return nil
}

// List implements Store. A position is the index of the next recipient.
func (m *MemoryStore) List(_ context.Context, after string, limit int) ([]Key, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	start := 0
	if after != "" {
		n, err := strconv.Atoi(after)
		if err != nil || n < 0 {
			return nil, "", errBadPosition
		}
		start = n
	}
	if start > len(m.order) {
		start = len(m.order)
	}
	end := start + limit
	if end > len(m.order) {
		end = len(m.order)
	}
	keys := append([]Key(nil), m.order[start:end]...)
	next := ""
	if end < len(m.order) {
		next = strconv.Itoa(end)
	}
	return keys, next, nil
}

// AddDeclared implements Store.
func (m *MemoryStore) AddDeclared(_ context.Context, kind string, keys []KeyRef) ([]KeyRef, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	have := map[string]bool{}
	for _, k := range m.declared[kind] {
		have[k.Key] = true
	}
	for _, k := range keys {
		if !have[k.Key] {
			have[k.Key] = true
			m.declared[kind] = append(m.declared[kind], k)
		}
	}
	return append([]KeyRef(nil), m.declared[kind]...), nil
}

func cloneState(s State) State {
	s.Keys = append([]KeyRef(nil), s.Keys...)
	s.Reserved = append([]ReservedEntry(nil), s.Reserved...)
	return s
}
