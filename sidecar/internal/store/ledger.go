// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"strconv"

	"membcons.dev/connector/protocol/v0_1/applyloop"
)

// ledger is the generations of one connection: what the apply loop keeps for each
// recipient, in the order the recipients were first kept, and the keys a record for
// each kind of holder has listed. A forgotten recipient keeps its identifier alone.
type ledger struct {
	Order    []applyloop.Key               `json:"order,omitempty"`
	States   map[string]applyloop.State    `json:"states,omitempty"`
	Declared map[string][]applyloop.KeyRef `json:"declared,omitempty"`
}

func stateKey(k applyloop.Key) string { return k.Kind + ":" + k.ID }

// Recipients returns the loop's store of one connection. It reads and writes the
// ledger of that connection and no other: serving one connection touches nothing of
// another's.
func (s *Store) Recipients(connection string) applyloop.Store {
	return &recipients{s: s, id: connection}
}

type recipients struct {
	s  *Store
	id string
}

var _ applyloop.Store = (*recipients)(nil)

// Lock implements applyloop.Store. The lock lives in this process: the file's lock
// keeps every other process away from the store.
func (r *recipients) Lock(ctx context.Context, k applyloop.Key) (func(), error) {
	hk := heldKey{r.id, k}
	for {
		r.s.mu.Lock()
		held, busy := r.s.held[hk]
		if !busy {
			ch := make(chan struct{})
			r.s.held[hk] = ch
			r.s.mu.Unlock()
			return func() {
				r.s.mu.Lock()
				delete(r.s.held, hk)
				close(ch)
				r.s.mu.Unlock()
			}, nil
		}
		r.s.mu.Unlock()
		select {
		case <-held:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Load implements applyloop.Store.
func (r *recipients) Load(_ context.Context, k applyloop.Key) (applyloop.State, error) {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	l := r.s.f.Ledgers[r.id]
	if l == nil {
		return applyloop.State{}, nil
	}
	return cloneState(l.States[stateKey(k)]), nil
}

// Save implements applyloop.Store. Nothing changes when the file cannot be written.
func (r *recipients) Save(_ context.Context, k applyloop.Key, st applyloop.State) error {
	return r.change(func(l *ledger) func() {
		key := stateKey(k)
		prev, had := l.States[key]
		if !had {
			l.Order = append(l.Order, k)
		}
		l.States[key] = cloneState(st)
		return func() {
			if had {
				l.States[key] = prev
				return
			}
			delete(l.States, key)
			l.Order = l.Order[:len(l.Order)-1]
		}
	})
}

// List implements applyloop.Store. A position is the index of the next recipient.
func (r *recipients) List(_ context.Context, after string, limit int) ([]applyloop.Key, string, error) {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	var order []applyloop.Key
	if l := r.s.f.Ledgers[r.id]; l != nil {
		order = l.Order
	}
	start := 0
	if after != "" {
		n, err := strconv.Atoi(after)
		if err != nil || n < 0 {
			return nil, "", applyloop.ErrBadPosition
		}
		start = min(n, len(order))
	}
	end := min(start+limit, len(order))
	keys := append([]applyloop.Key(nil), order[start:end]...)
	next := ""
	if end < len(order) {
		next = strconv.Itoa(end)
	}
	return keys, next, nil
}

// AddDeclared implements applyloop.Store.
func (r *recipients) AddDeclared(_ context.Context, kind string, keys []applyloop.KeyRef) ([]applyloop.KeyRef, error) {
	var out []applyloop.KeyRef
	err := r.change(func(l *ledger) func() {
		have := map[string]bool{}
		for _, k := range l.Declared[kind] {
			have[k.Key] = true
		}
		prev := l.Declared[kind]
		next := append([]applyloop.KeyRef(nil), prev...)
		for _, k := range keys {
			if !have[k.Key] {
				have[k.Key] = true
				next = append(next, k)
			}
		}
		if len(next) == len(prev) {
			out = next
			return nil
		}
		l.Declared[kind] = next
		out = next
		return func() {
			if prev == nil {
				delete(l.Declared, kind)
				return
			}
			l.Declared[kind] = prev
		}
	})
	return out, err
}

// change makes the ledger of the connection when there is none, applies fn, which
// returns the function that undoes it or nil when it changed nothing, and saves the
// file; a failed save undoes the change.
func (r *recipients) change(fn func(*ledger) (undo func())) error {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	if r.s.readOnly {
		return ErrReadOnly
	}
	l := r.s.f.Ledgers[r.id]
	made := l == nil
	if made {
		l = &ledger{States: map[string]applyloop.State{}, Declared: map[string][]applyloop.KeyRef{}}
	}
	if l.States == nil {
		l.States = map[string]applyloop.State{}
	}
	if l.Declared == nil {
		l.Declared = map[string][]applyloop.KeyRef{}
	}
	undo := fn(l)
	if undo == nil {
		return nil
	}
	if made {
		r.s.f.Ledgers[r.id] = l
	}
	if err := r.s.saveLocked(); err != nil {
		undo()
		if made {
			delete(r.s.f.Ledgers, r.id)
		}
		return err
	}
	return nil
}

func cloneState(s applyloop.State) applyloop.State {
	s.Keys = append([]applyloop.KeyRef(nil), s.Keys...)
	s.Reserved = append([]applyloop.ReservedEntry(nil), s.Reserved...)
	return s
}
