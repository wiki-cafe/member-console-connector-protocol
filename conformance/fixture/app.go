// SPDX-License-Identifier: Apache-2.0

package fixture

import (
	"context"
	"strings"
	"sync"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/applyloop"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// Application is the pretend application behind a reference connector. It holds an
// account for each recipient the connector linked, and what the connector carried
// out for it. It outlives the connector's store: a connector that lost its store
// finds the accounts it made again, by the identifiers the console sent.
type Application struct {
	mu       sync.Mutex
	accounts map[string]*account
	emails   map[string]string // identity email -> account key
	refused  map[string]bool   // keys whose entries the application refuses to hold
}

type account struct {
	email string
	holds map[string]decode.Entry
	// extra counts the things made again under a key, beyond the one a switch that is on
	// stands for.
	extra map[string]int64
}

// NewApplication returns an application with no account.
func NewApplication() *Application {
	return &Application{accounts: map[string]*account{}, emails: map[string]string{}, refused: map[string]bool{}}
}

func accountKey(connection string, r *v0_1.Recipient) string {
	return connection + "/" + r.GetKind() + "/" + r.GetId()
}

// Accounts counts the accounts of one connection.
func (a *Application) Accounts(connection string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for k := range a.accounts {
		if len(k) > len(connection) && k[:len(connection)+1] == connection+"/" {
			n++
		}
	}
	return n
}

// Holds says what the application holds for a recipient under a key: whether the
// recipient has an account, and the entry carried out.
func (a *Application) Holds(connection string, r *v0_1.Recipient, key string) (decode.Entry, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.accounts[accountKey(connection, r)]
	if acc == nil {
		return decode.Entry{}, false
	}
	e, ok := acc.holds[key]
	return e, ok
}

// byEmailOrRecipient returns the account a person with access to the application finds: the
// one that carries the email, and for a recipient whose record carried none, the one made
// for the recipient. The caller holds the lock.
func (a *Application) byEmailOrRecipient(connection string, r *v0_1.Recipient, email string) *account {
	if email != "" {
		if k, ok := a.emails[email]; ok && strings.HasPrefix(k, connection+"/") {
			return a.accounts[k]
		}
		return nil
	}
	return a.accounts[accountKey(connection, r)]
}

// Held counts the things the application holds for a recipient under a key: one for a
// switch that is on, and one more for each time something was made again under it. The
// application holds no things behind a limit. The account is the one that carries the
// email, and for a recipient whose record carried none, the one made for the recipient.
func (a *Application) Held(connection string, r *v0_1.Recipient, email, key string) int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byEmailOrRecipient(connection, r, email)
	if acc == nil {
		return 0
	}
	n := acc.extra[key]
	if e, ok := acc.holds[key]; ok && e.Kind == decode.KindSwitch && e.Granted {
		n++
	}
	return n
}

// makeAgain makes one more thing under a key for a recipient that has an account.
func (a *Application) makeAgain(connection string, r *v0_1.Recipient, key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if acc := a.accounts[accountKey(connection, r)]; acc != nil {
		acc.extra[key]++
	}
}

// TakeOutAll takes out every account of one connection.
func (a *Application) TakeOutAll(connection string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, acc := range a.accounts {
		if len(k) > len(connection) && k[:len(connection)+1] == connection+"/" {
			if acc.email != "" && a.emails[acc.email] == k {
				delete(a.emails, acc.email)
			}
			delete(a.accounts, k)
		}
	}
}

// forConnection returns the application as the apply loop of one connection sees it.
func (a *Application) forConnection(connection string) applyloop.Application {
	return connected{a: a, connection: connection}
}

type connected struct {
	a          *Application
	connection string
}

// holdsSomething says whether a record gives the recipient anything to hold: a
// switch that is on, or a limit above 0.
func holdsSomething(entries []decode.Entry) bool {
	for _, e := range entries {
		if (e.Kind == decode.KindSwitch && e.Granted) || (e.Kind == decode.KindLimit && e.Limit > 0) {
			return true
		}
	}
	return false
}

func (c connected) Link(_ context.Context, r *v0_1.Recipient, id applyloop.Identity, entries []decode.Entry) (applyloop.LinkResult, error) {
	a := c.a
	a.mu.Lock()
	defer a.mu.Unlock()
	key := accountKey(c.connection, r)
	if _, ok := a.accounts[key]; ok {
		return applyloop.LinkResult{Link: applyloop.Linked}, nil
	}
	if id.Email != "" {
		if other, ok := a.emails[id.Email]; ok && other != key {
			return applyloop.LinkResult{Link: applyloop.LinkedElsewhere}, nil
		}
	}
	// Nothing is linked without something held.
	if !holdsSomething(entries) {
		return applyloop.LinkResult{Link: applyloop.Unlinked, NextAction: decode.NextActionSignIn}, nil
	}
	a.accounts[key] = &account{email: id.Email, holds: map[string]decode.Entry{}, extra: map[string]int64{}}
	if id.Email != "" {
		a.emails[id.Email] = key
	}
	return applyloop.LinkResult{Link: applyloop.Linked}, nil
}

func (c connected) Carry(_ context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	a := c.a
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.accounts[accountKey(c.connection, r)]
	if acc == nil {
		return 0, errNoAccount
	}
	if a.refused[e.Key] {
		return 0, errRefused
	}
	// The application holds no things behind a limit, so nothing is moved for one.
	var moved int64
	if old, ok := acc.holds[e.Key]; e.Kind == decode.KindSwitch && (!ok || old.Granted != e.Granted) {
		moved = 1
	}
	acc.holds[e.Key] = e
	return moved, nil
}

func (c connected) Read(_ context.Context, r *v0_1.Recipient, keys []applyloop.KeyRef) ([]applyloop.EntryCounts, error) {
	a := c.a
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.accounts[accountKey(c.connection, r)]
	out := make([]applyloop.EntryCounts, 0, len(keys))
	for _, k := range keys {
		counts := applyloop.EntryCounts{Key: k.Key, Kind: k.Kind}
		if acc != nil {
			e := acc.holds[k.Key]
			counts.Granted, counts.Limit = e.Granted, e.Limit
		}
		out = append(out, counts)
	}
	return out, nil
}

func (c connected) Forget(_ context.Context, r *v0_1.Recipient) error {
	a := c.a
	a.mu.Lock()
	defer a.mu.Unlock()
	key := accountKey(c.connection, r)
	if acc := a.accounts[key]; acc != nil {
		if acc.email != "" && a.emails[acc.email] == key {
			delete(a.emails, acc.email)
		}
		delete(a.accounts, key)
	}
	return nil
}

// RefuseEntry makes the application refuse to hold an entry under key, as an
// application does that cannot set what the entry asks, until AllowEntries.
func (a *Application) RefuseEntry(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.refused[key] = true
}

// AllowEntries ends every refusal RefuseEntry made.
func (a *Application) AllowEntries() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.refused = map[string]bool{}
}

// refusing says whether any key is refused.
func (a *Application) refusing() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.refused) > 0
}

// SwitchOff turns a switch off in the application, as a person with access to it can,
// without a record: the connector's own store is not told.
func (a *Application) SwitchOff(connection string, r *v0_1.Recipient, email, key string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byEmailOrRecipient(connection, r, email)
	if acc == nil {
		return errNoAccount
	}
	acc.holds[key] = decode.Entry{Kind: decode.KindSwitch, Key: key}
	return nil
}

type fixtureError string

func (e fixtureError) Error() string { return string(e) }

const (
	errNoAccount = fixtureError("the application holds no account for the recipient")
	errRefused   = fixtureError("the application refuses to hold the entry")
)
