// SPDX-License-Identifier: Apache-2.0

package fixture

import (
	"context"
	"crypto/rand"
	"encoding/hex"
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
	// handmade holds the accounts an administrator made by hand, which no record linked, by
	// connection and email. A record that gives its recipient something to hold links one
	// of them, found by the email the record carries.
	handmade map[string]*account
	refused  map[string]bool // keys whose entries the application refuses to hold
	// detached holds the accounts a forget left with the person: the account the connection
	// made under `detach`, which carries no identity and lets nobody in, and an account the
	// connection did not make, which is the person's own again, by connection and recipient.
	detached map[string]*account
	// onForget is the manifest's `on_forget` value, which governs the accounts the
	// connection made; empty reads as `delete`.
	onForget string
	// gate, when set, is a lock in front of the application that a connector keeps outside
	// it: a sign-in it holds shut is refused whatever the application holds.
	gate *lockSet
}

// lockSet is what a connector that locks sign-in outside the application keeps: the
// sign-ins it holds shut, by connection, recipient and key. It is the connector's own
// state, and a lost store empties it.
type lockSet struct {
	mu sync.Mutex
	m  map[string]bool
}

func (l *lockSet) set(connection string, r *v0_1.Recipient, key string, shut bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string]bool{}
	}
	l.m[accountKey(connection, r)+"/"+key] = shut
}

func (l *lockSet) shut(connection string, r *v0_1.Recipient, key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.m[accountKey(connection, r)+"/"+key]
}

// clear forgets every lock, as a lost store does.
func (l *lockSet) clear() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.m = nil
}

type account struct {
	// id is the application's own identifier of the account, which a person with access
	// finds it by when it carries no email address.
	id    string
	email string
	// made is set when the connector made the account, and not when an administrator made it
	// by hand and a record linked it by its email.
	made  bool
	holds map[string]decode.Entry
	// extra counts the things made again under a key, beyond the account itself.
	extra map[string]int64
	// access holds, for each key, the ways to act through it that the application has
	// issued to the person.
	access map[string]*access
}

// access is what the application issued for acting through one key: the person's own secret
// to sign in with, the sessions in use, and whether the application still accepts the
// secret. A switch going off ends the sessions and closes the sign-in, which are what the
// person holds through the switch, and replaces nothing of the account; coming back on
// lets the same secret work again, and the sessions stay ended (spec/obligations.md, "A
// switch entry"); every other thing the account holds stays.
type access struct {
	secret        string
	sessions      map[string]bool
	passwordWorks bool
	// other is a way in besides the person's sign-in and the sessions it opens, such as a
	// feed client's password: a secret the application accepts for the act while otherWorks.
	// Going off ends it with the password, and coming back on does not bring it back.
	other      string
	otherWorks bool
	// stashed is the secret a connector that restores it saved in the application's own row
	// when the switch went off; empty for a correct one.
	stashed string
}

// NewApplication returns an application with no account.
func NewApplication() *Application {
	return &Application{accounts: map[string]*account{}, emails: map[string]string{}, handmade: map[string]*account{}, refused: map[string]bool{}, detached: map[string]*account{}}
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
// one that carries the email, and for a recipient whose record carried none, or whose
// account carries none because the connector linked it without the identity, the one made
// for the recipient. The caller holds the lock.
func (a *Application) byEmailOrRecipient(connection string, r *v0_1.Recipient, email string) *account {
	if email != "" {
		if k, ok := a.emails[email]; ok {
			if strings.HasPrefix(k, connection+"/") {
				return a.accounts[k]
			}
			return nil
		}
		if acc := a.handmade[handmadeKey(connection, email)]; acc != nil {
			return acc
		}
	}
	if acc := a.accounts[accountKey(connection, r)]; acc != nil {
		return acc
	}
	return a.detached[accountKey(connection, r)]
}

func handmadeKey(connection, email string) string { return connection + "/" + email }

// MakeAccount makes, as the application's administrator would, an account under the email
// for a person, with the switch under key on, and links it to no recipient.
func (a *Application) MakeAccount(connection, email, key string) error {
	if email == "" {
		return errNoEmail
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.emails[email]; ok || a.handmade[handmadeKey(connection, email)] != nil {
		return errAccountExists
	}
	a.handmade[handmadeKey(connection, email)] = &account{
		id: token("account"), email: email, extra: map[string]int64{},
		holds: map[string]decode.Entry{key: {Kind: decode.KindSwitch, Key: key, Granted: true}},
	}
	return nil
}

// hasHandmade says whether an account made by hand carries the email.
func (a *Application) hasHandmade(connection, email string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return email != "" && a.handmade[handmadeKey(connection, email)] != nil
}

// Held counts the things the application holds for a recipient under a key: the account
// the key made, which is held whether the switch is on or off, and one more for each time
// something was made again under the key. A key the account holds no switch for, and a
// limit, made nothing, so they count what was made again and nothing else. It never shows
// whether the switch is on. The account is the one that carries the email, and for a
// recipient whose record carried none, the one made for the recipient.
func (a *Application) Held(connection string, r *v0_1.Recipient, email, key string) int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byEmailOrRecipient(connection, r, email)
	if acc == nil {
		return 0
	}
	n := acc.extra[key]
	if e, ok := acc.holds[key]; ok && e.Kind == decode.KindSwitch {
		n++
	}
	return n
}

// OpenAccess issues, for the recipient's account, the person's own secret and a session,
// as the application does for a person it lets act through the key. It fails when the
// application holds no account for the recipient or the switch under key is not on.
func (a *Application) OpenAccess(connection string, r *v0_1.Recipient, email, key string) (secret, session string, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byEmailOrRecipient(connection, r, email)
	if acc == nil {
		return "", "", errNoAccount
	}
	if e, ok := acc.holds[key]; !ok || e.Kind != decode.KindSwitch || !e.Granted {
		return "", "", errSwitchNotOn
	}
	if acc.access == nil {
		acc.access = map[string]*access{}
	}
	ac := acc.access[key]
	if ac == nil {
		ac = &access{secret: token("secret"), sessions: map[string]bool{}, passwordWorks: true}
		acc.access[key] = ac
	}
	session = token("session")
	ac.sessions[session] = true
	return ac.secret, session, nil
}

// OpenOther issues, for the recipient's account, a feed client's password: a way to act
// through the key that is neither the person's sign-in nor a session, which the application
// accepts as long as it has not ended it. It returns the secret.
func (a *Application) OpenOther(connection string, r *v0_1.Recipient, email, key string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byEmailOrRecipient(connection, r, email)
	if acc == nil || acc.access[key] == nil {
		return "", errNoAccount
	}
	ac := acc.access[key]
	if ac.other == "" {
		ac.other = token("feed")
	}
	ac.otherWorks = true
	return ac.other, nil
}

// ActWithOther does the act the switch allows with the secret OpenOther issued.
func (a *Application) ActWithOther(connection string, r *v0_1.Recipient, email, key, secret string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byEmailOrRecipient(connection, r, email)
	if acc == nil || acc.access[key] == nil {
		return false
	}
	ac := acc.access[key]
	return ac.otherWorks && secret != "" && secret == ac.other
}

// keepOtherWay lets a feed client's password work through the key again: what a connector
// does that ends the sign-in and the sessions of a switch that goes off and not this way in.
func (acc *account) keepOtherWay(key string, works bool) {
	if ac := acc.access[key]; ac != nil && ac.other != "" {
		ac.otherWorks = works
	}
}

// Act is the act the switch under key allows, done with a session: it works while the
// application accepts the session. The application does not read the switch's entry
// here, as a real one does not read a marker: it reads what it issued and has not ended.
func (a *Application) Act(connection string, r *v0_1.Recipient, email, key, session string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byEmailOrRecipient(connection, r, email)
	if acc == nil || acc.access[key] == nil {
		return false
	}
	return acc.access[key].sessions[session]
}

// SignIn signs in anew through the key with the person's own secret and returns a new
// session, or nothing when the application refuses the secret.
func (a *Application) SignIn(connection string, r *v0_1.Recipient, email, key, secret string) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byEmailOrRecipient(connection, r, email)
	if acc == nil || acc.access[key] == nil {
		return "", false
	}
	ac := acc.access[key]
	if a.gate != nil && a.gate.shut(connection, r, key) {
		return "", false
	}
	if !ac.passwordWorks || secret == "" || secret != ac.secret {
		return "", false
	}
	session := token("session")
	ac.sessions[session] = true
	return session, true
}

// endAccess ends, under key, every session when sessions is set and the application
// password when password is, and destroys nothing the account holds. The caller holds the
// lock.
func (acc *account) endAccess(key string, sessions, password bool) {
	if ac := acc.access[key]; ac != nil {
		if sessions {
			ac.sessions = map[string]bool{}
			ac.otherWorks = false
		}
		if password {
			ac.passwordWorks = false
		}
	}
}

// SetSecret sets a new password for the account, as the application's administrator does,
// and returns it. It changes the secret and nothing else: a sign-in that the application
// refuses while the switch is off stays refused until the switch is on.
func (a *Application) SetSecret(connection string, r *v0_1.Recipient, email, key string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byEmailOrRecipient(connection, r, email)
	if acc == nil || acc.access[key] == nil {
		return "", errNoAccount
	}
	acc.access[key].secret = token("secret")
	return acc.access[key].secret, nil
}

// stashSecret saves the account's secret in its row and restoreSecret writes it back, as a
// connector does that keeps the password it ends in a spare column of the application's own
// row and restores it when the switch comes on.
func (acc *account) stashSecret(key string) {
	if ac := acc.access[key]; ac != nil {
		ac.stashed = ac.secret
	}
}

func (acc *account) restoreSecret(key string) {
	if ac := acc.access[key]; ac != nil && ac.stashed != "" {
		ac.secret = ac.stashed
	}
}

// replaceSecret sets another secret under key, which nobody holds.
func (acc *account) replaceSecret(key string) {
	if ac := acc.access[key]; ac != nil {
		ac.secret = token("secret")
	}
}

// allowAccess lets the person's own secret work again; the sessions it ended stay ended.
// The caller holds the lock.
func (acc *account) allowAccess(key string) {
	if ac := acc.access[key]; ac != nil {
		ac.passwordWorks = true
	}
}

// token returns a name followed by a random string.
func token(name string) string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return name + "-" + hex.EncodeToString(b)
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
// The connector ends the access a switch gives when it turns the switch off: the sessions
// in use and the person's own secret. keepsSessions and keepsPassword make it end one of
// the two or neither, as a connector does that keeps a marker the application does not act
// on.
func (a *Application) forConnection(connection string, keepsSessions, keepsPassword, replacesSecret bool) applyloop.Application {
	return connected{a: a, connection: connection, keepsSessions: keepsSessions, keepsPassword: keepsPassword, replacesSecret: replacesSecret}
}

type connected struct {
	a                            *Application
	connection                   string
	keepsSessions, keepsPassword bool
	// replacesSecret replaces the person's own secret when a switch goes off, as a connector
	// does that ends a sign-in by setting a random password, so that coming back on cannot
	// restore it.
	replacesSecret bool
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
	// Nothing is linked without something held, also when an account made by hand carries
	// the identity.
	if !holdsSomething(entries) {
		return applyloop.LinkResult{Link: applyloop.Unlinked, NextAction: decode.NextActionSignIn}, nil
	}
	if made := a.handmade[handmadeKey(c.connection, id.Email)]; id.Email != "" && made != nil {
		delete(a.handmade, handmadeKey(c.connection, id.Email))
		a.accounts[key] = made
		a.emails[id.Email] = key
		return applyloop.LinkResult{Link: applyloop.Linked}, nil
	}
	a.accounts[key] = &account{id: token("account"), made: true, email: id.Email, holds: map[string]decode.Entry{}, extra: map[string]int64{}}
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
	if e.Kind == decode.KindSwitch {
		if e.Granted {
			acc.allowAccess(e.Key)
		} else {
			acc.endAccess(e.Key, !c.keepsSessions, !c.keepsPassword)
			if c.replacesSecret {
				acc.replaceSecret(e.Key)
			}
		}
	}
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
	c.a.forget(c.connection, r, "")
	return nil
}

// The quirks of a connector that forgets wrongly; a correct connector has none.
const (
	// quirkDeletesAnyAccount deletes the account its link names whoever made it.
	quirkDeletesAnyAccount = "deletes any account"
	// quirkKeepsTheLocks takes the link off an account it did not make and leaves the lock.
	quirkKeepsTheLocks = "keeps the locks"
	// quirkKeepsAMadeAccountUnderDelete keeps the account it made where `delete` asks for it
	// to go, as the person's own.
	quirkKeepsAMadeAccountUnderDelete = "keeps a made account under delete"
	// quirkKeepsTheIdentity keeps the email address on the account it detaches.
	quirkKeepsTheIdentity = "keeps the identity"
	// quirkLeavesTheDetachedAccountOpen keeps the sign-in of the account it detaches.
	quirkLeavesTheDetachedAccountOpen = "leaves a detached account open"
)

// forget carries a forget out for a recipient under the application's `on_forget` value,
// with the quirk of a connector that does it wrongly, or none.
func (a *Application) forget(connection string, r *v0_1.Recipient, quirk string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := accountKey(connection, r)
	acc := a.accounts[key]
	if acc == nil {
		return
	}
	if acc.email != "" && a.emails[acc.email] == key {
		delete(a.emails, acc.email)
	}
	delete(a.accounts, key)
	value := a.onForget
	if value == "" {
		value = decode.OnForgetDelete
	}
	switch {
	case quirk == quirkDeletesAnyAccount:
		// Gone, whoever made it.
	case acc.made && value == decode.OnForgetDelete && quirk != quirkKeepsAMadeAccountUnderDelete:
		// The account and everything it holds are gone.
	case acc.made && value == decode.OnForgetDetach:
		// The account stays, and nobody signs in to it, with no identity.
		if quirk != quirkKeepsTheIdentity {
			acc.email = ""
		}
		for k := range acc.access {
			if quirk == quirkLeavesTheDetachedAccountOpen {
				// It lifts the lock, as for an account that stays with the person.
				acc.allowAccess(k)
			} else {
				acc.endAccess(k, true, true)
			}
		}
		a.detached[key] = acc
	default:
		// The person's own account, and an account the connection made under `unlink`, stay as
		// they were with what the connection put in place taken off: the lock is lifted, and
		// what the connection gave, the switches it held on, ends.
		if quirk != quirkKeepsTheLocks {
			for k := range acc.access {
				acc.allowAccess(k)
			}
		}
		acc.holds = map[string]decode.Entry{}
		a.detached[key] = acc
	}
}

// AccountID returns the application's own identifier of the account a person with access
// finds by the email or the recipient.
func (a *Application) AccountID(connection string, r *v0_1.Recipient, email string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byEmailOrRecipient(connection, r, email)
	if acc == nil {
		return "", errNoAccount
	}
	return acc.id, nil
}

// The states of an account a person with access looks up by its identifier.
const (
	AccountGone       = "gone"
	AccountIdentified = "identified"
	AccountAnonymous  = "anonymous"
)

// AccountState says whether the application holds the account with the identifier, and
// whether it still carries the email address of the person.
func (a *Application) AccountState(id string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, group := range []map[string]*account{a.accounts, a.handmade, a.detached} {
		for _, acc := range group {
			if acc.id == id {
				if acc.email == "" {
					return AccountAnonymous
				}
				return AccountIdentified
			}
		}
	}
	return AccountGone
}

// switchOffAccount turns off every switch of the account linked to a recipient and ends the
// access each gave, without a record, and destroys nothing it holds.
func (a *Application) switchOffAccount(connection string, r *v0_1.Recipient) {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.accounts[accountKey(connection, r)]
	if acc == nil {
		return
	}
	for key, e := range acc.holds {
		if e.Kind == decode.KindSwitch {
			acc.holds[key] = decode.Entry{Kind: decode.KindSwitch, Key: key}
			acc.endAccess(key, true, true)
		}
	}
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
	errNoAccount     = fixtureError("the application holds no account for the recipient")
	errRefused       = fixtureError("the application refuses to hold the entry")
	errSwitchNotOn   = fixtureError("the switch is not on for the recipient")
	errNoEmail       = fixtureError("an account made by hand needs an email address")
	errAccountExists = fixtureError("the application already holds an account under the email address")
)
