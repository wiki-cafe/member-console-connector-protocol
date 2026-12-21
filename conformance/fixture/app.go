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
	// notesOnlyInStore is set for a connector that keeps its notes of which accounts it made
	// only in its store, which a lost store deletes.
	notesOnlyInStore bool
	// gate, when set, is a lock in front of the application that a connector keeps outside
	// it: a sign-in it holds shut is refused whatever the application holds.
	gate *lockSet
	// gatesTheAct makes the act a switch allows depend on the switch being on, as the act of a
	// group's member depends on the membership: it does not work for any session while the
	// switch is off, whatever the person signs in with.
	gatesTheAct bool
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

// shutLink says whether the sign-in under key of the account linked to the recipient whose
// key is link is held shut.
func (l *lockSet) shutLink(link, key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.m[link+"/"+key]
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
	// link is the key of the recipient the connector linked the account to, empty for an
	// account no record linked.
	link string
	// made is set when the connector made the account, and not when an administrator made it
	// by hand and a record linked it by its email. It is the connector's own note, which a
	// lost store takes (noteLost): what survives is the mark in the password's field, which
	// names whether the connection made the account.
	made bool
	// noteLost is set when the connector lost its store after it noted the account, so that
	// it reads which accounts it made from the mark.
	noteLost bool
	// noted is the note the connector keeps in its store of whether it made the account, for a
	// connector that keeps it nowhere else (Application.notesOnlyInStore): a lost store takes
	// it, an account linked again has none and counts as the person's own, and coming back on
	// copies it from the mark.
	noted bool
	// notesOnlyInStore is set on an account of such a connector.
	notesOnlyInStore bool
	// linkedSinceLoss is set when a record that gives the recipient something to hold linked
	// the account after the connector lost its store. A connector that keeps its notes only in
	// its store holds, until then, nothing but the mark that finds the account at a forget.
	linkedSinceLoss bool
	holds           map[string]decode.Entry
	// extra counts the things made again under a key, beyond the account itself.
	extra map[string]int64
	// access holds, for each key, the ways to act through it that the application has
	// issued to the person.
	access map[string]*access
	// admin is set while the account holds the role of an administrator of the application:
	// one that can change the connector's own credentials or the permission settings of the
	// application. The application holds it as a field of its own, and a connector reads it
	// each time it carries out a record or a forget (spec/obligations.md, "An administrator's
	// account, and the connector's own").
	admin bool
}

// access is what the application issued for acting through one key: the person's own secret
// to sign in with, which the application keeps as the field it compares what the person
// presents with, and the sessions in use. A switch going off ends the sessions and closes
// the sign-in by marking the field, in place, so that the comparison fails; it replaces
// nothing of the account. Coming back on takes the connection's own mark off and the same
// secret works again, and the sessions stay ended (spec/obligations.md, "A switch entry");
// every other thing the account holds stays. The field stands for a one-way hash of the
// secret, which no one can present in its marked form.
type access struct {
	secret   string
	sessions map[string]bool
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

// byID returns the account the application's own identifier names, wherever the application
// holds it: linked, made by hand, or left with the person by a forget. A person with access
// finds the account this way once a forget has taken the email address off. The caller holds
// the lock.
func (a *Application) byID(id string) *account {
	if id == "" {
		return nil
	}
	for _, group := range []map[string]*account{a.accounts, a.handmade, a.detached} {
		for _, acc := range group {
			if acc.id == id {
				return acc
			}
		}
	}
	return nil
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

// MakeAdmin gives the account a person with access finds by the email, or by the recipient,
// the role of an administrator of the application, as an administrator of the application
// does by hand. It ends nothing the account holds.
func (a *Application) MakeAdmin(connection string, r *v0_1.Recipient, email string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byEmailOrRecipient(connection, r, email)
	if acc == nil {
		return errNoAccount
	}
	acc.admin = true
	return nil
}

// TakeAdminOff takes the role of an administrator of the application off the account a
// person with access finds by the email, or by the recipient, as an administrator does by
// hand.
func (a *Application) TakeAdminOff(connection string, r *v0_1.Recipient, email string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byEmailOrRecipient(connection, r, email)
	if acc == nil {
		return errNoAccount
	}
	acc.admin = false
	return nil
}

// EndSessionsOf ends the sessions the account holds under the key, as an application does that
// ends them when an account is given a role.
func (a *Application) EndSessionsOf(connection string, r *v0_1.Recipient, email, key string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byEmailOrRecipient(connection, r, email)
	if acc == nil {
		return errNoAccount
	}
	acc.endSessions(key)
	return nil
}

// administrator says whether the account the connection linked to the recipient holds the
// role of an administrator of the application, read as the application holds it now.
func (a *Application) administrator(connection string, r *v0_1.Recipient) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.accounts[accountKey(connection, r)]
	return acc != nil && acc.admin
}

// holdsAWayIn says whether the account holds a way in under the key that a switch going off
// ends: the sign-in the application issued, a session or a feed client's password. An account
// the application issued none to has none for the switch to end, and the switch goes off for
// it as for any other account.
func (acc *account) holdsAWayIn(key string) bool {
	return acc.access[key] != nil
}

// linked says whether the connection linked an account to the recipient.
func (a *Application) linked(connection string, r *v0_1.Recipient) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.accounts[accountKey(connection, r)] != nil
}

// emailLinked says whether an account a recipient is linked to carries the email.
func (a *Application) emailLinked(email string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.emails[email]
	return email != "" && ok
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
		ac = &access{secret: token("secret"), sessions: map[string]bool{}}
		acc.access[key] = ac
	}
	session = token("session")
	ac.sessions[session] = true
	return ac.secret, session, nil
}

// OpenOther issues, for the recipient's account, a feed client's password: a way to act
// through the key that is neither the person's sign-in nor a session, which the application
// accepts as long as it has not ended it. It returns the secret.
func (a *Application) OpenOther(id, key string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byID(id)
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

// ActWithOther does the act the switch allows with the secret OpenOther issued, for the
// account the application's own identifier names.
func (a *Application) ActWithOther(id, key, secret string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byID(id)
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

// Act is the act the switch under key allows, done with a session of the account the
// application's own identifier names: it works while the application accepts the session. The application does not read the switch's entry
// here, as a real one does not read a marker: it reads what it issued and has not ended.
func (a *Application) Act(id, key, session string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byID(id)
	if acc == nil || acc.access[key] == nil {
		return false
	}
	if a.gatesTheAct && !acc.holds[key].Granted {
		return false
	}
	return acc.access[key].sessions[session]
}

// SignIn signs in anew through the key, to the account the application's own identifier
// names, with the person's own secret and returns a new session, or nothing when the
// application refuses the secret: the field it compares the secret with is marked, so the
// comparison fails.
func (a *Application) SignIn(id, key, secret string) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byID(id)
	if acc == nil || acc.access[key] == nil {
		return "", false
	}
	ac := acc.access[key]
	if a.gate != nil && acc.link != "" && a.gate.shutLink(acc.link, key) {
		return "", false
	}
	if secret == "" || secret != ac.secret {
		return "", false
	}
	session := token("session")
	ac.sessions[session] = true
	return session, true
}

// endSessions ends, under key, every session and the feed client's password, and destroys
// nothing the account holds. The caller holds the lock.
func (acc *account) endSessions(key string) {
	if ac := acc.access[key]; ac != nil {
		ac.sessions = map[string]bool{}
		ac.otherWorks = false
	}
}

// A mark is what a connector puts in front of a password's own field to lock it: it names the
// connection and the recipient's identifier, and says whether the connection made the
// account, so that a connector that lost its store reads the three from the application
// alone. The application gives it no meaning, and it differs from an administrator's own
// lock and from another connection's mark.
const (
	markMade = "made!"
	markOwn  = "own!"
)

// markPrefix is the start of the connection's marks on a recipient's account.
func markPrefix(connection string, r *v0_1.Recipient) string {
	return "!mc-" + connection + "!" + r.GetId() + "!"
}

// lockPassword marks, in place, the field the application compares the person's secret
// with, so that the comparison fails. A field the connection marked already is not marked
// again. withMade leaves out whether the connection made the account when it is false.
// The caller holds the lock.
func (acc *account) lockPassword(key, connection string, r *v0_1.Recipient, withMade bool) {
	ac := acc.access[key]
	if ac == nil {
		return
	}
	prefix := markPrefix(connection, r)
	if strings.HasPrefix(ac.secret, prefix) {
		return
	}
	mark := prefix
	if withMade {
		if acc.noteMade() {
			mark += markMade
		} else {
			mark += markOwn
		}
	}
	ac.secret = mark + ac.secret
}

// noteMade says whether the connector's note says the connection made the account: the truth
// where the connector keeps the note in the application too, and what its store held where it
// keeps it only there.
func (acc *account) noteMade() bool {
	if acc.notesOnlyInStore {
		return acc.noted
	}
	return acc.made
}

// liftMark takes off the connection's own mark, and nothing else: a field marked by an
// administrator's lock or by another connection stays as it is. The caller holds the lock.
func (acc *account) liftMark(key, connection string, r *v0_1.Recipient) {
	ac := acc.access[key]
	if ac == nil {
		return
	}
	rest, ok := strings.CutPrefix(ac.secret, markPrefix(connection, r))
	if !ok {
		return
	}
	if after, ok := strings.CutPrefix(rest, markMade); ok {
		rest = after
	} else if after, ok := strings.CutPrefix(rest, markOwn); ok {
		rest = after
	}
	ac.secret = rest
}

// markedAs reads, from the application alone, the mark the connection put on the account for
// the recipient: whether there is one, and whether it says the connection made the account.
func (acc *account) markedAs(connection string, r *v0_1.Recipient) (found, made bool) {
	prefix := markPrefix(connection, r)
	for _, ac := range acc.access {
		if rest, ok := strings.CutPrefix(ac.secret, prefix); ok {
			found = true
			if strings.HasPrefix(rest, markMade) {
				made = true
			}
		}
	}
	return found, made
}

// SetSecret sets a new password for the account the application's own identifier names, as
// the application's administrator does, and returns it. It writes the field the application
// compares the secret with and nothing else, so a mark the connection put on the old one is
// gone with it, and the person signs in with the new password at once, as one does in an
// application that locks a password by marking it.
func (a *Application) SetSecret(id, key string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byID(id)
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

// forMarkingConnection is forConnection for a connector that may write a mark that leaves out
// whether the connection made the account.
func (a *Application) forMarkingConnection(connection string, keepsSessions, keepsPassword, replacesSecret, marksWithoutMade, liftsWithoutCopying, locksAdministrators, endsNoWayIn bool) applyloop.Application {
	return connected{a: a, connection: connection, keepsSessions: keepsSessions, keepsPassword: keepsPassword, replacesSecret: replacesSecret, marksWithoutMade: marksWithoutMade, liftsWithoutCopying: liftsWithoutCopying, locksAdministrators: locksAdministrators, endsNoWayIn: endsNoWayIn}
}

// noteLost takes the connector's note of the accounts it made, as a lost store does: from now
// on it reads which accounts it made from the marks in the application.
func (a *Application) noteLost(connection string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, acc := range a.accounts {
		if strings.HasPrefix(k, connection+"/") {
			acc.noteLost = true
			acc.linkedSinceLoss = false
			if acc.notesOnlyInStore {
				acc.noted = false
			}
		}
	}
}

type connected struct {
	a                            *Application
	connection                   string
	keepsSessions, keepsPassword bool
	// replacesSecret replaces the person's own secret when a switch goes off, as a connector
	// does that ends a sign-in by setting a random password, so that coming back on cannot
	// restore it.
	replacesSecret bool
	// marksWithoutMade makes the mark leave out whether the connection made the account.
	marksWithoutMade bool
	// liftsWithoutCopying takes the mark off without copying its note into the link.
	liftsWithoutCopying bool
	// locksAdministrators ends the way in a switch gives, when the switch goes off, for an
	// administrator's account too, where a correct connector leaves it as the application
	// holds it.
	locksAdministrators bool
	// endsNoWayIn says the connector's switch ends no way into an account when it goes off, as
	// one does that ends a membership of a group, so that it goes off for an administrator's
	// account as for any other.
	endsNoWayIn bool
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
	if acc, ok := a.accounts[key]; ok {
		if holdsSomething(entries) {
			acc.linkedSinceLoss = true
		}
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
		return applyloop.LinkResult{Link: applyloop.Unlinked}, nil
	}
	if made := a.handmade[handmadeKey(c.connection, id.Email)]; id.Email != "" && made != nil {
		delete(a.handmade, handmadeKey(c.connection, id.Email))
		made.link = key
		made.linkedSinceLoss = true
		made.notesOnlyInStore = a.notesOnlyInStore
		a.accounts[key] = made
		a.emails[id.Email] = key
		return applyloop.LinkResult{Link: applyloop.Linked}, nil
	}
	a.accounts[key] = &account{id: token("account"), link: key, made: true, noted: true, linkedSinceLoss: true, notesOnlyInStore: a.notesOnlyInStore, email: id.Email, holds: map[string]decode.Entry{}, extra: map[string]int64{}}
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
	// An entry whose carrying out would end a way into an administrator's account is left as
	// the application holds it, and the record is answered `failed` with the link and the note
	// kept. The role is read now, from the application. A switch whose going off ends no way in
	// goes off for the account as for any other.
	if e.Kind == decode.KindSwitch && !e.Granted && acc.admin && acc.holdsAWayIn(e.Key) && !c.endsNoWayIn && !c.locksAdministrators {
		return 0, errAdministrator
	}
	// The application holds no things behind a limit, so nothing is moved for one.
	var moved int64
	if old, ok := acc.holds[e.Key]; e.Kind == decode.KindSwitch && (!ok || old.Granted != e.Granted) {
		moved = 1
	}
	acc.holds[e.Key] = e
	if e.Kind == decode.KindSwitch {
		if e.Granted {
			// Coming back on takes off the connection's own mark and nothing else.
			if acc.notesOnlyInStore && !c.liftsWithoutCopying {
				// Before the mark comes off, its note goes into the link.
				if found, made := acc.markedAs(c.connection, r); found {
					acc.noted = made
				}
			}
			acc.liftMark(e.Key, c.connection, r)
		} else {
			if !c.keepsSessions {
				acc.endSessions(e.Key)
			}
			if !c.keepsPassword {
				acc.lockPassword(e.Key, c.connection, r, !c.marksWithoutMade)
			}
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
	return c.a.forget(c.connection, r, "")
}

// The quirks of a connector that forgets wrongly; a correct connector has none.
const (
	// quirkDeletesAnyAccount deletes the account its link names whoever made it.
	quirkDeletesAnyAccount = "deletes any account"
	// quirkDetachesAnyAccount detaches the account its link names whoever made it, under
	// every value, so that an account it did not make stays without the person's identity.
	quirkDetachesAnyAccount = "detaches any account"
	// quirkKeepsTheLocks takes the link off an account it did not make and leaves the lock.
	quirkKeepsTheLocks = "keeps the locks"
	// quirkKeepsAMadeAccountUnderDelete keeps the account it made where `delete` asks for it
	// to go, as the person's own.
	quirkKeepsAMadeAccountUnderDelete = "keeps a made account under delete"
	// quirkKeepsTheIdentity keeps the email address on the account it detaches.
	quirkKeepsTheIdentity = "keeps the identity"
	// quirkLeavesTheDetachedAccountOpen keeps the sign-in of the account it detaches.
	quirkLeavesTheDetachedAccountOpen = "leaves a detached account open"
	// quirkDropsTheNoteWhileTheStoreIsKept loses its note of the accounts it made, as a
	// connector does that keeps the note on the path after a lost store and not on the
	// ordinary one, so that it keeps a made account as the person's own.
	quirkDropsTheNoteWhileTheStoreIsKept = "drops the note while the store is kept"
	// quirkIgnoresTheMark looks for the account by the link the connector keeps and never by
	// the mark, as a connector does that writes a mark and reads none.
	quirkIgnoresTheMark = "ignores the mark"
)

// byMark finds the account the identifier in the connection's mark names, before it looks by
// the link the connector keeps, and returns the key it is held under. A connector that keeps
// its notes only in its store has no link after it lost the store, until a record that gives
// the recipient something to hold links the account again, so that it finds an account by
// the mark alone. ignoresTheMark makes the connector look by the link only. The caller holds
// the lock.
func (a *Application) byMark(connection string, r *v0_1.Recipient, ignoresTheMark bool) (string, *account) {
	if !ignoresTheMark {
		for k, acc := range a.accounts {
			if strings.HasPrefix(k, connection+"/") {
				if found, _ := acc.markedAs(connection, r); found {
					return k, acc
				}
			}
		}
	}
	key := accountKey(connection, r)
	acc := a.accounts[key]
	if acc != nil && acc.notesOnlyInStore && acc.noteLost && !acc.linkedSinceLoss {
		return key, nil
	}
	return key, acc
}

// forget carries a forget out for a recipient under the application's `on_forget` value,
// with the quirk of a connector that does it wrongly, or none. A connector that lost its
// store after it noted an account no longer knows whether it made it: it reads that from the
// mark it put on the account when it locked it, and takes an account that carries no mark of
// the connection's as it did before, from the link the application keeps for it. An account
// the connection made that holds the role of an administrator of the application is changed by
// no value until the role is gone: the forget gives no answer and the console sends it again
// (spec/obligations.md, "A forget, and what each side keeps").
func (a *Application) forget(connection string, r *v0_1.Recipient, quirk string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	key, acc := a.byMark(connection, r, quirk == quirkIgnoresTheMark)
	if acc == nil {
		return nil
	}
	made := acc.made
	if acc.notesOnlyInStore {
		made = acc.noted
	}
	if quirk == quirkDropsTheNoteWhileTheStoreIsKept && !acc.noteLost {
		made = false
	}
	if acc.noteLost {
		if found, marked := acc.markedAs(connection, r); found {
			made = marked
		}
	}
	if acc.admin && made {
		return errAdministrator
	}
	if acc.email != "" && a.emails[acc.email] == key {
		delete(a.emails, acc.email)
	}
	delete(a.accounts, key)
	value := a.onForget
	if value == "" {
		value = decode.OnForgetDelete
	}
	// detach leaves the account without the person's identity and lets nobody in.
	detach := func() {
		if quirk != quirkKeepsTheIdentity {
			acc.email = ""
		}
		for k := range acc.access {
			acc.endSessions(k)
			if quirk == quirkLeavesTheDetachedAccountOpen {
				// It lifts the lock, as for an account that stays with the person.
				acc.liftMark(k, connection, r)
			} else {
				acc.lockPassword(k, connection, r, true)
			}
		}
		a.detached[key] = acc
	}
	switch {
	case quirk == quirkDeletesAnyAccount:
		// Gone, whoever made it.
	case quirk == quirkDetachesAnyAccount:
		detach()
	case made && value == decode.OnForgetDelete && quirk != quirkKeepsAMadeAccountUnderDelete:
		// The account and everything it holds are gone.
	case made && value == decode.OnForgetDetach:
		// The account stays, and nobody signs in to it, with no identity.
		detach()
	default:
		// The person's own account, and an account the connection made under `unlink`, stay as
		// they were with what the connection put in place taken off: the mark is lifted, and
		// what the connection gave, the switches it held on, ends.
		if quirk != quirkKeepsTheLocks {
			for k := range acc.access {
				acc.liftMark(k, connection, r)
			}
		}
		acc.holds = map[string]decode.Entry{}
		a.detached[key] = acc
	}
	return nil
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
			acc.endSessions(key)
			acc.lockPassword(key, connection, r, true)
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
	errAdministrator = fixtureError("the account holds the role of an administrator of the application, and carrying the entry out would end a way into it")
)
