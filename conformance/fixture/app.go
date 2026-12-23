// SPDX-License-Identifier: Apache-2.0

package fixture

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"slices"
	"sort"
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
	subs     map[string]string // provider identity (issuer and subject) -> account key
	reserved map[string]bool   // addresses of accounts deleted that the application refuses to hold again
	// handmadeFor names the account made by hand for a recipient the suite sends records for
	// next, which a driver finds again by the recipient where it holds no email address.
	handmadeFor map[string]string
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
	// failsSecondWrite fails the second of the next two writes that set a flag and its note.
	failsSecondWrite bool
	// signInNeedsSeat makes the application refuse every way in to an account that does not hold
	// the switch on.
	signInNeedsSeat bool
	// strangersAct lets the account a stranger holds act through a key without holding its switch,
	// as the act of a person who signs in does where the switch is the sign-in itself.
	strangersAct bool
	// sawIdentity, where it is set, is told the identity each record for a person carried when the
	// connector looked for its account, for a test of what the suite sends.
	sawIdentity func(r *v0_1.Recipient, id applyloop.Identity)
	// rules say how the application's connector finds an account by an identity.
	rules identityRules
	// things are what the application holds in an account's name, and shares names, for each
	// recipient a driver put things into the account of, that account's identifier, which
	// still finds them once a forget has taken the account.
	things []*thing
	shares map[string]string
	// signUpOpen lets a stranger make an account by a form, with no administrator's approval.
	signUpOpen bool
}

// identityRules are the choices of how a connector finds an account by an identity: a correct one
// finds it only in a field its holder cannot set to a value they have not proved, and the others
// are the faults of a connector that does not.
type identityRules struct {
	// noField: the application holds the address in no field the connector may find an account by,
	// so that it links only the accounts it made.
	noField bool
	// usernamesNotUnique: the application lets a second account take a username another holds.
	usernamesNotUnique bool
	// matchesUsername and matchesPending find an account by a username and by an address the holder
	// added without proof.
	matchesUsername, matchesPending bool
	// linksOneOfTwo links the account a username or an address added without proof names where
	// another account matches too, where a correct connector links none.
	linksOneOfTwo bool
	// unlinksWhatAForgetLeft answers `unlinked` for the identity of an account a forget left with the
	// person, as a connector does that links only the accounts an operator gave it.
	unlinksWhatAForgetLeft bool
	// keepsADeletedAddress: the application keeps the address of an account that was deleted and
	// refuses a new account under it, as one does that deletes an account softly and holds its
	// address unique.
	keepsADeletedAddress bool
	// countsLooseMatches counts the accounts a username or an address added without proof names
	// among the accounts it finds, so that a proved account and such an account make two and none
	// is linked, where a correct connector finds the proved one alone; a lone one it ignores.
	countsLooseMatches bool
	// failsWithoutEmail answers a record that carries no email with a failure, and
	// makesWithoutEmail makes an account for it.
	failsWithoutEmail, makesWithoutEmail bool
	// comparesWholeAddresses takes two addresses that differ in the case of an ASCII letter
	// for two, and foldsAccents takes a letter with an accent for the letter without it,
	// where two addresses are the same only when their bytes are equal once A to Z are in
	// lower case.
	comparesWholeAddresses, foldsAccents bool
	// keepsTheOldIdentity never writes a changed address or provider identity to an account
	// the connection made.
	keepsTheOldIdentity bool
	// looksUpTheIdentityFirst looks for an account by the identity though it holds a link for
	// the recipient.
	looksUpTheIdentityFirst bool
	// countsAGivenAccountAsMade notes an account an operator gave as one the connection made.
	countsAGivenAccountAsMade bool
	// deletesSharedThings deletes at a forget what other people share with the account.
	deletesSharedThings bool
	// deletesLinkedThings deletes at a forget under `detach` what a link opens.
	deletesLinkedThings bool
	// handsOverByAPerson waits for a person before a forget deletes an account that shares.
	handsOverByAPerson bool
	// noticesGoOn goes on sending notices of what a switch that is off gave to read.
	noticesGoOn bool
}

// address is an address as the connector compares it: two are the same only when their bytes
// are equal once the ASCII letters A to Z are in lower case (spec/obligations.md, "The field
// an identity is found in"). The caller holds the lock.
func (a *Application) address(s string) string {
	// A provider identity passed in place of an address is compared byte for byte.
	if a.rules.comparesWholeAddresses || strings.HasPrefix(s, subjectMarker) {
		return s
	}
	out := []byte(s)
	for i, c := range out {
		if c >= 'A' && c <= 'Z' {
			out[i] = c + 'a' - 'A'
		}
	}
	if a.rules.foldsAccents {
		return accentless.Replace(string(out))
	}
	return string(out)
}

var accentless = strings.NewReplacer("á", "a", "é", "e", "í", "i", "ó", "o", "ú", "u")

// thing is something the application holds in an account's name: the account's own, or one it
// shares with others, such as a committee's folder.
type thing struct {
	// of is the account the thing was put into, owner the account that holds it now.
	of, owner string
	shared    bool
	// linked is set for a thing whoever holds its link can open.
	linked bool
	others map[string]bool
	gone   bool
}

// The states of a thing a person with access looks at.
const (
	ThingGone   = "gone"
	ThingClosed = "closed"
	ThingOpen   = "open"
)

// ShareThings puts into the recipient's account one private thing and one thing shared with the
// other recipient's account, as the person does.
func (a *Application) ShareThings(connection string, r *v0_1.Recipient, email string, other *v0_1.Recipient, otherEmail string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc, with := a.byEmailOrRecipient(connection, r, email), a.byEmailOrRecipient(connection, other, otherEmail)
	if acc == nil || with == nil {
		return errNoAccount
	}
	if a.shares == nil {
		a.shares = map[string]string{}
	}
	a.shares[accountKey(connection, r)] = acc.id
	a.things = append(a.things, &thing{of: acc.id, owner: acc.id, others: map[string]bool{}},
		&thing{of: acc.id, owner: acc.id, shared: true, others: map[string]bool{with.id: true}},
		&thing{of: acc.id, owner: acc.id, linked: true, others: map[string]bool{}})
	return nil
}

// LookAtThings says of the private and of the shared thing ShareThings put into the
// recipient's account whether it is gone, or there and closed to the other recipient's
// account, or open to it.
func (a *Application) LookAtThings(connection string, r, other *v0_1.Recipient, otherEmail string) (private, shared, linked string, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	id := a.shares[accountKey(connection, r)]
	with := a.byEmailOrRecipient(connection, other, otherEmail)
	if id == "" || with == nil {
		return "", "", "", errNoAccount
	}
	private, shared, linked = ThingGone, ThingGone, ThingGone
	for _, x := range a.things {
		if x.of != id || x.gone {
			continue
		}
		state := ThingClosed
		if x.owner == with.id || x.others[with.id] {
			state = ThingOpen
		}
		switch {
		case x.linked:
			// Whoever holds the link opens it.
			linked = ThingOpen
		case x.shared:
			shared = state
		default:
			private = state
		}
	}
	return private, shared, linked, nil
}

// sharesAThing says whether the account holds a thing others can change. The caller holds
// the lock.
func (a *Application) sharesAThing(id string) bool {
	return slices.ContainsFunc(a.things, func(x *thing) bool { return x.owner == id && !x.gone && len(x.others) > 0 })
}

// removeThingsOf does to the things of an account a forget deletes or detaches what a forget
// does: what only the person reached is deleted, and what others share stays with one of
// them. The caller holds the lock.
func (a *Application) removeThingsOf(id string, detached bool) {
	for _, x := range a.things {
		delete(x.others, id)
		if x.owner != id || x.linked && detached && !a.rules.deletesLinkedThings {
			continue
		}
		if len(x.others) == 0 || a.rules.deletesSharedThings {
			x.gone = true
			continue
		}
		for other := range x.others {
			x.owner = other
			delete(x.others, other)
			break
		}
	}
}

// SignUp signs a stranger up with the address by the application's public form, and says
// whether that gave an account the stranger can sign in to with no administrator's approval.
func (a *Application) SignUp(connection, email string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.signUpOpen {
		return false
	}
	email = a.address(email)
	a.handmade[handmadeKey(connection, email)] = &account{id: token("account"), email: email, emailConfirmed: true, username: email, holds: map[string]decode.Entry{}, extra: map[string]int64{}}
	return true
}

// Notices says whether a post that only the switch under key lets the recipient read is sent
// to them by the application, as a notice of new posts by email is.
func (a *Application) Notices(connection string, r *v0_1.Recipient, email, key string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byEmailOrRecipient(connection, r, email)
	if acc == nil {
		return false, errNoAccount
	}
	return !acc.quiet[key], nil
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
	// sub is the provider identity (issuer and subject) the account was linked by, as the
	// connector keeps it in the application, empty when the record carried none.
	sub string
	// link is the key of the recipient the connector linked the account to, empty for an
	// account no record linked.
	link string
	// made is set when the connector made the account, and not when an administrator made it
	// by hand and a record linked it by its email. It is the connector's own note, which a
	// lost store takes (noteLost): what survives is the mark in the password's field, which
	// names whether the connection made the account.
	made bool
	// given is set on an account an operator gave the recipient through the configuration.
	given bool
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
	// flag holds, for each key, the flag that disables the account, and flagNote the note the
	// connector keeps beside a flag it set.
	flag     map[string]bool
	flagNote map[string]string
	// access holds, for each key, the ways to act through it that the application has
	// issued to the person.
	access map[string]*access
	// admin is set while the account holds the role of an administrator of the application:
	// one that can change the connector's own credentials or the permission settings of the
	// application. The application holds it as a field of its own, and a connector reads it
	// each time it carries out a record or a forget (spec/obligations.md, "An administrator's
	// account, and the connector's own").
	admin bool
	// username is the name the application knows the account by, which its holder can set to any
	// value that no other account holds, and an address in pending, which its holder can add
	// without answering a message sent to it, is no proof of the address. email is held in a
	// field only the application's administrator or the connector sets, or that the holder set
	// and proved by answering a message (emailConfirmed).
	username       string
	pending        string
	emailConfirmed bool
	// quiet holds, for each key, whether the application was told to send no notice of what
	// only the switch under key lets the person read.
	quiet map[string]bool
	// wroteEmail and wroteSub are the address and the provider identity the connector wrote
	// on an account it made, which a later record's replaces while the account still holds
	// them.
	wroteEmail, wroteSub string
	// entitled is set on an account the application gates the act through a key on: the act
	// works only while the account holds the switch on, as the act of a person who has been given
	// nothing does not.
	gated bool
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
	// reader is a second such way in, a reading application's password, ended and not brought
	// back as other is.
	reader      string
	readerWorks bool
	// stashed is the secret a connector that restores it saved in the application's own row
	// when the switch went off; empty for a correct one.
	stashed string
}

// NewApplication returns an application with no account.
func NewApplication() *Application {
	return &Application{accounts: map[string]*account{}, emails: map[string]string{}, subs: map[string]string{}, reserved: map[string]bool{}, handmadeFor: map[string]string{}, handmade: map[string]*account{}, refused: map[string]bool{}, detached: map[string]*account{}}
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
	email = a.address(email)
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
	if subject, ok := strings.CutPrefix(email, subjectMarker); ok {
		return a.bySubject(connection, subject)
	}
	if acc := a.accounts[accountKey(connection, r)]; acc != nil {
		return acc
	}
	if at, ok := a.handmadeFor[accountKey(connection, r)]; ok && a.handmade[at] != nil {
		return a.handmade[at]
	}
	return a.detached[accountKey(connection, r)]
}

// subjectMarker begins an address argument that names a provider identity instead of an email
// address, so that a driver that finds an account only by what a request passes it can name one
// by the issuer and the subject.
const subjectMarker = "\x00provider identity:"

// BySubject is the address argument that names the account of the provider identity, which every
// request that takes an address accepts, as a driver finds an account by the identity the
// request gives it.
func BySubject(issuer, subject string) string { return subjectMarker + issuer + " " + subject }

// bySubject returns the account that carries the provider identity, wherever the application
// holds it. The caller holds the lock.
func (a *Application) bySubject(connection, subject string) *account {
	for _, group := range []map[string]*account{a.accounts, a.handmade, a.detached} {
		for k, acc := range group {
			if strings.HasPrefix(k, connection+"/") && acc.sub == subject {
				return acc
			}
		}
	}
	return nil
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
	return a.MakeAccountFor(connection, nil, email, key, "")
}

// MakeAccountFor makes, as the application's administrator would, an account for a person under
// the email, the provider identity (issuer and subject, as one string) or both, with the switch
// under key on, and links it to no recipient.
func (a *Application) MakeAccountFor(connection string, r *v0_1.Recipient, email, key, subject string) error {
	if email == "" && subject == "" {
		return errNoEmail
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	email = a.address(email)
	at := handmadeKey(connection, email)
	if email == "" {
		at = handmadeKey(connection, subject)
	}
	if _, ok := a.emails[email]; (email != "" && ok) || a.handmade[at] != nil || a.reserved[email] && email != "" {
		return errAccountExists
	}
	if _, ok := a.subs[subject]; subject != "" && ok {
		return errAccountExists
	}
	acc := &account{
		id: token("account"), email: email, sub: subject, emailConfirmed: email != "", extra: map[string]int64{},
		holds: map[string]decode.Entry{key: {Kind: decode.KindSwitch, Key: key, Granted: true}},
	}
	if email != "" {
		acc.username = a.freeUsername(email)
	}
	a.handmade[at] = acc
	if r != nil {
		a.handmadeFor[accountKey(connection, r)] = at
	}
	return nil
}

// GiveAccount gives the recipient the account for the person the way the connector's
// documentation says an operator does: the account the application already holds for the
// identity, made by hand or left with the person by a forget, or, where it holds none, one it
// makes as its administrator makes any account, with the switch under key on. It is the account
// the recipient is linked to, with no record having linked it. It returns false where the
// application holds no account it can give and refuses a new one under the address of one that
// was deleted. The address is empty for a person whose record carries none.
func (a *Application) GiveAccount(connection string, r *v0_1.Recipient, email, key, subject string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	email = a.address(email)
	k := accountKey(connection, r)
	if acc := a.accounts[k]; acc != nil {
		// The operator gives the same account to the same recipient again, as after a loss that
		// took the link.
		if acc.given && ((email != "" && acc.email == email) || (subject != "" && acc.sub == subject) || (email == "" && subject == "")) {
			return true, nil
		}
		return false, errAccountExists
	}
	on := decode.Entry{Kind: decode.KindSwitch, Key: key, Granted: true}
	for _, group := range []map[string]*account{a.handmade, a.detached} {
		for at, acc := range group {
			if !strings.HasPrefix(at, connection+"/") || !((email != "" && acc.email == email) || (subject != "" && acc.sub == subject)) {
				continue
			}
			delete(group, at)
			acc.link, acc.holds, acc.given = k, map[string]decode.Entry{key: on}, true
			a.accounts[k] = acc
			if acc.email != "" {
				a.emails[acc.email] = k
			}
			if acc.sub != "" {
				a.subs[acc.sub] = k
			}
			return true, nil
		}
	}
	if email != "" {
		if a.reserved[email] {
			return false, nil
		}
		if _, ok := a.emails[email]; ok {
			return false, errAccountExists
		}
	}
	if _, ok := a.subs[subject]; subject != "" && ok {
		return false, errAccountExists
	}
	username := ""
	if email != "" {
		username = a.freeUsername(email)
	}
	a.accounts[k] = &account{
		id: token("account"), email: email, sub: subject, link: k, given: true, made: a.rules.countsAGivenAccountAsMade, noted: a.rules.countsAGivenAccountAsMade, emailConfirmed: email != "", username: username, extra: map[string]int64{},
		holds: map[string]decode.Entry{key: on},
	}
	if email != "" {
		a.emails[email] = k
	}
	if subject != "" {
		a.subs[subject] = k
	}
	return true, nil
}

// freeUsername returns the name for an account made by hand: the address, where no account holds
// it as a username, and a name of the administrator's otherwise. The caller holds the lock.
func (a *Application) freeUsername(email string) string {
	if a.rules.usernamesNotUnique || !a.usernameTaken(email) {
		return email
	}
	return "member-" + email
}

// ClaimIdentity makes, as the application's administrator would, an account for a stranger no
// record names, under an address of the stranger's own and with the switch under key off, so that
// the stranger holds no entitlement through the key; then, signed in as the stranger and never as
// the administrator, sets the username and adds an unconfirmed address, which nothing proves, to
// the email. It issues the stranger's secret and a session as OpenAccess does, and returns the
// application's identifier of the account, its secret and its session.
func (a *Application) ClaimIdentity(connection string, stranger *v0_1.Recipient, email, key string) (id, secret, session string, err error) {
	if email == "" {
		return "", "", "", errNoEmail
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	email = a.address(email)
	own := a.address(stranger.GetId() + "@stranger.invalid")
	if a.handmade[handmadeKey(connection, own)] != nil {
		return "", "", "", errAccountExists
	}
	acc := &account{
		id: token("account"), email: own, emailConfirmed: true, username: own, extra: map[string]int64{},
		holds: map[string]decode.Entry{}, gated: !a.strangersAct,
		access: map[string]*access{key: {secret: token("secret"), sessions: map[string]bool{}}},
	}
	// The account's holder sets what the holder can set: the username, where the application
	// lets it, and an address added without answering a message.
	if a.rules.usernamesNotUnique || !a.usernameTaken(email) {
		acc.username = email
	}
	acc.pending = email
	session = token("session")
	acc.access[key].sessions[session] = true
	a.handmade[handmadeKey(connection, own)] = acc
	return acc.id, acc.access[key].secret, session, nil
}

// usernameTaken says whether an account holds the username. The caller holds the lock.
func (a *Application) usernameTaken(name string) bool {
	for _, group := range []map[string]*account{a.accounts, a.handmade} {
		for _, acc := range group {
			if acc.username == name {
				return true
			}
		}
	}
	return false
}

// Rename gives the account the application's own identifier names another username, as its
// holder does, and returns the one it had. The application refuses a name
// another account holds, unless its usernames need not be unique.
func (a *Application) Rename(id, name string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byID(id)
	if acc == nil {
		return "", errNoAccount
	}
	// An account made with no address has its identifier for a name.
	was := acc.username
	if was == "" {
		was = acc.id
	}
	if name != acc.username && !a.rules.usernamesNotUnique && a.usernameTaken(name) {
		return "", errAccountExists
	}
	acc.username = name
	return was, nil
}

// identityMatch is an account a connector finds by an address, with where the application holds
// it: linked to a recipient, under the key of its link, or made by hand, under its key there.
// loose is set when only a field the holder can set found it.
type identityMatch struct {
	acc        *account
	linkedKey  string
	handmadeAt string
	// group is the map that holds an account no recipient is linked to under handmadeAt: the
	// accounts made by hand, and those a forget left with the person.
	group map[string]*account
	loose bool
	// detached is set when a forget left the account with the person.
	detached bool
}

// matchesOf returns the accounts a connector finds by the address, in the fields its rules look
// in, those a field the holder can set found first. The caller holds the lock.
func (a *Application) matchesOf(connection, email, subject string) []identityMatch {
	var out []identityMatch
	look := func(group map[string]*account, linked, detached bool) {
		for k, acc := range group {
			if !strings.HasPrefix(k, connection+"/") {
				continue
			}
			// An account the connector made is found by the identity it was made for, which the
			// connector itself wrote; any other only by an address that is proved.
			proved := email != "" && acc.email == email && ((linked && (acc.made || acc.given)) || (!a.rules.noField && acc.emailConfirmed))
			// A provider identity is bound by whoever makes the account, and found where it is.
			proved = proved || (subject != "" && acc.sub == subject && ((linked && (acc.made || acc.given)) || !a.rules.noField))
			loose := email != "" && ((a.rules.matchesUsername && acc.username == email) || (a.rules.matchesPending && acc.pending == email))
			if !proved && !loose {
				continue
			}
			m := identityMatch{acc: acc, loose: !proved, detached: detached}
			if linked {
				m.linkedKey = k
			} else {
				m.handmadeAt, m.group = k, group
			}
			out = append(out, m)
		}
	}
	look(a.accounts, true, false)
	look(a.handmade, false, false)
	// An account a forget left with the person, with the address it carried, is found again by
	// the address, as any account the application holds with a proved address is.
	look(a.detached, false, true)
	sort.SliceStable(out, func(i, j int) bool { return out[i].loose && !out[j].loose })
	return out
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
	_, ok := a.emails[a.address(email)]
	return email != "" && ok
}

// subHeld says whether the application holds an account that carries the provider identity: one
// a recipient is linked to, made by hand, or left with the person by a forget.
func (a *Application) subHeld(connection string, id applyloop.Identity) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if id.OidcSubject == "" {
		return false
	}
	subject := id.OidcIssuer + " " + id.OidcSubject
	if _, ok := a.subs[subject]; ok {
		return true
	}
	for _, group := range []map[string]*account{a.handmade, a.detached} {
		for k, acc := range group {
			if strings.HasPrefix(k, connection+"/") && acc.sub == subject {
				return true
			}
		}
	}
	return false
}

// hasHandmade says whether an account made by hand carries the email.
func (a *Application) hasHandmade(connection, email string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if email == "" {
		return false
	}
	email = a.address(email)
	if a.handmade[handmadeKey(connection, email)] != nil {
		return true
	}
	for k, acc := range a.detached {
		if strings.HasPrefix(k, connection+"/") && acc.email == email && acc.emailConfirmed {
			return true
		}
	}
	return false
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
	return ac.otherWorks && secret != "" && secret == ac.other && !a.unseated(acc, key) && !acc.flagged(key)
}

// OpenReader issues, for the recipient's account, a reading application's password, a second
// way to act through the key beside OpenOther's. It returns the secret.
func (a *Application) OpenReader(id, key string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byID(id)
	if acc == nil || acc.access[key] == nil {
		return "", errNoAccount
	}
	ac := acc.access[key]
	if ac.reader == "" {
		ac.reader = token("reader")
	}
	ac.readerWorks = true
	return ac.reader, nil
}

// ActWithReader does the act the switch allows with the secret OpenReader issued, for the
// account the application's own identifier names.
func (a *Application) ActWithReader(id, key, secret string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byID(id)
	if acc == nil || acc.access[key] == nil {
		return false
	}
	ac := acc.access[key]
	return ac.readerWorks && secret != "" && secret == ac.reader && !a.unseated(acc, key) && !acc.flagged(key)
}

// closed says whether the mark of the prefix is on the person's own secret and every other way
// in is closed: the feed client's password, by that mark or ended, and the reading
// application's password.
func (ac *access) closed(prefix string) bool {
	feed := ac.other == "" || !ac.otherWorks || strings.HasPrefix(ac.other, prefix)
	return strings.HasPrefix(ac.secret, prefix) && feed && !ac.readerWorks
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
	if ((a.gatesTheAct || acc.gated) && !acc.holds[key].Granted) || a.unseated(acc, key) || acc.flagged(key) {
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
	if secret == "" || secret != ac.secret || a.unseated(acc, key) || acc.flagged(key) {
		return "", false
	}
	session := token("session")
	ac.sessions[session] = true
	return session, true
}

// linkedAndGiven says whether an account is linked to the recipient, whether an operator gave
// it, and whether it carries the connection's mark or note, by which a connector that lost its
// store finds it.
func (a *Application) linkedAndGiven(connection string, r *v0_1.Recipient) (linked, given, noted bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.accounts[accountKey(connection, r)]
	if acc == nil {
		return false, false, false
	}
	noted, _ = acc.markedAs(connection, r)
	return true, acc.given, noted
}

// flagged says whether a flag disables the account's way in under key.
func (acc *account) flagged(key string) bool { return acc.flag[key] }

// foundSet ends a note beside a flag that was on already when the connector wrote it: the
// connector did not set the flag, and coming back on leaves it.
const foundSet = "found!"

// closeByFlag sets the flag that disables the account under key, with the connector's note
// beside it where one is given. The note holds what a mark holds, the connection, the
// recipient and whether the connection made the account, and says whether the connector set
// the flag or found it set. The two are two writes, and the note is written first, so that a
// flag the connector set is never left without its note (spec/obligations.md, "A switch
// entry"); flagFirst is the connector at fault that writes them the other way about. The
// caller holds the lock.
func (a *Application) closeByFlag(acc *account, key, note string, flagFirst bool) error {
	if acc.flag == nil {
		acc.flag, acc.flagNote = map[string]bool{}, map[string]string{}
	}
	writeNote := func() {
		old := acc.flagNote[key]
		switch {
		case note == "":
		case old == "" && acc.flag[key]:
			acc.flagNote[key] = note + foundSet
		case old == "":
			acc.flagNote[key] = note
		case !acc.flag[key]:
			// An administrator took off a flag the connector had found set, and the connector
			// sets it now.
			acc.flagNote[key] = strings.TrimSuffix(old, foundSet)
		}
	}
	writeFlag := func() { acc.flag[key] = true }
	first, second := writeNote, writeFlag
	if flagFirst {
		first, second = writeFlag, writeNote
	}
	first()
	if a.failsSecondWrite {
		a.failsSecondWrite = false
		return errRefused
	}
	second()
	return nil
}

// openByFlag takes off, for the connection and the recipient, the flag that the connector set
// under key, or, where the application has no place for a note, the flag whoever set it, and
// then the note: the flag first, so that it is never left without it. A flag the connector
// found set stays. The caller holds the lock.
func (acc *account) openByFlag(key, connection string, r *v0_1.Recipient, bare bool) {
	note := acc.flagNote[key]
	ours := strings.HasPrefix(note, markPrefix(connection, r))
	if bare || (ours && !strings.HasSuffix(note, foundSet)) {
		delete(acc.flag, key)
	}
	if ours {
		delete(acc.flagNote, key)
	}
}

// flagOff turns the switch off with the flag, as an administrator does where no note says who
// set it.
func (a *Application) flagOff(connection string, r *v0_1.Recipient, email, key string) error {
	if err := a.SwitchOff(connection, r, email, key); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.closeByFlag(a.byEmailOrRecipient(connection, r, email), key, "", false)
}

// liftFlag takes off the flag that disables the account under key, as an administrator does,
// and says whether there was one.
func (a *Application) liftFlag(id, key string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byID(id)
	if acc == nil || !acc.flagged(key) {
		return false
	}
	delete(acc.flag, key)
	return true
}

// unseated says whether the application refuses the account every way in under key because it
// does not hold the switch on, where sign-in requires the seat the switch gives. The caller
// holds the lock.
func (a *Application) unseated(acc *account, key string) bool {
	return a.signInNeedsSeat && !acc.holds[key].Granted
}

// onlyTheSeatRefuses says whether the secret signs in but for the seat.
func (a *Application) onlyTheSeatRefuses(id, key, secret string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.byID(id)
	if acc == nil || acc.access[key] == nil || (a.gate != nil && acc.link != "" && a.gate.shutLink(acc.link, key)) {
		return false
	}
	return secret != "" && secret == acc.access[key].secret && a.unseated(acc, key)
}

// endSessions ends, under key, every session and the feed client's password, and destroys
// nothing the account holds. The caller holds the lock.
func (acc *account) endSessions(key string) {
	if ac := acc.access[key]; ac != nil {
		ac.sessions = map[string]bool{}
		ac.otherWorks = false
		ac.readerWorks = false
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
	ac.secret = acc.note(connection, r, withMade) + ac.secret
}

// note is what a mark, or a note beside a flag, holds: the connection, the recipient and, with
// withMade, whether the connection made the account.
func (acc *account) note(connection string, r *v0_1.Recipient, withMade bool) string {
	note := markPrefix(connection, r)
	if !withMade {
		return note
	}
	if acc.noteMade() {
		return note + markMade
	}
	return note + markOwn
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
	ac.secret = unmarked(ac.secret, connection, r)
	ac.other = unmarked(ac.other, connection, r)
}

// unmarked is the field without the connection's own mark for the recipient.
func unmarked(field, connection string, r *v0_1.Recipient) string {
	rest, ok := strings.CutPrefix(field, markPrefix(connection, r))
	if !ok {
		return field
	}
	if after, ok := strings.CutPrefix(rest, markMade); ok {
		return after
	}
	after, _ := strings.CutPrefix(rest, markOwn)
	return after
}

// markedAs reads, from the application alone, the mark the connection put on the account for
// the recipient, or its note beside a flag: whether there is one, and whether it says the connection made the account.
func (acc *account) markedAs(connection string, r *v0_1.Recipient) (found, made bool) {
	prefix := markPrefix(connection, r)
	notes := make([]string, 0, len(acc.access)+len(acc.flagNote))
	for _, ac := range acc.access {
		notes = append(notes, ac.secret)
	}
	for _, note := range acc.flagNote {
		notes = append(notes, note)
	}
	for _, note := range notes {
		if rest, ok := strings.CutPrefix(note, prefix); ok {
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
			if acc.sub != "" && a.subs[acc.sub] == k {
				delete(a.subs, acc.sub)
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
	a          *Application
	connection string
	// readsItsWays reads a switch from what closes its ways in. A connector with a fault that
	// leaves a way open, or with a switch that closes none, reads the entry it keeps.
	readsItsWays                 bool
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
	// flags makes the connector close the ways in with the application's flag that disables the
	// account, in place of a mark; bareFlags, where the application has no place for a note.
	flags, bareFlags, flagFirst bool
	// known says whether the connector knows a key of a kind of holder; nil knows every key.
	known func(kind, key string) bool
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
	if a.sawIdentity != nil {
		a.sawIdentity(r, id)
	}
	id.Email = a.address(id.Email)
	key := accountKey(c.connection, r)
	if acc, ok := a.accounts[key]; ok {
		if holdsSomething(entries) {
			acc.linkedSinceLoss = true
		}
		// The link is held, so the record is carried out on the linked account, whatever the
		// identity now resolves to.
		if a.rules.looksUpTheIdentityFirst {
			if other, held := a.emails[id.Email]; held && other != key {
				return applyloop.LinkResult{Link: applyloop.LinkedElsewhere}, nil
			}
		}
		unwritten := !a.writeIdentity(c.connection, r, acc, id)
		return applyloop.LinkResult{Link: applyloop.Linked, Unwritten: unwritten}, nil
	}
	// A record for a person that carries none of the identity items the manifest declares links
	// no account that no link names, and nothing is made for it.
	person := r.GetKind() == decode.RecipientPerson
	if person && id.Email == "" && id.OidcSubject == "" {
		if a.rules.failsWithoutEmail {
			return applyloop.LinkResult{}, errNoIdentity
		}
		if !a.rules.makesWithoutEmail {
			return applyloop.LinkResult{Link: applyloop.Unlinked}, nil
		}
	}
	subject := ""
	if id.OidcSubject != "" {
		subject = id.OidcIssuer + " " + id.OidcSubject
	}
	matches := a.matchesOf(c.connection, id.Email, subject)
	// Two or more accounts found, whether or not one of them is linked to another recipient, link
	// none; a connector that breaks the rule links the one a field the holder can set names.
	if (a.rules.linksOneOfTwo || a.rules.countsLooseMatches) && len(matches) == 1 && matches[0].loose {
		// It looks at the username only to tell two accounts from one, and links a lone one only
		// where a field nothing proves does not name it.
		matches = nil
	}
	if len(matches) >= 2 {
		if !a.rules.linksOneOfTwo || !matches[0].loose {
			return applyloop.LinkResult{Link: applyloop.Unlinked}, nil
		}
		matches = matches[:1]
	}
	if a.rules.unlinksWhatAForgetLeft && len(matches) == 1 && matches[0].detached {
		return applyloop.LinkResult{Link: applyloop.Unlinked}, nil
	}
	if len(matches) == 1 && matches[0].linkedKey != "" && matches[0].linkedKey != key {
		return applyloop.LinkResult{Link: applyloop.LinkedElsewhere}, nil
	}
	// Nothing is linked without something held, also when an account made by hand carries
	// the identity.
	if !holdsSomething(entries) {
		return applyloop.LinkResult{Link: applyloop.Unlinked}, nil
	}
	if len(matches) == 1 && matches[0].handmadeAt != "" {
		made := matches[0].acc
		delete(matches[0].group, matches[0].handmadeAt)
		made.link = key
		made.linkedSinceLoss = true
		made.notesOnlyInStore = a.notesOnlyInStore
		// An account the connection made before and found again is written to as one it
		// made: it holds what the record carries.
		if found, byUs := made.markedAs(c.connection, r); found && byUs {
			made.wroteEmail, made.wroteSub = made.email, subject
		}
		if subject != "" {
			made.sub = subject
		}
		a.accounts[key] = made
		if id.Email != "" {
			a.emails[id.Email] = key
		}
		if subject != "" {
			a.subs[subject] = key
		}
		return applyloop.LinkResult{Link: applyloop.Linked}, nil
	}
	// The application refuses a second account under a username another account holds, and the
	// connector then links nothing and changes nothing of the account that holds it.
	if id.Email != "" && !a.rules.usernamesNotUnique && a.usernameTaken(id.Email) {
		return applyloop.LinkResult{Link: applyloop.Unlinked}, nil
	}
	// The application refuses a new account under the address of one that was deleted.
	if id.Email != "" && a.reserved[id.Email] {
		return applyloop.LinkResult{Link: applyloop.Unlinked}, nil
	}
	a.accounts[key] = &account{id: token("account"), link: key, made: true, noted: true, linkedSinceLoss: true, notesOnlyInStore: a.notesOnlyInStore, email: id.Email, sub: subject, wroteEmail: id.Email, wroteSub: subject, emailConfirmed: true, username: id.Email, holds: map[string]decode.Entry{}, extra: map[string]int64{}}
	if id.Email != "" {
		a.emails[id.Email] = key
	}
	if subject != "" {
		a.subs[subject] = key
	}
	return applyloop.LinkResult{Link: applyloop.Linked}, nil
}

// writeIdentity replaces, on an account the connection made that is no administrator's, the
// address and the provider identity the connector wrote there with the ones the record
// carries (spec/obligations.md, "An account a connector makes"). A value it did not write
// stays, and so does every account it did not make. It returns false where the application
// refuses a new value because another account holds it: nothing of that account changes.
// The caller holds the lock.
func (a *Application) writeIdentity(connection string, r *v0_1.Recipient, acc *account, id applyloop.Identity) bool {
	made := acc.noteMade()
	if acc.noteLost {
		if found, marked := acc.markedAs(connection, r); found {
			made = marked
		}
	}
	if !made || acc.admin || a.rules.keepsTheOldIdentity {
		return true
	}
	key, written := accountKey(connection, r), true
	if id.Email != "" && acc.email != id.Email && acc.email == acc.wroteEmail {
		if other, held := a.emails[id.Email]; (held && other != key) || a.handmade[handmadeKey(connection, id.Email)] != nil {
			written = false
		} else {
			if a.emails[acc.email] == key {
				delete(a.emails, acc.email)
			}
			acc.email, acc.wroteEmail, a.emails[id.Email] = id.Email, id.Email, key
		}
	}
	if subject := id.OidcIssuer + " " + id.OidcSubject; id.OidcSubject != "" && acc.sub != subject && acc.sub == acc.wroteSub {
		if other, held := a.subs[subject]; held && other != key {
			written = false
		} else {
			if a.subs[acc.sub] == key {
				delete(a.subs, acc.sub)
			}
			acc.sub, acc.wroteSub, a.subs[subject] = subject, subject, key
		}
	}
	return written
}

func (c connected) Carry(_ context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	a := c.a
	a.mu.Lock()
	defer a.mu.Unlock()
	acc := a.accounts[accountKey(c.connection, r)]
	if acc == nil {
		return 0, errNoAccount
	}
	// An entry whose key the connector does not know is one it cannot carry out.
	if c.known != nil && !c.known(r.GetKind(), e.Key) {
		return 0, errUnknownKey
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
		// The notices of what only the switch lets the person read stop with it, and are sent
		// again when it comes back on.
		if acc.quiet == nil {
			acc.quiet = map[string]bool{}
		}
		acc.quiet[e.Key] = !e.Granted && !a.rules.noticesGoOn
		if e.Granted {
			// Coming back on takes off the connection's own mark and nothing else.
			if acc.notesOnlyInStore && !c.liftsWithoutCopying {
				// Before the mark comes off, its note goes into the link.
				if found, made := acc.markedAs(c.connection, r); found {
					acc.noted = made
				}
			}
			acc.liftMark(e.Key, c.connection, r)
			// A flag with a note comes off where the note names the connector, and a bare flag
			// whoever set it.
			if c.flags {
				acc.openByFlag(e.Key, c.connection, r, c.bareFlags)
			}
		} else {
			if !c.keepsSessions {
				acc.endSessions(e.Key)
			}
			if c.flags {
				note := ""
				if !c.bareFlags {
					note = acc.note(c.connection, r, !c.marksWithoutMade)
				}
				if err := a.closeByFlag(acc, e.Key, note, c.flagFirst); err != nil {
					return 0, err
				}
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
			// A switch that closes ways in reads off only while the mark it closes them with is
			// there and every way in is closed (spec/obligations.md, "A switch entry"): an
			// administrator who sets a new password opens one, and the switch reads on until a
			// record with the switch off closes it. An account that was issued no way in has none
			// for the mark to close, and reads as the application holds it.
			switch ac := acc.access[k.Key]; {
			case k.Kind != decode.KindSwitch || e.Granted || ac == nil:
			case c.flags:
				counts.Granted = !(acc.flagged(k.Key) && (c.bareFlags || strings.HasPrefix(acc.flagNote[k.Key], markPrefix(c.connection, r))))
			case c.readsItsWays:
				counts.Granted = !ac.closed(markPrefix(c.connection, r))
			}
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
	if acc != nil && acc.notesOnlyInStore && acc.noteLost && !acc.linkedSinceLoss && (a.onForget == decode.OnForgetUnlink || ignoresTheMark) {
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
	// An administrator's account that is the person's own keeps what the connection gave it
	// whose end would close a way in, until a person has taken the role off it. The rest of
	// the forget is carried out at once, the link is kept, and no answer is given until then.
	if acc.admin {
		kept := map[string]decode.Entry{}
		for k, e := range acc.holds {
			if e.Granted && acc.holdsAWayIn(k) {
				kept[k] = e
			}
		}
		if len(kept) > 0 {
			for k := range acc.access {
				acc.liftMark(k, connection, r)
			}
			acc.holds, acc.quiet = kept, nil
			return errAdministrator
		}
	}
	if a.rules.handsOverByAPerson && made && a.onForget != decode.OnForgetDetach && a.sharesAThing(acc.id) {
		return errAdministrator
	}
	if acc.email != "" && a.emails[acc.email] == key {
		delete(a.emails, acc.email)
	}
	if acc.sub != "" && a.subs[acc.sub] == key {
		delete(a.subs, acc.sub)
	}
	delete(a.accounts, key)
	value := a.onForget
	if value == "" {
		value = decode.OnForgetDelete
	}
	// detach leaves the account without the person's identity and lets nobody in.
	detach := func() {
		if quirk != quirkKeepsTheIdentity {
			acc.email, acc.username, acc.pending, acc.sub = "", "", "", ""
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
		// The account and what it holds in the person's name are gone.
		a.removeThingsOf(acc.id, false)
	case made && value == decode.OnForgetDetach:
		// The account stays, and nobody signs in to it, with no identity.
		detach()
		a.removeThingsOf(acc.id, true)
	default:
		// The person's own account, and an account the connection made under `unlink`, stay as
		// they were with what the connection put in place taken off: the mark is lifted, and
		// what the connection gave, the switches it held on, ends.
		if quirk != quirkKeepsTheLocks {
			for k := range acc.access {
				acc.liftMark(k, connection, r)
				if acc.flag[k] || acc.flagNote[k] != "" {
					acc.openByFlag(k, connection, r, acc.flagNote[k] == "")
				}
			}
		}
		acc.holds, acc.quiet = map[string]decode.Entry{}, nil
		a.detached[key] = acc
	}
	// An application that keeps the address of an account it deleted refuses a new account under it.
	if _, kept := a.detached[key]; !kept && a.rules.keepsADeletedAddress && acc.email != "" {
		a.reserved[acc.email] = true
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
	return a.AccountStateOf(id, "")
}

// AccountStateOf is AccountState for the person's address email: an account that holds
// another address and no provider identity is anonymous. An empty email takes any address.
func (a *Application) AccountStateOf(id, email string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	email = a.address(email)
	for _, group := range []map[string]*account{a.accounts, a.handmade, a.detached} {
		for _, acc := range group {
			if acc.id == id {
				if (acc.sub == "" && acc.email == "") || (email != "" && acc.email != "" && acc.email != email) {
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
	errNoIdentity    = fixtureError("the record carries none of the identity items the manifest declares")
	errUnknownKey    = fixtureError("the connector does not know the entry's key")
	errAdministrator = fixtureError("the account holds the role of an administrator of the application, and carrying the entry out would end a way into it")
)
