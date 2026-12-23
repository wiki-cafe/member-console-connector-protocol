// SPDX-License-Identifier: Apache-2.0

// Package gate holds the sidecar's conformance gate: a connector's own code that does
// only what the local interface gives it, and the test that runs the conformance
// suite's core against the sidecar in front of it, under each transport.
//
// The stub is a test double for the sidecar's own gate, and not a starting point for a
// connector. It keeps accounts in memory, one for each recipient a record gives
// something to hold, and the gate's test answers the suite's requests from that memory,
// through a driver program, so no real application is ever made to hold, refuse or count
// anything. A connector's code makes its application do those things. It imports no
// signing code and no Protobuf runtime; it reads and writes the JSON of the local interface.
package gate

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"sync"
)

// Stub is the connector's own code behind the sidecar.
type Stub struct {
	mu       sync.Mutex
	accounts map[string]*account
	emails   map[string]string // email -> account key
	// handmade holds the accounts made by hand, by email, which no record linked.
	handmade map[string]*account
	// detached holds, by recipient, the accounts a forget left in the application: the one the
	// stub made, without its email address and closed (the gate's manifest declares
	// `detach`), and one made by hand, given back to the person.
	detached map[string]*account
	refused  map[string]bool
	// things are what the accounts hold, and shares names, by recipient, the account a driver
	// put things into.
	things []*thing
	shares map[string]string
}

// thing is something an account holds: its own, or one it shares with another.
type thing struct {
	of     string
	shared bool
	with   string
	gone   bool
}

type account struct {
	// id is the stub's own identifier of the account, which a person with access finds it
	// by when it carries no email address.
	id string
	// name is the username the stub knows the account by, which nothing finds it by.
	name string
	// made is set for an account the stub made when a record gave something to hold, and
	// not for one an administrator made by hand and a record linked by its email.
	made  bool
	email string
	holds map[string]entry
	// quiet holds the keys whose switch is off, for which no notice is sent.
	quiet map[string]bool
	// access holds, for each key, the ways to act through it that the stub issued.
	access map[string]*access
}

// access is the person's own secret, the sessions in use, and whether the stub still
// accepts the password. A switch going off ends the sessions and the password, which are
// what the person holds through the switch, and destroys nothing the account holds.
type access struct {
	secret        string
	sessions      map[string]bool
	passwordWorks bool
	// other is a way in besides the sign-in and the sessions, a feed client's password,
	// which the stub accepts for the act until a switch going off ends it.
	other      string
	otherWorks bool
	// reader is a second such way in, a reading application's password.
	reader      string
	readerWorks bool
}

type entry struct {
	kind    string
	granted bool
	limit   int64
}

// NewStub returns a stub with no account.
func NewStub() *Stub {
	return &Stub{accounts: map[string]*account{}, emails: map[string]string{}, handmade: map[string]*account{}, detached: map[string]*account{}, refused: map[string]bool{}}
}

// The keys the gate's manifest declares: an entry with another is one the code cannot carry
// out.
var knownKeys = map[string]bool{"refapp_editing": true, "refapp_hosting": true, "refapp_sites": true}

// address is an address as the stub compares it: the ASCII letters in lower case.
func address(s string) string {
	out := []byte(s)
	for i, c := range out {
		if c >= 'A' && c <= 'Z' {
			out[i] = c + 'a' - 'A'
		}
	}
	return string(out)
}

// The JSON the local interface carries, as much of it as the stub reads and writes. A
// 64-bit number is a string, as on the wire.
type (
	recipientJSON struct {
		Kind string `json:"kind"`
		ID   string `json:"id"`
	}
	entryJSON struct {
		Kind    string  `json:"kind"`
		Key     string  `json:"key"`
		Granted *bool   `json:"granted,omitempty"`
		Limit   *string `json:"limit,omitempty"`
	}
	recordJSON struct {
		Recipient    recipientJSON `json:"recipient"`
		Email        string        `json:"email"`
		Entitlements []entryJSON   `json:"entitlements"`
	}
	reportedJSON struct {
		Key          string  `json:"key"`
		Granted      *bool   `json:"granted,omitempty"`
		Limit        *string `json:"limit,omitempty"`
		Held         *string `json:"held,omitempty"`
		Restricted   *string `json:"restricted,omitempty"`
		Locked       *string `json:"locked,omitempty"`
		BeforeDelete *string `json:"before_delete,omitempty"`
		Moved        *string `json:"moved,omitempty"`
	}
	resultJSON struct {
		Outcome      string         `json:"outcome"`
		NextAction   string         `json:"next_action,omitempty"`
		Entitlements []reportedJSON `json:"entitlements,omitempty"`
	}
	itemJSON struct {
		Recipient    recipientJSON  `json:"recipient"`
		Entitlements []reportedJSON `json:"entitlements"`
	}
	forgetJSON struct {
		Recipient recipientJSON `json:"recipient"`
	}
)

// limit reports a limit and what is held behind it: the application holds no things
// behind a limit, and says so with 0, not by leaving the counts out.
func (r *reportedJSON) limit(n int64) {
	r.Limit, r.Held, r.Restricted, r.Locked, r.BeforeDelete = num(n), num(0), num(0), num(0), num(0)
}

func keyOf(r recipientJSON) string { return r.Kind + "/" + r.ID }

func num(n int64) *string { s := strconv.FormatInt(n, 10); return &s }

// Handler serves the three paths the sidecar calls: /records, /counts and /forget.
func (s *Stub) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /records", func(w http.ResponseWriter, r *http.Request) {
		var rec recordJSON
		if !read(w, r, &rec) {
			return
		}
		write(w, s.records(rec))
	})
	mux.HandleFunc("POST /counts", func(w http.ResponseWriter, r *http.Request) {
		var it itemJSON
		if !read(w, r, &it) {
			return
		}
		write(w, s.counts(it))
	})
	mux.HandleFunc("POST /forget", func(w http.ResponseWriter, r *http.Request) {
		var f forgetJSON
		if !read(w, r, &f) {
			return
		}
		s.forget(f.Recipient)
		write(w, map[string]string{"outcome": "forgotten"})
	})
	return mux
}

func read(w http.ResponseWriter, r *http.Request, into any) bool {
	// Every call names the connection, which a mark the code puts on an account names.
	if r.Header.Get("Membcons-Connection-Id") == "" {
		http.Error(w, "no connection identifier", http.StatusBadRequest)
		return false
	}
	raw, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(raw, into); err != nil {
		http.Error(w, "not JSON", http.StatusBadRequest)
		return false
	}
	return true
}

func write(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func entryOf(e entryJSON) entry {
	out := entry{kind: e.Kind}
	if e.Granted != nil {
		out.granted = *e.Granted
	}
	if e.Limit != nil {
		out.limit, _ = strconv.ParseInt(*e.Limit, 10, 64)
	}
	return out
}

func holdsSomething(es []entryJSON) bool {
	for _, e := range es {
		if x := entryOf(e); (x.kind == "switch" && x.granted) || (x.kind == "limit" && x.limit > 0) {
			return true
		}
	}
	return false
}

func (s *Stub) records(rec recordJSON) resultJSON {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec.Email = address(rec.Email)
	key := keyOf(rec.Recipient)
	acc := s.accounts[key]
	// A changed address reaches the account the stub made, unless another account holds it:
	// the entries are then carried out and the record is answered `failed`.
	unwritten := false
	if acc != nil && acc.made && rec.Email != "" && acc.email != rec.Email {
		if other, ok := s.emails[rec.Email]; (ok && other != key) || s.handmade[rec.Email] != nil {
			unwritten = true
		} else {
			delete(s.emails, acc.email)
			acc.email, s.emails[rec.Email] = rec.Email, key
		}
	}
	if acc == nil {
		// A record for a person that carries no email, the only identity item the manifest
		// declares, links no account and makes none.
		if rec.Recipient.Kind == "person" && rec.Email == "" {
			return resultJSON{Outcome: "unlinked"}
		}
		if other, ok := s.emails[rec.Email]; ok && rec.Email != "" && other != key {
			return resultJSON{Outcome: "linked_elsewhere"}
		}
		if !holdsSomething(rec.Entitlements) {
			return resultJSON{Outcome: "unlinked"}
		}
		// A record that gives something to hold links an account made by hand under the
		// identity it carries.
		if made := s.handmade[rec.Email]; rec.Email != "" && made != nil {
			delete(s.handmade, rec.Email)
			acc = made
		} else {
			acc = &account{id: token("account"), name: rec.Email, made: true, email: rec.Email, holds: map[string]entry{}}
		}
		s.accounts[key] = acc
		if rec.Email != "" {
			s.emails[rec.Email] = key
		}
	}
	out := resultJSON{Outcome: "applied"}
	if unwritten {
		out.Outcome = "failed"
	}
	for _, e := range rec.Entitlements {
		x := entryOf(e)
		if !knownKeys[e.Key] {
			out.Outcome = "failed"
			continue
		}
		old, had := acc.holds[e.Key]
		if s.refused[e.Key] {
			// The application cannot hold the entry. The others are carried out all the
			// same, the record is answered `failed`, and the answer reports what the
			// application holds under this key.
			out.Outcome = "failed"
			if !had {
				old = entry{kind: x.kind}
			}
			out.Entitlements = append(out.Entitlements, reported(e.Key, old, 0))
			continue
		}
		acc.holds[e.Key] = x
		if x.kind == "switch" {
			if acc.quiet == nil {
				acc.quiet = map[string]bool{}
			}
			acc.quiet[e.Key] = !x.granted
			if ac := acc.access[e.Key]; ac != nil {
				if x.granted {
					ac.passwordWorks = true
				} else {
					ac.sessions, ac.passwordWorks, ac.otherWorks, ac.readerWorks = map[string]bool{}, false, false, false
				}
			}
		}
		var moved int64
		if x.kind == "switch" && (!had || old.granted != x.granted) {
			moved = 1
		}
		out.Entitlements = append(out.Entitlements, reported(e.Key, x, moved))
	}
	return out
}

// reported is what an answer to a record says of one key: what the application holds
// under it, and how many things carrying its entry out moved.
func reported(key string, x entry, moved int64) reportedJSON {
	rep := reportedJSON{Key: key, Moved: num(moved)}
	if x.kind == "switch" {
		g := x.granted
		rep.Granted = &g
	} else {
		rep.limit(x.limit)
	}
	return rep
}

func (s *Stub) counts(it itemJSON) itemJSON {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc := s.accounts[keyOf(it.Recipient)]
	out := itemJSON{Recipient: it.Recipient}
	for _, k := range it.Entitlements {
		var e entry
		if acc != nil {
			e = acc.holds[k.Key]
		}
		rep := reportedJSON{Key: k.Key}
		if e.kind == "limit" {
			rep.limit(e.limit)
		} else {
			g := e.granted
			rep.Granted = &g
			// A key the application never held reads as a limit of 0 too, so the
			// answer carries both for a key it cannot tell the kind of.
			if e.kind == "" {
				rep.limit(0)
			}
		}
		out.Entitlements = append(out.Entitlements, rep)
	}
	return out
}

func (s *Stub) forget(r recipientJSON) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := keyOf(r)
	acc := s.accounts[key]
	if acc == nil {
		return
	}
	if acc.email != "" && s.emails[acc.email] == key {
		delete(s.emails, acc.email)
	}
	delete(s.accounts, key)
	if acc.made {
		// The gate's manifest declares `detach`: the account stays without the person's
		// email address, and nobody signs in to it. What only the person reached is deleted,
		// and what another account shares stays.
		for _, x := range s.things {
			if x.of == acc.id && !x.shared {
				x.gone = true
			}
		}
		acc.email = ""
		for _, ac := range acc.access {
			ac.sessions, ac.passwordWorks, ac.otherWorks, ac.readerWorks = map[string]bool{}, false, false, false
		}
	} else {
		// An account the stub did not make is the person's own again: the lock a switch going
		// off put in place is lifted, and what the stub gave, the switches it held on, ends.
		for _, ac := range acc.access {
			ac.passwordWorks = true
		}
		acc.holds, acc.quiet = map[string]entry{}, nil
	}
	s.detached[key] = acc
}

// RefuseEntry makes the application refuse to hold any entry under key.
func (s *Stub) RefuseEntry(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refused[key] = true
}

// AllowEntries ends every refusal.
func (s *Stub) AllowEntries() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refused = map[string]bool{}
}

// find returns the account a person with access to the application finds: the one that
// carries the email, and for a recipient whose record carried none, the one made for the
// recipient. The caller holds the lock.
func (s *Stub) find(kind, id, email string) *account {
	email = address(email)
	if email != "" {
		if k, ok := s.emails[email]; ok {
			return s.accounts[k]
		}
		if acc := s.handmade[email]; acc != nil {
			return acc
		}
		return s.detached[kind+"/"+id]
	}
	if acc := s.accounts[kind+"/"+id]; acc != nil {
		return acc
	}
	return s.detached[kind+"/"+id]
}

// MakeAccount makes an account by hand under the email, as the application's
// administrator would, with the switch under key on, and links it to no recipient. It
// returns false when the stub already holds an account under the email.
func (s *Stub) MakeAccount(email, key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	email = address(email)
	if _, ok := s.emails[email]; ok || email == "" || s.handmade[email] != nil {
		return false
	}
	s.handmade[email] = &account{id: token("account"), name: email, email: email, holds: map[string]entry{key: {kind: "switch", granted: true}}}
	return true
}

// GiveAccount makes an account under the email with the switch under key on and links it to
// the recipient, as an operator who gives a person an account does. It returns false when
// the stub already holds an account under the email.
func (s *Stub) GiveAccount(kind, id, email, key string) bool {
	if !s.MakeAccount(email, key) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	email = address(email)
	k := kind + "/" + id
	s.accounts[k], s.emails[email] = s.handmade[email], k
	delete(s.handmade, email)
	return true
}

// SwitchOff turns a switch off in the application, as a person with access to it can,
// without a record.
func (s *Stub) SwitchOff(kind, id, email, key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if acc := s.find(kind, id, email); acc != nil {
		acc.holds[key] = entry{kind: "switch"}
	}
}

// Held counts the things the application holds for a recipient under a key: the account
// the key made, whether its switch is on or off. It never shows whether the switch is on.
// The application holds no things behind a limit, and a key the account holds nothing for
// made nothing.
func (s *Stub) Held(kind, id, email, key string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if acc := s.find(kind, id, email); acc != nil {
		if e, ok := acc.holds[key]; ok && e.kind == "switch" {
			return 1
		}
	}
	return 0
}

func token(name string) string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return name + "-" + hex.EncodeToString(b)
}

// OpenAccess issues the person's own secret and a session for the recipient's account through the key,
// while the switch is on. It returns nothing when the stub holds no such account or the
// switch is not on.
func (s *Stub) OpenAccess(kind, id, email, key string) (secret, session string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc := s.find(kind, id, email)
	if acc == nil {
		return "", "", false
	}
	if e, held := acc.holds[key]; !held || e.kind != "switch" || !e.granted {
		return "", "", false
	}
	if acc.access == nil {
		acc.access = map[string]*access{}
	}
	ac := acc.access[key]
	if ac == nil {
		ac = &access{secret: token("secret"), sessions: map[string]bool{}, passwordWorks: true}
		acc.access[key] = ac
	}
	if ac.other == "" {
		ac.other = token("feed")
	}
	ac.otherWorks = true
	if ac.reader == "" {
		ac.reader = token("reader")
	}
	ac.readerWorks = true
	session = token("session")
	ac.sessions[session] = true
	return ac.secret, session, true
}

// byID returns the account the stub's own identifier names, wherever the stub holds it:
// linked, made by hand, or left in the application by a forget. A person with access finds
// the account this way once a forget has taken the email address off. The caller holds the
// lock.
func (s *Stub) byID(accountID string) *account {
	if accountID == "" {
		return nil
	}
	for _, group := range []map[string]*account{s.accounts, s.handmade, s.detached} {
		for _, acc := range group {
			if acc.id == accountID {
				return acc
			}
		}
	}
	return nil
}

// ActWithOther does the act the switch allows with the feed client's password OpenAccess
// issued, for the account the stub's own identifier names, and reports it and whether the
// stub issued one.
func (s *Stub) ActWithOther(accountID, key string) (worked bool, issued bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc := s.byID(accountID)
	if acc == nil || acc.access[key] == nil || acc.access[key].other == "" {
		return false, false
	}
	return acc.access[key].otherWorks, true
}

// ActWithReader does the act the switch allows with the reading application's password, as
// ActWithOther does with the feed client's.
func (s *Stub) ActWithReader(accountID, key string) (worked bool, issued bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc := s.byID(accountID)
	if acc == nil || acc.access[key] == nil || acc.access[key].reader == "" {
		return false, false
	}
	return acc.access[key].readerWorks, true
}

// Rename gives the account the stub's own identifier names another username, as its holder
// does, and returns the one it had.
func (s *Stub) Rename(accountID, name string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc := s.byID(accountID)
	if acc == nil {
		return "", false
	}
	was := acc.name
	if was == "" {
		was = acc.id
	}
	acc.name = name
	return was, true
}

// Act does the act the switch allows, with a session the stub issued and has not ended, for
// the account the stub's own identifier names.
func (s *Stub) Act(accountID, key, session string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc := s.byID(accountID)
	return acc != nil && acc.access[key] != nil && acc.access[key].sessions[session]
}

// SignIn signs in anew through the key to the account the stub's own identifier names, with
// the person's own secret, and returns a new session, or nothing when the stub refuses it.
func (s *Stub) SignIn(accountID, key, secret string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc := s.byID(accountID)
	if acc == nil || acc.access[key] == nil {
		return "", false
	}
	ac := acc.access[key]
	if !ac.passwordWorks || secret == "" || secret != ac.secret {
		return "", false
	}
	session := token("session")
	ac.sessions[session] = true
	return session, true
}

// ReplaceSecret replaces the own secret of the account the stub's own identifier names, as the
// application's administrator or the person replaces it, and returns the new one. A sign-in the stub refuses while the
// switch is off stays refused until the switch is on.
func (s *Stub) ReplaceSecret(accountID, key string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc := s.byID(accountID)
	if acc == nil || acc.access[key] == nil {
		return "", false
	}
	acc.access[key].secret = token("secret")
	return acc.access[key].secret, true
}

// AccountID returns the stub's own identifier of the account a person with access finds.
func (s *Stub) AccountID(kind, id, email string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if acc := s.find(kind, id, email); acc != nil {
		return acc.id, true
	}
	return "", false
}

// AccountState says whether the stub holds the account with the identifier, and whether it
// still carries the person's email address: gone, identified or anonymous.
func (s *Stub) AccountState(accountID, email string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, group := range []map[string]*account{s.accounts, s.handmade, s.detached} {
		for _, acc := range group {
			if acc.id == accountID {
				if acc.email == "" || (email != "" && acc.email != address(email)) {
					return "anonymous"
				}
				return "identified"
			}
		}
	}
	return "gone"
}

// ShareThings puts into the account a person with access finds one thing only its person
// reaches and one shared with the other recipient's account.
func (s *Stub) ShareThings(kind, id, email, otherID, otherEmail string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, with := s.find(kind, id, email), s.find(kind, otherID, otherEmail)
	if acc == nil || with == nil {
		return false
	}
	if s.shares == nil {
		s.shares = map[string]string{}
	}
	s.shares[kind+"/"+id] = acc.id
	s.things = append(s.things, &thing{of: acc.id}, &thing{of: acc.id, shared: true, with: with.id})
	return true
}

// LookAtThings says of the two things whether each is gone, closed to the other account or
// open to it.
func (s *Stub) LookAtThings(kind, id string) (private, shared string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	private, shared = "gone", "gone"
	for _, x := range s.things {
		if x.of != s.shares[kind+"/"+id] || x.gone {
			continue
		}
		if x.shared {
			shared = "open"
		} else {
			private = "closed"
		}
	}
	return private, shared
}

// Notices says whether the stub sends the person a notice of what only the switch under key
// lets them read.
func (s *Stub) Notices(kind, id, email, key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc := s.find(kind, id, email)
	return acc != nil && !acc.quiet[key]
}
