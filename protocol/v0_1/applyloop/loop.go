// SPDX-License-Identifier: Apache-2.0

// Package applyloop carries out the records of protocol 0.1 for a connector, and
// answers them. It exists once per protocol version, under the version's package,
// and takes the version constant it needs from that package (design.md, ruling 44).
//
// The loop carries out one recipient's records one at a time, across every process
// that shares the Store it is given (ruling 60). It carries out every entry that can
// be and undoes none, keeps the highest generation begun and the highest carried out
// whole per recipient, answers `stale` for anything below the first, `conflict` for
// the second under another hash, and `failed` for a record not carried out whole. A
// repeated push is carried out again and never answered from a stored result. It
// keeps the identifiers a forget removed, so a later record naming one is answered
// `forgotten` with nothing passed to the connector's code. A record for a recipient
// the specification reserves for tests is read like any other and carried out in
// the store instead of the application (ruling 56).
//
// A key an earlier record listed for a recipient and a later record omits is not
// held (spec/obligations.md): the loop carries it out as a switch off or a limit of 0
// with no step, and reports it in the answer and the read-back. A key counts as
// declared once a record for that kind of holder, person or workspace, has listed it,
// for every recipient of that kind and kept in the store; a key no record for the
// kind has listed is left alone.
//
// Every answer and every read-back item names the highest generation begun as
// `begun_generation`, never below `applied_generation`, which keeps naming the
// highest carried out whole (ruling 84). A `stale` answer's `begun_generation` is
// above the pushed generation, since `stale` is decided from the highest begun.
package applyloop

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"google.golang.org/protobuf/proto"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/reserved"
	"membcons.dev/connector/sign"
)

// Version is the protocol version the loop answers in.
const Version = v0_1.Version

// The identifiers the specification reserves for tests (spec/reservations.md). No
// console gives a recipient any of them.
const (
	ReservedPerson       = reserved.PersonID
	ReservedWorkspace    = reserved.WorkspaceID
	ReservedOrganization = reserved.OrganizationID
)

// ErrBadPosition is what a Store's List returns for a position it did not make; the
// loop refuses the read-back cursor that carried it.
var ErrBadPosition = errors.New("applyloop: the store's position is not one it made")

var errBadPosition = ErrBadPosition

// Link is what the application says of the account a recipient's identity resolves to.
type Link int

const (
	// Linked: the recipient has an account the connector may change.
	Linked Link = iota
	// Unlinked: no account in the application is linked to the recipient yet, also when
	// one exists under its identity and the record holds nothing that links it.
	Unlinked
	// LinkedElsewhere: the identity resolves to an account linked to another recipient.
	LinkedElsewhere
)

// LinkResult is the answer of Application.Link.
type LinkResult struct {
	Link Link
	// NextAction is `sign_in` when the member signs in to the application with the
	// identity the record carries and an application that makes accounts at first
	// sign-in makes the account then. It is read for Unlinked only.
	NextAction string
}

// Identity is what a record says of the person, passed to Application.Link and kept
// nowhere by the loop.
type Identity struct {
	Email       string
	OidcIssuer  string
	OidcSubject string
}

// Application is the connector's code: its write to the application and its read
// from it. The loop calls it for no reserved recipient.
type Application interface {
	// Link resolves the recipient's account by the identity the record carries. It
	// links an account only where the record holds a switch that is on or a limit above
	// 0 that names no `through` key (connector-obligations).
	Link(ctx context.Context, r *v0_1.Recipient, id Identity, entries []decode.Entry) (LinkResult, error)
	// Carry carries out one entry for a linked recipient, and returns how many things
	// it moved. An error says this entry was not carried out; the loop carries out the
	// others.
	Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (moved int64, err error)
	// Read reports what the application holds for the recipient under each key, in the
	// order of keys.
	Read(ctx context.Context, r *v0_1.Recipient, keys []KeyRef) ([]EntryCounts, error)
	// Forget does what the manifest's `on_forget` value requires for the recipient and
	// returns nil only once it is done. An error gives no answer: the console sends the
	// forget again.
	Forget(ctx context.Context, r *v0_1.Recipient) error
}

// Config is what a Loop is built from.
type Config struct {
	Store Store
	App   Application
	// Declared returns the steps the connector's manifest declares, for reading a
	// limit entry. It is called for each record.
	Declared func() decode.Declared
	// MaxPage is the manifest's `max_read_back_page`, the most items a read-back page
	// holds and the size of a page asked with no limit. It defaults to 500.
	MaxPage int
}

// Loop is the apply loop of one connector.
type Loop struct {
	cfg Config
}

// New returns a Loop.
func New(cfg Config) *Loop {
	if cfg.MaxPage <= 0 {
		cfg.MaxPage = 500
	}
	return &Loop{cfg: cfg}
}

// Answer is the answer to an apply.
type Answer struct {
	Outcome string
	// NextAction is `sign_in` or "": it is set for `unlinked` alone.
	NextAction        string
	Recipient         *v0_1.Recipient
	AppliedGeneration int64
	// BegunGeneration is the highest generation begun for the recipient, carried out
	// whole or not: never below AppliedGeneration, and 0 when none was begun.
	BegunGeneration    int64
	AppliedContentHash string
	Entries            []*v0_1.ReportedEntry
}

func isReserved(r *v0_1.Recipient) bool {
	switch r.GetKind() {
	case decode.RecipientPerson:
		return r.GetId() == ReservedPerson
	case decode.RecipientWorkspace:
		return r.GetId() == ReservedWorkspace
	}
	return false
}

func keyOf(r *v0_1.Recipient) Key { return Key{Kind: r.GetKind(), ID: r.GetId()} }

func recipientOf(k Key, s State) *v0_1.Recipient {
	return &v0_1.Recipient{Kind: k.Kind, Id: k.ID, OrganizationId: s.OrganizationID}
}

func keysOfEntries(entries []decode.Entry) []KeyRef {
	out := make([]KeyRef, len(entries))
	for i, e := range entries {
		out[i] = KeyRef{Kind: e.Kind, Key: e.Key}
	}
	return out
}

// withOmitted returns entries and, after them, an entry for each kept key the record
// does not list: a switch that is off, or a limit of 0 with no step.
func withOmitted(entries []decode.Entry, kept []KeyRef) []decode.Entry {
	listed := make(map[string]bool, len(entries))
	for _, e := range entries {
		listed[e.Key] = true
	}
	out := append([]decode.Entry(nil), entries...)
	for _, k := range kept {
		if !listed[k.Key] {
			out = append(out, decode.Entry{Kind: k.Kind, Key: k.Key})
		}
	}
	return out
}

func (s State) answer(outcome string, r *v0_1.Recipient) Answer {
	return Answer{Outcome: outcome, Recipient: r, AppliedGeneration: s.Whole, BegunGeneration: s.Begun, AppliedContentHash: s.WholeHash}
}

// Apply carries out a record and answers it. A record the connector refuses
// (decode.CheckRecord) comes back as a *decode.Refusal and nothing is carried out;
// any other error is a failure of the store, and gives no answer, so the push is
// sent again.
func (l *Loop) Apply(ctx context.Context, rec *v0_1.Record) (Answer, error) {
	var declared decode.Declared
	if l.cfg.Declared != nil {
		declared = l.cfg.Declared()
	}
	read, ref := decode.ReadRecord(rec, declared)
	if ref != nil {
		return Answer{}, ref
	}
	k := keyOf(read.Recipient)
	unlock, err := l.cfg.Store.Lock(ctx, k)
	if err != nil {
		return Answer{}, err
	}
	defer unlock()
	st, err := l.cfg.Store.Load(ctx, k)
	if err != nil {
		return Answer{}, err
	}
	who := read.Recipient
	switch {
	case st.Forgotten:
		// A forgotten identifier is answered `forgotten` and nothing is carried out.
		return Answer{Outcome: decode.OutcomeForgotten, Recipient: who}, nil
	case read.Generation < st.Begun:
		return st.answer(decode.OutcomeStale, who), nil
	case read.Generation == st.Whole && read.ContentHash != "" && st.WholeHash != "" && read.ContentHash != st.WholeHash:
		return st.answer(decode.OutcomeConflict, who), nil
	}
	declaredKeys, err := l.cfg.Store.AddDeclared(ctx, k.Kind, keysOfEntries(read.Entries))
	if err != nil {
		return Answer{}, err
	}
	if isReserved(who) {
		return l.applyReserved(ctx, k, st, read, declaredKeys)
	}
	link, err := l.cfg.App.Link(ctx, who, identityOf(rec), read.Entries)
	if err != nil {
		// Nothing was carried out and nothing the store knows has changed.
		return st.answerBelow(decode.OutcomeFailed, who, read.Generation), nil
	}
	switch link.Link {
	case Unlinked:
		a, err := l.notHeld(ctx, k, st, read, decode.OutcomeUnlinked)
		a.NextAction = decode.ReadNextAction(link.NextAction)
		return a, err
	case LinkedElsewhere:
		a, err := l.notHeld(ctx, k, st, read, decode.OutcomeLinkedElsewhere)
		a.Entries = BuildCounts(align(keysOfEntries(read.Entries), nil), true)
		return a, err
	}
	// The generation is begun before any entry is carried out, and it stays begun
	// whatever happens next.
	st.Begun = max(st.Begun, read.Generation)
	st.OrganizationID = who.GetOrganizationId()
	entries := withOmitted(read.Entries, declaredKeys)
	st.Keys = keysOfEntries(entries)
	if err := l.cfg.Store.Save(ctx, k, st); err != nil {
		return Answer{}, err
	}
	moved := map[string]int64{}
	whole := true
	for _, e := range entries {
		n, err := l.cfg.App.Carry(ctx, who, e)
		if err != nil {
			// Every entry that can be carried out is, and none is undone.
			whole = false
			continue
		}
		moved[e.Key] += n
	}
	if !whole {
		return l.failed(ctx, k, st, read, moved)
	}
	counts, err := l.cfg.App.Read(ctx, who, st.Keys)
	if err != nil {
		return l.failed(ctx, k, st, read, moved)
	}
	counts = align(st.Keys, counts)
	for i := range counts {
		counts[i].Moved = moved[counts[i].Key]
	}
	st.Whole, st.WholeHash = read.Generation, read.ContentHash
	if err := l.cfg.Store.Save(ctx, k, st); err != nil {
		return Answer{}, err
	}
	a := st.answer(decode.OutcomeApplied, who)
	a.Entries = BuildCounts(counts, true)
	return a, nil
}

func identityOf(rec *v0_1.Record) Identity {
	return Identity{
		Email:       rec.GetEmail(),
		OidcIssuer:  rec.GetOidcSubject().GetIss(),
		OidcSubject: rec.GetOidcSubject().GetSub(),
	}
}

// answerBelow answers outcome naming an applied generation below the pushed one,
// which an answer other than `applied`, `stale` and `conflict` must: when the store
// holds the pushed generation or a higher one whole, 0 is named and no hash.
func (s State) answerBelow(outcome string, r *v0_1.Recipient, pushed int64) Answer {
	if s.Whole >= pushed {
		s.Whole, s.WholeHash = 0, ""
	}
	return s.answer(outcome, r)
}

// notHeld answers a record for a recipient whose account the connector does not
// change, `unlinked` or `linked_elsewhere`. The application no longer holds a
// generation it carried out before, so when that is the pushed generation or a higher
// one, the store forgets it as well and the answer and the read-back agree.
func (l *Loop) notHeld(ctx context.Context, k Key, st State, read decode.Record, outcome string) (Answer, error) {
	if st.Whole >= read.Generation {
		st.Whole, st.WholeHash = 0, ""
		if err := l.cfg.Store.Save(ctx, k, st); err != nil {
			return Answer{}, err
		}
	}
	return st.answer(outcome, read.Recipient), nil
}

// failed answers a record some of whose entries were not carried out, or whose
// counts the application could not read. It never names the pushed generation or a
// higher one as applied: when the store held this very generation whole before and
// the application does not now, what is applied falls to 0. It reports the counts
// the application gives, when it gives them.
func (l *Loop) failed(ctx context.Context, k Key, st State, read decode.Record, moved map[string]int64) (Answer, error) {
	if st.Whole >= read.Generation {
		st.Whole, st.WholeHash = 0, ""
	}
	if st.Begun > 0 {
		if err := l.cfg.Store.Save(ctx, k, st); err != nil {
			return Answer{}, err
		}
	}
	a := st.answer(decode.OutcomeFailed, read.Recipient)
	if counts, err := l.cfg.App.Read(ctx, read.Recipient, st.Keys); err == nil {
		counts = align(st.Keys, counts)
		for i := range counts {
			counts[i].Moved = moved[counts[i].Key]
		}
		a.Entries = BuildCounts(counts, true)
	}
	return a, nil
}

// align returns counts in the order of keys, and a zero count for a key the
// application did not report: a thing it does not hold counts for nothing.
func align(keys []KeyRef, counts []EntryCounts) []EntryCounts {
	by := map[string]EntryCounts{}
	for _, c := range counts {
		by[c.Key] = c
	}
	out := make([]EntryCounts, len(keys))
	for i, k := range keys {
		c := by[k.Key]
		c.Key, c.Kind = k.Key, k.Kind
		out[i] = c
	}
	return out
}

// applyReserved carries a record for a reserved recipient out in the store. It reads
// the record as any other, makes no account, links no identity and keeps none, and
// calls nothing of the connector's.
func (l *Loop) applyReserved(ctx context.Context, k Key, st State, read decode.Record, declaredKeys []KeyRef) (Answer, error) {
	st.Begun = max(st.Begun, read.Generation)
	st.OrganizationID = read.Recipient.GetOrganizationId()
	entries := withOmitted(read.Entries, declaredKeys)
	st.Keys = keysOfEntries(entries)
	st.Reserved = st.Reserved[:0:0]
	for _, e := range entries {
		st.Reserved = append(st.Reserved, ReservedEntry{Kind: e.Kind, Key: e.Key, Granted: e.Granted, Limit: e.Limit})
	}
	st.Whole, st.WholeHash = read.Generation, read.ContentHash
	if err := l.cfg.Store.Save(ctx, k, st); err != nil {
		return Answer{}, err
	}
	a := st.answer(decode.OutcomeApplied, read.Recipient)
	a.Entries = BuildCounts(reservedCounts(st), true)
	return a, nil
}

// reservedCounts reads a reserved recipient's counts from the store: what its record
// carried out, as an account that held it would report. Nothing is made for it, so
// no limit key holds anything.
func reservedCounts(st State) []EntryCounts {
	out := make([]EntryCounts, len(st.Reserved))
	for i, e := range st.Reserved {
		out[i] = EntryCounts{Key: e.Key, Kind: e.Kind, Granted: e.Granted, Limit: e.Limit}
	}
	return out
}

// Forget carries out a forget. It marks the identifier forgotten first, so no record
// is carried out for it from then on, removes everything the loop keeps but the
// identifier, and asks the application to do what `on_forget` requires. It returns
// nil only once that is done; the forget is answered `forgotten` then, and again to
// every repeat, each carried out again. A non-nil error gives no answer.
func (l *Loop) Forget(ctx context.Context, r *v0_1.Recipient) error {
	if k := r.GetKind(); (k != decode.RecipientPerson && k != decode.RecipientWorkspace) || r.GetId() == "" {
		return &decode.Refusal{Reason: "a forget names a recipient by kind and identifier"}
	}
	k := keyOf(r)
	unlock, err := l.cfg.Store.Lock(ctx, k)
	if err != nil {
		return err
	}
	defer unlock()
	if err := l.cfg.Store.Save(ctx, k, State{Forgotten: true}); err != nil {
		return err
	}
	if isReserved(r) {
		return nil
	}
	return l.cfg.App.Forget(ctx, r)
}

// PageAnswer builds the answer a read-back page travels in, from its items and its next
// cursor: a `read_back_result` under push or a `feed_answer` under pull. ReadBackIn sizes
// a page by it.
type PageAnswer func(items []*v0_1.ReadBackItem, next string) proto.Message

// anyAnswer is the longest answer a page can travel in when the caller does not say
// which: a `feed_answer`, whose `op` is the longer, with an `in_reply_to` of 256
// characters.
func anyAnswer(items []*v0_1.ReadBackItem, next string) proto.Message {
	long := func(n int) string { return strings.Repeat("a", n) }
	return &v0_1.FeedAnswer{
		ProtocolVersion: Version, ConnectionId: long(36), Op: decode.OpFeedAnswer,
		InReplyTo: long(256), NextCursor: next, Items: items,
	}
}

// pageRest is what the answer takes besides its items, with a next cursor next: its
// members, and the brackets of the list of items.
func pageRest(answer PageAnswer, next string) (int, error) {
	one := []*v0_1.ReadBackItem{{}}
	b, err := decode.Marshal(answer(one, next))
	if err != nil {
		return 0, err
	}
	empty, err := decode.Marshal(one[0])
	if err != nil {
		return 0, err
	}
	return len(b) - len(empty), nil
}

// ErrItemTooLarge is the failure of a read-back page whose first item alone would make
// a body longer than sign.MaxBodyBytes, which no page can carry.
var ErrItemTooLarge = errors.New("applyloop: one read-back item would make a body longer than 1 MiB")

// ReadBack returns one page of read-back items, from the position the cursor names.
// The cursor and the next cursor are the store's positions written as unpadded
// base64url, so they fit the cursor alphabet and name no account. A forgotten
// recipient is listed nowhere. A reserved recipient is read from the store and an
// ordinary one from the application.
//
// A page holds at most limit items, and fewer when the body that carries it would pass
// sign.MaxBodyBytes (spec/transports.md): the page then ends with the last item that
// fits, and its next cursor names the recipient after it. ReadBack sizes the body as the
// longest answer a page travels in, with the page's own next cursor; ReadBackIn sizes it
// as the answer the caller sends.
func (l *Loop) ReadBack(ctx context.Context, cursor string, limit int) (items []*v0_1.ReadBackItem, next string, err error) {
	return l.ReadBackIn(ctx, cursor, limit, anyAnswer)
}

// ReadBackIn is ReadBack for a page that travels in the answer answer builds.
func (l *Loop) ReadBackIn(ctx context.Context, cursor string, limit int, answer PageAnswer) (items []*v0_1.ReadBackItem, next string, err error) {
	if r := decode.CheckToken("cursor", cursor, decode.MaxReadBackCursor); r != nil {
		return nil, "", r
	}
	after := ""
	if cursor != "" {
		b, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
		if err != nil {
			return nil, "", &decode.Refusal{Reason: "the cursor is not one this connector made"}
		}
		after = string(b)
	}
	if limit <= 0 || limit > l.cfg.MaxPage {
		limit = l.cfg.MaxPage
	}
	keys, pos, err := l.cfg.Store.List(ctx, after, limit)
	if err != nil {
		if errors.Is(err, errBadPosition) {
			return nil, "", &decode.Refusal{Reason: "the cursor is not one this connector made"}
		}
		return nil, "", err
	}
	// nextAfter is the next cursor of a page that ends with the i-th key of the store.
	nextAfter := func(i int) (string, error) {
		p := pos
		if i < len(keys)-1 {
			if _, p, err = l.cfg.Store.List(ctx, after, i+1); err != nil {
				return "", err
			}
		}
		if p == "" {
			return "", nil
		}
		return base64.RawURLEncoding.EncodeToString([]byte(p)), nil
	}
	// most is what the answer takes besides its items with the longest next cursor: a
	// page whose items fit with it fits with its own. Past that, a page is sized with the
	// next cursor it would carry.
	most, err := pageRest(answer, strings.Repeat("a", decode.MaxReadBackCursor))
	if err != nil {
		return nil, "", err
	}
	// size is what the items so far take; held counts the keys of the store whose items
	// fit.
	size, held := 0, len(keys)
	for i, k := range keys {
		st, err := l.cfg.Store.Load(ctx, k)
		if err != nil {
			return nil, "", err
		}
		if st.Forgotten || st.Begun == 0 {
			continue
		}
		who := recipientOf(k, st)
		var counts []EntryCounts
		if isReserved(who) {
			counts = reservedCounts(st)
		} else {
			got, err := l.cfg.App.Read(ctx, who, st.Keys)
			if err != nil {
				return nil, "", fmt.Errorf("applyloop: read-back of an application failed: %w", err)
			}
			counts = align(st.Keys, got)
		}
		item := &v0_1.ReadBackItem{
			Recipient:          who,
			AppliedGeneration:  st.Whole,
			BegunGeneration:    st.Begun,
			AppliedContentHash: st.WholeHash,
			Entitlements:       BuildCounts(counts, false),
		}
		b, err := decode.Marshal(item)
		if err != nil {
			return nil, "", err
		}
		with := size + len(b)
		if len(items) > 0 {
			with++ // the comma before it
		}
		if with+most > sign.MaxBodyBytes {
			n, err := nextAfter(i)
			if err != nil {
				return nil, "", err
			}
			rest, err := pageRest(answer, n)
			if err != nil {
				return nil, "", err
			}
			if with+rest > sign.MaxBodyBytes {
				if len(items) == 0 {
					return nil, "", ErrItemTooLarge
				}
				held = i
				break
			}
		}
		size = with
		items = append(items, item)
	}
	// The page ends with the last key it holds, and the next one begins after it.
	if next, err = nextAfter(held - 1); err != nil {
		return nil, "", err
	}
	return items, next, nil
}
