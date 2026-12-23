// SPDX-License-Identifier: Apache-2.0

// Package decode reads the messages of protocol 0.1 as every receiver of this
// version does: it discards a field it does not know, reads an absent value as the
// specification says, and refuses what the specification has a receiver refuse.
// The package exists once per protocol version, under the version's package, and
// takes the version constant it needs from that package (design.md, ruling 44).
package decode

import (
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"membcons.dev/connector/internal/canonical"
	v0_1 "membcons.dev/connector/protocol/v0_1"
)

// Version is the protocol version this package reads.
const Version = v0_1.Version

// Marshal returns the canonical bytes of a message: the one writer of the
// protocol's JSON spelling, for a module outside this one that may not import
// a package under internal/ (design.md, ruling 61). See canonical.Marshal.
func Marshal(m proto.Message) ([]byte, error) { return canonical.Marshal(m) }

// Unmarshal reads body into m. It first checks the raw body for every spelling
// design.md, ruling 83, refuses (CheckSpelling), since protojson accepts each of
// them, and returns that *Refusal. It then discards a field it does not know at any
// depth and refuses a JSON value of the wrong type, such as a number where a
// closed-list string stands.
//
// The one place a receiver does not discard an unknown field is a manifest the
// console reads; see Manifest. An `announce`, a `pair` and a `pair_result`, which
// under push carries the connector's manifest (design.md, ruling 82), are therefore
// read without their `manifest` member, left nil: the console reads that member
// from the raw body with Manifest, so that a fault in it is answered with its
// `problem` and `field` and not as a refused message (spec/json-spelling.md).
func Unmarshal(body []byte, m proto.Message) error {
	md := m.ProtoReflect().Descriptor()
	if r := CheckSpelling(md, body); r != nil {
		return r
	}
	if holdsManifest(md) {
		var err error
		if body, err = withoutMember(body, "manifest"); err != nil {
			return &Refusal{"the body does not decode"}
		}
	}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, m); err != nil {
		// protojson's text can echo a value of the body; the refusal does not.
		return &Refusal{"the body does not decode"}
	}
	return nil
}

// withoutMember returns body, a JSON object CheckSpelling accepted, without its
// member name.
func withoutMember(body []byte, name string) ([]byte, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return nil, err
	}
	if _, ok := top[name]; !ok {
		return body, nil
	}
	delete(top, name)
	return json.Marshal(top)
}

// Refusal is a refusal a receiver gives: it applies nothing of the message and,
// for a request, answers with the Connect error code invalid_argument.
type Refusal struct {
	Reason string
}

func (r *Refusal) Error() string { return r.Reason }

// The longest a token is, in characters.
const (
	// MaxToken is the longest message identifier, feed position or full-read cursor.
	MaxToken = 256
	// MaxReadBackCursor is the longest read-back cursor.
	MaxReadBackCursor = 4096
)

var tokenShape = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)

// CheckToken refuses a token (a feed position, a cursor) longer than max characters
// or written with a character outside A-Z, a-z, 0-9, - and _. Padding is outside
// the alphabet.
func CheckToken(name, v string, max int) *Refusal {
	if len(v) > max {
		return &Refusal{fmt.Sprintf("%s is longer than %d characters", name, max)}
	}
	if !tokenShape.MatchString(v) {
		return &Refusal{name + " holds a character outside A-Z, a-z, 0-9, - and _"}
	}
	return nil
}

// Check applies to a message just decoded the refusals that need no manifest: a
// token out of its shape, and for an `apply` a record the receiver cannot read
// (CheckRecord). It returns nil for every message it has no rule for.
func Check(m proto.Message) *Refusal {
	switch m := m.(type) {
	case *v0_1.Apply:
		return CheckRecord(m.GetRecord())
	case *v0_1.ReadBack:
		return CheckToken("cursor", m.GetCursor(), MaxReadBackCursor)
	case *v0_1.ReadBackResult:
		return CheckToken("next_cursor", m.GetNextCursor(), MaxReadBackCursor)
	case *v0_1.FeedAnswer:
		// A feed answer to a read-back item carries the read-back's next cursor.
		return CheckToken("next_cursor", m.GetNextCursor(), MaxReadBackCursor)
	case *v0_1.Feed:
		return CheckToken("position", m.GetPosition(), MaxToken)
	case *v0_1.FullRead:
		return CheckToken("cursor", m.GetCursor(), MaxToken)
	case *v0_1.FullReadPage:
		if r := CheckToken("next_cursor", m.GetNextCursor(), MaxToken); r != nil {
			return r
		}
		return CheckToken("feed_position", m.GetFeedPosition(), MaxToken)
	case *v0_1.FeedItems:
		return CheckToken("position", m.GetPosition(), MaxToken)
	}
	return nil
}

// CheckRecord refuses a record the receiver applies nothing of: a recipient whose
// kind is absent, empty, `null` or unknown, a generation absent or below 1, and an
// entry whose kind is absent, empty, `null` or unknown. These are the only faults
// of a record that make a connector refuse it; every other absence has a safe
// reading (ReadRecord).
func CheckRecord(rec *v0_1.Record) *Refusal {
	if k := rec.GetRecipient().GetKind(); k != RecipientPerson && k != RecipientWorkspace {
		return &Refusal{"a recipient kind the receiver does not know"}
	}
	if rec.GetGeneration() < 1 {
		return &Refusal{"a record without a generation of 1 or more"}
	}
	for _, e := range rec.GetEntitlements() {
		if k := e.GetKind(); k != KindSwitch && k != KindLimit {
			return &Refusal{"an entry kind the receiver does not know"}
		}
	}
	return nil
}

// Declared is what a connector's manifest declares about steps, for reading a limit
// entry: for each key, the `does` of each declared step id.
type Declared map[string]map[string]string

// DeclaredSteps reads the steps a manifest declares.
func DeclaredSteps(m *v0_1.Manifest) Declared {
	d := Declared{}
	for _, k := range m.GetKeys() {
		steps := map[string]string{}
		for _, s := range k.GetSteps() {
			steps[s.GetId()] = s.GetDoes()
		}
		d[k.GetKey()] = steps
	}
	return d
}

// ComingStep is a step of a limit entry that is still to come. StartsAt is the zero
// time while the holder's clock is paused. A connector never acts on it: a date is
// never a trigger.
type ComingStep struct {
	ID       string
	StartsAt time.Time
}

// Entry is an entry of a record as a connector acts on it.
type Entry struct {
	Kind string
	Key  string
	// Granted is a switch's state: false for an absent or `null` `granted`.
	Granted bool
	// Limit is a limit's number: 0 when the entry carries none or a number below 0.
	Limit int64
	// Step is the id of the step to apply, or "" when none applies: the word is not
	// `step`, the id is absent or its key did not declare it, or a reclaim carries no
	// length before destruction above 0.
	Step string
	// DeleteAfter is the length before destruction a reclaim carries.
	DeleteAfter time.Duration
	Coming      []ComingStep
	// Omitted and On are what ReadRecord leaves unset and the apply loop sets on an
	// entry it has carried out: Omitted on the entry of a key the record does not list,
	// which is a switch that is off or a limit of 0, and On, the keys the record lists as
	// a switch that is on or a limit above 0. Of what an omitted key gave, the connector
	// leaves what a key in On gives as well.
	Omitted bool
	On      []string
}

// Record is a record as a connector acts on it.
type Record struct {
	Recipient   *v0_1.Recipient
	Generation  int64
	ContentHash string
	Entries     []Entry
	// Source is the record as decoded.
	Source *v0_1.Record
}

// ReadRecord reads a record: a Refusal when CheckRecord refuses it, and otherwise
// every entry read as the specification says (ReadEntry). A connector never keeps
// what an earlier record gave, so nothing here depends on one.
func ReadRecord(rec *v0_1.Record, declared Declared) (Record, *Refusal) {
	if r := CheckRecord(rec); r != nil {
		return Record{}, r
	}
	out := Record{
		Recipient:   rec.GetRecipient(),
		Generation:  rec.GetGeneration(),
		ContentHash: rec.GetContentHash(),
		Source:      rec,
	}
	for _, e := range rec.GetEntitlements() {
		out.Entries = append(out.Entries, ReadEntry(e, declared))
	}
	return out, nil
}

// ReadEntry reads an entry whose kind is `switch` or `limit`, as spec/limit-entry.md
// says: an absent `granted` is off; a `limit` absent or below 0 is 0 with no step; a
// step applies only under the word `step` with an id its key declared; and a reclaim
// applies only with a length before destruction above 0.
func ReadEntry(e *v0_1.Entry, declared Declared) Entry {
	out := Entry{Kind: e.GetKind(), Key: e.GetKey()}
	if out.Kind == KindSwitch {
		out.Granted = Granted(e)
		return out
	}
	for _, c := range e.GetComingSteps() {
		cs := ComingStep{ID: c.GetId()}
		if c.GetStartsAt() != nil {
			cs.StartsAt = c.GetStartsAt().AsTime()
		}
		out.Coming = append(out.Coming, cs)
	}
	if e.Limit == nil || *e.Limit < 0 {
		return out
	}
	out.Limit = *e.Limit
	if ReadOverLimit(e.GetOverLimit()) != OverLimitStep {
		return out
	}
	does, ok := declared[e.GetKey()][e.GetStep()]
	if !ok {
		return out
	}
	after := e.GetDeleteAfter().AsDuration()
	if does == DoesReclaim && after <= 0 {
		return out
	}
	out.Step = e.GetStep()
	out.DeleteAfter = after
	return out
}

// Granted reads a switch entry's `granted`: an absent or `null` value reads off.
func Granted(e *v0_1.Entry) bool { return e.Granted != nil && *e.Granted }
