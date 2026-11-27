// SPDX-License-Identifier: Apache-2.0

package vectors

import (
	"fmt"
	"regexp"

	"google.golang.org/protobuf/proto"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// ErrorCode is the Connect error code a receiver answers a refused message with.
// The answer carries `code` and `message` and no `details` (spec/json-spelling.md,
// "Errors"), and Connect maps this code to HTTP status 400. The wording of the
// message is the receiver's own and no vector fixes it.
const ErrorCode = "invalid_argument"

// ErrorStatus is the HTTP status of ErrorCode.
const ErrorStatus = 400

// Refusal is a refusal a receiver gives: it applies nothing of the message.
type Refusal struct {
	Reason string
}

func (r *Refusal) Error() string { return r.Reason }

// Declared is what a connector's manifest declares about steps, for reading a
// limit entry: for each key, the `does` of each declared step id.
type Declared map[string]map[string]string

// Messages maps each message name of protocol 0.1 to a constructor.
var Messages = map[string]func() proto.Message{
	"Pair":             func() proto.Message { return new(v0_1.Pair) },
	"PairResult":       func() proto.Message { return new(v0_1.PairResult) },
	"Announce":         func() proto.Message { return new(v0_1.Announce) },
	"AnnounceResult":   func() proto.Message { return new(v0_1.AnnounceResult) },
	"Apply":            func() proto.Message { return new(v0_1.Apply) },
	"ApplyResult":      func() proto.Message { return new(v0_1.ApplyResult) },
	"ReadBack":         func() proto.Message { return new(v0_1.ReadBack) },
	"ReadBackResult":   func() proto.Message { return new(v0_1.ReadBackResult) },
	"Forget":           func() proto.Message { return new(v0_1.Forget) },
	"ForgetResult":     func() proto.Message { return new(v0_1.ForgetResult) },
	"Feed":             func() proto.Message { return new(v0_1.Feed) },
	"FeedItems":        func() proto.Message { return new(v0_1.FeedItems) },
	"FeedAnswer":       func() proto.Message { return new(v0_1.FeedAnswer) },
	"FeedAnswerResult": func() proto.Message { return new(v0_1.FeedAnswerResult) },
	"FullRead":         func() proto.Message { return new(v0_1.FullRead) },
	"FullReadPage":     func() proto.Message { return new(v0_1.FullReadPage) },
	"KeyReplaced":      func() proto.Message { return new(v0_1.KeyReplaced) },
}

// Decode reads a body the way every receiver of this version does: it refuses a
// spelling other than the one the specification writes (a 64-bit integer that is
// not a string of the pinned form, a 32-bit integer that is not a number of that
// form, a name other than the snake_case one, a name given twice; design.md,
// ruling 83), discards a field it does not know, and refuses a JSON value of the
// wrong type, such as a number where a closed-list string stands
// (spec/json-spelling.md).
func Decode(message string, body []byte) (proto.Message, *Refusal) {
	mk, ok := Messages[message]
	if !ok {
		return nil, &Refusal{fmt.Sprintf("no message %q", message)}
	}
	m := mk()
	if err := decode.Unmarshal(body, m); err != nil {
		// The reference reader's text is its own class of refusal, never the
		// decoder's, which can echo a value of the body.
		return nil, &Refusal{err.Error()}
	}
	return m, nil
}

var (
	tokenShape = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)
)

const (
	// MaxToken is the longest message identifier, feed position or full-read
	// cursor, in characters.
	MaxToken = 256
	// MaxReadBackCursor is the longest read-back cursor, in characters.
	MaxReadBackCursor = 4096
)

func checkToken(name, v string, max int) *Refusal {
	if len(v) > max {
		return &Refusal{fmt.Sprintf("%s is longer than %d characters", name, max)}
	}
	if !tokenShape.MatchString(v) {
		return &Refusal{name + " holds a character outside A-Z, a-z, 0-9, - and _"}
	}
	return nil
}

// Read is a receiver's reading of a body of the named message, without a
// signature: a Refusal when it applies nothing of it and answers with ErrorCode,
// or else the reading, a JSON-compatible value stating what the receiver takes
// from the body. declared says which steps the entry's key declares.
func Read(message string, body []byte, declared Declared) (any, *Refusal) {
	m, ref := Decode(message, body)
	if ref != nil {
		return nil, ref
	}
	switch m := m.(type) {
	case *v0_1.Apply:
		return readRecord(m.GetRecord(), declared)
	case *v0_1.ReadBackResult:
		if r := checkToken("next_cursor", m.GetNextCursor(), MaxReadBackCursor); r != nil {
			return nil, r
		}
		return readItems(m.GetItems()), nil
	case *v0_1.ReadBack:
		return accepted(checkToken("cursor", m.GetCursor(), MaxReadBackCursor))
	case *v0_1.Feed:
		return accepted(checkToken("position", m.GetPosition(), MaxToken))
	case *v0_1.FullRead:
		return accepted(checkToken("cursor", m.GetCursor(), MaxToken))
	}
	return nil, &Refusal{"the vectors give no reading of " + message}
}

// accepted is the reading of a message that takes nothing from the body but its
// tokens.
func accepted(r *Refusal) (any, *Refusal) {
	if r != nil {
		return nil, r
	}
	return map[string]any{}, nil
}

func readRecord(rec *v0_1.Record, declared Declared) (any, *Refusal) {
	if k := rec.GetRecipient().GetKind(); k != "person" && k != "workspace" {
		return nil, &Refusal{"a recipient kind the receiver does not know"}
	}
	if rec.GetGeneration() < 1 {
		return nil, &Refusal{"a record without a generation of 1 or more"}
	}
	var entries []any
	for _, e := range rec.GetEntitlements() {
		switch e.GetKind() {
		case "switch":
			entries = append(entries, map[string]any{
				"key": e.GetKey(), "kind": "switch",
				// An absent or null `granted` reads off.
				"granted": e.Granted != nil && *e.Granted,
			})
		case "limit":
			entries = append(entries, readLimit(e, declared))
		default:
			return nil, &Refusal{"an entry kind the receiver does not know"}
		}
	}
	return map[string]any{"entries": entries}, nil
}

// readLimit reads a limit entry as spec/limit-entry.md says: a limit that is
// absent or below 0 is 0 with no step; a step applies only under the word `step`
// with an id its key declared; and a reclaim applies only with a length before
// destruction above 0.
func readLimit(e *v0_1.Entry, declared Declared) map[string]any {
	out := map[string]any{"key": e.GetKey(), "kind": "limit", "limit": int64(0), "step": nil}
	if e.Limit == nil || *e.Limit < 0 {
		return out
	}
	out["limit"] = *e.Limit
	if e.GetOverLimit() != "step" {
		return out
	}
	does, ok := declared[e.GetKey()][e.GetStep()]
	if !ok {
		return out
	}
	if does == "reclaim" && e.GetDeleteAfter().AsDuration() <= 0 {
		return out
	}
	out["step"] = e.GetStep()
	return out
}

func readItems(items []*v0_1.ReadBackItem) any {
	var entries []any
	for _, it := range items {
		for _, e := range it.GetEntitlements() {
			stores := map[string]any{}
			if e.Granted != nil {
				stores["granted"] = *e.Granted
			}
			for name, c := range map[string]*int64{
				"limit": e.Limit, "held": e.Held, "restricted": e.Restricted,
				"locked": e.Locked, "before_delete": e.BeforeDelete,
			} {
				// An absent, null or negative count changes nothing stored.
				if c != nil && *c >= 0 {
					stores[name] = *c
				}
			}
			entries = append(entries, map[string]any{"key": e.GetKey(), "stores": stores})
		}
	}
	return map[string]any{"entries": entries}
}
