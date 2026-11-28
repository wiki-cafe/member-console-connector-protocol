// SPDX-License-Identifier: Apache-2.0

package decode

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/reflect/protoreflect"

	v0_1 "membcons.dev/connector/protocol/v0_1"
)

// The spelling a receiver accepts (spec/json-spelling.md, design.md, ruling 83): a
// 64-bit integer is a JSON string of decimal digits, a 32-bit integer is a JSON
// number of the same form, a member travels under its snake_case name, and a name
// appears once in an object. Protobuf's JSON mapping accepts the alternatives, so
// every receiver checks the body as received, before it decodes it.

// spellingKind says which rule a body broke.
type spellingKind int

const (
	spellingSyntax    spellingKind = iota // the body is not one JSON object
	spellingCamelCase                     // a member under its lowerCamelCase name
	spellingDuplicate                     // a name twice in an object
	spellingNumber                        // an integer in another spelling than the one written
	spellingTime                          // a time or a duration in another spelling than the one written
)

// spellingFault is the first spelling the body writes that the specification does
// not. Path is an RFC 6901 pointer built only from names the definitions give and
// list indices, never from a name the sender chose: the member that is repeated or
// holds a number of the wrong form, or the object that holds a lowerCamelCase name.
// Undefined is set on a repeat whose name the definitions do not give, or that lies
// inside a member they do not give; Path is then the nearest object they do give.
type spellingFault struct {
	kind      spellingKind
	path      string
	undefined bool
	reason    string
}

// maxDepth is how deep a body nests before it is refused: protojson's own recursion
// limit, so nothing protojson reads is newly refused and nothing deeper reaches it.
const maxDepth = protowire.DefaultRecursionLimit

var (
	intForm = regexp.MustCompile(`^(0|-?[1-9][0-9]*)$`)
	// timeForm is the one spelling of a Timestamp: RFC 3339 in UTC with the suffix Z
	// and 0, 3, 6 or 9 fractional digits. Protobuf's parser also reads other offsets,
	// a lowercase t or z and any count of fractional digits.
	timeForm = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{3}|\.[0-9]{6}|\.[0-9]{9})?Z$`)
	// durationForm is the one spelling of a Duration: decimal seconds with 0, 3, 6 or 9
	// fractional digits and the suffix s.
	durationForm = regexp.MustCompile(`^(-?)(0|[1-9][0-9]*)(\.[0-9]{3}|\.[0-9]{6}|\.[0-9]{9})?s$`)
)

// maxDurationSeconds is the range of a Duration: plus or minus 10,000 years.
const maxDurationSeconds = 315576000000

// timeSpelled says whether lit is a Timestamp in the one spelling, a real date and
// time from 0001-01-01T00:00:00Z to 9999-12-31T23:59:59.999999999Z.
func timeSpelled(lit string) bool {
	if !timeForm.MatchString(lit) || lit[:4] == "0000" {
		return false
	}
	_, err := time.Parse("2006-01-02T15:04:05Z", lit[:19]+"Z")
	return err == nil
}

// durationSpelled says whether lit is a Duration in the one spelling, within
// 315576000000 seconds either way.
func durationSpelled(lit string) bool {
	m := durationForm.FindStringSubmatch(lit)
	if m == nil || len(m[2]) > 12 {
		return false
	}
	n, err := strconv.ParseInt(m[2], 10, 64)
	if err != nil || n > maxDurationSeconds {
		return false
	}
	zeroFraction := strings.Trim(m[3], ".0") == ""
	if m[1] == "-" && n == 0 && zeroFraction {
		return false // a zero duration is written "0s", never with a minus sign
	}
	return n < maxDurationSeconds || zeroFraction
}

// CheckSpelling refuses the first spelling in body that design.md, ruling 83, has a
// receiver refuse: a 64-bit integer that is not a string of the pinned form within
// its range, a 32-bit integer that is not a number of that form within its range, a
// member under its lowerCamelCase name, and a name given twice in one object, at any
// depth and in a field the receiver discards as well. md is the definition of the
// message the body is read as. A body nested deeper than protojson reads is refused.
// The `manifest` member of an `announce` or a `pair` is checked for its syntax and
// depth alone: the console reads it strictly with Manifest and answers its fault with
// the class `refused` (spec/json-spelling.md). The refusal's text never holds a value
// of the body.
func CheckSpelling(md protoreflect.MessageDescriptor, body []byte) *Refusal {
	if f := scanSpelling(md, body); f != nil {
		return &Refusal{f.reason}
	}
	return nil
}

// scanner holds the state of one scan. segs is the pointer of the value being read,
// kept as segments and rendered only when a fault is returned, so that the memory a
// body costs does not grow with the square of its depth. It holds defined names and
// list indices only; undef counts the undefined members the scan is inside.
type scanner struct {
	dec   *json.Decoder
	segs  []string
	undef int
	depth int
	// lax is set inside a member left to the strict reading of a manifest: only its
	// syntax and depth are checked.
	lax bool
}

func (s *scanner) render() string {
	p := ""
	for _, seg := range s.segs {
		p = pointer(p, seg)
	}
	return p
}

func (s *scanner) fault(kind spellingKind, reason string) *spellingFault {
	return &spellingFault{kind: kind, path: s.render(), undefined: s.undef > 0, reason: reason}
}

func (s *scanner) syntax() *spellingFault { return s.fault(spellingSyntax, "the body is not JSON") }

func scanSpelling(md protoreflect.MessageDescriptor, body []byte) *spellingFault {
	s := &scanner{dec: json.NewDecoder(bytes.NewReader(body))}
	s.dec.UseNumber()
	tok, err := s.dec.Token()
	if d, ok := tok.(json.Delim); err != nil || !ok || d != '{' {
		return &spellingFault{kind: spellingSyntax, reason: "the body is not a JSON object"}
	}
	s.depth = 1
	if f := s.members(md); f != nil {
		return f
	}
	if _, err := s.dec.Token(); err != io.EOF {
		return &spellingFault{kind: spellingSyntax, reason: "the body holds more than one value"}
	}
	return nil
}

// tooDeep is the fault of a body nested past maxDepth.
func (s *scanner) tooDeep() *spellingFault {
	return s.fault(spellingSyntax, "the body nests deeper than a receiver reads")
}

// value reads one JSON value. fd is the field it belongs to, nil for a field the
// receiver discards, whose value is read for its syntax and its repeated names alone.
func (s *scanner) value(fd protoreflect.FieldDescriptor) *spellingFault {
	tok, err := s.dec.Token()
	if err != nil {
		return s.syntax()
	}
	switch t := tok.(type) {
	case json.Delim:
		if s.depth++; s.depth > maxDepth {
			return s.tooDeep()
		}
		defer func() { s.depth-- }()
		if t == '[' {
			for i := 0; s.dec.More(); i++ {
				if f := s.elem(fd, i); f != nil {
					return f
				}
			}
			if _, err := s.dec.Token(); err != nil {
				return s.syntax()
			}
			return nil
		}
		var md protoreflect.MessageDescriptor
		if fd != nil && fd.Message() != nil {
			md = fd.Message()
		}
		return s.members(md)
	case json.Number:
		return s.number(fd, t.String())
	case string:
		return s.str(fd, t)
	}
	return nil
}

// elem reads one element of a list. The elements of a list of messages are read
// against the message, those of a list of scalars against the scalar's kind.
func (s *scanner) elem(fd protoreflect.FieldDescriptor, i int) *spellingFault {
	if fd == nil || !fd.IsList() {
		return s.descend(nil, "", false, func() *spellingFault { return s.value(nil) })
	}
	if s.undef > 0 {
		return s.value(fd)
	}
	s.segs = append(s.segs, strconv.Itoa(i))
	defer func() { s.segs = s.segs[:len(s.segs)-1] }()
	return s.value(fd)
}

// descend reads a value under a member: a defined one extends the pointer by its
// name, an undefined one only counts as undefined.
func (s *scanner) descend(fd protoreflect.FieldDescriptor, name string, defined bool, read func() *spellingFault) *spellingFault {
	if s.undef > 0 || !defined {
		s.undef++
		defer func() { s.undef-- }()
		return read()
	}
	s.segs = append(s.segs, name)
	defer func() { s.segs = s.segs[:len(s.segs)-1] }()
	return read()
}

var (
	manifestName = (&v0_1.Manifest{}).ProtoReflect().Descriptor().FullName()
	announceName = (&v0_1.Announce{}).ProtoReflect().Descriptor().FullName()
	pairName     = (&v0_1.Pair{}).ProtoReflect().Descriptor().FullName()
	pairAnswer   = (&v0_1.PairResult{}).ProtoReflect().Descriptor().FullName()
)

// holdsManifest says whether a message is one the console receives with a manifest
// in it, which it reads strictly itself: an `announce`, a pull `pair`, and the
// `pair_result` a push connector answers with (design.md, ruling 82).
func holdsManifest(md protoreflect.MessageDescriptor) bool {
	if md == nil {
		return false
	}
	switch md.FullName() {
	case announceName, pairName, pairAnswer:
		return true
	}
	return false
}

// members reads the members of an object whose opening brace is read.
func (s *scanner) members(md protoreflect.MessageDescriptor) *spellingFault {
	wellKnown := md != nil && (md.FullName() == "google.protobuf.Timestamp" || md.FullName() == "google.protobuf.Duration")
	seen := map[string]bool{}
	for s.dec.More() {
		tok, err := s.dec.Token()
		if err != nil {
			return s.syntax()
		}
		name, _ := tok.(string)
		var fd protoreflect.FieldDescriptor
		if md != nil && !wellKnown && !s.lax {
			fd = md.Fields().ByName(protoreflect.Name(name))
		}
		defined := fd != nil
		if !s.lax {
			if seen[name] {
				// Only a name the definitions give goes into the pointer.
				if defined && s.undef == 0 {
					s.segs = append(s.segs, name)
					f := s.fault(spellingDuplicate, "a name appears twice in an object")
					s.segs = s.segs[:len(s.segs)-1]
					return f
				}
				return &spellingFault{kind: spellingDuplicate, path: s.render(), undefined: true, reason: "a name appears twice in an object"}
			}
			seen[name] = true
			if fd == nil && md != nil && !wellKnown && md.Fields().ByJSONName(name) != nil {
				return s.fault(spellingCamelCase, "a member under its lowerCamelCase name")
			}
		}
		lax := s.lax
		if defined && fd.Message() != nil && fd.Message().FullName() == manifestName && holdsManifest(md) {
			s.lax = true
		}
		f := s.descend(fd, name, defined, func() *spellingFault { return s.value(fd) })
		s.lax = lax
		if f != nil {
			return f
		}
	}
	if _, err := s.dec.Token(); err != nil {
		return s.syntax()
	}
	return nil
}

func (s *scanner) number(fd protoreflect.FieldDescriptor, lit string) *spellingFault {
	if fd == nil || s.lax {
		return nil
	}
	switch fd.Kind() {
	case protoreflect.Int64Kind, protoreflect.Uint64Kind:
		return s.fault(spellingNumber, "a 64-bit integer is a JSON string")
	case protoreflect.Int32Kind:
		n, err := strconv.ParseInt(lit, 10, 64)
		if !intForm.MatchString(lit) || err != nil || n < math.MinInt32 || n > math.MaxInt32 {
			return s.fault(spellingNumber, "a 32-bit integer is a JSON number of one form within its range")
		}
	}
	return nil
}

func (s *scanner) str(fd protoreflect.FieldDescriptor, lit string) *spellingFault {
	if fd == nil || s.lax {
		return nil
	}
	switch fd.Kind() {
	case protoreflect.MessageKind:
		switch fd.Message().FullName() {
		case "google.protobuf.Timestamp":
			if !timeSpelled(lit) {
				return s.fault(spellingTime, "a time is RFC 3339 in UTC with Z and 0, 3, 6 or 9 fractional digits")
			}
		case "google.protobuf.Duration":
			if !durationSpelled(lit) {
				return s.fault(spellingTime, "a duration is decimal seconds with 0, 3, 6 or 9 fractional digits and s")
			}
		}
	case protoreflect.Int32Kind:
		return s.fault(spellingNumber, "a 32-bit integer is a JSON number")
	case protoreflect.Int64Kind:
		if !intForm.MatchString(lit) {
			return s.fault(spellingNumber, "a 64-bit integer is a string of one form")
		}
		if _, err := strconv.ParseInt(lit, 10, 64); err != nil {
			return s.fault(spellingNumber, "a 64-bit integer is outside its range")
		}
	case protoreflect.Uint64Kind:
		if !intForm.MatchString(lit) || lit[0] == '-' {
			return s.fault(spellingNumber, "a 64-bit integer is a string of one form")
		}
		if _, err := strconv.ParseUint(lit, 10, 64); err != nil {
			return s.fault(spellingNumber, "a 64-bit integer is outside its range")
		}
	}
	return nil
}
