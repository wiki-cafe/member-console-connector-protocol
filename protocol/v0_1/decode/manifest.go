// SPDX-License-Identifier: Apache-2.0

package decode

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	descriptorpb "google.golang.org/protobuf/types/descriptorpb"

	"membcons.dev/connector/protocol/options"
	v0_1 "membcons.dev/connector/protocol/v0_1"
)

// The lengths of a manifest's names, in Unicode code points (spec/manifest.md,
// "Lengths"). A longer one is refused with `invalid_value` at its pointer.
const (
	// MaxDisplayName is the longest `display_name`, of the manifest and of a key.
	MaxDisplayName = 255
	// MaxKey is the longest key, its provider's prefix included.
	MaxKey = 100
	// MaxUnit is the longest `unit` of a limit.
	MaxUnit = 50
)

var keyRest = regexp.MustCompile(`^[a-z0-9_]+$`)

// LongerThan reports whether s is longer than max Unicode code points.
func LongerThan(s string, max int) bool { return utf8.RuneCountInString(s) > max }

// ValidKey reports whether key is a key of the provider's: the provider key, `_`, and
// then one or more lowercase ASCII letters, digits and `_`, at most MaxKey in all.
func ValidKey(provider, key string) bool {
	rest, ok := strings.CutPrefix(key, provider+"_")
	return ok && keyRest.MatchString(rest) && len(key) <= MaxKey
}

// ManifestError is a fault the strict reading of a manifest finds, as the console
// answers it: `problem`, one of the closed list, and `field`, an RFC 6901 JSON Pointer
// into the manifest.
type ManifestError struct {
	Problem string
	Field   string
}

func (e *ManifestError) Error() string {
	return fmt.Sprintf("manifest: %s at %q", e.Problem, e.Field)
}

// Manifest reads a manifest strictly from the raw body, where Connect's reader
// discards unknown fields: a field the version does not define at any depth, a
// lowerCamelCase spelling of one included (a manifest is read under the snake_case
// names only), a value outside the closed list of its field, a string that holds
// U+0000, and a key's `steps` written as null, or as anything but a list of objects,
// refuse the manifest. An unknown field names the object that holds it, and a string
// that holds U+0000 is `invalid_value` at its own pointer, as is a `steps` that is not a
// list, at the key's `steps`, and an element of it that is not an object, at that element
// (`/keys/1/steps/0`). The reading does not
// make the console's other checks (a missing field, a duplicate, a rule between
// declarations); the console makes those.
func Manifest(raw []byte) (*v0_1.Manifest, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var top any
	if err := dec.Decode(&top); err != nil {
		return nil, &ManifestError{Problem: ProblemInvalidValue}
	}
	obj, ok := top.(map[string]any)
	if !ok {
		return nil, &ManifestError{Problem: ProblemInvalidValue}
	}
	md := (&v0_1.Manifest{}).ProtoReflect().Descriptor()
	if f := scanSpelling(md, raw); f != nil {
		return nil, manifestFault(f)
	}
	if e := strictObject(obj, md, ""); e != nil {
		return nil, e
	}
	if at, ok := nulIn(obj, ""); ok {
		return nil, &ManifestError{Problem: ProblemInvalidValue, Field: at}
	}
	if at, ok := badSteps(obj); ok {
		return nil, &ManifestError{Problem: ProblemInvalidValue, Field: at}
	}
	m := &v0_1.Manifest{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(raw, m); err != nil {
		return nil, &ManifestError{Problem: ProblemInvalidValue}
	}
	return m, nil
}

// manifestFault names a spelling fault as the console answers it in a manifest: a
// lowerCamelCase name is `unknown_field` at the object that holds it, a member given
// twice is `duplicate` naming the repeat (or `unknown_field` at the object that holds
// it, when the name is one the version does not define), and a number of the wrong form or JSON type
// is `invalid_value` (spec/json-spelling.md, "A receiver refuses any other
// spelling").
func manifestFault(f *spellingFault) *ManifestError {
	switch f.kind {
	case spellingCamelCase:
		return &ManifestError{Problem: ProblemUnknownField, Field: f.path}
	case spellingDuplicate:
		if f.undefined {
			// A name the version does not define is an unknown field, which the
			// console refuses first; `field` never holds a name the connector chose.
			return &ManifestError{Problem: ProblemUnknownField, Field: f.path}
		}
		return &ManifestError{Problem: ProblemDuplicate, Field: f.path}
	}
	return &ManifestError{Problem: ProblemInvalidValue, Field: f.path}
}

func pointer(at string, part any) string {
	s := fmt.Sprint(part)
	s = strings.ReplaceAll(s, "~", "~0")
	s = strings.ReplaceAll(s, "/", "~1")
	return at + "/" + s
}

// strictObject walks one object of the manifest against its descriptor: first every
// name must be one the version defines, then each value is checked against its
// field's closed list and each nested object is walked.
func strictObject(o map[string]any, md protoreflect.MessageDescriptor, at string) *ManifestError {
	for name := range o {
		if md.Fields().ByName(protoreflect.Name(name)) == nil {
			return &ManifestError{Problem: ProblemUnknownField, Field: at}
		}
	}
	for i := 0; i < md.Fields().Len(); i++ {
		fd := md.Fields().Get(i)
		v, ok := o[string(fd.Name())]
		if !ok || v == nil {
			continue
		}
		here := pointer(at, fd.Name())
		switch {
		case fd.Message() != nil && fd.IsList():
			l, _ := v.([]any)
			for j, el := range l {
				if eo, ok := el.(map[string]any); ok {
					if e := strictObject(eo, fd.Message(), pointer(here, strconv.Itoa(j))); e != nil {
						return e
					}
				}
			}
		case fd.Message() != nil:
			if eo, ok := v.(map[string]any); ok && fd.Message().FullName() != "google.protobuf.Duration" {
				if e := strictObject(eo, fd.Message(), here); e != nil {
					return e
				}
			}
		case fd.Kind() == protoreflect.StringKind:
			list, has := closedListOf(fd)
			if !has {
				continue
			}
			if fd.IsList() {
				l, _ := v.([]any)
				for j, el := range l {
					if s, ok := el.(string); ok && !contains(list, s) {
						return &ManifestError{Problem: ProblemUnknownValue, Field: pointer(here, strconv.Itoa(j))}
					}
				}
			} else if s, ok := v.(string); ok && !contains(list, s) {
				return &ManifestError{Problem: ProblemUnknownValue, Field: here}
			}
		}
	}
	return nil
}

// nulIn returns the pointer of a string of v that holds U+0000, which no string of a
// manifest holds (spec/manifest.md, "Lengths"). It walks members in the order of their
// names.
func nulIn(v any, at string) (string, bool) {
	switch x := v.(type) {
	case string:
		return at, strings.ContainsRune(x, 0)
	case map[string]any:
		names := make([]string, 0, len(x))
		for n := range x {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if p, ok := nulIn(x[n], pointer(at, n)); ok {
				return p, true
			}
		}
	case []any:
		for i, e := range x {
			if p, ok := nulIn(e, pointer(at, i)); ok {
				return p, true
			}
		}
	}
	return "", false
}

// badSteps returns the pointer of the first fault in a key's `steps`, which is a list of
// objects, left out or empty when the limit declares no step: a `steps` that is present
// and is not a list (null included) is named at `steps`, and an element that is not an
// object at that element. A limit with no steps leaves `steps` out or writes an empty
// list (spec/manifest.md, "The steps"); the Protobuf reading would take a null for an
// empty list, and would name none of these at the pointer the vectors do.
func badSteps(m map[string]any) (string, bool) {
	keys, _ := m["keys"].([]any)
	for i, k := range keys {
		ko, ok := k.(map[string]any)
		if !ok {
			continue
		}
		v, present := ko["steps"]
		if !present {
			continue
		}
		at := pointer(pointer(pointer("", "keys"), strconv.Itoa(i)), "steps")
		l, isList := v.([]any)
		if !isList {
			return at, true
		}
		for j, el := range l {
			if _, isObj := el.(map[string]any); !isObj {
				return pointer(at, strconv.Itoa(j)), true
			}
		}
	}
	return "", false
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func closedListOf(fd protoreflect.FieldDescriptor) ([]string, bool) {
	o, ok := fd.Options().(*descriptorpb.FieldOptions)
	if !ok || o == nil || !proto.HasExtension(o, options.E_ClosedList) {
		return nil, false
	}
	cl, _ := proto.GetExtension(o, options.E_ClosedList).(*options.ClosedList)
	return cl.GetValues(), true
}
