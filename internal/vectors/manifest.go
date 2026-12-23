// SPDX-License-Identifier: Apache-2.0

package vectors

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"google.golang.org/protobuf/reflect/protoreflect"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// The classes of a refusal (spec/manifest.md, "The problem classes").
const (
	UnsupportedVersion = "unsupported_version"
	UnknownField       = "unknown_field"
	UnknownValue       = "unknown_value"
	Missing            = "missing"
	NotAllowed         = "not_allowed"
	Duplicate          = "duplicate"
	InvalidValue       = "invalid_value"
)

// Fault is a refusal of a manifest as the console answers it: `problem`, `field`
// (an RFC 6901 JSON Pointer) and, with unsupported_version, `versions`.
type Fault struct {
	Problem  string   `json:"problem"`
	Field    string   `json:"field"`
	Versions []string `json:"versions,omitempty"`
}

func (f *Fault) String() string { return f.Problem + " at " + strconv.Quote(f.Field) }

// The closed lists of a manifest. They are written once more here, by hand, so
// that the check of a vector does not read them from the definitions it checks;
// a test compares them with the definitions.
var (
	classList     = []string{"reports", "lifecycle", "usage", "names", "regions", "sign_on", "observe_only", "adoption"}
	identityList  = []string{"email", "oidc_subject"}
	operationList = []string{"create", "set_status", "delete"}
	recipientList = []string{"person", "workspace"}
	kindList      = []string{"switch", "limit"}
	enforcerList  = []string{"console", "application"}
	orderList     = []string{"least_recently_used", "newest", "oldest", "everything"}
	doesList      = []string{"restrict", "reclaim"}
	forgetList    = []string{"delete", "detach", "unlink"}
	nameKindList  = []string{"host", "domain"}
)

// The lengths of a manifest's names, in Unicode code points (spec/manifest.md,
// "Lengths"), and the characters of a key after its provider's prefix.
const (
	maxDisplayName = 255
	maxKey         = 100
	maxUnit        = 50
)

// tooLong reports whether s is longer than max code points.
func tooLong(s string, max int) bool { return utf8.RuneCountInString(s) > max }

var (
	keyRest      = regexp.MustCompile(`^[a-z0-9_]+$`)
	providerForm = regexp.MustCompile(`^[a-z0-9]+$`)
	stepIDForm   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	durationForm = regexp.MustCompile(`^([0-9]+)(\.[0-9]{3}|\.[0-9]{6}|\.[0-9]{9})?s$`)
	versionForm  = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
)

type obj = map[string]any

func ptr(parts ...any) string {
	var b strings.Builder
	for _, p := range parts {
		b.WriteByte('/')
		s := fmt.Sprint(p)
		s = strings.ReplaceAll(s, "~", "~0")
		s = strings.ReplaceAll(s, "/", "~1")
		b.WriteString(s)
	}
	return b.String()
}

func in(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// CheckManifest reads a manifest as the console does, from its raw body, and
// returns the refusal it answers, or nil when it reads the manifest whole.
// consoleVersions are the versions the console speaks. Where a manifest holds
// several faults the console names one and no reader relies on which; this
// reading checks the version first and then goes through the fields in the order
// the definitions list them, so each vector of the repository holds exactly one.
func CheckManifest(raw []byte, consoleVersions []string) *Fault {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var top any
	if err := dec.Decode(&top); err != nil {
		return &Fault{Problem: InvalidValue, Field: ""}
	}
	m, ok := top.(obj)
	if !ok {
		return &Fault{Problem: InvalidValue, Field: ""}
	}
	// The version first.
	if v, ok := m["protocol_version"].(string); ok && v != "" {
		if !versionForm.MatchString(v) || !in(consoleVersions, v) {
			return &Fault{Problem: UnsupportedVersion, Field: "/protocol_version", Versions: consoleVersions}
		}
	} else if m["protocol_version"] == nil {
		return &Fault{Problem: Missing, Field: "/protocol_version"}
	} else {
		return &Fault{Problem: InvalidValue, Field: "/protocol_version"}
	}
	// A member given twice is read from the bytes as written: the parsed object above
	// holds one of the two.
	var me *decode.ManifestError
	if _, err := decode.Manifest(raw); errors.As(err, &me) && me.Problem == decode.ProblemDuplicate {
		return &Fault{Problem: Duplicate, Field: me.Field}
	}
	if f := unknownFields(m, (&v0_1.Manifest{}).ProtoReflect().Descriptor(), ""); f != nil {
		return f
	}
	c := &checker{m: m}
	if f := c.manifest(); f != nil {
		return f
	}
	if at, ok := nulIn(m, ""); ok {
		return &Fault{Problem: InvalidValue, Field: at}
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
	case obj:
		names := make([]string, 0, len(x))
		for n := range x {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if p, ok := nulIn(x[n], at+ptr(n)); ok {
				return p, true
			}
		}
	case []any:
		for i, e := range x {
			if p, ok := nulIn(e, at+ptr(i)); ok {
				return p, true
			}
		}
	}
	return "", false
}

func unknownFields(o obj, md protoreflect.MessageDescriptor, at string) *Fault {
	known := map[string]protoreflect.FieldDescriptor{}
	for i := 0; i < md.Fields().Len(); i++ {
		fd := md.Fields().Get(i)
		// A manifest is read under the snake_case names only: lowerCamelCase is a
		// field the version does not define (spec/json-spelling.md).
		known[string(fd.Name())] = fd
	}
	names := make([]string, 0, len(o))
	for n := range o {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if _, ok := known[n]; !ok {
			// An unknown field names the object that holds it.
			return &Fault{Problem: UnknownField, Field: at}
		}
	}
	for _, n := range names {
		fd := known[n]
		if fd.Message() == nil {
			continue
		}
		switch v := o[n].(type) {
		case obj:
			if f := unknownFields(v, fd.Message(), at+ptr(fd.Name())); f != nil {
				return f
			}
		case []any:
			for i, e := range v {
				if eo, ok := e.(obj); ok {
					if f := unknownFields(eo, fd.Message(), at+ptr(fd.Name(), i)); f != nil {
						return f
					}
				}
			}
		}
	}
	return nil
}

type checker struct {
	m obj
}

func fault(problem string, parts ...any) *Fault {
	return &Fault{Problem: problem, Field: ptr(parts...)}
}

// str reads a string member; present is false for an absent or null member and
// for an empty string, which every required string counts as missing.
func str(o obj, name string) (v string, present bool, wrongType bool) {
	x, ok := o[name]
	if !ok || x == nil {
		return "", false, false
	}
	s, ok := x.(string)
	if !ok {
		return "", false, true
	}
	return s, s != "", false
}

func list(o obj, name string) (l []any, present bool, wrongType bool) {
	x, ok := o[name]
	if !ok || x == nil {
		return nil, false, false
	}
	l, ok = x.([]any)
	if !ok {
		return nil, false, true
	}
	return l, true, false
}

// strings reads a list of strings from a member and refuses an element that is
// not a string.
func strList(o obj, name string, at ...any) ([]string, *Fault) {
	l, _, wrong := list(o, name)
	if wrong {
		return nil, fault(InvalidValue, append(at, name)...)
	}
	out := make([]string, len(l))
	for i, e := range l {
		s, ok := e.(string)
		if !ok {
			return nil, fault(InvalidValue, append(at, name, i)...)
		}
		out[i] = s
	}
	return out, nil
}

// closedList checks each element of a list against its list and for repeats.
func closedList(vals []string, allowed []string, at ...any) *Fault {
	seen := map[string]bool{}
	for i, v := range vals {
		if !in(allowed, v) {
			return fault(UnknownValue, append(at[:len(at):len(at)], i)...)
		}
		if seen[v] {
			return fault(Duplicate, append(at[:len(at):len(at)], i)...)
		}
		seen[v] = true
	}
	return nil
}

func (c *checker) manifest() *Fault {
	m := c.m
	provider, ok, wrong := str(m, "provider")
	switch {
	case wrong:
		return fault(InvalidValue, "provider")
	case !ok:
		return fault(Missing, "provider")
	case !providerForm.MatchString(provider):
		return fault(InvalidValue, "provider")
	}
	if name, ok, wrong := str(m, "display_name"); wrong {
		return fault(InvalidValue, "display_name")
	} else if !ok {
		return fault(Missing, "display_name")
	} else if tooLong(name, maxDisplayName) {
		return fault(InvalidValue, "display_name")
	}
	if _, present, _ := list(m, "classes"); !present {
		return fault(Missing, "classes")
	}
	classes, f := strList(m, "classes")
	if f != nil {
		return f
	}
	if f := closedList(classes, classList, "classes"); f != nil {
		return f
	}
	switch n := m["max_read_back_page"].(type) {
	case nil:
		return fault(Missing, "max_read_back_page")
	case json.Number:
		if v, err := n.Int64(); err != nil || v < 1 {
			return fault(InvalidValue, "max_read_back_page")
		}
	default:
		return fault(InvalidValue, "max_read_back_page")
	}
	if _, present, _ := list(m, "identity"); !present {
		return fault(Missing, "identity")
	}
	identity, f := strList(m, "identity")
	if f != nil {
		return f
	}
	if f := closedList(identity, identityList, "identity"); f != nil {
		return f
	}
	keys, present, wrong := list(m, "keys")
	if wrong {
		return fault(InvalidValue, "keys")
	}
	if !present || len(keys) == 0 {
		return fault(Missing, "keys")
	}
	if f := c.keys(provider, keys, classes); f != nil {
		return f
	}
	if f := c.onForget(); f != nil {
		return f
	}
	return c.lifecycle(classes)
}

func (c *checker) onForget() *Fault {
	x, ok := c.m["on_forget"]
	if !ok || x == nil {
		return fault(Missing, "on_forget")
	}
	o, ok := x.(obj)
	if !ok {
		return fault(InvalidValue, "on_forget")
	}
	v, ok, wrong := str(o, "value")
	switch {
	case wrong:
		return fault(InvalidValue, "on_forget", "value")
	case !ok:
		return fault(Missing, "on_forget", "value")
	case !in(forgetList, v):
		return fault(UnknownValue, "on_forget", "value")
	}
	if _, ok, wrong := str(o, "sentence"); wrong {
		return fault(InvalidValue, "on_forget", "sentence")
	} else if !ok {
		return fault(Missing, "on_forget", "sentence")
	}
	return nil
}

func (c *checker) lifecycle(classes []string) *Fault {
	m := c.m
	hasLifecycle := in(classes, "lifecycle")
	ops, f := strList(m, "operations")
	if f != nil {
		return f
	}
	states, f := strList(m, "states")
	if f != nil {
		return f
	}
	before, _, wrong := str(m, "before_delete")
	if wrong {
		return fault(InvalidValue, "before_delete")
	}
	if f := closedList(ops, operationList, "operations"); f != nil {
		return f
	}
	seen := map[string]bool{}
	for i, s := range states {
		if seen[s] {
			return fault(Duplicate, "states", i)
		}
		seen[s] = true
	}
	if !hasLifecycle {
		switch {
		case len(ops) > 0:
			return fault(NotAllowed, "operations")
		case len(states) > 0:
			return fault(NotAllowed, "states")
		case before != "":
			return fault(NotAllowed, "before_delete")
		}
		return nil
	}
	if len(ops) == 0 {
		return fault(Missing, "operations")
	}
	setStatus := in(ops, "set_status")
	switch {
	case setStatus && len(states) == 0:
		return fault(Missing, "states")
	case !setStatus && len(states) > 0:
		return fault(NotAllowed, "states")
	}
	if before != "" {
		if !in(states, before) {
			return fault(UnknownValue, "before_delete")
		}
		if !setStatus || !in(ops, "delete") {
			return fault(NotAllowed, "before_delete")
		}
	}
	return nil
}

func (c *checker) keys(provider string, keys []any, classes []string) *Fault {
	type decl struct{ recipient, kind string }
	declared := map[string]decl{}
	// First pass: what each key is, so that `through` can name any key.
	for _, k := range keys {
		if ko, ok := k.(obj); ok {
			name, _, _ := str(ko, "key")
			r, _, _ := str(ko, "recipient")
			kd, _, _ := str(ko, "kind")
			declared[name] = decl{r, kd}
		}
	}
	seen := map[string]bool{}
	anyNames := false
	for i, k := range keys {
		ko, ok := k.(obj)
		if !ok {
			return fault(InvalidValue, "keys", i)
		}
		at := []any{"keys", i}
		path := func(name ...any) []any { return append(at[:len(at):len(at)], name...) }
		name, ok, wrong := str(ko, "key")
		switch {
		case wrong:
			return fault(InvalidValue, path("key")...)
		case !ok:
			return fault(Missing, path("key")...)
		case !strings.HasPrefix(name, provider+"_") || !keyRest.MatchString(name[len(provider)+1:]) || tooLong(name, maxKey):
			// The provider's prefix, then one or more of a-z, 0-9 and _, 100 in all.
			return fault(InvalidValue, path("key")...)
		case seen[name]:
			return fault(Duplicate, path("key")...)
		}
		seen[name] = true
		if label, ok, wrong := str(ko, "display_name"); wrong {
			return fault(InvalidValue, path("display_name")...)
		} else if !ok {
			return fault(Missing, path("display_name")...)
		} else if tooLong(label, maxDisplayName) {
			return fault(InvalidValue, path("display_name")...)
		}
		recipient, ok, wrong := str(ko, "recipient")
		switch {
		case wrong:
			return fault(InvalidValue, path("recipient")...)
		case !ok:
			return fault(Missing, path("recipient")...)
		case !in(recipientList, recipient):
			return fault(UnknownValue, path("recipient")...)
		}
		kind, ok, wrong := str(ko, "kind")
		switch {
		case wrong:
			return fault(InvalidValue, path("kind")...)
		case !ok:
			return fault(Missing, path("kind")...)
		case !in(kindList, kind):
			return fault(UnknownValue, path("kind")...)
		}
		_, hasNames := ko["names"]
		hasNames = hasNames && ko["names"] != nil
		if f := c.byKind(ko, kind, recipient, path, func(through string) (string, string, bool) {
			d, ok := declared[through]
			return d.recipient, d.kind, ok
		}); f != nil {
			return f
		}
		if hasNames {
			anyNames = true
			if !in(classes, "names") || !in(classes, "lifecycle") {
				return fault(NotAllowed, path("names")...)
			}
			if f := names(ko, path); f != nil {
				return f
			}
		}
		if r, ok := ko["rename"]; ok && r != nil {
			b, isBool := r.(bool)
			switch {
			case !isBool:
				return fault(InvalidValue, path("rename")...)
			case b && !hasNames:
				return fault(NotAllowed, path("rename")...)
			}
		}
	}
	for j, cl := range classes {
		if cl == "names" && !anyNames {
			return fault(NotAllowed, "classes", j)
		}
	}
	return nil
}

// byKind checks what a key carries by its kind and holder.
func (c *checker) byKind(ko obj, kind, recipient string, path func(...any) []any, lookup func(string) (string, string, bool)) *Fault {
	has := func(name string) bool { x, ok := ko[name]; return ok && x != nil }
	// `steps` is left out or a list: a present null is neither (spec/manifest.md, "The
	// steps").
	if x, ok := ko["steps"]; ok && x == nil {
		return fault(InvalidValue, path("steps")...)
	}
	if kind == "switch" {
		if _, ok, wrong := str(ko, "while_off"); wrong {
			return fault(InvalidValue, path("while_off")...)
		} else if !ok {
			return fault(Missing, path("while_off")...)
		}
		for _, n := range []string{"unit", "enforced_by", "order", "through", "steps", "names", "rename"} {
			if has(n) {
				return fault(NotAllowed, path(n)...)
			}
		}
		return nil
	}
	if has("while_off") {
		return fault(NotAllowed, path("while_off")...)
	}
	if unit, ok, wrong := str(ko, "unit"); wrong {
		return fault(InvalidValue, path("unit")...)
	} else if !ok {
		return fault(Missing, path("unit")...)
	} else if tooLong(unit, maxUnit) {
		return fault(InvalidValue, path("unit")...)
	}
	by, ok, wrong := str(ko, "enforced_by")
	switch {
	case wrong:
		return fault(InvalidValue, path("enforced_by")...)
	case !ok:
		return fault(Missing, path("enforced_by")...)
	case !in(enforcerList, by):
		return fault(UnknownValue, path("enforced_by")...)
	case recipient == "person" && by != "application":
		return fault(NotAllowed, path("enforced_by")...)
	}
	if recipient == "person" {
		for _, n := range []string{"names", "rename"} {
			if has(n) {
				return fault(NotAllowed, path(n)...)
			}
		}
	}
	order, ok, wrong := str(ko, "order")
	switch {
	case wrong:
		return fault(InvalidValue, path("order")...)
	case !ok:
		return fault(Missing, path("order")...)
	case !in(orderList, order):
		return fault(UnknownValue, path("order")...)
	}
	if through, ok, wrong := str(ko, "through"); wrong {
		return fault(InvalidValue, path("through")...)
	} else if ok {
		r, k, found := lookup(through)
		switch {
		case !found:
			return fault(UnknownValue, path("through")...)
		case k != "switch":
			return fault(NotAllowed, path("through")...)
		case recipient == "person" && r == "workspace":
			return fault(NotAllowed, path("through")...)
		}
	}
	return steps(ko, path)
}

// steps checks a limit's steps. A limit may declare none, with `steps` left out or
// written as an empty list, which mean the same (spec/manifest.md, "The steps"); byKind
// has refused a present null.
func steps(ko obj, path func(...any) []any) *Fault {
	l, _, wrong := list(ko, "steps")
	if wrong {
		return fault(InvalidValue, path("steps")...)
	}
	ids := map[string]bool{}
	reclaims := 0
	for j, s := range l {
		so, ok := s.(obj)
		if !ok {
			return fault(InvalidValue, path("steps", j)...)
		}
		sp := func(name string) []any { return path("steps", j, name) }
		id, ok, wrong := str(so, "id")
		switch {
		case wrong:
			return fault(InvalidValue, sp("id")...)
		case !ok:
			return fault(Missing, sp("id")...)
		case !stepIDForm.MatchString(id) || in([]string{"keep", "null", "undefined", "constructor"}, id):
			return fault(InvalidValue, sp("id")...)
		case ids[id]:
			return fault(Duplicate, sp("id")...)
		}
		ids[id] = true
		does, ok, wrong := str(so, "does")
		switch {
		case wrong:
			return fault(InvalidValue, sp("does")...)
		case !ok:
			return fault(Missing, sp("does")...)
		case !in(doesList, does):
			return fault(UnknownValue, sp("does")...)
		}
		if _, ok, wrong := str(so, "sentence"); wrong {
			return fault(InvalidValue, sp("sentence")...)
		} else if !ok {
			return fault(Missing, sp("sentence")...)
		}
		_, hasAfter := so["after"]
		hasAfter = hasAfter && so["after"] != nil
		switch {
		case j == 0 && hasAfter:
			return fault(NotAllowed, sp("after")...)
		case j > 0 && !hasAfter:
			return fault(Missing, sp("after")...)
		case hasAfter && !positiveDuration(so["after"]):
			return fault(InvalidValue, sp("after")...)
		}
		del, hasDel := so["delete_after"]
		hasDel = hasDel && del != nil
		switch {
		case does == "restrict" && hasDel:
			return fault(NotAllowed, sp("delete_after")...)
		case does == "reclaim" && !hasDel:
			return fault(Missing, sp("delete_after")...)
		case hasDel && !positiveDuration(del):
			return fault(InvalidValue, sp("delete_after")...)
		}
		switch {
		case does == "reclaim" && reclaims > 0:
			return fault(Duplicate, sp("does")...)
		case does == "restrict" && reclaims > 0:
			return fault(NotAllowed, sp("does")...)
		}
		if does == "reclaim" {
			reclaims++
		}
	}
	return nil
}

func positiveDuration(x any) bool {
	s, ok := x.(string)
	if !ok {
		return false
	}
	m := durationForm.FindStringSubmatch(s)
	if m == nil {
		return false
	}
	return strings.Trim(m[1]+strings.TrimPrefix(m[2], "."), "0") != ""
}

func names(ko obj, path func(...any) []any) *Fault {
	l, present, wrong := list(ko, "names")
	switch {
	case wrong:
		return fault(InvalidValue, path("names")...)
	case !present || len(l) == 0:
		return fault(Missing, path("names")...)
	case len(l) > 2:
		return fault(NotAllowed, path("names", 2)...)
	}
	kinds := map[string]bool{}
	for j, n := range l {
		no, ok := n.(obj)
		if !ok {
			return fault(InvalidValue, path("names", j)...)
		}
		k, ok, wrong := str(no, "kind")
		switch {
		case wrong:
			return fault(InvalidValue, path("names", j, "kind")...)
		case !ok:
			return fault(Missing, path("names", j, "kind")...)
		case !in(nameKindList, k):
			return fault(UnknownValue, path("names", j, "kind")...)
		case kinds[k]:
			return fault(Duplicate, path("names", j, "kind")...)
		}
		kinds[k] = true
		switch r := no["required"].(type) {
		case nil:
			return fault(Missing, path("names", j, "required")...)
		case bool:
		default:
			_ = r
			return fault(InvalidValue, path("names", j, "required")...)
		}
	}
	return nil
}
