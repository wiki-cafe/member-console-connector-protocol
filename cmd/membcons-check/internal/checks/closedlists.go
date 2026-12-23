// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"io/fs"
	"regexp"

	"google.golang.org/protobuf/reflect/protoreflect"

	"membcons.dev/connector/cmd/membcons-check/internal/defs"
)

// valueGrammar is the grammar of every value of a closed list: 1 to 64 bytes of
// lowercase ASCII letters, digits and `_`, beginning with a letter.
var valueGrammar = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// unknownMeaning matches a comment that says what a value outside the list means
// where the field is used: it names a value the receiver "does not know" or one
// "outside" the list, or calls it "unknown".
var unknownMeaning = regexp.MustCompile(`(?i)\b(does not know|do not know|outside|unknown|not in the list)\b`)

// majorOf returns the protocol major a package spells and whether it is 1 or more:
// the last element of the package is `v` and a number, as in `v1`.
var publishedMajor = regexp.MustCompile(`(^|\.)v[1-9][0-9]*$`)

// CheckClosedLists is the check `closed-lists` (spec/json-spelling.md, "Values from a closed list").
// baseline is
// the last published version's repository root, or nil: from 1.0 a list that has
// lost a value against it fails.
func CheckClosedLists(root, baseline fs.FS) ([]Finding, error) {
	set, err := defs.Load(root)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, e := range set.Enums() {
		out = append(out, finding(ClosedLists, defs.Where(e), "an enum; every field whose values come from a list is a string"))
	}
	for _, fd := range set.Fields() {
		if fd.Kind() == protoreflect.EnumKind {
			out = append(out, finding(ClosedLists, defs.Where(fd), "a field of enum type; use a string"))
		}
		values, has := defs.ClosedList(fd)
		if !has {
			continue
		}
		if fd.Kind() != protoreflect.StringKind {
			out = append(out, finding(ClosedLists, defs.Where(fd), "carries closed_list but is not a string"))
			continue
		}
		if len(values) == 0 {
			out = append(out, finding(ClosedLists, defs.Where(fd), "lists no value"))
		}
		seen := map[string]bool{}
		for _, v := range values {
			if !valueGrammar.MatchString(v) {
				out = append(out, finding(ClosedLists, defs.Where(fd), "value %q is outside the grammar (1 to 64 bytes of lowercase ASCII letters, digits and _, beginning with a letter)", v))
			}
			if seen[v] {
				out = append(out, finding(ClosedLists, defs.Where(fd), "value %q is listed twice", v))
			}
			seen[v] = true
		}
		if !unknownMeaning.MatchString(defs.Comment(fd)) {
			out = append(out, finding(ClosedLists, defs.Where(fd), "the comment does not say what a value outside the list means where the field is used"))
		}
	}
	if baseline != nil {
		lost, err := listsLost(set, baseline)
		if err != nil {
			return nil, err
		}
		out = append(out, lost...)
	}
	return sortFindings(out), nil
}

// listsLost reports each list of a published major (v1 and later) that has lost
// a value against the baseline. buf breaking does not see a list held in an option.
func listsLost(cur *defs.Set, baseline fs.FS) ([]Finding, error) {
	old, err := defs.Load(baseline)
	if err != nil {
		return nil, err
	}
	now := map[string]map[string]bool{}
	exists := map[string]bool{}
	for _, fd := range cur.Fields() {
		exists[string(fd.FullName())] = true
		if vs, ok := defs.ClosedList(fd); ok {
			m := map[string]bool{}
			for _, v := range vs {
				m[v] = true
			}
			now[string(fd.FullName())] = m
		}
	}
	var out []Finding
	for _, fd := range old.Fields() {
		pkg := string(fd.ParentFile().Package())
		if !publishedMajor.MatchString(pkg) {
			continue
		}
		vs, ok := defs.ClosedList(fd)
		if !ok {
			continue
		}
		have, present := now[string(fd.FullName())]
		if !present && !exists[string(fd.FullName())] {
			// A deleted field is for buf breaking (FIELD_NO_DELETE) to report.
			continue
		}
		for _, v := range vs {
			// A field that stays without its closed_list option has lost every value.
			if !present || !have[v] {
				out = append(out, finding(ClosedLists, defs.Where(fd), "the published list lost the value %q", v))
			}
		}
	}
	return out, nil
}
