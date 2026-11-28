// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"google.golang.org/protobuf/reflect/protoreflect"

	"membcons.dev/connector/cmd/membcons-check/internal/defs"
)

// ScalarListPath is the committed list of the singular scalar fields that have no
// explicit presence.
const ScalarListPath = "spec/scalar-presence.txt"

// ScalarEntries returns, sorted, one entry for every singular scalar field of the
// definitions without explicit presence: "<full field name> <kind>". Such a field
// cannot tell an absent value from the zero value, so each one is a decision a
// reviewer makes by editing the list.
func ScalarEntries(set *defs.Set) []string {
	var out []string
	for _, fd := range set.Fields() {
		if fd.IsList() || fd.IsMap() || fd.HasPresence() || !defs.IsScalar(fd.Kind()) {
			continue
		}
		out = append(out, fmt.Sprintf("%s %s", fd.FullName(), kindName(fd.Kind())))
	}
	sort.Strings(out)
	return out
}

func kindName(k protoreflect.Kind) string { return strings.ToLower(k.String()) }

// ScalarListFile renders the committed list for entries.
func ScalarListFile(entries []string) []byte {
	return []byte(listHeader("# Every singular scalar field without explicit presence, one per line as\n"+
		"# \"<field> <kind>\". The check `scalar-presence` fails a definition that adds one\n"+
		"# this file does not list, and a line that names no such field; regenerate with\n"+
		"# `go run ./cmd/membcons-check scalar-presence -update` and review the change.\n") +
		strings.Join(entries, "\n") + "\n")
}

// CheckScalarPresence is the check `scalar-presence`.
func CheckScalarPresence(root fs.FS) ([]Finding, error) {
	set, err := defs.Load(root)
	if err != nil {
		return nil, err
	}
	listed, err := readList(root, ScalarListPath)
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, e := range ScalarEntries(set) {
		have[e] = true
	}
	inList := map[string]bool{}
	var out []Finding
	for _, e := range listed {
		inList[e] = true
		if !have[e] {
			out = append(out, finding(ScalarPresence, e, "listed, but no such singular scalar field without presence exists"))
		}
	}
	for e := range have {
		if !inList[e] {
			out = append(out, finding(ScalarPresence, e, "a singular scalar field without explicit presence that %s does not list; mark it `optional` or add it to the list in a reviewed change", ScalarListPath))
		}
	}
	return sortFindings(out), nil
}
