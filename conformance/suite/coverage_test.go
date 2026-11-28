// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"os"
	"sort"
	"strings"
	"testing"
)

// noFailingFixture is the file that lists the cases no fixture fails yet, one identifier
// to a line.
const noFailingFixture = "testdata/no-failing-fixture.txt"

// failedByAFixture returns the cases a fixture fails, read from the tables of the tests
// that assert a failed outcome: the mutant table, the table of single cases and the
// probe's table. The value names the table that fails the case.
func failedByAFixture() map[string]string {
	out := map[string]string{}
	add := func(id, where string) {
		if _, ok := out[id]; !ok {
			out[id] = where
		}
	}
	for _, r := range mutantRows {
		for _, ids := range [][]string{r.push, r.pull} {
			for _, id := range ids {
				add(id, "the mutant "+r.name)
			}
		}
	}
	for _, r := range breakRows {
		add(r.id, "the fault "+r.name)
	}
	for _, r := range probeRows {
		for _, id := range r.failed {
			add(id, "the probe's fault "+r.name)
		}
	}
	return out
}

// Every case of the core is failed by a connector that breaks the rule it checks, or is
// named in testdata/no-failing-fixture.txt. A case whose line is there and which a
// fixture now fails has its line removed, so the list only shrinks; a line that names no
// case is removed as well.
func TestEveryCaseHasAFixtureThatFailsItOrIsListed(t *testing.T) {
	registered := map[string]bool{}
	for _, id := range Default.IDs() {
		registered[id] = true
	}
	failed := failedByAFixture()
	for id, where := range failed {
		if !registered[id] {
			t.Errorf("%s fails %s, which is no case of the core", where, id)
		}
	}
	text, err := os.ReadFile(noFailingFixture)
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	var order []string
	for _, line := range strings.Split(string(text), "\n") {
		id := strings.TrimSpace(line)
		if id == "" {
			continue
		}
		if listed[id] {
			t.Errorf("%s is listed twice in %s", id, noFailingFixture)
		}
		listed[id] = true
		order = append(order, id)
		switch {
		case !registered[id]:
			t.Errorf("%s lists %s, which is no case of the core: remove the line", noFailingFixture, id)
		case failed[id] != "":
			t.Errorf("%s lists %s, which %s fails: remove the line", noFailingFixture, id, failed[id])
		}
	}
	if !sort.StringsAreSorted(order) {
		t.Errorf("%s is not in the order of the identifiers", noFailingFixture)
	}
	var missing []string
	for id := range registered {
		if failed[id] == "" && !listed[id] {
			missing = append(missing, id)
		}
	}
	sort.Strings(missing)
	for _, id := range missing {
		t.Errorf("%s is failed by no fixture and is not listed in %s: add a fault that breaks its rule, or list it", id, noFailingFixture)
	}
}
