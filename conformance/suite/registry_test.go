// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"errors"
	"strings"
	"testing"
)

func okRun(*T) error { return nil }

func TestGroupsAreTheEightOfTheCoreInOrder(t *testing.T) {
	want := []Group{
		"protocol-specification", "protocol-versions", "connector-pairing", "protocol-signatures",
		"protocol-transports", "connector-manifest", "connector-obligations", "protocol-personal-data",
	}
	if len(Groups) != len(want) {
		t.Fatalf("Groups = %v, want %v", Groups, want)
	}
	for i := range want {
		if Groups[i] != want[i] {
			t.Fatalf("Groups[%d] = %q, want %q", i, Groups[i], want[i])
		}
	}
}

func TestCaseIdentifiersNameTheirCapability(t *testing.T) {
	tests := []struct {
		name string
		c    Case
		ok   bool
	}{
		{"well formed", Case{ID: "connector-pairing/wrong-proof", Group: ConnectorPairing, Run: okRun}, true},
		{"digits in the case name", Case{ID: "protocol-signatures/v2a-entry", Group: ProtocolSignatures, Run: okRun}, true},
		{"no capability", Case{ID: "wrong-proof", Group: ConnectorPairing, Run: okRun}, false},
		{"uppercase", Case{ID: "connector-pairing/Wrong-Proof", Group: ConnectorPairing, Run: okRun}, false},
		{"underscore", Case{ID: "connector-pairing/wrong_proof", Group: ConnectorPairing, Run: okRun}, false},
		{"another capability than the group", Case{ID: "protocol-signatures/x", Group: ConnectorPairing, Run: okRun}, false},
		{"a group outside the core", Case{ID: "something-else/x", Group: "something-else", Run: okRun}, false},
		{"a class outside the list", Case{ID: "connector-pairing/x", Group: ConnectorPairing, Class: "forget", Run: okRun}, false},
		{"a declared class", Case{ID: "connector-obligations/x", Group: ConnectorObligations, Class: "usage", Run: okRun}, true},
		{"nothing to run", Case{ID: "connector-pairing/x", Group: ConnectorPairing}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := NewRegistry().Add(tc.c)
			if (err == nil) != tc.ok {
				t.Fatalf("Add() error = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

func TestAnIdentifierIsNotRegisteredTwice(t *testing.T) {
	r := NewRegistry()
	c := Case{ID: "connector-pairing/x", Group: ConnectorPairing, Run: okRun}
	if err := r.Add(c); err != nil {
		t.Fatal(err)
	}
	if err := r.Add(c); err == nil {
		t.Fatal("a second case with the same identifier was accepted")
	}
}

func TestCasesRunGroupByGroupInTheOrderOfTheCore(t *testing.T) {
	r := NewRegistry()
	for _, id := range []string{
		"protocol-personal-data/a", "connector-obligations/a", "connector-pairing/a",
		"protocol-versions/b", "protocol-versions/a", "protocol-specification/a",
	} {
		g, _, _ := strings.Cut(id, "/")
		if err := r.Add(Case{ID: id, Group: Group(g), Run: okRun}); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for _, c := range r.Cases() {
		got = append(got, c.ID)
	}
	want := "protocol-specification/a protocol-versions/b protocol-versions/a connector-pairing/a connector-obligations/a protocol-personal-data/a"
	if strings.Join(got, " ") != want {
		t.Fatalf("order = %v, want %s", got, want)
	}
}

func TestDefaultRegistryIsValid(t *testing.T) {
	for _, c := range Default.Cases() {
		if err := c.Validate(); err != nil {
			t.Error(err)
		}
	}
}

func TestPublishedIdentifiersAreNotRemovedOrReused(t *testing.T) {
	published, err := PublishedCases()
	if err != nil {
		t.Fatal(err)
	}
	if problems := CheckPublished(published, Default); len(problems) > 0 {
		t.Fatalf("published identifiers lost: %v", problems)
	}

	r := NewRegistry()
	if err := r.Add(Case{ID: "connector-pairing/kept", Group: ConnectorPairing, Run: okRun}); err != nil {
		t.Fatal(err)
	}
	if err := r.Add(Case{ID: "connector-pairing/moved", Group: ConnectorPairing, Run: okRun}); err != nil {
		t.Fatal(err)
	}
	synthetic, err := ParsePublished(`
# a comment
connector-pairing/kept connector-pairing
connector-pairing/removed connector-pairing
connector-pairing/moved protocol-signatures
`)
	if err != nil {
		t.Fatal(err)
	}
	problems := CheckPublished(synthetic, r)
	if len(problems) != 2 || !strings.Contains(problems[0], "removed") || !strings.Contains(problems[1], "moved") {
		t.Fatalf("problems = %v, want the removed and the moved identifier", problems)
	}
}

func TestPublishedListRefusesAMalformedOrRepeatedLine(t *testing.T) {
	for _, text := range []string{"only-one-field", "a/b g extra", "a/b g\na/b g"} {
		if _, err := ParsePublished(text); err == nil {
			t.Errorf("ParsePublished(%q) accepted it", text)
		}
	}
}

// The core and the probe hold no case about limit behaviour (a step, keep, a
// reclaim, a count against a limit); a limit entry is checked only for decoding,
// in protocol-specification. The cases for limited keys come with the console's
// limits.
func TestTheCoreAndTheProbeHoldNoLimitBehaviourCase(t *testing.T) {
	if got := LimitBehaviourCases(Default.Cases()); len(got) > 0 {
		t.Errorf("the core holds limit-behaviour cases: %v", got)
	}
	if got := LimitBehaviourCases(Default.Probe()); len(got) > 0 {
		t.Errorf("the probe holds limit-behaviour cases: %v", got)
	}
}

func TestLimitBehaviourCasesAreRecognised(t *testing.T) {
	mk := func(id string) Case {
		g, _, _ := strings.Cut(id, "/")
		return Case{ID: id, Group: Group(g), Run: okRun}
	}
	behaviour := []string{
		"connector-obligations/step-restricts-the-key",
		"connector-obligations/keep-leaves-the-rest",
		"connector-obligations/reclaim-at-zero",
		"connector-obligations/count-against-limit",
		"protocol-specification/limit-entry-over-limit-step",
		"protocol-specification/limit-entry-decodes-then-restricts",
		"protocol-specification/limit-entry-decoding-with-a-step",
	}
	for _, id := range behaviour {
		if got := LimitBehaviourCases([]Case{mk(id)}); len(got) != 1 {
			t.Errorf("%s was not recognised as limit behaviour", id)
		}
	}
	allowed := []string{
		"protocol-specification/limit-entry-decodes",
		"protocol-specification/limit-entry-limit-absent",
		"protocol-specification/limit-entry-limit-null",
		"protocol-specification/limit-entry-limit-negative",
		"connector-obligations/absent-key-reads-as-not-held",
		"connector-obligations/granted-absent-and-null",
		"protocol-versions/reserved-field",
		"protocol-specification/stepwise-spelling-is-not-a-word",
	}
	for _, id := range allowed {
		if got := LimitBehaviourCases([]Case{mk(id)}); len(got) != 0 {
			t.Errorf("%s was taken for limit behaviour", id)
		}
	}
}

func TestProbeIsTheMarkedSubsetOfTheCore(t *testing.T) {
	r := NewRegistry()
	for _, c := range []Case{
		{ID: "protocol-versions/reserved-field", Group: ProtocolVersions, Probe: true, Run: okRun},
		{ID: "connector-pairing/wrong-proof", Group: ConnectorPairing, Run: okRun},
	} {
		if err := r.Add(c); err != nil {
			t.Fatal(err)
		}
	}
	p := r.Probe()
	if len(p) != 1 || p[0].ID != "protocol-versions/reserved-field" {
		t.Fatalf("Probe() = %v", p)
	}
}

func TestRegisterStopsOnABadCase(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("Register accepted a malformed case")
		}
	}()
	Register(Case{ID: "bad", Run: func(*T) error { return errors.New("x") }})
}
