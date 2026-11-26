// SPDX-License-Identifier: Apache-2.0

// Package suite is the conformance suite's core: the run loop, the case registry,
// the JSON report, and the console the suite plays toward one connector. The cases
// themselves are added to the registry one group at a time, each from a file of its
// own that registers into Default.
package suite

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"membcons.dev/connector/protocol/v0_1/decode"
)

// Group is one group of the core. Its name is the capability whose rule its cases
// check, so a case belongs to the group its identifier names.
type Group string

// The groups of the core.
const (
	ProtocolSpecification Group = "protocol-specification"
	ProtocolVersions      Group = "protocol-versions"
	ConnectorPairing      Group = "connector-pairing"
	ProtocolSignatures    Group = "protocol-signatures"
	ProtocolTransports    Group = "protocol-transports"
	ConnectorManifest     Group = "connector-manifest"
	ConnectorObligations  Group = "connector-obligations"
	ProtocolPersonalData  Group = "protocol-personal-data"
)

// Groups lists the groups in the order a run takes them, and no others.
var Groups = []Group{
	ProtocolSpecification,
	ProtocolVersions,
	ConnectorPairing,
	ProtocolSignatures,
	ProtocolTransports,
	ConnectorManifest,
	ConnectorObligations,
	ProtocolPersonalData,
}

// Case is one check of a connector.
type Case struct {
	// ID is `<capability>/<case>`: the capability is the case's group, and the case
	// is a lowercase name with words separated by `-`.
	ID    string
	Group Group
	// Class is the optional class the case needs, one of the manifest's classes, or
	// empty. A case whose class the announced manifest does not declare is skipped,
	// and nothing it needs is sent. Forget is not a class, so a forget case names none.
	Class string
	// NoPairing marks a case that runs without a paired connector, as the cases of
	// certificates and of pairing itself do. Every other case is reported failed
	// when pairing did not succeed.
	NoPairing bool
	// Probe marks a case the console's probe also runs, under the same identifier.
	Probe bool
	// Run makes the check. It reports a failure by returning an error, and may
	// record the exchange with T.Record.
	Run func(t *T) error
}

var idShape = regexp.MustCompile(`^([a-z]+(?:-[a-z]+)*)/([a-z0-9]+(?:-[a-z0-9]+)*)$`)

// Validate says whether the case is well formed: an identifier of the form
// `<capability>/<case>` whose capability is the case's group, a group of the core,
// a class from the manifest's closed list, and something to run.
func (c Case) Validate() error {
	m := idShape.FindStringSubmatch(c.ID)
	if m == nil {
		return fmt.Errorf("case %q: the identifier is not <capability>/<case> in lowercase words joined by -", c.ID)
	}
	if !knownGroup(c.Group) {
		return fmt.Errorf("case %q: %q is not a group of the core", c.ID, c.Group)
	}
	if m[1] != string(c.Group) {
		return fmt.Errorf("case %q: the identifier names capability %q but the case is in group %q", c.ID, m[1], c.Group)
	}
	if c.Class != "" && !contains(decode.Lists["classes"], c.Class) {
		return fmt.Errorf("case %q: %q is not an optional class", c.ID, c.Class)
	}
	if c.Run == nil {
		return fmt.Errorf("case %q: nothing to run", c.ID)
	}
	return nil
}

func knownGroup(g Group) bool {
	for _, x := range Groups {
		if x == g {
			return true
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Registry holds cases by identifier.
type Registry struct {
	cases []Case
	ids   map[string]bool
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{ids: map[string]bool{}} }

// Add registers a case. It refuses a malformed case and an identifier already held,
// so no identifier is reused for another check.
func (r *Registry) Add(c Case) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if r.ids[c.ID] {
		return fmt.Errorf("case %q is registered twice", c.ID)
	}
	r.ids[c.ID] = true
	r.cases = append(r.cases, c)
	return nil
}

// Cases returns the cases in the order a run takes them: group by group in the
// order of Groups, and within a group in the order they were added.
func (r *Registry) Cases() []Case {
	out := make([]Case, 0, len(r.cases))
	for _, g := range Groups {
		for _, c := range r.cases {
			if c.Group == g {
				out = append(out, c)
			}
		}
	}
	return out
}

// Probe returns the cases the probe runs.
func (r *Registry) Probe() []Case {
	var out []Case
	for _, c := range r.Cases() {
		if c.Probe {
			out = append(out, c)
		}
	}
	return out
}

// IDs returns the identifiers, sorted.
func (r *Registry) IDs() []string {
	out := make([]string, 0, len(r.ids))
	for id := range r.ids {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Lookup returns the case with an identifier.
func (r *Registry) Lookup(id string) (Case, bool) {
	for _, c := range r.cases {
		if c.ID == id {
			return c, true
		}
	}
	return Case{}, false
}

// Default is the registry of the core. Each group's file registers its cases into
// it with Register, from an init function, so a group is added without touching the
// run loop or another group.
var Default = NewRegistry()

// Register adds a case to Default and stops the program that registers a bad one.
func Register(c Case) {
	if err := Default.Add(c); err != nil {
		panic("suite: " + err.Error())
	}
}

// limitWords are the words of a case about limit behaviour: a step, `keep`, a
// reclaim, a restriction, a count against a limit. The core and the probe hold no
// such case until the console's limits come, and a limit entry is only checked for
// decoding, in the group protocol-specification.
var limitWords = []string{"limit", "step", "keep", "reclaim", "restrict", "over-limit", "headroom"}

// decodingCases are the identifiers a limit word may appear in: the checks that a
// limit entry decodes, in the group protocol-specification. The set is fixed, so a
// name that only begins like a decoding check is still looked at. A decoding check
// added to the core is added here, in the change that adds it.
var decodingCases = map[string]bool{
	"protocol-specification/limit-entry-decodes":        true,
	"protocol-specification/limit-entry-limit-absent":   true,
	"protocol-specification/limit-entry-limit-null":     true,
	"protocol-specification/limit-entry-limit-negative": true,
}

// LimitBehaviourCases returns the identifiers of cases that look to be about limit
// behaviour. A word is matched between `-` or at the ends of the case name.
func LimitBehaviourCases(cases []Case) []string {
	var out []string
	for _, c := range cases {
		if decodingCases[c.ID] {
			continue
		}
		_, name, _ := strings.Cut(c.ID, "/")
		padded := "-" + name + "-"
		for _, w := range limitWords {
			if strings.Contains(padded, "-"+w+"-") {
				out = append(out, c.ID)
				break
			}
		}
	}
	return out
}
