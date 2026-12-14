// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"encoding/json"
	"strings"
	"testing"

	"membcons.dev/connector/protocol/v0_1"
)

// A switch that carries a member of a limit is found from the bytes as written, so an
// empty list or string counts, a null does not, and a limit may leave steps out or
// write an empty list.
func TestASwitchCarryingALimitsMemberIsFoundAsWritten(t *testing.T) {
	const manifest = `{"keys":[{"key":"p_a","kind":"switch","while_off":"x"%s},{"key":"p_b","kind":"limit","unit":"u","enforced_by":"application","order":"newest"%s}]}`
	body := func(onSwitch, onLimit string) []byte {
		return []byte(strings.Replace(strings.Replace(manifest, "%s", onSwitch, 1), "%s", onLimit, 1))
	}
	for _, c := range []struct {
		onSwitch, member string
	}{
		{`,"steps":[]`, "steps"},
		{`,"unit":""`, "unit"},
		{`,"names":[]`, "names"},
		{`,"rename":false`, "rename"},
		{`,"through":"p_c"`, "through"},
	} {
		key, member, found := switchCarriesLimitMember(body(c.onSwitch, ``))
		if !found || key != "p_a" || member != c.member {
			t.Errorf("a switch with %s: found %v, %q, %q", c.onSwitch, found, key, member)
		}
	}
	for _, c := range []struct{ onSwitch, onLimit string }{
		{``, ``},
		{``, `,"steps":[]`},
		{`,"steps":null`, ``},
	} {
		if key, member, found := switchCarriesLimitMember(body(c.onSwitch, c.onLimit)); found {
			t.Errorf("switch %q, limit %q: found %q carrying %q", c.onSwitch, c.onLimit, key, member)
		}
	}
}

// A value outside a closed list is the strict reading's fault at its pointer; a name that
// must match a declaration, and a list itself, are not.
func TestClosedListAtNamesTheFieldsOfAClosedList(t *testing.T) {
	for pointer, want := range map[string]bool{
		"/classes/1":           true,
		"/identity/0":          true,
		"/operations/1":        true,
		"/keys/0/kind":         true,
		"/keys/1/order":        true,
		"/keys/1/steps/0/does": true,
		"/keys/1/names/0/kind": true,
		"/on_forget/value":     true,
		"/classes":             false,
		"/keys/1/through":      false,
		"/before_delete":       false,
		"/keys/0/display_name": false,
		"/keys/x/kind":         false,
		"/colour":              false,
	} {
		if got := closedListAt(pointer); got != want {
			t.Errorf("closedListAt(%q) = %v", pointer, got)
		}
	}
}

// A manifest is held to what a console refuses about its classes and their members: the
// reference connector declares no class, so the rules are read from manifests built here.
func TestClassProblemFindsWhatAConsoleRefusesAboutClasses(t *testing.T) {
	names := []*v0_1.ManifestName{{Kind: "host", Required: boolPtr(true)}}
	keyWithNames := []*v0_1.ManifestKey{{Key: "p_sites", Kind: "limit", Recipient: "workspace", Names: names}}
	for _, c := range []struct {
		name    string
		m       *v0_1.Manifest
		written string
		want    string
	}{
		{"no class", &v0_1.Manifest{}, `{}`, ""},
		{"a class twice", &v0_1.Manifest{Classes: []string{"reports", "reports"}}, `{}`, "twice"},
		{"a name that is no class", &v0_1.Manifest{Classes: []string{"describe"}}, `{}`, "no class"},
		{"lifecycle with no operation", &v0_1.Manifest{Classes: []string{"lifecycle"}}, `{}`, "no operations"},
		{"lifecycle with create and delete", &v0_1.Manifest{Classes: []string{"lifecycle"}, Operations: []string{"create", "delete"}}, `{}`, ""},
		{"an operation twice", &v0_1.Manifest{Classes: []string{"lifecycle"}, Operations: []string{"create", "create"}}, `{}`, "operation"},
		{"set_status with no state", &v0_1.Manifest{Classes: []string{"lifecycle"}, Operations: []string{"set_status"}}, `{}`, "set_status"},
		{"a state twice", &v0_1.Manifest{Classes: []string{"lifecycle"}, Operations: []string{"set_status", "delete"}, States: []string{"archived", "archived"}}, `{}`, "state"},
		{"before_delete naming a state states does not hold", &v0_1.Manifest{Classes: []string{"lifecycle"}, Operations: []string{"set_status", "delete"}, States: []string{"archived"}, BeforeDelete: "removed"}, `{}`, "do not hold"},
		{"before_delete without delete", &v0_1.Manifest{Classes: []string{"lifecycle"}, Operations: []string{"set_status"}, States: []string{"archived"}, BeforeDelete: "archived"}, `{}`, "both set_status and delete"},
		{"before_delete without set_status", &v0_1.Manifest{Classes: []string{"lifecycle"}, Operations: []string{"create", "delete"}, States: []string{"archived"}, BeforeDelete: "archived"}, `{}`, "set_status"},
		{"before_delete naming a state", &v0_1.Manifest{Classes: []string{"lifecycle"}, Operations: []string{"set_status", "delete"}, States: []string{"archived"}, BeforeDelete: "archived"}, `{}`, ""},
		{"operations without lifecycle", &v0_1.Manifest{Operations: []string{"create"}}, `{"operations":["create"]}`, "without declaring the class lifecycle"},
		{"names declared and no key with names", &v0_1.Manifest{Classes: []string{"lifecycle", "names"}, Operations: []string{"create"}}, `{}`, "no key carries names"},
		{"names on a key without the class names", &v0_1.Manifest{Classes: []string{"lifecycle"}, Operations: []string{"create"}, Keys: keyWithNames}, `{}`, "class names"},
		{"names on a key without the class lifecycle", &v0_1.Manifest{Classes: []string{"names"}, Keys: keyWithNames}, `{}`, "class lifecycle"},
		{"names on a key with both classes", &v0_1.Manifest{Classes: []string{"lifecycle", "names"}, Operations: []string{"create"}, Keys: keyWithNames}, `{}`, ""},
	} {
		var top map[string]json.RawMessage
		if err := json.Unmarshal([]byte(c.written), &top); err != nil {
			t.Fatal(err)
		}
		got := classProblem(c.m, top)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: the problem is %q, want one that holds %q", c.name, got, c.want)
		}
	}
}

func boolPtr(b bool) *bool { return &b }
