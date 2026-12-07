// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"strings"
	"testing"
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
