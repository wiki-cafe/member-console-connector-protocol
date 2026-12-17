// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"errors"
	"strings"
	"testing"

	"membcons.dev/connector/protocol/v0_1/decode"
)

// A case that has nothing to check on a run says why in its message, as the README says:
// the eight cases whose vectors are records for a workspace, with a limit and its steps,
// name what the manifest of a single person switch lacks.
func TestACaseWhoseVectorsFitNoManifestOfOnePersonSwitchSaysWhatItLacks(t *testing.T) {
	m, err := decode.Manifest([]byte(`{"protocol_version":"0.1","provider":"someapp","display_name":"Some","classes":[],
		"max_read_back_page":50,"identity":["email"],
		"keys":[{"key":"someapp_signin","display_name":"Sign in","recipient":"person","kind":"switch","while_off":"Nothing."}],
		"on_forget":{"value":"detach","sentence":"The account stays."}}`))
	if err != nil {
		t.Fatal(err)
	}
	const (
		workspaceSwitch = "no switch for a workspace"
		workspaceLimit  = "no limit for a workspace"
		both            = workspaceSwitch + " and " + workspaceLimit
	)
	for id, want := range map[string]string{
		"protocol-specification/unknown-kinds-apply-nothing":        both,
		"protocol-specification/switch-granted-absent-reads-off":    workspaceSwitch,
		"protocol-specification/switch-granted-null-reads-off":      workspaceSwitch,
		"protocol-specification/limit-entry-decodes":                workspaceLimit,
		"protocol-specification/limit-entry-limit-absent":           workspaceLimit,
		"protocol-specification/limit-entry-limit-null":             workspaceLimit,
		"protocol-specification/limit-entry-limit-negative":         workspaceLimit,
		"protocol-specification/counts-are-strings-of-zero-or-more": "no switch and no limit for a workspace",
	} {
		c, ok := Default.Lookup(id)
		if !ok {
			t.Fatalf("%s is not registered", id)
		}
		err := c.Run(&T{Driver: plainDriver{}, Console: &Console{manifest: m, ID: "00000000-0000-4000-8000-000000000000"}})
		if !errors.Is(err, ErrNotApplicable) {
			t.Errorf("%s: %v, want the case skipped as not applicable", id, err)
			continue
		}
		if msg := err.Error(); msg == ErrNotApplicable.Error() || !strings.HasPrefix(msg, "not applicable: the manifest declares ") || !strings.Contains(msg, want) {
			t.Errorf("%s: the skip says %q, want a reason that names %q", id, msg, want)
		}
	}
}

// A case that sends a record that holds a switch says, when the manifest declares no
// switch, that this is why it is skipped.
func TestACaseThatNeedsASwitchSaysThatTheManifestDeclaresNone(t *testing.T) {
	m, err := decode.Manifest([]byte(`{"protocol_version":"0.1","provider":"limitapp","display_name":"Limits","classes":[],
		"max_read_back_page":50,"identity":["email"],
		"keys":[{"key":"limitapp_sites","display_name":"Sites","recipient":"workspace","kind":"limit","unit":"sites",
		"enforced_by":"application","order":"least_recently_used",
		"steps":[{"id":"read_only","does":"restrict","sentence":"A site stays online and can no longer be edited."}]}],
		"on_forget":{"value":"detach","sentence":"The account stays."}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{
		"connector-pairing/store-lost-paired-again-same-counts",
		"connector-pairing/second-connection-applies-nothing-from-the-first",
		"protocol-specification/connector-messages-decode",
		"protocol-specification/switch-extra-fields-read-as-on-or-off",
		"protocol-transports/read-back-unchanged-without-messages",
		"protocol-versions/other-major-refused",
		"protocol-versions/closed-list-values-read-as-unknown",
		"protocol-versions/feed-operation-reserved-or-null-answers-nothing",
	} {
		c, ok := Default.Lookup(id)
		if !ok {
			t.Errorf("%s is not registered", id)
			continue
		}
		err := c.Run(&T{Driver: plainDriver{}, Config: Config{Transport: Pull}, Console: &Console{manifest: m, ID: "00000000-0000-4000-8000-000000000000"}})
		if !errors.Is(err, ErrNotApplicable) || !strings.Contains(err.Error(), "the manifest declares no switch") {
			t.Errorf("%s: %v, want a skip that says the manifest declares no switch", id, err)
		}
	}
}
