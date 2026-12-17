// SPDX-License-Identifier: Apache-2.0

package fixture

import (
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// The keys the reference connector declares.
const (
	// PersonSwitch is a switch held by a person.
	PersonSwitch = "refapp_editing"
	// WorkspaceSwitch is a switch held by a workspace.
	WorkspaceSwitch = "refapp_hosting"
	// WorkspaceLimit is a limit held by a workspace.
	WorkspaceLimit = "refapp_sites"
	// LimitStep is the id of the limit's restricting step.
	LimitStep = "read_only"
	// Provider is the reference connector's provider.
	Provider = "refapp"
)

const manifestJSON = `{
  "protocol_version": "0.1",
  "provider": "refapp",
  "display_name": "Reference application",
  "classes": [],
  "max_read_back_page": 50,
  "identity": ["email"],
  "keys": [
    {"key": "refapp_editing", "display_name": "Editing", "recipient": "person", "kind": "switch",
     "while_off": "The person's sites stay online and read-only."},
    {"key": "refapp_hosting", "display_name": "Hosting", "recipient": "workspace", "kind": "switch",
     "while_off": "Nothing the workspace made public stays reachable."},
    {"key": "refapp_sites", "display_name": "Sites", "recipient": "workspace", "kind": "limit", "unit": "sites",
     "enforced_by": "application", "order": "least_recently_used",
     "steps": [{"id": "read_only", "does": "restrict", "sentence": "A site stays online and can no longer be edited."}]}
  ],
  "on_forget": {"value": "delete", "sentence": "The account and everything it holds are deleted at once and cannot be restored."}
}`

// Manifest returns the manifest the reference connector announces: a person's switch,
// a workspace's switch and a workspace's limit with one restricting step, and no
// optional class.
func Manifest() *v0_1.Manifest {
	m, err := decode.Manifest([]byte(manifestJSON))
	if err != nil {
		panic("fixture: the reference manifest does not decode: " + err.Error())
	}
	return m
}
