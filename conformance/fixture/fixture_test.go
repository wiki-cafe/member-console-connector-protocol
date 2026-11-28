// SPDX-License-Identifier: Apache-2.0

package fixture

import (
	"strings"
	"testing"

	"membcons.dev/connector/protocol/v0_1/decode"
)

// The reference manifest decodes strictly, and each of its keys carries the provider's
// prefix, a holder and a kind.
func TestTheReferenceManifestDeclaresKeysWithTheProvidersPrefix(t *testing.T) {
	m := Manifest()
	if len(m.Keys) != 3 {
		t.Fatalf("%d keys", len(m.Keys))
	}
	for _, k := range m.Keys {
		if !strings.HasPrefix(k.Key, Provider+"_") || k.Recipient == "" || k.Kind == "" {
			t.Errorf("key %+v", k)
		}
	}
	if len(m.Classes) != 0 {
		t.Errorf("classes = %v, want none", m.Classes)
	}
}

func TestANewConnectorNeedsATransport(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Error("a connector with no transport was made")
	}
}

// The reference manifest is accepted by the repository's strict manifest reader, and each of its limits carries a unit.
func TestTheReferenceManifestIsAcceptedAndEveryLimitCarriesAUnit(t *testing.T) {
	if _, err := decode.Manifest([]byte(manifestJSON)); err != nil {
		t.Fatalf("the strict reading refuses the manifest: %v", err)
	}
	limits := 0
	for _, k := range Manifest().Keys {
		if k.Kind != decode.KindLimit {
			continue
		}
		limits++
		if k.Unit == "" {
			t.Errorf("the limit %s carries no unit", k.Key)
		}
	}
	if limits == 0 {
		t.Error("the manifest declares no limit")
	}
}
