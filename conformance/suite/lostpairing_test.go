// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"errors"
	"strings"
	"testing"

	"membcons.dev/connector/protocol/v0_1"
)

// refusingDriver is the driver of a connector that refuses every pull code it is given.
type refusingDriver struct{ stdinDriver }

func (refusingDriver) GivePullCode(context.Context, string) error {
	return errors.New("the connector says the code is not one it can read")
}

// A case that cannot pair the connector to the console's second connection leaves the console
// with no manifest; each case after it names that case and its failure where it reports that
// no manifest was announced, and not the effect alone.
func TestACaseAfterOneThatCouldNotPairAgainNamesWhyThereIsNoManifest(t *testing.T) {
	p := newPullPeer(t)
	p.c.mu.Lock()
	p.c.manifest = &v0_1.Manifest{ProtocolVersion: v0_1.Version}
	p.c.mu.Unlock()
	tc := &T{Ctx: context.Background(), Console: p.c, Config: Config{Transport: Pull}, Driver: refusingDriver{}}

	pairs := Case{ID: "connector-pairing/pairs-again", Group: ConnectorPairing, Run: func(t *T) error { return t.reconnect() }}
	needs := Case{ID: "connector-obligations/needs-the-manifest", Group: ConnectorObligations, Run: func(t *T) error {
		_, _, err := t.manifestKeys()
		return err
	}}
	ps := pairingState{ok: true}

	if res := runCase(tc, pairs, ps); res.Outcome != Failed || !strings.Contains(res.Message, "refused a code") {
		t.Fatalf("the case that pairs again: %+v", res)
	}
	res := runCase(tc, needs, ps)
	if res.Outcome != Failed {
		t.Fatalf("the case after it: %+v", res)
	}
	for _, want := range []string{"announced no manifest", pairs.ID, "code is not one it can read"} {
		if !strings.Contains(res.Message, want) {
			t.Errorf("the message %q does not say %q", res.Message, want)
		}
	}
	// Every place that reports the missing manifest says it.
	if err := tc.noManifest(); !strings.Contains(err.Error(), pairs.ID) {
		t.Errorf("noManifest: %v", err)
	}

	// A console that holds a manifest, or was left by no case, says only what it saw.
	p.c.mu.Lock()
	p.c.manifest = &v0_1.Manifest{ProtocolVersion: v0_1.Version}
	p.c.mu.Unlock()
	if got := p.c.NoManifestCause(); got != "" {
		t.Errorf("a console with a manifest names a cause: %q", got)
	}
	if err := p.c.Reconnect(); err != nil {
		t.Fatal(err)
	}
	if err := (&T{Console: p.c}).noManifest(); strings.Contains(err.Error(), "because") {
		t.Errorf("a fresh connection with no earlier failure names a cause: %v", err)
	}
}
