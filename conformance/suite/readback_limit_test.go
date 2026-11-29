// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"encoding/json"
	"testing"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// bodyWire keeps the body of each message it is given and answers none.
type bodyWire struct{ bodies [][]byte }

func (w *bodyWire) Transport() string { return Push }

func (w *bodyWire) Send(_ context.Context, m WireMessage) (WireAnswer, error) {
	w.bodies = append(w.bodies, m.Body)
	return WireAnswer{}, nil
}

func TestTheReadBackAsksForTheSmallerOf200AndTheManifestsPage(t *testing.T) {
	for _, tc := range []struct {
		name     string
		manifest *v0_1.Manifest
		want     float64
	}{
		{"a manifest that declares 50", &v0_1.Manifest{MaxReadBackPage: 50}, 50},
		{"a manifest that declares 500", &v0_1.Manifest{MaxReadBackPage: 500}, 200},
		{"a manifest that declares 200", &v0_1.Manifest{MaxReadBackPage: 200}, 200},
		{"no manifest", nil, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &bodyWire{}
			st := &T{
				Ctx: context.Background(), Config: Config{Transport: Push}, probe: &probeRun{wire: w},
				Console: &Console{ID: "00000000-0000-4000-8000-000000000000", manifest: tc.manifest},
			}
			_, _, _ = st.ReadBackAll() // the wire answers none, so the read ends after one request
			if len(w.bodies) != 1 {
				t.Fatalf("the read-back sent %d requests, want 1", len(w.bodies))
			}
			var got map[string]any
			if err := json.Unmarshal(w.bodies[0], &got); err != nil {
				t.Fatal(err)
			}
			if got["op"] != decode.OpReadBack {
				t.Fatalf("the request is %v", got)
			}
			if got["limit"] != tc.want {
				t.Fatalf("the read-back asked with limit %v, want %v (%s)", got["limit"], tc.want, w.bodies[0])
			}
		})
	}
}
