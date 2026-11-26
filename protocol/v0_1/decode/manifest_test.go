// SPDX-License-Identifier: Apache-2.0

package decode_test

import (
	"encoding/json"
	"errors"
	"testing"

	"membcons.dev/connector/protocol/v0_1/decode"
)

func TestEveryValidManifestVectorIsReadWhole(t *testing.T) {
	var v struct {
		Manifests []struct {
			Name     string          `json:"name"`
			Manifest json.RawMessage `json:"manifest"`
		} `json:"manifests"`
	}
	load(t, "manifest/valid.json", &v)
	if len(v.Manifests) == 0 {
		t.Fatal("no valid manifests")
	}
	for _, m := range v.Manifests {
		t.Run(m.Name, func(t *testing.T) {
			got, err := decode.Manifest(m.Manifest)
			if err != nil {
				t.Fatal(err)
			}
			if got.GetProvider() == "" {
				t.Fatal("the manifest decoded empty")
			}
		})
	}
}

// The faults the strict reading itself finds: a field the version does not define,
// and a value outside a closed list. The others (a missing field, a duplicate, a rule
// between declarations) are the console's own checks.
var strictProblems = map[string]bool{decode.ProblemUnknownField: true, decode.ProblemUnknownValue: true}

func TestTheStrictReadingFindsEachUnknownFieldAndListValueTheVectorsRefuse(t *testing.T) {
	var v struct {
		Refused []struct {
			Name     string          `json:"name"`
			Manifest json.RawMessage `json:"manifest"`
			Problem  string          `json:"problem"`
			Field    string          `json:"field"`
		} `json:"refused"`
	}
	load(t, "manifest/refused.json", &v)
	checked := 0
	for _, r := range v.Refused {
		if !strictProblems[r.Problem] {
			continue
		}
		// `through` and `before_delete` name something the manifest declares, which
		// only a reading of the whole manifest can check.
		if r.Name == "through naming a key the manifest does not declare" || r.Name == "before_delete naming an undeclared state" {
			continue
		}
		checked++
		t.Run(r.Name, func(t *testing.T) {
			_, err := decode.Manifest(r.Manifest)
			var me *decode.ManifestError
			if !errors.As(err, &me) {
				t.Fatalf("the manifest was read: %v", err)
			}
			if me.Problem != r.Problem || me.Field != r.Field {
				t.Fatalf("refused as %s at %q, vector says %s at %q", me.Problem, me.Field, r.Problem, r.Field)
			}
		})
	}
	if checked < 15 {
		t.Fatalf("only %d vectors checked", checked)
	}
}

func TestTheConnectsReaderWouldHaveDiscardedWhatTheStrictReadingRefuses(t *testing.T) {
	body := []byte(`{"protocol_version":"0.1","provider":"p","reserved_field":"reserved_value"}`)
	if _, err := decode.Manifest(body); err == nil {
		t.Fatal("a manifest with an unknown field was read")
	}
}
