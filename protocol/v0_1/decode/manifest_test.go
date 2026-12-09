// SPDX-License-Identifier: Apache-2.0

package decode_test

import (
	"encoding/json"
	"errors"
	"strings"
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

func TestAManifestSpellingFaultIsNamedAsTheConsoleAnswersIt(t *testing.T) {
	for _, c := range []struct{ name, body, problem, field string }{
		{"a lowerCamelCase name", `{"protocol_version":"0.1","displayName":"x"}`, decode.ProblemUnknownField, ""},
		{"a lowerCamelCase name in a key", `{"protocol_version":"0.1","keys":[{"key":"p.a","renameable":true}]}`, decode.ProblemUnknownField, "/keys/0"},
		{"a member given twice", `{"protocol_version":"0.1","provider":"p","provider":"p"}`, decode.ProblemDuplicate, "/provider"},
		{"a member given twice in a key", `{"protocol_version":"0.1","keys":[{"key":"a","key":"a"}]}`, decode.ProblemDuplicate, "/keys/0/key"},
		// `field` is built from names the version defines and never from a name the
		// connector chose (spec/manifest.md): a repeat under an undefined name is the
		// unknown field it is, at the object that holds it.
		{"a repeat of a name the version does not define", `{"protocol_version":"0.1","colour":1,"colour":1}`, decode.ProblemUnknownField, ""},
		{"a repeat inside a member the version does not define", `{"protocol_version":"0.1","colour":{"secretName":1,"secretName":2}}`, decode.ProblemUnknownField, ""},
		{"a repeat inside an undefined member of a key", `{"protocol_version":"0.1","keys":[{"key":"a","marker-7f3a":{"x":1,"x":1}}]}`, decode.ProblemUnknownField, "/keys/0"},
		{"a 32-bit integer as a string", `{"protocol_version":"0.1","max_read_back_page":"200"}`, decode.ProblemInvalidValue, "/max_read_back_page"},
		{"a 32-bit integer with a fraction", `{"protocol_version":"0.1","max_read_back_page":200.0}`, decode.ProblemInvalidValue, "/max_read_back_page"},
		{"a 32-bit integer with an exponent", `{"protocol_version":"0.1","max_read_back_page":2e2}`, decode.ProblemInvalidValue, "/max_read_back_page"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := decode.Manifest([]byte(c.body))
			var me *decode.ManifestError
			if !errors.As(err, &me) {
				t.Fatalf("the manifest was read: %v", err)
			}
			if me.Problem != c.problem || me.Field != c.field {
				t.Fatalf("refused as %s at %q, want %s at %q", me.Problem, me.Field, c.problem, c.field)
			}
		})
	}
}

// A manifest whose spelling a JSON parser does not keep is carried as text in the
// vectors, and is refused as the vector says.
func TestTheManifestVectorsWrittenAsTextAreRefusedAsTheyState(t *testing.T) {
	var v struct {
		Refused []struct {
			Name         string `json:"name"`
			ManifestText string `json:"manifest_text"`
			Problem      string `json:"problem"`
			Field        string `json:"field"`
		} `json:"refused"`
	}
	load(t, "manifest/refused.json", &v)
	checked := 0
	for _, r := range v.Refused {
		if r.ManifestText == "" {
			continue
		}
		checked++
		_, err := decode.Manifest([]byte(r.ManifestText))
		var me *decode.ManifestError
		if !errors.As(err, &me) || me.Problem != r.Problem || me.Field != r.Field {
			t.Errorf("%s: refused as %v, vector says %s at %q", r.Name, err, r.Problem, r.Field)
		}
	}
	if checked < 3 {
		t.Fatalf("%d manifests written as text", checked)
	}
}

// A key is its provider's prefix and then lowercase ASCII letters, digits and _, 100
// characters in all, and a name's length counts Unicode code points, not bytes.
func TestAKeysCharactersAndTheLengthsOfNames(t *testing.T) {
	for key, want := range map[string]bool{
		"wikifarm_sites":                      true,
		"wikifarm_" + strings.Repeat("s", 91): true,
		"wikifarm_" + strings.Repeat("s", 92): false,
		"wikifarm_sites-old":                  false,
		"wikifarm_Sites":                      false,
		"wikifarm_":                           false,
		"storage_bytes":                       false,
		"wikifarm_sé":                         false,
		"wikifarm_sites_2":                    true,
		"wikifarm_" + strings.Repeat("é", 5):  false,
	} {
		if got := decode.ValidKey("wikifarm", key); got != want {
			t.Errorf("ValidKey(%q) = %v", key, got)
		}
	}
	if decode.LongerThan(strings.Repeat("é", decode.MaxDisplayName), decode.MaxDisplayName) {
		t.Error("255 characters of two bytes each are longer than 255")
	}
	if !decode.LongerThan(strings.Repeat("e", decode.MaxUnit+1), decode.MaxUnit) {
		t.Error("51 characters are not longer than 50")
	}
}

func TestAStringThatHoldsUPlus0000IsRefusedAtItsPointer(t *testing.T) {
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
		if !strings.HasSuffix(r.Name, "holding U+0000") {
			continue
		}
		checked++
		t.Run(r.Name, func(t *testing.T) {
			_, err := decode.Manifest(r.Manifest)
			var me *decode.ManifestError
			if !errors.As(err, &me) {
				t.Fatalf("the manifest was read: %v", err)
			}
			if me.Problem != decode.ProblemInvalidValue || me.Field != r.Field {
				t.Fatalf("refused as %s at %q, vector says %s at %q", me.Problem, me.Field, r.Problem, r.Field)
			}
			// The same manifest with the character taken out is read whole.
			if _, err := decode.Manifest([]byte(strings.ReplaceAll(string(r.Manifest), `\u0000`, ""))); err != nil {
				t.Fatalf("without U+0000 the manifest is refused: %v", err)
			}
		})
	}
	if checked < 2 {
		t.Fatalf("only %d vectors checked", checked)
	}
}

// A key's `steps` written as null is refused as `invalid_value` at its pointer, as the
// vectors refuse it, and the same manifest with `steps` left out or empty is read whole.
func TestStepsWrittenAsNullIsRefusedAtItsPointer(t *testing.T) {
	var v struct {
		Refused []struct {
			Name     string          `json:"name"`
			Manifest json.RawMessage `json:"manifest"`
			Problem  string          `json:"problem"`
			Field    string          `json:"field"`
		} `json:"refused"`
	}
	load(t, "manifest/refused.json", &v)
	found := false
	for _, r := range v.Refused {
		if r.Name != "a limit whose steps is null" {
			continue
		}
		found = true
		_, err := decode.Manifest(r.Manifest)
		var me *decode.ManifestError
		if !errors.As(err, &me) || me.Problem != decode.ProblemInvalidValue || me.Field != r.Field {
			t.Fatalf("read as %v, vector says %s at %q", err, r.Problem, r.Field)
		}
		for _, leftOut := range []bool{false, true} {
			var m map[string]any
			if err := json.Unmarshal(r.Manifest, &m); err != nil {
				t.Fatal(err)
			}
			k := m["keys"].([]any)[1].(map[string]any)
			if v, ok := k["steps"]; !ok || v != nil {
				t.Fatalf("the vector's second key carries steps %v", v)
			}
			k["steps"] = []any{}
			if leftOut {
				delete(k, "steps")
			}
			body, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decode.Manifest(body); err != nil {
				t.Errorf("with steps left out (%v) or empty the manifest is refused: %v", leftOut, err)
			}
		}
	}
	if !found {
		t.Fatal("no refused vector of a limit whose steps is null")
	}
}

// A key's `steps` that is not a list of objects is refused at the pointer the vectors
// name: `/keys/1/steps` for a value that is not a list, and `/keys/1/steps/0` for an
// element that is not an object.
func TestStepsOfAnotherJSONTypeIsRefusedAtTheVectorsPointer(t *testing.T) {
	var v struct {
		Refused []struct {
			Name     string          `json:"name"`
			Manifest json.RawMessage `json:"manifest"`
			Problem  string          `json:"problem"`
			Field    string          `json:"field"`
		} `json:"refused"`
	}
	load(t, "manifest/refused.json", &v)
	want := map[string]string{
		"a limit whose steps is null":      "/keys/1/steps",
		"a limit whose steps is an object": "/keys/1/steps",
		"a limit whose steps is a string":  "/keys/1/steps",
		"a limit whose steps holds a null": "/keys/1/steps/0",
	}
	for _, r := range v.Refused {
		field, ok := want[r.Name]
		if !ok {
			continue
		}
		delete(want, r.Name)
		if r.Problem != decode.ProblemInvalidValue || r.Field != field {
			t.Errorf("%s: the vector says %s at %q", r.Name, r.Problem, r.Field)
		}
		_, err := decode.Manifest(r.Manifest)
		var me *decode.ManifestError
		if !errors.As(err, &me) || me.Problem != decode.ProblemInvalidValue || me.Field != field {
			t.Errorf("%s: read as %v, the vector says %s at %q", r.Name, err, r.Problem, r.Field)
		}
	}
	for name := range want {
		t.Errorf("no refused vector %q", name)
	}
}

// Wherever the strict reading refuses a refused vector it names the vector's problem
// and pointer: the module and the vectors' own reading do not differ on the pointer.
func TestTheStrictReadingNamesTheVectorsPointerWhereverItRefuses(t *testing.T) {
	var v struct {
		Refused []struct {
			Name     string          `json:"name"`
			Manifest json.RawMessage `json:"manifest"`
			Text     string          `json:"manifest_text"`
			Problem  string          `json:"problem"`
			Field    string          `json:"field"`
		} `json:"refused"`
	}
	load(t, "manifest/refused.json", &v)
	refused := 0
	for _, r := range v.Refused {
		if r.Problem == decode.ProblemUnsupportedVersion {
			// The console checks the version first, and the strict reading does not.
			continue
		}
		raw := []byte(r.Manifest)
		if r.Text != "" {
			raw = []byte(r.Text)
		}
		_, err := decode.Manifest(raw)
		var me *decode.ManifestError
		if !errors.As(err, &me) {
			// The faults of the console's own checks are not the strict reading's.
			continue
		}
		refused++
		if me.Problem != r.Problem || me.Field != r.Field {
			t.Errorf("%s: refused as %s at %q, the vector says %s at %q", r.Name, me.Problem, me.Field, r.Problem, r.Field)
		}
	}
	if refused < 20 {
		t.Fatalf("only %d vectors refused by the strict reading", refused)
	}
}
