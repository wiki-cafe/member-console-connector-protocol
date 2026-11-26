// SPDX-License-Identifier: Apache-2.0

package gen_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"google.golang.org/protobuf/compiler/protogen"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/pluginpb"

	"membcons.dev/connector/internal/defs"
	"membcons.dev/connector/internal/gen"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, _ := os.Getwd()
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.work")); err == nil {
			return dir
		}
		if p := filepath.Dir(dir); p != dir {
			dir = p
			continue
		}
		t.Fatal("no repository root above the test")
	}
}

// generate runs the generator over the definitions under root and returns the
// files it writes.
func generate(t *testing.T, root fstestFS) map[string][]byte {
	t.Helper()
	p := newPlugin(t, root)
	if err := gen.Generate(p); err != nil {
		t.Fatal(err)
	}
	resp := p.Response()
	if resp.Error != nil {
		t.Fatal(*resp.Error)
	}
	out := map[string][]byte{}
	for _, f := range resp.File {
		out[f.GetName()] = []byte(f.GetContent())
	}
	return out
}

func newPlugin(t *testing.T, root fstestFS) *protogen.Plugin {
	t.Helper()
	set, err := defs.Load(root)
	if err != nil {
		t.Fatal(err)
	}
	req := &pluginpb.CodeGeneratorRequest{}
	seen := map[string]bool{}
	var add func(f protoreflect.FileDescriptor)
	add = func(f protoreflect.FileDescriptor) {
		if seen[f.Path()] {
			return
		}
		seen[f.Path()] = true
		for i := 0; i < f.Imports().Len(); i++ {
			add(f.Imports().Get(i).FileDescriptor)
		}
		req.ProtoFile = append(req.ProtoFile, protodesc.ToFileDescriptorProto(f))
	}
	for _, f := range set.Files {
		add(f)
		req.FileToGenerate = append(req.FileToGenerate, f.Path())
	}
	// The plugin reads its options from a request that came over the wire.
	b, err := proto.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	req = &pluginpb.CodeGeneratorRequest{}
	if err := proto.Unmarshal(b, req); err != nil {
		t.Fatal(err)
	}
	p, err := protogen.Options{}.New(req)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type fstestFS = fstest.MapFS

func realDefs(t *testing.T) fstest.MapFS {
	t.Helper()
	root := fstest.MapFS{}
	base := filepath.Join(repoRoot(t), "proto")
	err := filepath.WalkDir(base, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".proto") {
			return err
		}
		rel, _ := filepath.Rel(repoRoot(t), p)
		b, err := os.ReadFile(p)
		root[filepath.ToSlash(rel)] = &fstest.MapFile{Data: b}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func asJSON(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	return m
}

func typeOf(s map[string]any) (string, bool) {
	switch v := s["type"].(type) {
	case string:
		return v, false
	case []any:
		var main string
		null := false
		for _, e := range v {
			if e == "null" {
				null = true
			} else {
				main, _ = e.(string)
			}
		}
		return main, null
	}
	return "", false
}

var snake = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`)

// The files of the real definitions follow the rules of task 3.5.
func TestGeneratedSchemasOfTheDefinitions(t *testing.T) {
	out := generate(t, realDefs(t))
	set, err := defs.Load(realDefs(t))
	if err != nil {
		t.Fatal(err)
	}
	manifestTree := map[string]bool{"Manifest": true, "ManifestKey": true, "ManifestStep": true, "ManifestName": true, "ManifestOnForget": true}
	n := 0
	for _, m := range set.Messages() {
		if m.ParentFile().Package() != "membcons.connector.v0_1" {
			continue
		}
		name := string(m.Name())
		raw, ok := out["gen/jsonschema/v0_1/"+name+".schema.json"]
		if !ok {
			t.Fatalf("no schema for %s", name)
		}
		s := asJSON(t, raw)
		props := s["properties"].(map[string]any)
		if _, has := s["required"]; has {
			t.Errorf("%s: a schema requires members; absence is the zero value, and the specification names what each absence means", name)
		}
		if got, want := s["additionalProperties"], !manifestTree[name]; got != want {
			t.Errorf("%s: additionalProperties %v, want %v (an unknown field is allowed in every message but the manifest)", name, got, want)
		}
		for i := 0; i < m.Fields().Len(); i++ {
			fd := m.Fields().Get(i)
			n++
			if !snake.MatchString(string(fd.Name())) {
				t.Errorf("%s: field name %q is not snake_case", name, fd.Name())
			}
			fs, ok := props[string(fd.Name())].(map[string]any)
			if !ok {
				t.Errorf("%s: no property %s", name, fd.Name())
				continue
			}
			typ, _ := typeOf(fs)
			if fd.IsList() {
				if typ != "array" {
					t.Errorf("%s.%s: a repeated field is %q, want array", name, fd.Name(), typ)
				}
				items, _ := fs["items"].(map[string]any)
				typ, _ = typeOf(items)
				fs = items
			}
			switch fd.Kind() {
			case protoreflect.Int64Kind, protoreflect.Uint64Kind:
				if typ != "string" || fs["pattern"] == nil {
					t.Errorf("%s.%s: a 64-bit integer is %v, want a string with a pattern", name, fd.Name(), fs)
				}
			case protoreflect.Int32Kind:
				if typ != "integer" {
					t.Errorf("%s.%s: a 32-bit integer is %q, want integer", name, fd.Name(), typ)
				}
			}
			if vals, isList := defs.ClosedList(fd); isList {
				full := asJSON(t, mustMarshal(t, props[string(fd.Name())]))
				if _, has := full["enum"]; has {
					t.Errorf("%s.%s: a closed list is carried as enum", name, fd.Name())
				}
				got, _ := full["x-membcons-values"].([]any)
				if len(got) != len(vals) {
					t.Errorf("%s.%s: x-membcons-values %v, want %v", name, fd.Name(), got, vals)
				}
				for i, v := range vals {
					if i < len(got) && got[i] != v {
						t.Errorf("%s.%s: x-membcons-values %v, want %v", name, fd.Name(), got, vals)
					}
				}
			}
			if defs.PersonalData(fd) && fs["x-membcons-personal-data"] != true && props[string(fd.Name())].(map[string]any)["x-membcons-personal-data"] != true {
				t.Errorf("%s.%s: a marked field is not marked in its schema", name, fd.Name())
			}
		}
	}
	if n == 0 {
		t.Fatal("no field checked")
	}
	for name, b := range out {
		if strings.HasSuffix(name, ".json") && strings.Contains(string(b), `"enum"`) {
			t.Errorf("%s holds an enum", name)
		}
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestOptionalFieldsAreNotRequiredAndAcceptNull(t *testing.T) {
	out := generate(t, realDefs(t))
	entry := asJSON(t, out["gen/jsonschema/v0_1/Entry.schema.json"])
	limit := entry["properties"].(map[string]any)["limit"].(map[string]any)
	typ, null := typeOf(limit)
	if typ != "string" || !null {
		t.Errorf("an optional 64-bit field is %v, want a string that may be null", limit)
	}
	manifest := asJSON(t, out["gen/jsonschema/v0_1/ManifestName.schema.json"])
	req := manifest["properties"].(map[string]any)["required"].(map[string]any)
	if _, null := typeOf(req); null {
		t.Errorf("a manifest's optional field accepts null; the console refuses it (ruling 80): %v", req)
	}
	if _, has := manifest["required"]; has {
		t.Errorf("an optional field is listed as required")
	}
}

// Every singular field outside the manifest tree reads null as not set, a message
// and a time included, and every operation of the OpenAPI document has its own id.
func TestEverySingularFieldAcceptsNullOutsideTheManifest(t *testing.T) {
	out := generate(t, realDefs(t))
	accepts := func(fs map[string]any) bool {
		if _, null := typeOf(fs); null {
			return true
		}
		alts, _ := fs["oneOf"].([]any)
		for _, o := range alts {
			if m, ok := o.(map[string]any); ok && m["type"] == "null" {
				return true
			}
		}
		return false
	}
	checked := 0
	for name, b := range out {
		if !strings.HasPrefix(name, "gen/jsonschema/") {
			continue
		}
		s := asJSON(t, b)
		strict := s["additionalProperties"] == false
		for prop, v := range s["properties"].(map[string]any) {
			fs := v.(map[string]any)
			if fs["type"] == "array" {
				continue
			}
			checked++
			if got := accepts(fs); got == strict {
				t.Errorf("%s.%s: accepts null %v, want %v", name, prop, got, !strict)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no field checked")
	}
}

func TestOperationIdsAreUnique(t *testing.T) {
	out := generate(t, realDefs(t))
	doc := asJSON(t, out["gen/openapi/v0_1.openapi.json"])
	seen := map[string]string{}
	for p, item := range doc["paths"].(map[string]any) {
		id, _ := item.(map[string]any)["post"].(map[string]any)["operationId"].(string)
		if id == "" {
			t.Errorf("%s: no operationId", p)
		}
		if other, dup := seen[id]; dup {
			t.Errorf("operationId %q is on %s and %s", id, other, p)
		}
		seen[id] = p
	}
}

func TestOpenAPI(t *testing.T) {
	out := generate(t, realDefs(t))
	doc := asJSON(t, out["gen/openapi/v0_1.openapi.json"])
	if doc["openapi"] != "3.1.0" {
		t.Errorf("openapi %v", doc["openapi"])
	}
	paths := doc["paths"].(map[string]any)
	for _, p := range []string{"/connectors/pair", "/connectors/pair/{connection_id}", "/connectors/manifest", "/connectors/apply", "/connectors/read_back", "/connectors/forget", "/connectors/feed", "/connectors/feed/answers", "/connectors/records"} {
		if _, ok := paths[p]; !ok {
			t.Errorf("no path %s", p)
		}
	}
	schemas := doc["components"].(map[string]any)["schemas"].(map[string]any)
	entry := schemas["Entry"].(map[string]any)["properties"].(map[string]any)
	kind := entry["kind"].(map[string]any)
	if _, has := kind["enum"]; has || kind["x-membcons-values"] == nil {
		t.Errorf("a closed list is %v", kind)
	}
	if ap := schemas["Manifest"].(map[string]any)["additionalProperties"]; ap != false {
		t.Errorf("the manifest allows an unknown field")
	}
	if ap := schemas["Record"].(map[string]any)["additionalProperties"]; ap != true {
		t.Errorf("the record refuses an unknown field")
	}
}

const fixtureHead = `syntax = "proto3";
package membcons.connector.v0_1;
import "membcons/connector/options.proto";
option go_package = "membcons.dev/connector/protocol/v0_1";
`

func fixtureDefs(t *testing.T, body string) fstest.MapFS {
	t.Helper()
	opts, err := os.ReadFile(filepath.Join(repoRoot(t), "proto/membcons/connector/options.proto"))
	if err != nil {
		t.Fatal(err)
	}
	return fstest.MapFS{
		"proto/membcons/connector/options.proto": {Data: opts},
		"proto/membcons/connector/v0_1/m.proto":  {Data: []byte(fixtureHead + body)},
	}
}

func TestFixtureSchemaRules(t *testing.T) {
	out := generate(t, fixtureDefs(t, `
message Manifest { string a = 1; Inner inner = 2; }
message Inner { optional bool required = 1; int64 n = 2; }
message Body {
  // kind is a or b. A value the receiver does not know means a.
  string kind = 1 [(membcons.connector.closed_list) = {values: ["a", "b"]}];
  fixed64 seq = 2;
  repeated int64 counts = 3;
  string email = 4 [(membcons.connector.personal_data) = true];
}`))
	body := asJSON(t, out["gen/jsonschema/v0_1/Body.schema.json"])
	if body["additionalProperties"] != true {
		t.Errorf("Body refuses unknown fields")
	}
	props := body["properties"].(map[string]any)
	if v := props["kind"].(map[string]any)["x-membcons-values"].([]any); len(v) != 2 {
		t.Errorf("values %v", v)
	}
	if typ, _ := typeOf(props["seq"].(map[string]any)); typ != "string" {
		t.Errorf("fixed64 is not a string")
	}
	if items := props["counts"].(map[string]any)["items"].(map[string]any); items["type"] != "string" {
		t.Errorf("repeated int64 items are not strings")
	}
	if props["email"].(map[string]any)["x-membcons-personal-data"] != true {
		t.Errorf("a marked field is not marked")
	}
	if asJSON(t, out["gen/jsonschema/v0_1/Inner.schema.json"])["additionalProperties"] != false {
		t.Errorf("a message the manifest holds allows an unknown field")
	}
	mask := string(out["protocol/v0_1/personal_data_mask.go"])
	if !strings.Contains(mask, `"membcons.connector.v0_1.Body": {"email"}`) {
		t.Errorf("mask: %s", mask)
	}
}

func TestAnEnumStopsTheGeneration(t *testing.T) {
	p := newPlugin(t, fixtureDefs(t, `message M { enum E { E_UNSPECIFIED = 0; } E e = 1; }`))
	if err := gen.Generate(p); err == nil || !strings.Contains(err.Error(), "enum") {
		t.Errorf("want an error naming the enum, got %v", err)
	}
}
