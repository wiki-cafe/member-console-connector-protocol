// SPDX-License-Identifier: Apache-2.0

// Package gen is the generator behind protoc-gen-membcons, which buf runs with
// buf.gen.yaml. From the definitions it writes, for each protocol version:
//
//   - gen/jsonschema/<version>/<Message>.schema.json, one JSON Schema per message;
//   - gen/openapi/<version>.openapi.json, an OpenAPI 3.1 description;
//   - protocol/<version>/personal_data_mask.go, the fields marked personal_data.
//
// No generator of another project reads the repository's options, so none could
// carry a closed list as `x-membcons-values` and keep it from becoming an `enum`;
// this one is pinned in go.mod as a Go tool like buf and protoc-gen-go.
package gen

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"google.golang.org/protobuf/compiler/protogen"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/pluginpb"

	"membcons.dev/connector/protocol/options"
)

const (
	modulePath = "membcons.dev/connector"
	generator  = "protoc-gen-membcons"
	// ClosedListExtension and PersonalDataExtension are the names of the
	// extensions in the generated schemas.
	ClosedListExtension   = "x-membcons-values"
	PersonalDataExtension = "x-membcons-personal-data"
	// manifestMessage is the message whose tree refuses unknown fields.
	manifestMessage = "Manifest"
)

// procedurePaths are the paths the procedures are served at. They do not derive
// from the definitions (a Protobuf package name never travels on the wire), so the
// generator holds them beside the service's description; a procedure missing here
// stops the generation.
var procedurePaths = map[string][]string{
	"Pair":       {"/connectors/pair", "/connectors/pair/{connection_id}"},
	"Announce":   {"/connectors/manifest"},
	"Apply":      {"/connectors/apply"},
	"ReadBack":   {"/connectors/read_back"},
	"Forget":     {"/connectors/forget"},
	"Feed":       {"/connectors/feed"},
	"FeedAnswer": {"/connectors/feed/answers"},
	"FullRead":   {"/connectors/records"},
}

var versionFolder = regexp.MustCompile(`^v[0-9]+(_[0-9]+)*$`)

// Main is the plugin's entry point.
func Main() {
	protogen.Options{}.Run(Generate)
}

// Generate writes every file for the request's files to generate.
func Generate(p *protogen.Plugin) error {
	p.SupportedFeatures = uint64(pluginpb.CodeGeneratorResponse_FEATURE_PROTO3_OPTIONAL)
	byVersion := map[string][]*protogen.File{}
	for _, f := range p.Files {
		if !f.Generate {
			continue
		}
		pkg := string(f.Desc.Package())
		dir := strings.TrimPrefix(pkg, "membcons.connector.")
		if dir == pkg || !versionFolder.MatchString(dir) {
			continue // the shared options file belongs to no version
		}
		byVersion[dir] = append(byVersion[dir], f)
	}
	var versions []string
	for v := range byVersion {
		versions = append(versions, v)
	}
	sort.Strings(versions)
	for _, v := range versions {
		if err := generateVersion(p, v, byVersion[v]); err != nil {
			return fmt.Errorf("%s: %w", v, err)
		}
	}
	return nil
}

func generateVersion(p *protogen.Plugin, version string, files []*protogen.File) error {
	var msgs []*protogen.Message
	var svc *protogen.Service
	for _, f := range files {
		msgs = append(msgs, flatten(f.Messages)...)
		for _, s := range f.Services {
			if svc != nil {
				return fmt.Errorf("two services, %s and %s", svc.GoName, s.GoName)
			}
			svc = s
		}
	}
	strict := manifestTree(msgs)
	name := func(m *protogen.Message) string {
		return strings.TrimPrefix(string(m.Desc.FullName()), string(m.Desc.ParentFile().Package())+".")
	}

	// JSON Schema, one file per message.
	schemaRef := func(m *protogen.Message) string { return name(m) + ".schema.json" }
	for _, m := range msgs {
		if m.Desc.IsMapEntry() {
			return fmt.Errorf("%s: map fields are not supported", m.Desc.FullName())
		}
		s, err := messageSchema(m, schemaRef, strict)
		if err != nil {
			return err
		}
		doc := obj{{"$schema", "https://json-schema.org/draft/2020-12/schema"}}
		doc = append(doc, s...)
		b, err := render(doc)
		if err != nil {
			return err
		}
		if _, err := p.NewGeneratedFile(path.Join("gen/jsonschema", version, name(m)+".schema.json"), "").Write(b); err != nil {
			return err
		}
	}

	// OpenAPI.
	oa, err := openAPI(version, msgs, svc, strict, name)
	if err != nil {
		return err
	}
	b, err := render(oa)
	if err != nil {
		return err
	}
	if _, err := p.NewGeneratedFile(path.Join("gen/openapi", version+".openapi.json"), "").Write(b); err != nil {
		return err
	}

	// The personal-data mask, in the version's Go package.
	return maskFile(p, version, files[0], msgs)
}

func flatten(ms []*protogen.Message) []*protogen.Message {
	var out []*protogen.Message
	for _, m := range ms {
		out = append(out, m)
		out = append(out, flatten(m.Messages)...)
	}
	return out
}

func isWellKnown(m protoreflect.MessageDescriptor) bool {
	n := m.FullName()
	return n == "google.protobuf.Timestamp" || n == "google.protobuf.Duration"
}

// manifestTree is the set of messages the manifest holds at any depth: the
// console refuses an unknown field in each of them.
func manifestTree(msgs []*protogen.Message) map[protoreflect.FullName]bool {
	byName := map[protoreflect.FullName]*protogen.Message{}
	var root *protogen.Message
	for _, m := range msgs {
		byName[m.Desc.FullName()] = m
		if string(m.Desc.Name()) == manifestMessage {
			root = m
		}
	}
	set := map[protoreflect.FullName]bool{}
	var walk func(m *protogen.Message)
	walk = func(m *protogen.Message) {
		if set[m.Desc.FullName()] {
			return
		}
		set[m.Desc.FullName()] = true
		for _, f := range m.Fields {
			if f.Message != nil && !isWellKnown(f.Desc.Message()) {
				if c := byName[f.Message.Desc.FullName()]; c != nil {
					walk(c)
				}
			}
		}
	}
	if root != nil {
		walk(root)
	}
	return set
}

func closedList(f *protogen.Field) ([]string, bool) {
	if f.Desc.Options() == nil || !proto.HasExtension(f.Desc.Options(), options.E_ClosedList) {
		return nil, false
	}
	cl, _ := proto.GetExtension(f.Desc.Options(), options.E_ClosedList).(*options.ClosedList)
	return cl.GetValues(), true
}

func personalData(f *protogen.Field) bool {
	if f.Desc.Options() == nil || !proto.HasExtension(f.Desc.Options(), options.E_PersonalData) {
		return false
	}
	v, _ := proto.GetExtension(f.Desc.Options(), options.E_PersonalData).(bool)
	return v
}

func comment(c protogen.Comments) string {
	lines := strings.Split(strings.TrimSpace(string(c)), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSpace(strings.TrimPrefix(l, " "))
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

// identifierPattern is the form of the identifiers a console gives a recipient and a
// workspace's organization (spec/pairing.md).
const identifierPattern = "^[A-Za-z0-9_-]{1,64}$"

// messageSchema is the JSON Schema of one message, with $ref members written by
// ref. An unknown field is allowed in every message but those of the manifest.
func messageSchema(m *protogen.Message, ref func(*protogen.Message) string, strict map[protoreflect.FullName]bool) (obj, error) {
	s := obj{}
	s.set("title", string(m.Desc.FullName()))
	if c := comment(m.Comments.Leading); c != "" {
		s.set("description", c)
	}
	s.set("type", "object")
	props := obj{}
	inManifest := strict[m.Desc.FullName()]
	for _, f := range m.Fields {
		fs, err := fieldSchema(f, ref, inManifest)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Desc.FullName(), err)
		}
		if m.Desc.Name() == "Recipient" && (f.Desc.Name() == "id" || f.Desc.Name() == "organization_id") {
			fs.set("pattern", identifierPattern)
		}
		props.set(string(f.Desc.Name()), fs)
	}
	s.set("properties", props)
	s.set("additionalProperties", !inManifest)
	if !inManifest {
		// An unknown field is discarded, and a field under its lowerCamelCase name
		// is a spelling a receiver refuses, not an unknown field (spec/json-spelling.md).
		// It is a pattern and not an `enum`, which the schemas never carry.
		var camel []string
		for _, f := range m.Fields {
			if f.Desc.JSONName() != string(f.Desc.Name()) {
				camel = append(camel, f.Desc.JSONName())
			}
		}
		if len(camel) > 0 {
			s.set("propertyNames", obj{{"not", obj{{"pattern", "^(" + strings.Join(camel, "|") + ")$"}}}})
		}
	}
	return s, nil
}

// The patterns of a 64-bit integer's one spelling, within the field's range:
// 9223372036854775807 above -9223372036854775808 for a signed one and
// 18446744073709551615 for an unsigned one.
var (
	int64Pattern = "^(0|[1-9][0-9]{0,17}|" + digits19("9", "223372036854775807") + "|-[1-9][0-9]{0,17}|-" + digits19("9", "223372036854775808") + ")$"
	// An unsigned value of 20 digits starts with 1, the first digit of the maximum.
	uint64Pattern = "^(0|[1-9][0-9]{0,18}|1" + upTo("8446744073709551615") + ")$"
)

// digits19 matches the 19-digit numbers with no leading zero that do not exceed the
// number whose first digit is lead and whose other digits are rest.
func digits19(lead, rest string) string {
	return "(?:[1-" + string(lead[0]-1) + "][0-9]{18}|" + lead + upTo(rest) + ")"
}

// upTo matches the strings of len(max) decimal digits, leading zeros allowed, that
// do not exceed max.
func upTo(max string) string {
	if len(max) == 1 {
		return "[0-" + max + "]"
	}
	d, rest := max[0], max[1:]
	alt := string(d) + upTo(rest)
	if d > '0' {
		below := "0"
		if d > '1' {
			below = "0-" + string(d-1)
		}
		alt = "[" + below + "][0-9]{" + fmt.Sprint(len(rest)) + "}|" + alt
	}
	return "(?:" + alt + ")"
}

func scalarSchema(f *protogen.Field) (obj, string, error) {
	switch f.Desc.Kind() {
	case protoreflect.StringKind:
		return obj{{"type", "string"}}, "string", nil
	case protoreflect.BoolKind:
		return obj{{"type", "boolean"}}, "boolean", nil
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind:
		return obj{{"type", "integer"}, {"minimum", -2147483648}, {"maximum", 2147483647}}, "integer", nil
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind:
		return obj{{"type", "integer"}, {"minimum", 0}, {"maximum", 4294967295}}, "integer", nil
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		// A 64-bit integer travels as a JSON string of one form, with no leading
		// zero, no "-0", no "+", no space, no exponent and no fraction
		// (spec/json-spelling.md, "Numbers").
		return obj{{"type", "string"}, {"pattern", int64Pattern}}, "string", nil
	case protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return obj{{"type", "string"}, {"pattern", uint64Pattern}}, "string", nil
	case protoreflect.FloatKind, protoreflect.DoubleKind:
		return obj{{"type", "number"}}, "number", nil
	case protoreflect.BytesKind:
		return obj{{"type", "string"}, {"contentEncoding", "base64"}}, "string", nil
	case protoreflect.EnumKind:
		return nil, "", fmt.Errorf("an enum; every field whose values come from a list is a string")
	}
	return nil, "", fmt.Errorf("unsupported kind %s", f.Desc.Kind())
}

func fieldSchema(f *protogen.Field, ref func(*protogen.Message) string, inManifest bool) (obj, error) {
	var elem obj
	var typ string
	switch {
	case f.Message != nil && f.Desc.Message().FullName() == "google.protobuf.Timestamp":
		elem = obj{{"type", "string"}, {"format", "date-time"}}
	case f.Message != nil && f.Desc.Message().FullName() == "google.protobuf.Duration":
		elem = obj{{"type", "string"}, {"pattern", `^-?[0-9]+(\.[0-9]{1,9})?s$`}}
	case f.Message != nil:
		elem = obj{{"$ref", ref(f.Message)}}
	default:
		var err error
		elem, typ, err = scalarSchema(f)
		if err != nil {
			return nil, err
		}
	}
	values, isList := closedList(f)
	if isList && typ != "string" {
		return nil, fmt.Errorf("carries closed_list but is not a string")
	}
	// A message that holds another sender's null reads it as not set, except in
	// the manifest, where the console refuses it (spec/json-spelling.md, "Presence"). Every
	// singular field reads null so, a message or a time included.
	if !inManifest && !f.Desc.IsList() {
		elem = withNull(elem)
	}
	var out obj
	if f.Desc.IsList() {
		out = obj{{"type", "array"}, {"items", elem}}
	} else {
		out = elem
	}
	if c := comment(f.Comments.Leading); c != "" {
		out = append(obj{{"description", c}}, out...)
	}
	if isList {
		out.set(ClosedListExtension, values)
	}
	if personalData(f) {
		out.set(PersonalDataExtension, true)
	}
	return out, nil
}

func withNull(o obj) obj {
	if len(o) == 1 && o[0].k == "$ref" {
		return obj{{"oneOf", []any{o, obj{{"type", "null"}}}}}
	}
	out := obj{}
	for _, m := range o {
		if m.k == "type" {
			out.set("type", []any{m.v, "null"})
			continue
		}
		out = append(out, m)
	}
	return out
}

func protocolVersion(version string) string {
	v := strings.ReplaceAll(strings.TrimPrefix(version, "v"), "_", ".")
	if !strings.Contains(v, ".") {
		v += ".0"
	}
	return v
}

func openAPI(version string, msgs []*protogen.Message, svc *protogen.Service, strict map[protoreflect.FullName]bool, name func(*protogen.Message) string) (obj, error) {
	ref := func(m *protogen.Message) string { return "#/components/schemas/" + name(m) }
	schemas := obj{}
	for _, m := range msgs {
		s, err := messageSchema(m, ref, strict)
		if err != nil {
			return nil, err
		}
		schemas.set(name(m), s)
	}
	paths := obj{}
	if svc != nil {
		for _, rpc := range svc.Methods {
			ps, ok := procedurePaths[rpc.GoName]
			if !ok {
				return nil, fmt.Errorf("the procedure %s has no path in the generator's table", rpc.GoName)
			}
			for _, p := range ps {
				op := obj{}
				id := rpc.GoName
				if strings.Contains(p, "{connection_id}") {
					// The console's pull pairing path is a second operation of Pair.
					id += "Pull"
				}
				op.set("operationId", id)
				if c := comment(rpc.Comments.Leading); c != "" {
					op.set("description", c)
				}
				if strings.Contains(p, "{connection_id}") {
					op.set("parameters", []any{obj{{"name", "connection_id"}, {"in", "path"}, {"required", true},
						{"schema", obj{{"type", "string"}, {"pattern", "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"}}}}})
				}
				op.set("requestBody", obj{{"required", true}, {"content", obj{{"application/json", obj{{"schema", obj{{"$ref", ref(rpc.Input)}}}}}}}})
				op.set("responses", obj{{"200", obj{{"description", "The answer."}, {"content", obj{{"application/json", obj{{"schema", obj{{"$ref", ref(rpc.Output)}}}}}}}}}})
				paths.set(p, obj{{"post", op}})
			}
		}
	}
	doc := obj{
		{"openapi", "3.1.0"},
		{"info", obj{{"title", "Connector protocol " + protocolVersion(version)}, {"version", protocolVersion(version)}}},
		{"paths", sortPaths(paths)},
		{"components", obj{{"schemas", schemas}}},
	}
	return doc, nil
}

func sortPaths(o obj) obj {
	out := append(obj(nil), o...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].k < out[j].k })
	return out
}

func maskFile(p *protogen.Plugin, version string, f *protogen.File, msgs []*protogen.Message) error {
	dir := strings.TrimPrefix(string(f.GoImportPath), modulePath+"/")
	if dir == string(f.GoImportPath) {
		return fmt.Errorf("go_package %q is not under %s", f.GoImportPath, modulePath)
	}
	g := p.NewGeneratedFile(path.Join(dir, "personal_data_mask.go"), f.GoImportPath)
	g.P("// SPDX-License-Identifier: Apache-2.0")
	g.P()
	g.P("// Code generated by ", generator, ". DO NOT EDIT.")
	g.P()
	g.P("package ", f.GoPackageName)
	g.P()
	g.P("// PersonalDataMasks lists, for each message of protocol ", protocolVersion(version), " that has fields marked")
	g.P("// personal_data, the names of those fields as the definitions spell them. A console")
	g.P("// writes whatever it keeps of a message (a workflow input, a log line, a metric, an")
	g.P("// error) with these fields left out; membcons.dev/connector/protocol/options.ClearPersonalData")
	g.P("// does it for a message.")
	g.P("var PersonalDataMasks = map[string][]string{")
	for _, m := range msgs {
		var names []string
		for _, fl := range m.Fields {
			if personalData(fl) {
				names = append(names, fmt.Sprintf("%q", fl.Desc.Name()))
			}
		}
		if len(names) > 0 {
			g.P(fmt.Sprintf("%q", m.Desc.FullName()), ": {", strings.Join(names, ", "), "},")
		}
	}
	g.P("}")
	return nil
}
