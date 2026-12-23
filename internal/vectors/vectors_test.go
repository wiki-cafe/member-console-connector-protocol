// SPDX-License-Identifier: Apache-2.0

package vectors_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"

	"membcons.dev/connector/internal/vectors"
	"membcons.dev/connector/protocol/options"
	v0_1 "membcons.dev/connector/protocol/v0_1"
)

const root = "../.."

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, path))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func load(t *testing.T, path string, into any) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(readFile(t, path)))
	if err := dec.Decode(into); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

// The committed files are what the program computes, byte for byte, and hold
// nothing but ASCII.
func TestCommittedFilesAreComputed(t *testing.T) {
	files, err := vectors.Files(readFile(t, vectors.SamplePath))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 5 {
		t.Errorf("%d generated files, want 5", len(files))
	}
	for path, want := range files {
		if got := readFile(t, path); !bytes.Equal(got, want) {
			t.Errorf("%s differs from what membcons-vectors computes; run `go run ./cmd/membcons-vectors`", path)
		}
		for i, c := range want {
			if c >= 0x80 {
				t.Errorf("%s holds a byte outside ASCII at %d", path, i)
				break
			}
		}
	}
}

// The closed lists a manifest's checks read are the definitions' own.
func closedValues(t *testing.T, fd protoreflect.FieldDescriptor) []string {
	t.Helper()
	o, _ := fd.Options().(*descriptorpb.FieldOptions)
	if o == nil || !proto.HasExtension(o, options.E_ClosedList) {
		return nil
	}
	return proto.GetExtension(o, options.E_ClosedList).(*options.ClosedList).GetValues()
}

func TestClosedListsAreTheDefinitions(t *testing.T) {
	// The package keeps its own copies; this compares them through the checks
	// that read them: every value of a definition's list is accepted by the
	// reference check, and a value outside it is not.
	md := (&v0_1.Manifest{}).ProtoReflect().Descriptor()
	lists := map[string][]string{}
	for i := 0; i < md.Fields().Len(); i++ {
		fd := md.Fields().Get(i)
		if v := closedValues(t, fd); v != nil {
			lists[string(fd.Name())] = v
		}
	}
	for _, name := range []string{"classes", "identity", "operations"} {
		for _, v := range lists[name] {
			m := mustObj(t, `{"protocol_version":"0.1","provider":"wikifarm","display_name":"W","classes":[],"max_read_back_page":1,"identity":[],
				"keys":[{"key":"wikifarm_a","display_name":"A","recipient":"person","kind":"switch","while_off":"x"}],
				"on_forget":{"value":"delete","sentence":"x"}}`)
			m[name] = []any{v}
			f := vectors.CheckManifest(mustMarshal(t, m), []string{"0.1"})
			if f != nil && f.Problem == vectors.UnknownValue && strings.HasPrefix(f.Field, "/"+name+"/") {
				t.Errorf("%s: the definitions list %q and the reference check does not", name, v)
			}
		}
		m := mustObj(t, `{"protocol_version":"0.1","provider":"wikifarm","display_name":"W","classes":[],"max_read_back_page":1,"identity":[],
			"keys":[{"key":"wikifarm_a","display_name":"A","recipient":"person","kind":"switch","while_off":"x"}],
			"on_forget":{"value":"delete","sentence":"x"}}`)
		m[name] = []any{"reserved_value"}
		if f := vectors.CheckManifest(mustMarshal(t, m), []string{"0.1"}); f == nil || f.Problem != vectors.UnknownValue {
			t.Errorf("%s: the reserved value is read as %v", name, f)
		}
	}
	for _, c := range []struct {
		msg   proto.Message
		field string
		in    []string
	}{
		{&v0_1.ManifestKey{}, "recipient", []string{"person", "workspace"}},
		{&v0_1.ManifestKey{}, "kind", []string{"switch", "limit"}},
		{&v0_1.ManifestKey{}, "enforced_by", []string{"console", "application"}},
		{&v0_1.ManifestKey{}, "order", []string{"least_recently_used", "newest", "oldest", "everything"}},
		{&v0_1.ManifestStep{}, "does", []string{"restrict", "reclaim"}},
		{&v0_1.ManifestOnForget{}, "value", []string{"delete", "detach", "unlink"}},
		{&v0_1.ManifestName{}, "kind", []string{"host", "domain"}},
		{&v0_1.Manifest{}, "classes", []string{"reports", "lifecycle", "usage", "names", "regions", "sign_on", "observe_only", "adoption"}},
		{&v0_1.Manifest{}, "identity", []string{"email", "oidc_subject"}},
		{&v0_1.Manifest{}, "operations", []string{"create", "set_status", "delete"}},
	} {
		fd := c.msg.ProtoReflect().Descriptor().Fields().ByName(protoreflect.Name(c.field))
		if got := closedValues(t, fd); !reflect.DeepEqual(got, c.in) {
			t.Errorf("%s.%s: the definitions list %v, the reference check %v", c.msg.ProtoReflect().Descriptor().Name(), c.field, got, c.in)
		}
	}
}

func mustObj(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type messageVector struct {
	Name      string                       `json:"name"`
	Message   string                       `json:"message"`
	Note      string                       `json:"note"`
	Body      json.RawMessage              `json:"body"`
	BodyText  string                       `json:"body_text"`
	Canonical string                       `json:"canonical"`
	Declares  map[string]map[string]string `json:"declares"`
	Verdict   string                       `json:"verdict"`
	Reading   any                          `json:"reading"`
	Error     *vectors.ErrorAnswer         `json:"error"`
}

// bytes is the body a receiver's test sends: the text where the spelling is one a
// JSON parser does not keep, otherwise the body as written.
func (v messageVector) bytes() []byte {
	if v.BodyText != "" {
		return []byte(v.BodyText)
	}
	return v.Body
}

type messagesFile struct {
	Description string          `json:"description"`
	Version     string          `json:"protocol_version"`
	Messages    []messageVector `json:"messages"`
	Refusals    []messageVector `json:"refusals"`
	Readings    []messageVector `json:"readings"`
}

func jsonEqual(t *testing.T, a, b any) bool {
	t.Helper()
	norm := func(v any) any {
		var out any
		if err := json.Unmarshal(mustMarshal(t, v), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	return reflect.DeepEqual(norm(a), norm(b))
}

// A read-back page names no outcome and a read-back item reports no `moved`
// (operations.proto, shared.proto): the vectors authors copy hold neither.
func TestReadBackPagesCarryNoOutcomeAndNoMoved(t *testing.T) {
	var f messagesFile
	load(t, "vectors/0.1/messages.json", &f)
	pages := 0
	for _, v := range append(append([]messageVector{}, f.Messages...), f.Refusals...) {
		var body struct {
			Op      string `json:"op"`
			Outcome string `json:"outcome"`
			Items   []struct {
				Entitlements []map[string]any `json:"entitlements"`
			} `json:"items"`
		}
		if err := json.Unmarshal(v.bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if len(body.Items) == 0 && v.Message != "ReadBackResult" {
			continue
		}
		if body.Op != "read_back_result" && body.Op != "feed_answer" {
			continue
		}
		pages++
		if body.Outcome != "" {
			t.Errorf("%s: a read-back page carries outcome %q", v.Name, body.Outcome)
		}
		for _, it := range body.Items {
			for _, e := range it.Entitlements {
				if _, ok := e["moved"]; ok {
					t.Errorf("%s: a read-back item carries moved", v.Name)
				}
			}
		}
	}
	if pages == 0 {
		t.Error("no read-back page vector")
	}
}

// The fields the JSON spelling requires written when empty are written in every
// vector that carries the message (spec/json-spelling.md).
func TestFieldsWrittenWhenEmptyAreInEveryVector(t *testing.T) {
	var f messagesFile
	load(t, "vectors/0.1/messages.json", &f)
	zeroGeneration, rootField := false, false
	for _, v := range f.Messages {
		var body map[string]json.RawMessage
		if err := json.Unmarshal(v.Body, &body); err != nil {
			t.Fatal(err)
		}
		var op string
		_ = json.Unmarshal(body["op"], &op)
		if _, ok := body["applied_generation"]; !ok && v.Message == "ApplyResult" && op == "apply_result" && string(body["outcome"]) != `"key_replaced"` {
			t.Errorf("%s: no applied_generation", v.Name)
		}
		if string(body["applied_generation"]) == `"0"` {
			zeroGeneration = true
		}
		if string(body["field"]) == `""` && v.Message == "AnnounceResult" {
			rootField = true
		}
		if _, ok := body["problem"]; ok {
			if _, ok := body["field"]; !ok {
				t.Errorf("%s: a refused answer without field", v.Name)
			}
		}
	}
	if !zeroGeneration {
		t.Error("no vector writes an applied_generation of 0")
	}
	if !rootField {
		t.Error(`no announcement answer refuses with field ""`)
	}
}

// The message vectors, those of a refusal included: each
// well-formed message decodes strictly under the definitions, writes back as its
// canonical bytes, and uses only values of its closed lists.
func TestMessageVectorsAgreeWithTheDefinitions(t *testing.T) {
	var f messagesFile
	load(t, "vectors/0.1/messages.json", &f)
	ops := map[string]bool{}
	for _, v := range f.Messages {
		mk, ok := vectors.Messages[v.Message]
		if !ok {
			t.Fatalf("%s: no message %q", v.Name, v.Message)
		}
		m := mk()
		// Strict: an unknown field fails.
		if err := (protojson.UnmarshalOptions{}).Unmarshal([]byte(v.Canonical), m); err != nil {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		got, err := vectors.Canonical(m)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != v.Canonical {
			t.Errorf("%s: canonical bytes\n got  %s\n want %s", v.Name, got, v.Canonical)
		}
		if !jsonEqual(t, v.Body, json.RawMessage(v.Canonical)) {
			t.Errorf("%s: body and canonical bytes differ", v.Name)
		}
		if strings.ContainsAny(v.Canonical, " \n\t") && !strings.Contains(v.Canonical, `":"`) {
			t.Errorf("%s: canonical bytes hold white space", v.Name)
		}
		checkClosedLists(t, v.Name, m.ProtoReflect())
		var env struct {
			ProtocolVersion string `json:"protocol_version"`
			ConnectionID    string `json:"connection_id"`
			Op              string `json:"op"`
		}
		if err := json.Unmarshal([]byte(v.Canonical), &env); err != nil {
			t.Fatal(err)
		}
		if env.ProtocolVersion != "0.1" || env.ConnectionID != vectors.ConnID || env.Op == "" {
			t.Errorf("%s: envelope %+v", v.Name, env)
		}
		ops[env.Op] = true
		// What a message that reads as a body is read as.
		if _, ok := map[string]bool{"Apply": true}[v.Message]; ok {
			if _, ref := vectors.Read(v.Message, []byte(v.Canonical), sitesDeclared); ref != nil {
				t.Errorf("%s: refused: %v", v.Name, ref)
			}
		}
	}
	// Every operation of the definitions has a message.
	op := (&v0_1.Pair{}).ProtoReflect().Descriptor().Fields().ByName("op")
	for _, want := range closedValues(t, op) {
		if !ops[want] {
			t.Errorf("no message vector with op %q", want)
		}
	}
	have := map[string]bool{}
	for _, v := range f.Messages {
		have[v.Name] = true
	}
	for _, name := range []string{
		"apply person switch", "apply workspace limit under keep", "apply workspace limit under step",
		"apply workspace limit with coming steps, clock counting", "apply workspace limit with coming steps, clock paused",
		"apply workspace limit step reclaim with delete_after",
	} {
		if !have[name] {
			t.Errorf("no message vector %q", name)
		}
	}
	// The coming steps: a date while the clock counts, none while it is paused.
	for _, v := range f.Messages {
		if strings.Contains(v.Name, "clock counting") && !strings.Contains(v.Canonical, `"starts_at":"2027-03-01T00:00:00Z"`) {
			t.Errorf("%s has no date", v.Name)
		}
		if strings.Contains(v.Name, "clock paused") && (strings.Contains(v.Canonical, "starts_at") || !strings.Contains(v.Canonical, `"coming_steps":[{"id":"archived"}]`)) {
			t.Errorf("%s: a paused clock gives no date", v.Name)
		}
	}
	// A full-read page that is not the last writes `last` false.
	for _, v := range f.Messages {
		if v.Message == "FullReadPage" && !strings.Contains(v.Canonical, `"last":`) {
			t.Errorf("%s does not write last", v.Name)
		}
	}
}

// checkClosedLists fails a message holding a closed-list value outside its list.
func checkClosedLists(t *testing.T, name string, m protoreflect.Message) {
	t.Helper()
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.Kind() == protoreflect.StringKind && fd.IsList():
			list := closedValues(t, fd)
			for i := 0; list != nil && i < v.List().Len(); i++ {
				if !contains(list, v.List().Get(i).String()) {
					t.Errorf("%s: %s holds %q, outside its list", name, fd.FullName(), v.List().Get(i).String())
				}
			}
		case fd.Kind() == protoreflect.StringKind:
			if list := closedValues(t, fd); list != nil && !contains(list, v.String()) {
				t.Errorf("%s: %s holds %q, outside its list", name, fd.FullName(), v.String())
			}
		case fd.Kind() == protoreflect.MessageKind && fd.IsList():
			for i := 0; i < v.List().Len(); i++ {
				checkClosedLists(t, name, v.List().Get(i).Message())
			}
		case fd.Kind() == protoreflect.MessageKind:
			checkClosedLists(t, name, v.Message())
		}
		return true
	})
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

var sitesDeclared = vectors.Declared{"wikifarm_sites": {"read_only": "restrict", "archived": "reclaim"}}

// The refusals and the readings are what a receiver gives, from the rules.
func TestMessageRefusalsAndReadings(t *testing.T) {
	var f messagesFile
	load(t, "vectors/0.1/messages.json", &f)
	for _, v := range f.Refusals {
		reading, ref := vectors.Read(v.Message, v.bytes(), v.Declares)
		if ref == nil {
			t.Errorf("refusal %q: the receiver accepts it and reads %v", v.Name, reading)
		}
		if strings.HasSuffix(v.Message, "Result") || v.Message == "FeedItems" || v.Message == "FullReadPage" || v.Message == "KeyReplaced" {
			// An answer is a response: nothing is answered to it.
			if v.Verdict != vectors.VerdictProtocolError || v.Error != nil {
				t.Errorf("refusal %q: verdict %q error %+v", v.Name, v.Verdict, v.Error)
			}
		} else if v.Verdict != "refused" || v.Error == nil || v.Error.Code != vectors.ErrorCode || v.Error.HTTPStatus != vectors.ErrorStatus {
			t.Errorf("refusal %q: verdict %q error %+v", v.Name, v.Verdict, v.Error)
		}
	}
	for _, v := range f.Readings {
		reading, ref := vectors.Read(v.Message, v.bytes(), v.Declares)
		if ref != nil {
			t.Errorf("reading %q: refused: %v", v.Name, ref)
			continue
		}
		if !jsonEqual(t, reading, v.Reading) {
			t.Errorf("reading %q\n got  %s\n want %s", v.Name, mustMarshal(t, reading), mustMarshal(t, v.Reading))
		}
		if v.Verdict != "accepted" || v.Error != nil {
			t.Errorf("reading %q: verdict %q", v.Name, v.Verdict)
		}
	}
	// Everything the task lists is there.
	names := map[string]bool{}
	for _, v := range append(append([]messageVector{}, f.Refusals...), f.Readings...) {
		names[v.Name] = true
	}
	for _, want := range []string{
		"entry kind absent", "entry kind unknown", "entry kind in another case", "entry kind as a JSON number", "recipient kind unknown",
		"generation absent", "generation 0", "read-back cursor of 4,097 characters", "read-back result cursor of 4,097 characters", "read-back result cursor of 4,096 characters", "read-back cursor with =", "read-back cursor of 4,096 characters",
		"switch with granted absent", "switch with granted null", "limit absent", "limit null", "limit below 0",
		"keep with a step", "step without an id", "unknown over_limit", "reclaim with delete_after absent", "reclaim with delete_after 0s",
		"read-back count absent", "read-back count null", "read-back count below 0", "feed position with a plus sign",
		// One refused vector for each spelling spec/json-spelling.md refuses.
		"generation as a JSON number", "generation with a leading zero", "generation as minus zero", "generation with a plus sign",
		"generation with a space", "generation with an exponent", "generation above its range",
		"read-back limit as a string", "generation under a lowerCamelCase name", "generation given twice",
		"starts_at with an offset", "starts_at with 2 fractional digits", "delete_after with 2 fractional digits", "delete_after without the suffix s",
		// Minus zero where 0 is a valid value, so that only the spelling refuses it; a body
		// a JSON parser does not keep is carried as text.
		"limit of an entry as minus zero", "count of a report as minus zero", "limit given twice", "read-back limit with an exponent", "read-back limit with a fraction",
		"applied_generation as a JSON number", "begun_generation as a JSON number",
	} {
		if !names[want] {
			t.Errorf("no vector %q", want)
		}
	}
	// The cursors have the lengths the names say.
	for _, v := range append(append([]messageVector{}, f.Refusals...), f.Readings...) {
		var b struct {
			Cursor     string `json:"cursor"`
			NextCursor string `json:"next_cursor"`
		}
		_ = json.Unmarshal(v.bytes(), &b)
		switch v.Name {
		case "read-back result cursor of 4,097 characters":
			if len(b.NextCursor) != 4097 {
				t.Errorf("%s: %d characters", v.Name, len(b.NextCursor))
			}
		case "read-back result cursor of 4,096 characters":
			if len(b.NextCursor) != 4096 {
				t.Errorf("%s: %d characters", v.Name, len(b.NextCursor))
			}
		case "read-back cursor of 4,097 characters":
			if len(b.Cursor) != 4097 {
				t.Errorf("%s: %d characters", v.Name, len(b.Cursor))
			}
		case "read-back cursor of 4,096 characters":
			if len(b.Cursor) != 4096 {
				t.Errorf("%s: %d characters", v.Name, len(b.Cursor))
			}
		}
	}
}

// A receiver that read a vector wrongly would fail it: the checks above are not
// vacuous.
func TestReferenceReaderDistinguishes(t *testing.T) {
	body := func(entry string) []byte {
		return []byte(`{"protocol_version":"0.1","connection_id":"` + vectors.ConnID + `","op":"apply","record":{"recipient":{"kind":"person","id":"p"},"generation":"1","entitlements":[` + entry + `]}}`)
	}
	if _, ref := vectors.Read("Apply", body(`{"kind":"switch","key":"k","granted":true}`), nil); ref != nil {
		t.Fatal(ref)
	}
	if _, ref := vectors.Read("Apply", body(`{"kind":"SWITCH","key":"k","granted":true}`), nil); ref == nil {
		t.Error("an upper-case kind is accepted")
	}
	r, _ := vectors.Read("Apply", body(`{"kind":"switch","key":"k"}`), nil)
	if r.(map[string]any)["entries"].([]any)[0].(map[string]any)["granted"] != false {
		t.Error("an absent granted does not read off")
	}
}

// Each spelling the specification refuses is refused by the reference reader, and
// the one it writes is read: the refusals are not vacuous.
func TestReferenceReaderRefusesEverySpellingTheSpecificationNames(t *testing.T) {
	apply := func(generation, extra string) []byte {
		return []byte(`{"protocol_version":"0.1","connection_id":"` + vectors.ConnID + `","op":"apply","record":{"recipient":{"kind":"person","id":"p"},` + generation + extra + `"entitlements":[{"kind":"switch","key":"k","granted":true}]}}`)
	}
	for _, ok := range []string{`"generation":"9",`, `"generation":"9223372036854775807",`} {
		if _, ref := vectors.Read("Apply", apply(ok, ""), nil); ref != nil {
			t.Errorf("%s refused: %v", ok, ref)
		}
	}
	for _, bad := range []string{`"generation":9,`, `"generation":"018",`, `"generation":"-0",`, `"generation":"+18",`,
		`"generation":" 18",`, `"generation":"1.8e1",`, `"generation":"9223372036854775808",`, `"generation":"9","generation":"9",`,
		`"generation":"9","contentHash":"x",`} {
		if _, ref := vectors.Read("Apply", apply(bad, ""), nil); ref == nil {
			t.Errorf("%s is read", bad)
		}
	}
	page := func(limit string) []byte {
		return []byte(`{"protocol_version":"0.1","connection_id":"` + vectors.ConnID + `","op":"read_back","limit":` + limit + `}`)
	}
	for _, ok := range []string{`200`, `0`, `2147483647`} {
		if _, ref := vectors.Read("ReadBack", page(ok), nil); ref != nil {
			t.Errorf("limit %s refused: %v", ok, ref)
		}
	}
	for _, bad := range []string{`"200"`, `2e2`, `200.0`, `-0`, `2147483648`} {
		if _, ref := vectors.Read("ReadBack", page(bad), nil); ref == nil {
			t.Errorf("limit %s is read", bad)
		}
	}
	// A field the receiver does not know is discarded, whatever its value, and an
	// unknown name given twice is still a name given twice.
	if _, ref := vectors.Read("ReadBack", []byte(`{"protocol_version":"0.1","connection_id":"`+vectors.ConnID+`","op":"read_back","reserved_field":{"a":[1,2.5e3]}}`), nil); ref != nil {
		t.Errorf("an unknown field is refused: %v", ref)
	}
}

// Every answer and every read-back item carries begun_generation, never below
// applied_generation, and a stale answer's is above the generation it answers
// (spec/obligations.md, "What `applied` covers, and the other answers").
func TestAnswersCarryBegunGeneration(t *testing.T) {
	var f messagesFile
	load(t, "vectors/0.1/messages.json", &f)
	n, raised := 0, false
	check := func(name string, obj map[string]json.RawMessage) {
		t.Helper()
		var applied, begun string
		if _, ok := obj["applied_generation"]; !ok {
			t.Errorf("%s: no applied_generation", name)
		}
		if err := json.Unmarshal(obj["applied_generation"], &applied); err != nil {
			t.Errorf("%s: applied_generation: %v", name, err)
		}
		if _, ok := obj["begun_generation"]; !ok {
			t.Errorf("%s: no begun_generation, written on every answer and item", name)
			return
		}
		if err := json.Unmarshal(obj["begun_generation"], &begun); err != nil {
			t.Errorf("%s: begun_generation: %v", name, err)
		}
		a, _ := strconv.ParseInt(applied, 10, 64)
		b, _ := strconv.ParseInt(begun, 10, 64)
		if b < a {
			t.Errorf("%s: begun_generation %d is below applied_generation %d", name, b, a)
		}
		if b > a {
			raised = true
		}
		n++
	}
	for _, v := range f.Messages {
		var body map[string]json.RawMessage
		if err := json.Unmarshal(v.Body, &body); err != nil {
			t.Fatal(err)
		}
		var op, outcome string
		_ = json.Unmarshal(body["op"], &op)
		_ = json.Unmarshal(body["outcome"], &outcome)
		switch {
		case op == "apply_result" && outcome != "key_replaced" && outcome != "code_proved_twice",
			op == "feed_answer" && body["recipient"] != nil:
			check(v.Name, body)
			if outcome == "stale" {
				var begun string
				_ = json.Unmarshal(body["begun_generation"], &begun)
				// The stale vector answers the push of the person's generation 5.
				if g, _ := strconv.ParseInt(begun, 10, 64); g <= 5 {
					t.Errorf("%s: a stale answer's begun_generation %d is not above the generation pushed", v.Name, g)
				}
			}
			if outcome == "failed" {
				// The failed vector answers the push of generation 5, begun and not
				// carried out whole: it names 5 as begun and an earlier one as applied,
				// since a failed answer naming the pushed generation as applied is a
				// protocol error (spec/obligations.md).
				var applied, begun string
				_ = json.Unmarshal(body["applied_generation"], &applied)
				_ = json.Unmarshal(body["begun_generation"], &begun)
				a, _ := strconv.ParseInt(applied, 10, 64)
				b, _ := strconv.ParseInt(begun, 10, 64)
				if a >= 5 || b != 5 {
					t.Errorf("%s: a failed answer to the push of 5 names applied_generation %d and begun_generation %d", v.Name, a, b)
				}
			}
		}
		var items []map[string]json.RawMessage
		if raw, ok := body["items"]; ok && (op == "read_back_result" || op == "feed_answer") {
			if err := json.Unmarshal(raw, &items); err != nil {
				t.Fatal(err)
			}
		}
		for i, it := range items {
			check(fmt.Sprintf("%s, item %d", v.Name, i), it)
		}
	}
	if n < 6 {
		t.Errorf("only %d answers and items checked", n)
	}
	if !raised {
		t.Error("no vector has begun_generation above applied_generation")
	}
}

type sigVector struct {
	Name             string   `json:"name"`
	Reason           string   `json:"reason"`
	ConnectionID     string   `json:"connection_id"`
	WebhookID        string   `json:"webhook_id"`
	WebhookTimestamp string   `json:"webhook_timestamp"`
	ContentEncoding  string   `json:"content_encoding"`
	Body             string   `json:"body"`
	BodyBase64       string   `json:"body_base64"`
	SignedString     string   `json:"signed_string"`
	DigestHex        string   `json:"digest_hex"`
	WebhookSignature string   `json:"webhook_signature"`
	PublicKeys       []string `json:"public_keys"`
	VerifierClock    int64    `json:"verifier_clock"`
	Verdict          string   `json:"verdict"`
	Refusal          string   `json:"refusal"`
}

type sigFile struct {
	Description      string `json:"description"`
	Version          string `json:"protocol_version"`
	StandardWebhooks struct {
		Repository string `json:"repository"`
		Commit     string `json:"commit"`
		File       string `json:"file"`
		Section    string `json:"section"`
	} `json:"standard_webhooks"`
	Signing string            `json:"signing"`
	Seeds   map[string]string `json:"test_key_seeds_hex"`
	Vectors []sigVector       `json:"vectors"`
}

func (v sigVector) check(t *testing.T) vectors.Check {
	t.Helper()
	c := vectors.Check{ConnectionID: v.ConnectionID, WebhookID: v.WebhookID, Timestamp: v.WebhookTimestamp,
		Signature: v.WebhookSignature, ContentEncoding: v.ContentEncoding, Now: v.VerifierClock}
	if v.ContentEncoding == "" {
		c.Body = []byte(v.Body)
	} else {
		var err error
		if c.Body, err = base64.StdEncoding.DecodeString(v.BodyBase64); err != nil {
			t.Fatal(err)
		}
	}
	for _, k := range v.PublicKeys {
		key, err := vectors.DecodeKey(k)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		c.Keys = append(c.Keys, key)
	}
	return c
}

func TestSignatureVectors(t *testing.T) {
	var f sigFile
	load(t, "vectors/0.1/signatures.json", &f)
	if f.StandardWebhooks.Commit != "3d65b1824b6697f05a5a4584e7062bd23512fc8e" {
		t.Errorf("Standard Webhooks cited at %q", f.StandardWebhooks.Commit)
	}
	refusals := map[error]string{vectors.ErrWebhookID: "webhook_id", vectors.ErrTimestamp: "timestamp", vectors.ErrUnsigned: "unsigned", vectors.ErrSignature: "signature", vectors.ErrBodyCoding: "coding"}
	names := map[string]bool{}
	for _, v := range f.Vectors {
		names[v.Name] = true
		err := vectors.Verify(v.check(t))
		switch v.Verdict {
		case "valid":
			if err != nil {
				t.Errorf("%s: %v", v.Name, err)
			}
		case "refused":
			if err == nil {
				t.Errorf("%s verifies and should be refused", v.Name)
				continue
			}
			var got string
			for e, name := range refusals {
				if strings.Contains(err.Error(), e.Error()) {
					got = name
				}
			}
			if got != v.Refusal {
				t.Errorf("%s refused as %q (%v), vector says %q", v.Name, got, err, v.Refusal)
			}
		default:
			t.Errorf("%s: verdict %q", v.Name, v.Verdict)
		}
		// The signed string and its hash, where the signature covers the body as written.
		if v.SignedString != "" {
			if want := v.ConnectionID + "." + v.WebhookID + "." + v.WebhookTimestamp + "." + v.Body; v.ContentEncoding == "" && v.SignedString != want {
				t.Errorf("%s: signed string %q", v.Name, v.SignedString)
			}
			h := sha256.Sum256([]byte(v.SignedString))
			if hex.EncodeToString(h[:]) != v.DigestHex && v.ContentEncoding == "" {
				t.Errorf("%s: digest does not match the signed string", v.Name)
			}
		}
	}
	for _, want := range []string{
		"standard webhooks vector", "connection identifier", "another connection's identifier", "v1a entry alone", "ed25519ph signature",
		"identifier upper-cased", "two entries, receiver holds the new key", "timestamp six minutes old", "timestamp four minutes ahead",
		"webhook-id with a full stop", "gzipped body signed over its uncoded bytes",
	} {
		if !names[want] {
			t.Errorf("no vector %q", want)
		}
	}
}

// Standard Webhooks' own vector reproduces from its published secret key: the
// digest, the public key and the signature.
func TestStandardWebhooksVectorReproduces(t *testing.T) {
	const (
		secret    = "whsk_4uKPjji/dhB8w6GW3YYDnIMYvXcdHrvH6lidTr4Z+EY="
		public    = "whpk_uWKK13PfwqyOgrqT0OrWKcS2uVD7e89+oUKnkoPjx7w="
		digest    = "YXCi5iN+rjB+iEb6bvg1XbWbVBL+r2S+as3k3n1Ih/A="
		signature = "kG9XaxZjAEpKB8KeQQb5G1Xp73YH5Rf5gxoWe7cg1kYMiyspdtZXe9w+dAwKeOurAwxfqmlOG/QR4m9s37DzAg=="
		body      = `{"type":"contact.created","timestamp":"2022-11-03T20:26:10.344522Z","data":{"id":"1f81eb52-5198-4599-803e-771906343485"}}`
	)
	seed, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsk_"))
	if err != nil || len(seed) != 32 {
		t.Fatalf("the secret key: %v, %d bytes", err, len(seed))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	if got := "whpk_" + base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)); got != public {
		t.Fatalf("public key %s", got)
	}
	signed := "ep_2fVZdC8Kx9TR4ZoCqHWt3NnLgRb.msg_2KWPBgLlAfxdpx2AI54pPJ85f4W.1674087231." + body
	h := sha256.Sum256([]byte(signed))
	if got := base64.StdEncoding.EncodeToString(h[:]); got != digest {
		t.Fatalf("digest %s", got)
	}
	if got := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, h[:])); got != signature {
		t.Errorf("signature %s", got)
	}
}

// A verifier that skipped a check would pass a vector it should fail: flip each
// thing a signature covers and the vector no longer verifies.
func TestVerifierIsNotVacuous(t *testing.T) {
	var f sigFile
	load(t, "vectors/0.1/signatures.json", &f)
	var v sigVector
	for _, c := range f.Vectors {
		if c.Name == "connection identifier" {
			v = c
		}
	}
	if err := vectors.Verify(v.check(t)); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*sigVector){
		"body":      func(v *sigVector) { v.Body += " " },
		"id":        func(v *sigVector) { v.WebhookID = "msg_other" },
		"timestamp": func(v *sigVector) { v.WebhookTimestamp = "1767225601" },
		"connection": func(v *sigVector) {
			v.ConnectionID = strings.Replace(v.ConnectionID, "0", "1", 1)
		},
		"signature": func(v *sigVector) { v.WebhookSignature = strings.Replace(v.WebhookSignature, "v2a,", "v2a,A", 1) },
	} {
		c := v
		mutate(&c)
		if err := vectors.Verify(c.check(t)); err == nil {
			t.Errorf("a changed %s still verifies", name)
		}
	}
	// A seed in the file reproduces the public key a vector lists.
	seed, err := hex.DecodeString(f.Seeds["signature main"])
	if err != nil {
		t.Fatal(err)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if got := base64.RawURLEncoding.EncodeToString(pub); got != v.PublicKeys[0] {
		t.Errorf("seed gives key %s, vector lists %s", got, v.PublicKeys[0])
	}
}

type pairingFile struct {
	SecretForms []struct {
		Name, Shown, Entered, Secret, Verdict string
	} `json:"secret_forms"`
	Code struct {
		ConnectionID string `json:"connection_id"`
		Shown        string `json:"shown"`
		Secret       string `json:"secret"`
		SaltHex      string `json:"salt_hex"`
		SaltLength   int    `json:"salt_length"`
		KHex         string `json:"k_hex"`
		Iterations   int    `json:"iterations"`
		Caller       struct {
			SeedHex     string `json:"seed_hex"`
			Key         string `json:"key"`
			Whpk        string `json:"whpk"`
			InputHex    string `json:"input_hex"`
			InputLength int    `json:"input_length"`
			Proof       string `json:"proof"`
		} `json:"caller"`
		Answerer struct {
			SeedHex string `json:"seed_hex"`
			Key     string `json:"key"`
			Whpk    string `json:"whpk"`
		} `json:"answerer"`
		Answer struct {
			InputHex    string `json:"input_hex"`
			InputLength int    `json:"input_length"`
			Proof       string `json:"proof"`
		} `json:"answer"`
	} `json:"code"`
	WrongProofs []struct {
		Name    string `json:"name"`
		Input   string `json:"input_hex"`
		Length  int    `json:"input_length"`
		Proof   string `json:"proof"`
		Verdict string `json:"verdict"`
	} `json:"proofs_that_do_not_verify"`
	Pairs []struct {
		Name   string          `json:"name"`
		Body   json.RawMessage `json:"body"`
		Answer map[string]any  `json:"answer"`
	} `json:"pairs"`
	PullCodes []struct {
		Name    string `json:"name"`
		Code    string `json:"code"`
		Verdict string `json:"verdict"`
		Base    string `json:"base"`
		ID      string `json:"connection_id"`
		KeyHex  string `json:"key_hex"`
		Secret  string `json:"secret"`
		Rule    string `json:"rule"`
	} `json:"pull_codes"`
	KeyForms []struct {
		Name      string `json:"name"`
		KeyHex    string `json:"key_hex"`
		Base64URL string `json:"base64url"`
		Whpk      string `json:"whpk"`
	} `json:"key_forms"`
}

// pbkdf2 is RFC 8018's PBKDF2 with HMAC-SHA-256 for one block of output, written
// out here so that the standard library's is not the only reading of it.
func pbkdf2(password, salt []byte, iterations int) []byte {
	mac := hmac.New(sha256.New, password)
	mac.Write(salt)
	var block [4]byte
	binary.BigEndian.PutUint32(block[:], 1)
	mac.Write(block[:])
	u := mac.Sum(nil)
	out := append([]byte{}, u...)
	for i := 1; i < iterations; i++ {
		mac = hmac.New(sha256.New, password)
		mac.Write(u)
		u = mac.Sum(nil)
		for j := range out {
			out[j] ^= u[j]
		}
	}
	return out
}

func hmacB64(k, in []byte) string {
	m := hmac.New(sha256.New, k)
	m.Write(in)
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// normalise reads a secret as a person's entry is read, with runes and a
// different loop from the package's.
func normalise(entered string) (string, bool) {
	var keep []rune
	for _, r := range entered {
		if r < 0x80 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			keep = append(keep, r)
		}
	}
	s := strings.NewReplacer("a", "A", "b", "B", "c", "C", "d", "D", "e", "E", "f", "F", "g", "G", "h", "H", "i", "I", "j", "J", "k", "K",
		"l", "L", "m", "M", "n", "N", "o", "O", "p", "P", "q", "Q", "r", "R", "s", "S", "t", "T", "u", "U", "v", "V", "w", "W", "x", "X", "y", "Y", "z", "Z").Replace(string(keep))
	s = strings.NewReplacer("O", "0", "I", "1", "L", "1").Replace(s)
	if len(s) < 10 {
		return "", false
	}
	s = s[:10]
	return s, !strings.Contains(s, "U")
}

// The pairing vectors, a secret entered in any form included (spec/pairing.md, "What
// the vectors cover").
func TestPairingVectors(t *testing.T) {
	var f pairingFile
	load(t, "vectors/0.1/pairing.json", &f)
	c := f.Code
	id := c.ConnectionID
	if !vectors.ValidConnectionID(id) {
		t.Fatalf("identifier %q", id)
	}

	// The salt: 58 bytes.
	salt, err := hex.DecodeString(c.SaltHex)
	if err != nil {
		t.Fatal(err)
	}
	wantSalt := append(append([]byte("membcons pair salt v1"), 0), id...)
	if !bytes.Equal(salt, wantSalt) || len(salt) != 58 || c.SaltLength != 58 || len(id) != 36 {
		t.Errorf("salt %x, %d bytes", salt, len(salt))
	}
	if c.Iterations != 100000 {
		t.Errorf("%d iterations", c.Iterations)
	}

	// K over the ten ASCII bytes of the secret, by the vectors' own PBKDF2.
	if len(c.Secret) != 10 {
		t.Fatalf("secret %q", c.Secret)
	}
	k := pbkdf2([]byte(c.Secret), salt, c.Iterations)
	if hex.EncodeToString(k) != c.KHex {
		t.Errorf("K %x, vector %s", k, c.KHex)
	}
	if lib, err := vectors.StretchKey(c.Secret, id); err != nil || !bytes.Equal(lib, k) {
		t.Errorf("the standard library's PBKDF2 gives %x (%v)", lib, err)
	}

	// The keys.
	for name, s := range map[string]struct{ seed, key, whpk string }{
		"caller": {c.Caller.SeedHex, c.Caller.Key, c.Caller.Whpk}, "answerer": {c.Answerer.SeedHex, c.Answerer.Key, c.Answerer.Whpk},
	} {
		seed, err := hex.DecodeString(s.seed)
		if err != nil {
			t.Fatal(err)
		}
		pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		if base64.RawURLEncoding.EncodeToString(pub) != s.key || len(s.key) != 43 || "whpk_"+base64.StdEncoding.EncodeToString(pub) != s.whpk {
			t.Errorf("%s key does not come from its seed", name)
		}
	}
	callerKey, _ := base64.RawURLEncoding.DecodeString(c.Caller.Key)
	answerKey, _ := base64.RawURLEncoding.DecodeString(c.Answerer.Key)

	// The caller's proof: 92 bytes. The answer's: 124 bytes.
	in := append(append(append([]byte("membcons pair caller v1"), 0), callerKey...), id...)
	if len(in) != 92 || c.Caller.InputLength != 92 || c.Caller.InputHex != hex.EncodeToString(in) {
		t.Errorf("caller input %x (%d bytes)", in, len(in))
	}
	if hmacB64(k, in) != c.Caller.Proof {
		t.Errorf("caller proof")
	}
	ans := append(append(append(append([]byte("membcons pair answer v1"), 0), callerKey...), answerKey...), id...)
	if len(ans) != 124 || c.Answer.InputLength != 124 || c.Answer.InputHex != hex.EncodeToString(ans) {
		t.Errorf("answer input %x (%d bytes)", ans, len(ans))
	}
	if hmacB64(k, ans) != c.Answer.Proof {
		t.Errorf("answer proof")
	}
	if len(c.Caller.Proof) != 43 || len(c.Answer.Proof) != 43 || strings.ContainsAny(c.Caller.Proof+c.Answer.Proof, "=+/") {
		t.Errorf("a proof is unpadded base64url")
	}
	if !vectors.VerifyProof(k, in, c.Caller.Proof) || !vectors.VerifyProof(k, ans, c.Answer.Proof) {
		t.Errorf("the library does not verify the proofs")
	}

	// Proofs made over the wrong bytes do not verify, and are not the right proof.
	if len(f.WrongProofs) < 6 {
		t.Errorf("%d proofs that do not verify", len(f.WrongProofs))
	}
	for _, w := range f.WrongProofs {
		input, err := hex.DecodeString(w.Input)
		if err != nil || len(input) != w.Length {
			t.Errorf("%s: input", w.Name)
		}
		if w.Proof != hmacB64(k, input) {
			t.Errorf("%s: the proof is not the HMAC of its input", w.Name)
		}
		if w.Proof == c.Caller.Proof || w.Proof == c.Answer.Proof || vectors.VerifyProof(k, in, w.Proof) || vectors.VerifyProof(k, ans, w.Proof) {
			t.Errorf("%s verifies", w.Name)
		}
		if w.Verdict != "does_not_verify" {
			t.Errorf("%s: verdict %q", w.Name, w.Verdict)
		}
	}
	for _, want := range []string{"caller, identifier as 16 bytes", "caller, identifier upper-case", "caller, key as whpk_"} {
		found := false
		for _, w := range f.WrongProofs {
			found = found || w.Name == want
		}
		if !found {
			t.Errorf("no wrong proof %q", want)
		}
	}

	// The secret's forms.
	sawRefusal := 0
	for _, s := range f.SecretForms {
		want, ok := normalise(s.Entered)
		got, err := vectors.NormaliseSecret(s.Entered)
		switch s.Verdict {
		case "verifies":
			if !ok || err != nil || got != want || got != c.Secret || s.Secret != c.Secret {
				t.Errorf("%s: %q reads %q (%v), want %q", s.Name, s.Entered, got, err, c.Secret)
			}
			// The proof of the entered secret is the code's.
			if kk := pbkdf2([]byte(got), salt, c.Iterations); !bytes.Equal(kk, k) {
				t.Errorf("%s: another K", s.Name)
			}
		case "refused":
			sawRefusal++
			if ok || err == nil {
				t.Errorf("%s: %q is read as a secret", s.Name, s.Entered)
			}
		default:
			t.Errorf("%s: verdict %q", s.Name, s.Verdict)
		}
	}
	if sawRefusal < 2 {
		t.Errorf("%d refused forms", sawRefusal)
	}
	forms := map[string]bool{}
	for _, s := range f.SecretForms {
		forms[s.Name] = true
	}
	for _, want := range []string{"lower case", "a tab", "a non-breaking space", "a trailing newline", "O for 0", "I for 1", "L for 1", "characters after the tenth", "nine characters", "a U among the ten"} {
		if !forms[want] {
			t.Errorf("no secret form %q", want)
		}
	}

	// Pairs refused before any stretching.
	for _, p := range f.Pairs {
		var b struct {
			ConnectionID string `json:"connection_id"`
			CallerKey    string `json:"caller_key"`
			Proof        string `json:"proof"`
			ConsoleBase  string `json:"console_base"`
		}
		if err := json.Unmarshal(p.Body, &b); err != nil {
			t.Fatal(err)
		}
		err := vectors.PairShape(b.ConnectionID, b.CallerKey, b.Proof)
		if err == nil {
			err = vectors.ConsoleBaseShape(b.ConsoleBase)
		}
		if p.Answer["shape"] == "accepted" {
			if err != nil {
				t.Errorf("%s: %v", p.Name, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: accepted", p.Name)
		}
		if p.Answer["http_status"] != float64(400) || p.Answer["body"] != nil || p.Answer["stretches_secret"] != false || p.Answer["spends_attempt"] != false {
			t.Errorf("%s: answer %v", p.Name, p.Answer)
		}
	}
	for _, want := range []string{"caller_key of 31 bytes", "proof of 31 bytes", "upper-case identifier", "console_base with the scheme http",
		"console_base with a trailing slash", "console_base with a path and a trailing slash", "console_base with a query",
		"console_base with an empty query", "console_base with a fragment", "console_base with an empty fragment",
		"console_base with user information", "console_base with a port past 65535", "console_base with a colon and no port", "console_base with a port", "console_base with a path", "console_base with an upper-case scheme"} {
		found := false
		for _, p := range f.Pairs {
			found = found || p.Name == want
		}
		if !found {
			t.Errorf("no pair %q", want)
		}
	}
	// 31 bytes decode from 42 characters.
	for _, p := range f.Pairs {
		if p.Name == "caller_key of 31 bytes" || p.Name == "proof of 31 bytes" {
			var b map[string]string
			_ = json.Unmarshal(p.Body, &b)
			field := "caller_key"
			if strings.HasPrefix(p.Name, "proof") {
				field = "proof"
			}
			raw, err := base64.RawURLEncoding.DecodeString(b[field])
			if err != nil || len(raw) != 31 {
				t.Errorf("%s decodes to %d bytes (%v)", p.Name, len(raw), err)
			}
		}
	}

	// Pull codes.
	reads, bad := 0, 0
	for _, p := range f.PullCodes {
		pc, err := vectors.ParsePullCode(p.Code)
		switch p.Verdict {
		case "read":
			reads++
			if err != nil || pc.Base != p.Base || pc.ConnectionID != p.ID || hex.EncodeToString(pc.Key) != p.KeyHex || pc.Secret != p.Secret {
				t.Errorf("%s: %+v (%v)", p.Name, pc, err)
			}
		case "malformed":
			bad++
			if err == nil || p.Rule == "" {
				t.Errorf("%s: read as %+v", p.Name, pc)
			}
		default:
			t.Errorf("%s: verdict %q", p.Name, p.Verdict)
		}
	}
	if reads < 4 || bad < 12 {
		t.Errorf("%d readable and %d malformed pull codes", reads, bad)
	}
	for _, p := range f.PullCodes {
		if p.Name == "a base that carries a path" && (p.Base != "https://coop.example/console" || !strings.HasPrefix(p.Code, "https://coop.example/console/connectors/pair/")) {
			t.Errorf("the base with a path: %+v", p)
		}
	}
	// The code's key is the answerer's.
	for _, p := range f.PullCodes {
		if p.Verdict == "read" && p.KeyHex != hex.EncodeToString(answerKey) {
			t.Errorf("%s: another key", p.Name)
		}
	}

	// A key in both spellings.
	for _, kf := range f.KeyForms {
		raw, err := hex.DecodeString(kf.KeyHex)
		if err != nil || len(raw) != 32 {
			t.Fatalf("%s: %v", kf.Name, err)
		}
		if base64.RawURLEncoding.EncodeToString(raw) != kf.Base64URL || "whpk_"+base64.StdEncoding.EncodeToString(raw) != kf.Whpk {
			t.Errorf("%s: the two spellings differ from the key", kf.Name)
		}
		a, err1 := vectors.DecodeKey(kf.Base64URL)
		b, err2 := vectors.DecodeKey(kf.Whpk)
		if err1 != nil || err2 != nil || !bytes.Equal(a, b) {
			t.Errorf("%s: the library reads the spellings differently", kf.Name)
		}
	}

	// The messages of the code agree with it: the pair and the paired answer
	// carry the proofs above.
	var mf messagesFile
	load(t, "vectors/0.1/messages.json", &mf)
	seen := 0
	for _, m := range mf.Messages {
		switch m.Message {
		case "Pair":
			var b v0_1.Pair
			if err := protojson.Unmarshal([]byte(m.Canonical), &b); err != nil {
				t.Fatal(err)
			}
			if b.CallerKey != c.Caller.Key || b.Proof != c.Caller.Proof || b.ConnectionId != id {
				t.Errorf("%s does not carry the code's key and proof", m.Name)
			}
			seen++
		case "PairResult":
			var b v0_1.PairResult
			if err := protojson.Unmarshal([]byte(m.Canonical), &b); err != nil {
				t.Fatal(err)
			}
			if b.Outcome == "paired" && (b.AnswerProof != c.Answer.Proof || (b.AnswerKey != "" && b.AnswerKey != c.Answerer.Key)) {
				t.Errorf("%s does not carry the code's answer proof", m.Name)
			}
			seen++
		}
	}
	if seen < 4 {
		t.Errorf("%d pairing messages", seen)
	}
}

type refusedFile struct {
	Version         string   `json:"protocol_version"`
	ConsoleVersions []string `json:"console_versions"`
	Refused         []struct {
		Name     string          `json:"name"`
		Manifest json.RawMessage `json:"manifest"`
		Text     string          `json:"manifest_text"`
		Problem  string          `json:"problem"`
		Field    string          `json:"field"`
		Versions []string        `json:"versions"`
	} `json:"refused"`
}

type validFile struct {
	ConsoleVersions []string `json:"console_versions"`
	Manifests       []struct {
		Name     string          `json:"name"`
		Manifest json.RawMessage `json:"manifest"`
	} `json:"manifests"`
}

func TestManifestVectors(t *testing.T) {
	var valid validFile
	load(t, "vectors/0.1/manifest/valid.json", &valid)
	have := map[string]bool{}
	for _, m := range valid.Manifests {
		have[m.Name] = true
		if f := vectors.CheckManifest(m.Manifest, valid.ConsoleVersions); f != nil {
			t.Errorf("%s: refused as %s", m.Name, f)
		}
		// A readable manifest decodes strictly under the definitions.
		var pb v0_1.Manifest
		if err := protojson.Unmarshal(m.Manifest, &pb); err != nil {
			t.Errorf("%s: %v", m.Name, err)
		}
	}
	for _, want := range []string{"sample manifest", "minimal", "limited key with its steps", "a limit with no steps", "a limit with an empty steps list", "lifecycle with before_delete", "a key with names and rename", "a person's limit the application enforces", "every name at its length"} {
		if !have[want] {
			t.Errorf("no manifest %q", want)
		}
	}
	// The sample is the sample file.
	var sample, first any
	if err := json.Unmarshal(readFile(t, "vectors/0.1/manifest/sample.json"), &sample); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(valid.Manifests[0].Manifest, &first); err != nil || !reflect.DeepEqual(sample, first) {
		t.Errorf("the first manifest is not sample.json")
	}
	var minimal map[string]any
	if err := json.Unmarshal(valid.Manifests[1].Manifest, &minimal); err != nil {
		t.Fatal(err)
	}
	if l, ok := minimal["classes"].([]any); !ok || len(l) != 0 {
		t.Errorf("the minimal manifest does not write \"classes\": []")
	}

	var refused refusedFile
	load(t, "vectors/0.1/manifest/refused.json", &refused)
	classes := map[string]int{}
	names := map[string]bool{}
	for _, r := range refused.Refused {
		names[r.Name] = true
		classes[r.Problem]++
		if r.Text != "" {
			// The bytes as written, where a parser would not keep the spelling.
			if len(r.Manifest) != 0 {
				t.Errorf("%s: a manifest and its text", r.Name)
			}
			r.Manifest = json.RawMessage(r.Text)
			if json.Valid(r.Manifest) == false {
				t.Errorf("%s: the text is not JSON", r.Name)
			}
		}
		got := vectors.CheckManifest(r.Manifest, refused.ConsoleVersions)
		if got == nil {
			t.Errorf("%s: the console reads it", r.Name)
			continue
		}
		if got.Problem != r.Problem || got.Field != r.Field || !reflect.DeepEqual(got.Versions, r.Versions) {
			t.Errorf("%s: console answers %s %v, vector says %s %q %v", r.Name, got, got.Versions, r.Problem, r.Field, r.Versions)
		}
		// Only the version refusal carries versions, and its field is fixed.
		if (r.Problem == vectors.UnsupportedVersion) != (len(r.Versions) > 0) {
			t.Errorf("%s: versions %v", r.Name, r.Versions)
		}
		if r.Problem == vectors.UnsupportedVersion && r.Field != "/protocol_version" {
			t.Errorf("%s: field %q", r.Name, r.Field)
		}
		// A field the definitions do not know is refused by a strict decoding too.
		var pb v0_1.Manifest
		err := protojson.Unmarshal(r.Manifest, &pb)
		// A lowerCamelCase name is the exception: protojson reads either name of a
		// field, and the console reads a manifest under the snake_case names only.
		if r.Problem == vectors.UnknownField && err == nil && !strings.HasPrefix(r.Name, "a lowerCamelCase name") {
			t.Errorf("%s: the definitions decode a field they do not define", r.Name)
		}
		// A pointer names something: the object that holds an unknown field, and
		// otherwise a path into the manifest, built from the manifest's own names.
		if r.Field != "" && !strings.HasPrefix(r.Field, "/") {
			t.Errorf("%s: %q is not a JSON Pointer", r.Name, r.Field)
		}
	}
	for _, p := range []string{vectors.UnsupportedVersion, vectors.UnknownField, vectors.UnknownValue, vectors.Missing, vectors.NotAllowed, vectors.Duplicate, vectors.InvalidValue} {
		if classes[p] == 0 {
			t.Errorf("no refused manifest of class %s", p)
		}
	}
	// The problem classes are the definitions' list.
	pd := (&v0_1.AnnounceResult{}).ProtoReflect().Descriptor().Fields().ByName("problem")
	if got := closedValues(t, pd); !reflect.DeepEqual(got, []string{vectors.UnsupportedVersion, vectors.UnknownField, vectors.UnknownValue, vectors.Missing, vectors.NotAllowed, vectors.Duplicate, vectors.InvalidValue}) {
		t.Errorf("the definitions list the problems %v", got)
	}
	for _, want := range []string{
		"unknown field in a key", "forget among the classes", "export among the classes", "a class twice", "operations without the class lifecycle", "list among the operations",
		"describe among the operations", "set_status without a state", "before_delete naming an undeclared state", "before_delete without delete among the operations",
		"a person's limit the console counts", "names on a person's key", "rename on a person's key", "a person's limit through a workspace's key",
		"a key outside the provider's prefix", "a limit without a unit", "a switch without while_off", "a limit with while_off", "order outside the list",
		"a through that names a limit", "a restrict step after a reclaim", "two reclaim steps", "a later step without after", "a reclaim without delete_after",
		"a step id of keep", "a step length of 0", "on_forget without a sentence", "empty keys", "no on_forget", "a switch with steps", "after on the first step",
		"delete_after on a restrict step", "a step without a sentence", "a step without does", "states without set_status", "lifecycle without an operation",
		"identity item outside the list", "an identity item twice", "an operation twice", "a state twice", "names without the class names or lifecycle",
		"the class names with no key that carries names", "names with the class lifecycle only", "names with the class names only", "a lowerCamelCase name at the top", "a member given twice", "max_read_back_page with an exponent", "max_read_back_page with a fraction", "a switch with names", "an empty names", "names kind outside the list", "a kind of names twice",
		"a names entry without required", "rename true without names", "max_read_back_page of 0", "protocol_version above the console's",
		"protocol_version above the console's with another fault", "a step id declared twice in one key", "a key declared twice",
		"states without the class lifecycle", "before_delete without the class lifecycle", "a limit without enforced_by",
		"a limit without order", "a limit whose steps is null", "a limit whose steps is an object", "a limit whose steps is a string", "a limit whose steps holds a null", "a switch with unit", "a switch with enforced_by", "a switch with order", "a switch with through",
		"through naming a key the manifest does not declare", "a switch with an empty while_off", "a names entry whose required is null",
		"a display_name of 256 characters", "a key of 101 characters", "a key's display_name of 256 characters", "a unit of 51 characters",
		"a key with a character outside its set", "a display_name holding U+0000", "a step's sentence holding U+0000",
	} {
		if !names[want] {
			t.Errorf("no refused manifest %q", want)
		}
	}
	for _, id := range []string{"keep", "null", "undefined", "constructor", "Read_Only", "1st", "65 bytes"} {
		if !names["a step id of "+id] {
			t.Errorf("no refused step id %q", id)
		}
	}
}

// The reference check names faults the way the tests above expect, and a
// manifest it reads whole it does not refuse: a few cases written out.
func TestReferenceManifestCheck(t *testing.T) {
	ok := `{"protocol_version":"0.1","provider":"wikifarm","display_name":"W","classes":[],"max_read_back_page":1,"identity":[],
		"keys":[{"key":"wikifarm_a","display_name":"A","recipient":"person","kind":"switch","while_off":"x"}],
		"on_forget":{"value":"delete","sentence":"x"}}`
	if f := vectors.CheckManifest([]byte(ok), []string{"0.1"}); f != nil {
		t.Fatal(f)
	}
	const limit = `{"key":"wikifarm_b","display_name":"B","recipient":"workspace","kind":"limit","unit":"u","enforced_by":"application","order":"newest",`
	for _, c := range []struct{ body, want string }{
		{strings.Replace(ok, `"identity":[]`, `"identity":["email","email"]`, 1), `duplicate at "/identity/1"`},
		{strings.Replace(ok, `"kind":"switch"`, `"kind":"switch","colour":"x"`, 1), `unknown_field at "/keys/0"`},
		{strings.Replace(ok, `"0.1"`, `"0.2"`, 1), `unsupported_version at "/protocol_version"`},
		{strings.Replace(ok, `"max_read_back_page":1`, `"max_read_back_page":0`, 1), `invalid_value at "/max_read_back_page"`},
		{strings.Replace(ok, `,"while_off":"x"`, ``, 1), `missing at "/keys/0/while_off"`},
		{strings.Replace(ok, `}],`, `},`+limit+`"steps":"none"}],`, 1), `invalid_value at "/keys/1/steps"`},
	} {
		if f := vectors.CheckManifest([]byte(c.body), []string{"0.1"}); f == nil || f.String() != c.want {
			t.Errorf("got %v, want %s", f, c.want)
		}
	}
	// A limit may declare no steps, with `steps` left out or written as an empty list.
	for _, steps := range []string{``, `"steps":[]`} {
		body := strings.Replace(ok, `}],`, `},`+strings.TrimSuffix(limit+steps, ",")+`}],`, 1)
		if f := vectors.CheckManifest([]byte(body), []string{"0.1"}); f != nil {
			t.Errorf("a limit with %q is refused as %s", steps, f)
		}
	}
}

// A reading that still refused a limit with no steps would refuse a valid vector of each
// form, steps left out and an empty list: the valid vectors are not vacuous about it.
func TestAReadingThatRefusesALimitWithNoStepsFailsTheValidVectors(t *testing.T) {
	var valid validFile
	load(t, "vectors/0.1/manifest/valid.json", &valid)
	// The mutant is the reference reading with the rule of at least one step put back.
	mutant := func(raw []byte) *vectors.Fault {
		if f := vectors.CheckManifest(raw, valid.ConsoleVersions); f != nil {
			return f
		}
		var m struct {
			Keys []struct {
				Kind  string            `json:"kind"`
				Steps []json.RawMessage `json:"steps"`
			} `json:"keys"`
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			return &vectors.Fault{Problem: vectors.InvalidValue}
		}
		for i, k := range m.Keys {
			if k.Kind == "limit" && len(k.Steps) == 0 {
				return &vectors.Fault{Problem: vectors.Missing, Field: fmt.Sprintf("/keys/%d/steps", i)}
			}
		}
		return nil
	}
	refused := map[string]bool{}
	for _, m := range valid.Manifests {
		if vectors.CheckManifest(m.Manifest, valid.ConsoleVersions) != nil {
			t.Fatalf("%s: the reference reading refuses it", m.Name)
		}
		if mutant(m.Manifest) != nil {
			refused[m.Name] = true
		}
	}
	for _, name := range []string{"a limit with no steps", "a limit with an empty steps list"} {
		if !refused[name] {
			t.Errorf("a reading that refuses a limit with no steps reads the valid vector %q", name)
		}
	}
	if len(refused) != 2 {
		t.Errorf("the mutant refuses %v, and only the two vectors without steps differ", refused)
	}
}

// A vector that refuses a time or a duration in another spelling refuses only the
// spelling: the same body with the pinned form is read.
func TestTimeAndDurationRefusalsFailOnlyForTheSpelling(t *testing.T) {
	var f messagesFile
	load(t, "vectors/0.1/messages.json", &f)
	pinned := map[string][2]string{
		"starts_at with an offset":              {`2027-03-01T00:00:00+00:00`, `2027-03-01T00:00:00Z`},
		"starts_at with 2 fractional digits":    {`2027-03-01T00:00:00.12Z`, `2027-03-01T00:00:00.120Z`},
		"delete_after with 2 fractional digits": {`1.50s`, `1.500s`},
		"delete_after without the suffix s":     {`2592000"`, `2592000s"`},
	}
	seen := 0
	for _, v := range f.Refusals {
		p, ok := pinned[v.Name]
		if !ok {
			continue
		}
		seen++
		body := string(v.bytes())
		if !strings.Contains(body, p[0]) {
			t.Fatalf("%s: the body does not hold %s", v.Name, p[0])
		}
		if _, ref := vectors.Read(v.Message, []byte(body), sitesDeclared); ref == nil {
			t.Errorf("%s: read", v.Name)
		}
		ok2 := strings.Replace(body, p[0], p[1], 1)
		if _, ref := vectors.Read(v.Message, []byte(ok2), sitesDeclared); ref != nil {
			t.Errorf("%s: the pinned form is refused: %v", v.Name, ref)
		}
	}
	if seen != len(pinned) {
		t.Fatalf("%d of %d vectors found", seen, len(pinned))
	}
}
