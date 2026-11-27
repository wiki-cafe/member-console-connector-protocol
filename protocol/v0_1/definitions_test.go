// SPDX-License-Identifier: Apache-2.0

package v0_1_test

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"membcons.dev/connector/internal/canonical"
	"membcons.dev/connector/protocol/options"
	v0_1 "membcons.dev/connector/protocol/v0_1"
	decodepkg "membcons.dev/connector/protocol/v0_1/decode"
)

const pkg = "membcons.connector.v0_1"

// wire is how every sender of this repository writes a message: snake_case
// names, no runtime default, and the fields the JSON spelling requires.
var wire wireWriter

type wireWriter struct{}

func (wireWriter) Marshal(m proto.Message) ([]byte, error) { return canonical.Marshal(m) }

func mustJSON(t *testing.T, m proto.Message) any {
	t.Helper()
	b, err := wire.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return decode(t, string(b))
}

func decode(t *testing.T, s string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatalf("%s: %v", s, err)
	}
	return v
}

func equalJSON(t *testing.T, got any, want string) {
	t.Helper()
	if w := decode(t, want); !reflect.DeepEqual(got, w) {
		g, _ := json.Marshal(got)
		t.Errorf("got  %s\nwant %s", g, want)
	}
}

func parse[T proto.Message](t *testing.T, msg T, s string) T {
	t.Helper()
	if err := protojson.Unmarshal([]byte(s), msg); err != nil {
		t.Fatalf("%s: %v", s, err)
	}
	return msg
}

// walk calls f for every message and field of the package, nested ones included.
func walk(t *testing.T, f func(protoreflect.MessageDescriptor, protoreflect.FieldDescriptor)) {
	t.Helper()
	n := 0
	protoregistry.GlobalFiles.RangeFilesByPackage(pkg, func(fd protoreflect.FileDescriptor) bool {
		var visit func(protoreflect.MessageDescriptors)
		visit = func(ms protoreflect.MessageDescriptors) {
			for i := 0; i < ms.Len(); i++ {
				m := ms.Get(i)
				for j := 0; j < m.Fields().Len(); j++ {
					f(m, m.Fields().Get(j))
					n++
				}
				visit(m.Messages())
			}
		}
		visit(fd.Messages())
		return true
	})
	if n == 0 {
		t.Fatalf("no fields found in package %s", pkg)
	}
}

// Requirement "Every value from a closed list is a plain string": the
// definitions hold no enum.
func TestDefinitionsHoldNoEnumAndNoAny(t *testing.T) {
	protoregistry.GlobalFiles.RangeFilesByPackage(pkg, func(fd protoreflect.FileDescriptor) bool {
		if fd.Enums().Len() != 0 {
			t.Errorf("%s declares an enum", fd.Path())
		}
		return true
	})
	walk(t, func(m protoreflect.MessageDescriptor, f protoreflect.FieldDescriptor) {
		if f.Enum() != nil {
			t.Errorf("%s.%s is an enum", m.Name(), f.Name())
		}
		if f.Message() != nil && f.Message().FullName() == "google.protobuf.Any" {
			t.Errorf("%s.%s is google.protobuf.Any", m.Name(), f.Name())
		}
	})
}

var valueGrammar = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

func TestClosedListFieldsAreStringsWithGrammaticalValues(t *testing.T) {
	seen := 0
	walk(t, func(m protoreflect.MessageDescriptor, f protoreflect.FieldDescriptor) {
		if !proto.HasExtension(f.Options(), options.E_ClosedList) {
			return
		}
		seen++
		if f.Kind() != protoreflect.StringKind {
			t.Errorf("%s.%s carries a closed list and is not a string", m.Name(), f.Name())
		}
		list := proto.GetExtension(f.Options(), options.E_ClosedList).(*options.ClosedList)
		if len(list.GetValues()) == 0 {
			t.Errorf("%s.%s carries an empty list", m.Name(), f.Name())
		}
		for _, v := range list.GetValues() {
			if !valueGrammar.MatchString(v) {
				t.Errorf("%s.%s lists %q outside the value grammar", m.Name(), f.Name(), v)
			}
		}
	})
	if seen == 0 {
		t.Fatal("no field carries the closed_list option")
	}
}

// Requirement "Presence is explicit where a receiver reads absence as other than
// zero".
func TestExplicitPresenceWhereAbsenceIsNotZero(t *testing.T) {
	want := map[string][]string{
		"Entry":         {"limit", "granted"},
		"ReportedEntry": {"limit", "granted", "held", "restricted", "locked", "before_delete", "moved"},
		"ManifestName":  {"required"},
	}
	for name, fields := range want {
		md := (&v0_1.Entry{}).ProtoReflect().Descriptor().ParentFile().Messages().ByName(protoreflect.Name(name))
		if md == nil {
			md = (&v0_1.ReportedEntry{}).ProtoReflect().Descriptor().ParentFile().Messages().ByName(protoreflect.Name(name))
		}
		if md == nil {
			md = (&v0_1.ManifestName{}).ProtoReflect().Descriptor().ParentFile().Messages().ByName(protoreflect.Name(name))
		}
		if md == nil {
			t.Fatalf("no message %s", name)
		}
		for _, field := range fields {
			fd := md.Fields().ByName(protoreflect.Name(field))
			if fd == nil {
				t.Errorf("%s has no field %s", name, field)
				continue
			}
			if !fd.HasPresence() {
				t.Errorf("%s.%s lacks explicit presence", name, field)
			}
		}
	}
}

// Requirement "JSON over HTTP is the required binding": the name of a field that
// holds a moment ends in _at.
func TestMomentFieldsEndInAt(t *testing.T) {
	walk(t, func(m protoreflect.MessageDescriptor, f protoreflect.FieldDescriptor) {
		if f.Message() != nil && f.Message().FullName() == "google.protobuf.Timestamp" && !strings.HasSuffix(string(f.Name()), "_at") {
			t.Errorf("%s.%s holds a moment and its name does not end in _at", m.Name(), f.Name())
		}
	})
}

// Scenario "A workspace's record on the wire".
func TestWorkspaceRecordSpelling(t *testing.T) {
	rec := &v0_1.Record{
		Recipient:   &v0_1.Recipient{Kind: "workspace", Id: "w1", OrganizationId: "o1"},
		Generation:  18,
		ContentHash: "ab12",
		Entitlements: []*v0_1.Entry{
			{Kind: "switch", Key: "wikifarm_editing", Granted: proto.Bool(false)},
		},
	}
	equalJSON(t, mustJSON(t, rec), `{"recipient": {"kind": "workspace", "id": "w1", "organization_id": "o1"}, "generation": "18", "content_hash": "ab12", "entitlements": [{"kind": "switch", "key": "wikifarm_editing", "granted": false}]}`)
}

// Scenario "A limit of zero is written", "A limit entry under a step".
func TestLimitEntrySpelling(t *testing.T) {
	equalJSON(t, mustJSON(t, &v0_1.Entry{Kind: "limit", Key: "sites", Limit: proto.Int64(0), OverLimit: "keep"}),
		`{"kind": "limit", "key": "sites", "limit": "0", "over_limit": "keep"}`)
	equalJSON(t, mustJSON(t, &v0_1.Entry{Kind: "limit", Key: "sites", Limit: proto.Int64(1), OverLimit: "step", Step: "read_only"}),
		`{"kind": "limit", "key": "sites", "limit": "1", "over_limit": "step", "step": "read_only"}`)
}

// Scenario "Coming steps while the clock counts and while it is paused", and the
// reclaim's length on an entry.
func TestComingStepsAndLengthSpelling(t *testing.T) {
	counting := parse(t, &v0_1.Entry{}, `{"kind": "limit", "key": "sites", "limit": "1", "over_limit": "step", "step": "read_only", "delete_after": "2592000s", "coming_steps": [{"id": "archived", "starts_at": "2027-03-01T00:00:00Z"}]}`)
	equalJSON(t, mustJSON(t, counting), `{"kind": "limit", "key": "sites", "limit": "1", "over_limit": "step", "step": "read_only", "delete_after": "2592000s", "coming_steps": [{"id": "archived", "starts_at": "2027-03-01T00:00:00Z"}]}`)
	if counting.GetDeleteAfter().GetSeconds() != 30*24*3600 {
		t.Errorf("delete_after = %v", counting.GetDeleteAfter())
	}

	paused := parse(t, &v0_1.Entry{}, `{"kind": "limit", "key": "sites", "limit": "1", "over_limit": "keep", "coming_steps": [{"id": "archived"}]}`)
	equalJSON(t, mustJSON(t, paused), `{"kind": "limit", "key": "sites", "limit": "1", "over_limit": "keep", "coming_steps": [{"id": "archived"}]}`)
	if paused.GetComingSteps()[0].GetStartsAt() != nil {
		t.Error("a paused clock's coming step carries starts_at")
	}
}

// Scenario "A read-back reports every count".
func TestReadBackCountsAreWritten(t *testing.T) {
	zero := proto.Int64(0)
	item := &v0_1.ReadBackItem{
		Recipient:         &v0_1.Recipient{Kind: "person", Id: "p1"},
		AppliedGeneration: 0,
		Entitlements: []*v0_1.ReportedEntry{
			{Key: "sites", Limit: proto.Int64(3), Held: zero, Restricted: zero, Locked: zero, BeforeDelete: zero},
		},
	}
	equalJSON(t, mustJSON(t, item), `{"recipient": {"kind": "person", "id": "p1"}, "applied_generation": "0", "begun_generation": "0", "entitlements": [{"key": "sites", "limit": "3", "held": "0", "restricted": "0", "locked": "0", "before_delete": "0"}]}`)
}

// Scenario "Every answer names the highest generation begun": the field is written
// on every apply answer, read-back item and feed answer, 0 included, beside
// applied_generation, and carries a generation above it where one was begun.
func TestBegunGenerationIsWrittenOnEveryAnswer(t *testing.T) {
	p := &v0_1.Recipient{Kind: "person", Id: "p1"}
	equalJSON(t, mustJSON(t, &v0_1.ApplyResult{Outcome: "failed", Recipient: p}),
		`{"outcome": "failed", "recipient": {"kind": "person", "id": "p1"}, "applied_generation": "0", "begun_generation": "0"}`)
	equalJSON(t, mustJSON(t, &v0_1.ApplyResult{Outcome: "stale", Recipient: p, AppliedGeneration: 7, BegunGeneration: 9}),
		`{"outcome": "stale", "recipient": {"kind": "person", "id": "p1"}, "applied_generation": "7", "begun_generation": "9"}`)
	equalJSON(t, mustJSON(t, &v0_1.ReadBackItem{Recipient: p, AppliedGeneration: 7, BegunGeneration: 9}),
		`{"recipient": {"kind": "person", "id": "p1"}, "applied_generation": "7", "begun_generation": "9"}`)
	equalJSON(t, mustJSON(t, &v0_1.FeedAnswer{Recipient: p, Outcome: "applied", AppliedGeneration: 7, BegunGeneration: 7}),
		`{"outcome": "applied", "recipient": {"kind": "person", "id": "p1"}, "applied_generation": "7", "begun_generation": "7"}`)
}

// Scenario "An absent count changes nothing": absence stays absent.
func TestAbsentCountStaysAbsent(t *testing.T) {
	e := parse(t, &v0_1.ReportedEntry{}, `{"key": "sites", "held": "2", "restricted": null}`)
	if e.Locked != nil || e.Restricted != nil || e.GetHeld() != 2 {
		t.Errorf("got %v", e)
	}
	if e.Granted != nil {
		t.Error("an absent granted must not be reported")
	}
}

// Scenario "A number is not a value" and "Case is part of the value".
func TestClosedListValueIsAStringCompareByteForByte(t *testing.T) {
	var r v0_1.ApplyResult
	if err := protojson.Unmarshal([]byte(`{"outcome": 1}`), &r); err == nil {
		t.Error(`a JSON number in "outcome" was accepted`)
	}
	var e v0_1.Entry
	if err := protojson.Unmarshal([]byte(`{"kind": 1}`), &e); err == nil {
		t.Error(`a JSON number in "kind" was accepted`)
	}
	upper := parse(t, &v0_1.Entry{}, `{"kind": "SWITCH", "key": "x"}`)
	if upper.GetKind() == "switch" || upper.GetKind() != "SWITCH" {
		t.Errorf("SWITCH was read as %q", upper.GetKind())
	}
}

// Scenario "A generation is a string": a sender writes a 64-bit integer as a
// string, and a receiver refuses the JSON number 18 (decode.Unmarshal).
func TestSixtyFourBitIntegersAreWrittenAsStrings(t *testing.T) {
	b, err := wire.Marshal(&v0_1.Record{Generation: 18})
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"generation":"18"}` && string(b) != `{"generation": "18"}` {
		t.Errorf("got %s", b)
	}
}

// A receiver reads the snake_case name only and refuses a lowerCamelCase one
// (design.md, ruling 83), and a sender writes snake_case.
func TestOnlySnakeCaseIsReadAndWritten(t *testing.T) {
	err := decodepkg.Unmarshal([]byte(`{"record": {"contentHash": "ab", "generation": "1"}}`), &v0_1.Apply{})
	var ref *decodepkg.Refusal
	if !errors.As(err, &ref) {
		t.Fatalf("a lowerCamelCase name was read: %v", err)
	}
	b := &v0_1.Apply{}
	if err := decodepkg.Unmarshal([]byte(`{"record": {"content_hash": "ab", "generation": "1"}}`), b); err != nil || b.GetRecord().GetContentHash() != "ab" {
		t.Fatalf("snake_case was not read: %v", err)
	}
	if out, _ := wire.Marshal(b.GetRecord()); !strings.Contains(string(out), "content_hash") || strings.Contains(string(out), "contentHash") {
		t.Errorf("wrote %s", out)
	}
}

// Scenario "A minimal manifest" and the sample manifest of spec/ and the vectors.
func TestSampleManifestIsStrictlyReadAndTheCopiesAgree(t *testing.T) {
	spec, err := os.ReadFile("../../spec/sample-manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	vec, err := os.ReadFile("../../vectors/0.1/manifest/sample.json")
	if err != nil {
		t.Fatal(err)
	}
	if string(spec) != string(vec) {
		t.Error("spec/sample-manifest.json and vectors/0.1/manifest/sample.json differ")
	}
	var m v0_1.Manifest
	if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(spec, &m); err != nil {
		t.Fatalf("strict decoding refused the sample: %v", err)
	}
	if m.GetProtocolVersion() != v0_1.Version || m.GetMaxReadBackPage() != 500 || m.GetClasses()[0] != "lifecycle" {
		t.Errorf("got %v", &m)
	}
	// The sample writes back as itself, its empty `states` included: a manifest
	// that lists the class `lifecycle` writes it (spec/json-spelling.md).
	out, err := wire.Marshal(&m)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decode(t, string(out)), decode(t, string(spec))) {
		t.Errorf("got %s", out)
	}
}

// Scenario "A valid list is read": a key with steps, names and rename.
func TestLimitedKeyManifestSpelling(t *testing.T) {
	const key = `{"key": "wikifarm_sites", "display_name": "Sites", "recipient": "workspace", "kind": "limit", "unit": "sites", "enforced_by": "application", "order": "least_recently_used", "through": "wikifarm_editing", "steps": [{"id": "read_only", "does": "restrict", "sentence": "A site stays online and can no longer be edited."}, {"id": "archived", "does": "reclaim", "after": "2592000s", "delete_after": "2592000s", "sentence": "A site goes offline and is deleted after the delay unless the holder restores it."}], "names": [{"kind": "host", "required": true}, {"kind": "domain", "required": false}], "rename": true}`
	k := parse(t, &v0_1.ManifestKey{}, key)
	equalJSON(t, mustJSON(t, k), key)
	if k.GetNames()[1].Required == nil || k.GetNames()[1].GetRequired() {
		t.Error("a required of false is not present")
	}
	if n := parse(t, &v0_1.ManifestName{}, `{"kind": "host"}`); n.Required != nil {
		t.Error("an absent required is present")
	}
	if n := parse(t, &v0_1.ManifestName{}, `{"kind": "host", "required": null}`); n.Required != nil {
		t.Error("a null required is present")
	}
}

// Scenario "A switch entry": a switch entry carries kind, key and granted only.
func TestSwitchEntryCarriesNoLimitFields(t *testing.T) {
	got := mustJSON(t, &v0_1.Entry{Kind: "switch", Key: "gpu", Granted: proto.Bool(true)})
	equalJSON(t, got, `{"kind": "switch", "key": "gpu", "granted": true}`)
}

// Every body carries protocol_version, connection_id and op, and every answer in_reply_to.
func TestEveryBodyCarriesTheEnvelope(t *testing.T) {
	bodies := []string{"Pair", "PairResult", "Announce", "AnnounceResult", "Apply", "ApplyResult", "ReadBack", "ReadBackResult", "Forget", "ForgetResult", "Feed", "FeedItems", "FeedAnswer", "FeedAnswerResult", "FullRead", "FullReadPage", "KeyReplaced"}
	answers := map[string]bool{"PairResult": true, "AnnounceResult": true, "ApplyResult": true, "ReadBackResult": true, "ForgetResult": true, "FeedItems": true, "FeedAnswer": true, "FeedAnswerResult": true, "FullReadPage": true, "KeyReplaced": true}
	fd := (&v0_1.Apply{}).ProtoReflect().Descriptor().ParentFile()
	for _, name := range bodies {
		md := fd.Messages().ByName(protoreflect.Name(name))
		if md == nil {
			t.Errorf("no message %s", name)
			continue
		}
		for _, f := range []string{"protocol_version", "connection_id", "op"} {
			if md.Fields().ByName(protoreflect.Name(f)) == nil {
				t.Errorf("%s lacks %s", name, f)
			}
		}
		if answers[name] && md.Fields().ByName("in_reply_to") == nil {
			t.Errorf("%s lacks in_reply_to", name)
		}
	}
	// protocol_version is not a member of Recipient, Entry or Record.
	for _, name := range []string{"Recipient", "Entry", "Record"} {
		md := fd.Messages().ByName(protoreflect.Name(name))
		if md == nil {
			md = (&v0_1.Record{}).ProtoReflect().Descriptor().ParentFile().Messages().ByName(protoreflect.Name(name))
		}
		if md != nil && md.Fields().ByName("protocol_version") != nil {
			t.Errorf("%s carries protocol_version", name)
		}
	}
}

// A feed item carries id, op and the operation's fields, the full-read page
// writes last on every page, and read-back's limit is a JSON number.
func TestOperationSpellings(t *testing.T) {
	equalJSON(t, mustJSON(t, &v0_1.ReadBack{ProtocolVersion: "0.1", ConnectionId: "c", Op: "read_back", Limit: 200}),
		`{"protocol_version": "0.1", "connection_id": "c", "op": "read_back", "limit": 200}`)
	equalJSON(t, mustJSON(t, &v0_1.FullReadPage{Op: "full_read_page", Last: true}), `{"op": "full_read_page", "last": true}`)
	equalJSON(t, mustJSON(t, &v0_1.FeedItems{Op: "feed_items", Items: []*v0_1.FeedItem{{Id: "R-17", Op: "forget", Recipient: &v0_1.Recipient{Kind: "person", Id: "p"}}}}),
		`{"op": "feed_items", "items": [{"id": "R-17", "op": "forget", "recipient": {"kind": "person", "id": "p"}}]}`)
}

// Requirement "A field name, values and identifiers are reserved for tests": the
// reservations are written in the specification's text, follow the value grammar
// where they are values, and no definition uses them.
func TestReservationsAreWrittenAndUnusedByTheDefinitions(t *testing.T) {
	b, err := os.ReadFile("../../spec/reservations.json")
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		FieldName      string `json:"field_name"`
		ListValue      string `json:"list_value"`
		PersonID       string `json:"person_id"`
		WorkspaceID    string `json:"workspace_id"`
		OrganizationID string `json:"organization_id"`
		PersonIdentity struct {
			Email       string `json:"email"`
			OidcSubject struct {
				Iss string `json:"iss"`
				Sub string `json:"sub"`
			} `json:"oidc_subject"`
		} `json:"person_identity"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{"field_name": r.FieldName, "list_value": r.ListValue, "person_id": r.PersonID, "workspace_id": r.WorkspaceID, "organization_id": r.OrganizationID, "email": r.PersonIdentity.Email, "iss": r.PersonIdentity.OidcSubject.Iss, "sub": r.PersonIdentity.OidcSubject.Sub} {
		if v == "" {
			t.Errorf("reservations.json has no %s", name)
		}
	}
	if !valueGrammar.MatchString(r.ListValue) || !valueGrammar.MatchString(r.FieldName) {
		t.Error("the reserved field name or list value is outside the value grammar")
	}
	if !strings.HasSuffix(r.PersonIdentity.Email, ".invalid") {
		t.Errorf("the reserved person's email %q is not under .invalid (RFC 6761, section 6.4)", r.PersonIdentity.Email)
	}
	if r.PersonID == r.WorkspaceID || r.WorkspaceID == r.OrganizationID || r.PersonID == r.OrganizationID {
		t.Error("the reserved identifiers are not distinct")
	}
	for _, f := range []string{"reserved_field", "reserved_value"} {
		if !strings.Contains(readFile(t, "../../spec/reservations.md"), "`"+f+"`") {
			t.Errorf("spec/reservations.md does not state %s", f)
		}
	}
	// No definition uses a reservation, as a field name or as a closed-list value.
	walk(t, func(m protoreflect.MessageDescriptor, f protoreflect.FieldDescriptor) {
		if string(f.Name()) == r.FieldName {
			t.Errorf("%s.%s uses the reserved field name", m.Name(), f.Name())
		}
		if proto.HasExtension(f.Options(), options.E_ClosedList) {
			for _, v := range proto.GetExtension(f.Options(), options.E_ClosedList).(*options.ClosedList).GetValues() {
				if v == r.ListValue {
					t.Errorf("%s.%s lists the reserved value", m.Name(), f.Name())
				}
			}
		}
	})
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
