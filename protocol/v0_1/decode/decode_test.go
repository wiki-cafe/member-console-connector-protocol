// SPDX-License-Identifier: Apache-2.0

package decode_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"membcons.dev/connector/pairing"
	"membcons.dev/connector/protocol/options"
	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

const vectorDir = "../../../vectors/0.1"

var messages = map[string]func() proto.Message{
	"Pair":           func() proto.Message { return new(v0_1.Pair) },
	"PairResult":     func() proto.Message { return new(v0_1.PairResult) },
	"Apply":          func() proto.Message { return new(v0_1.Apply) },
	"ApplyResult":    func() proto.Message { return new(v0_1.ApplyResult) },
	"ReadBack":       func() proto.Message { return new(v0_1.ReadBack) },
	"ReadBackResult": func() proto.Message { return new(v0_1.ReadBackResult) },
	"Feed":           func() proto.Message { return new(v0_1.Feed) },
	"FullRead":       func() proto.Message { return new(v0_1.FullRead) },
}

type messageVectors struct {
	Refusals []struct {
		Name     string          `json:"name"`
		Message  string          `json:"message"`
		Body     json.RawMessage `json:"body"`
		BodyText string          `json:"body_text"`
		Verdict  string          `json:"verdict"`
	} `json:"refusals"`
	Readings []struct {
		Name     string                       `json:"name"`
		Message  string                       `json:"message"`
		Body     json.RawMessage              `json:"body"`
		Reading  any                          `json:"reading"`
		Declares map[string]map[string]string `json:"declares"`
	} `json:"readings"`
}

func load(t *testing.T, name string, into any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(vectorDir, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, into); err != nil {
		t.Fatal(err)
	}
}

// read decodes a body and applies the refusals a receiver gives.
func read(message string, body []byte) (proto.Message, error) {
	m := messages[message]()
	if err := decode.Unmarshal(body, m); err != nil {
		return nil, err
	}
	if r := decode.Check(m); r != nil {
		return nil, r
	}
	return m, nil
}

func TestEveryRefusalVectorIsRefused(t *testing.T) {
	var v messageVectors
	load(t, "messages.json", &v)
	if len(v.Refusals) == 0 {
		t.Fatal("no refusal vectors")
	}
	for _, r := range v.Refusals {
		t.Run(r.Name, func(t *testing.T) {
			body := []byte(r.Body)
			if r.BodyText != "" {
				body = []byte(r.BodyText)
			}
			if _, err := read(r.Message, body); err == nil {
				t.Fatalf("the body of %s was read, and the vector says it is refused", r.Message)
			}
		})
	}
}

// reading states what a receiver takes from a message, in the shape the vectors use.
func reading(t *testing.T, m proto.Message, declared decode.Declared) any {
	t.Helper()
	switch m := m.(type) {
	case *v0_1.Apply:
		rec, ref := decode.ReadRecord(m.GetRecord(), declared)
		if ref != nil {
			t.Fatalf("record refused: %v", ref)
		}
		var entries []any
		for _, e := range rec.Entries {
			if e.Kind == decode.KindSwitch {
				entries = append(entries, map[string]any{"key": e.Key, "kind": "switch", "granted": e.Granted})
				continue
			}
			var step any
			if e.Step != "" {
				step = e.Step
			}
			entries = append(entries, map[string]any{"key": e.Key, "kind": "limit", "limit": e.Limit, "step": step})
		}
		return map[string]any{"entries": entries}
	case *v0_1.ReadBackResult:
		var entries []any
		for _, it := range m.GetItems() {
			for _, e := range it.GetEntitlements() {
				r := decode.ReadReported(e)
				stores := map[string]any{}
				if r.Granted.Present {
					stores["granted"] = r.Granted.Value
				}
				for name, c := range map[string]decode.Count{
					"limit": r.Limit, "held": r.Held, "restricted": r.Restricted,
					"locked": r.Locked, "before_delete": r.BeforeDelete,
				} {
					if c.Present {
						stores[name] = c.N
					}
				}
				entries = append(entries, map[string]any{"key": r.Key, "stores": stores})
			}
		}
		return map[string]any{"entries": entries}
	}
	return map[string]any{}
}

func normalise(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestEveryReadingVectorIsReadAsStated(t *testing.T) {
	var v messageVectors
	load(t, "messages.json", &v)
	if len(v.Readings) == 0 {
		t.Fatal("no reading vectors")
	}
	for _, r := range v.Readings {
		t.Run(r.Name, func(t *testing.T) {
			m, err := read(r.Message, r.Body)
			if err != nil {
				t.Fatalf("refused, and the vector says it is read: %v", err)
			}
			declared := decode.Declared{}
			for k, steps := range r.Declares {
				declared[k] = steps
			}
			got := normalise(t, reading(t, m, declared))
			want := normalise(t, r.Reading)
			// A reading whose entries are empty is written as null by the vectors.
			if g, ok := got.(map[string]any); ok && g["entries"] == nil {
				if w, ok := want.(map[string]any); ok && w["entries"] == nil {
					return
				}
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("read %v, vector says %v", got, want)
			}
		})
	}
}

func TestAnAbsentSwitchGrantedReadsOff(t *testing.T) {
	e := &v0_1.Entry{Kind: decode.KindSwitch, Key: "k"}
	if decode.Granted(e) {
		t.Fatal("an absent granted read on")
	}
}

func TestARecordWithoutAGenerationIsRefusedAndOneWithoutALimitIsRead(t *testing.T) {
	rec := &v0_1.Record{Recipient: &v0_1.Recipient{Kind: "person", Id: "p"}}
	if _, ref := decode.ReadRecord(rec, nil); ref == nil {
		t.Fatal("a record with no generation was read")
	}
	rec.Generation = 3
	rec.Entitlements = []*v0_1.Entry{{Kind: "limit", Key: "k", OverLimit: "step", Step: "s"}}
	got, ref := decode.ReadRecord(rec, decode.Declared{"k": {"s": "restrict"}})
	if ref != nil {
		t.Fatal(ref)
	}
	if e := got.Entries[0]; e.Limit != 0 || e.Step != "" {
		t.Fatalf("a limit entry with no limit read as %+v, not a limit of 0 with no step", e)
	}
}

func TestACountThatIsAbsentOrBelowZeroIsNotPresent(t *testing.T) {
	neg, zero := int64(-1), int64(0)
	for name, c := range map[string]*int64{"absent": nil, "below 0": &neg} {
		if decode.ReadCount(c).Present {
			t.Errorf("%s count is present", name)
		}
	}
	if got := decode.ReadCount(&zero); !got.Present || got.N != 0 {
		t.Errorf("a count of 0 read as %+v", got)
	}
}

func TestARefusalWhoseProblemTheVersionDoesNotDefineIsOneTheConnectorCannotCorrect(t *testing.T) {
	for _, problem := range []string{"", "reserved_value", "invalid_color"} {
		r := decode.ReadManifestRefusal(problem, "/keys/0", nil)
		if r.Known {
			t.Errorf("%q read as a known class", problem)
		}
		if r.Action != decode.ShowAndWaitForChange || r.Problem != problem || r.Field != "/keys/0" {
			t.Errorf("%q read as %+v: it is shown with its field and waits for the manifest to change", problem, r)
		}
	}
	r := decode.ReadManifestRefusal(decode.ProblemUnsupportedVersion, "/protocol_version", []string{"0.1"})
	if !r.Known || r.Action != decode.AnnounceInLowerVersion {
		t.Errorf("unsupported_version read as %+v", r)
	}
}

func TestAPairResultWhoseOutcomeIsUnknownAbsentOrNullReadsAsNotPaired(t *testing.T) {
	bodies := map[string]string{
		"unknown":  `{"op":"pair_result","outcome":"pending"}`,
		"reserved": `{"op":"pair_result","outcome":"reserved_value"}`,
		"absent":   `{"op":"pair_result"}`,
		"null":     `{"op":"pair_result","outcome":null}`,
		"empty":    `{"op":"pair_result","outcome":""}`,
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			var r v0_1.PairResult
			if err := decode.Unmarshal([]byte(body), &r); err != nil {
				t.Fatal(err)
			}
			got := decode.ReadPairResult(&r)
			if got.Paired || !got.PinNothing || !got.Show || !got.NoFurtherCalls || got.Outcome != pairing.OutcomeUnknown {
				t.Fatalf("read as %+v: not paired, nothing pinned, shown, and no further call with the code", got)
			}
		})
	}
	var paired v0_1.PairResult
	if err := decode.Unmarshal([]byte(`{"outcome":"paired"}`), &paired); err != nil {
		t.Fatal(err)
	}
	if got := decode.ReadPairResult(&paired); !got.Paired || got.Show {
		t.Fatalf("a paired answer read as %+v", got)
	}
	var refused v0_1.PairResult
	if err := decode.Unmarshal([]byte(`{"outcome":"refused","problem":"missing","field":"/provider"}`), &refused); err != nil {
		t.Fatal(err)
	}
	if got := decode.ReadPairResult(&refused); got.NoFurtherCalls || !got.PinNothing {
		t.Fatalf("a refused answer read as %+v: it is met by calling again once the manifest changes", got)
	}
}

func TestAValueTheReceiverDoesNotActOnHasItsFixedMeaning(t *testing.T) {
	for _, w := range []string{"", "Step", "reserved_value", "keep"} {
		if got := decode.ReadOverLimit(w); got != decode.OverLimitKeep {
			t.Errorf("over_limit %q read as %q, not keep", w, got)
		}
	}
	if decode.ReadOverLimit("step") != decode.OverLimitStep {
		t.Error("step did not read as step")
	}
	for _, a := range []string{"", "reserved_value", "SIGN_IN", "open_app"} {
		if got := decode.ReadNextAction(a); got != "" {
			t.Errorf("next_action %q read as %q, not none", a, got)
		}
	}
	if decode.ReadNextAction("sign_in") != "sign_in" {
		t.Error("sign_in did not read as sign_in")
	}
	for _, o := range []string{"", "reserved_value", "APPLIED", "pending"} {
		if _, known := decode.ReadOutcome(o); known {
			t.Errorf("outcome %q is known: a push answered so is not done", o)
		}
	}
	if o, known := decode.ReadOutcome("failed"); !known || o != "failed" {
		t.Error("failed is not a known outcome")
	}
	if len(decode.Meaning) == 0 {
		t.Error("the meaning table is empty")
	}
}

// fieldLists collects each closed list the definitions carry.
func fieldLists(t *testing.T) []string {
	t.Helper()
	var out []string
	files := []protoreflect.FileDescriptor{
		v0_1.File_membcons_connector_v0_1_shared_proto,
		v0_1.File_membcons_connector_v0_1_manifest_proto,
		v0_1.File_membcons_connector_v0_1_operations_proto,
	}
	for _, fd := range files {
		for i := 0; i < fd.Messages().Len(); i++ {
			md := fd.Messages().Get(i)
			for j := 0; j < md.Fields().Len(); j++ {
				f := md.Fields().Get(j)
				if cl, ok := f.Options().(interface{ ProtoReflect() protoreflect.Message }); ok && cl != nil {
					xt, err := protoregistry.GlobalTypes.FindExtensionByName("membcons.connector.closed_list")
					if err != nil {
						t.Fatal(err)
					}
					m := cl.ProtoReflect()
					if m.Has(xt.TypeDescriptor()) {
						list := m.Get(xt.TypeDescriptor()).Message().Interface().(*options.ClosedList)
						vals := append([]string(nil), list.GetValues()...)
						out = append(out, join(vals))
					}
				}
			}
		}
	}
	return out
}

func join(vals []string) string {
	b, _ := json.Marshal(vals)
	return string(b)
}

func TestTheConstantsHoldEveryClosedListOfTheDefinitions(t *testing.T) {
	defined := map[string]bool{}
	for _, l := range fieldLists(t) {
		defined[l] = true
	}
	if len(defined) < 15 {
		t.Fatalf("found %d distinct closed lists in the definitions; the walk is missing some", len(defined))
	}
	have := map[string]bool{}
	var names []string
	for name, vals := range decode.Lists {
		have[join(vals)] = true
		names = append(names, name)
	}
	sort.Strings(names)
	for l := range defined {
		if !have[l] {
			t.Errorf("the definitions carry the list %s and the constants hold no such list", l)
		}
	}
	for _, name := range names {
		if !defined[join(decode.Lists[name])] {
			t.Errorf("the constants' list %q is in no field of the definitions", name)
		}
	}
}

// Scenario "A receiver refuses any other spelling": the raw body is checked before
// protojson, which accepts each of these, at every depth.
func TestEverySpellingRulingEightyThreeRefusesIsRefusedAtEveryDepth(t *testing.T) {
	rec := func(member string) string {
		return `{"record": {"recipient": {"kind": "person", "id": "p"}, "generation": "1", "entitlements": [{"kind": "limit", "key": "k", ` + member + `}]}}`
	}
	for name, body := range map[string]string{
		"a 64-bit integer as a number":            rec(`"limit": 3`),
		"a leading zero":                          rec(`"limit": "03"`),
		"minus zero":                              rec(`"limit": "-0"`),
		"a plus sign":                             rec(`"limit": "+3"`),
		"a space":                                 rec(`"limit": " 3"`),
		"an exponent":                             rec(`"limit": "1.8e1"`),
		"a fraction":                              rec(`"limit": "18.0"`),
		"above the range":                         rec(`"limit": "9223372036854775808"`),
		"an empty string":                         rec(`"limit": ""`),
		"a lowerCamelCase name at depth":          rec(`"overLimit": "keep"`),
		"a name given twice at depth":             rec(`"limit": "3", "limit": "3"`),
		"a name given twice in a discarded field": `{"extra": {"a": 1, "a": 1}}`,
		"a repeat inside a discarded list":        `{"extra": [{"a": 1, "a": 1}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			err := decode.Unmarshal([]byte(body), new(v0_1.Apply))
			var ref *decode.Refusal
			if !errors.As(err, &ref) {
				t.Fatalf("read, or refused by something else: %v", err)
			}
		})
	}
	for name, body := range map[string]string{
		"a 32-bit integer as a string":   `{"limit": "200"}`,
		"a 32-bit exponent":              `{"limit": 2e2}`,
		"a 32-bit fraction":              `{"limit": 200.0}`,
		"a 32-bit integer above range":   `{"limit": 2147483648}`,
		"a 32-bit integer, leading zero": `{"limit": 0200}`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := decode.Unmarshal([]byte(body), new(v0_1.ReadBack)); err == nil {
				t.Fatal("read")
			}
		})
	}
}

func TestTheSpellingItWritesIsRead(t *testing.T) {
	m := new(v0_1.ReadBack)
	if err := decode.Unmarshal([]byte(`{"limit": 200, "unknown": {"a": 1}}`), m); err != nil || m.GetLimit() != 200 {
		t.Fatalf("%v %d", err, m.GetLimit())
	}
	a := new(v0_1.ApplyResult)
	if err := decode.Unmarshal([]byte(`{"applied_generation": "0", "begun_generation": "-5"}`), a); err != nil || a.GetBegunGeneration() != -5 {
		t.Fatalf("%v", err)
	}
}

// The refusal's text is the receiver's own and never holds a value of the body
// (design.md, ruling 32).
func TestARefusalOfASpellingNeverEchoesTheValue(t *testing.T) {
	const marker = "marker-value-7f3a"
	for _, body := range []string{
		`{"limit": "` + marker + `"}`,
		`{"` + marker + `Name": 1, "limit": 1}`,
		`{"limit": 1, "kind": 5, "protocol_version": "` + marker + `", "x": ` + marker + `}`,
	} {
		err := decode.Unmarshal([]byte(body), new(v0_1.ReadBack))
		if err != nil && strings.Contains(err.Error(), marker) {
			t.Errorf("the refusal echoes the body: %v", err)
		}
	}
	// These pass the spelling check and fail in protojson, whose own text echoes the
	// value: the refusal is still the receiver's.
	for _, c := range []struct {
		body string
		msg  proto.Message
	}{
		{`{"record": "` + marker + `"}`, new(v0_1.Apply)},
		{`{"last": "` + marker + `"}`, new(v0_1.FullReadPage)},
	} {
		err := decode.Unmarshal([]byte(c.body), c.msg)
		if err == nil {
			t.Fatalf("%s: read", c.body)
		}
		if strings.Contains(err.Error(), marker) {
			t.Errorf("the refusal echoes the body: %v", err)
		}
	}
}

// A body nested past protojson's limit is refused at once, and a body of many
// deep siblings costs memory in proportion to its size, not to the square of its
// depth (CheckSpelling keeps no pointer string per level).
func TestADeepBodyIsRefusedAndCostsMemoryInProportionToItsSize(t *testing.T) {
	deep := func(n int) string { return `{"x":` + strings.Repeat("[", n) + strings.Repeat("]", n) + `}` }
	if err := decode.Unmarshal([]byte(deep(20000)), new(v0_1.Apply)); err == nil {
		t.Fatal("a body 20000 levels deep was read")
	}
	objects := func(n int) string {
		return `{"x":` + strings.Repeat(`{"`+strings.Repeat("n", 200)+`":`, n) + `1` + strings.Repeat("}", n) + `}`
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	body := []byte(objects(9000))
	if err := decode.Unmarshal(body, new(v0_1.Apply)); err != nil {
		t.Fatalf("a body 9000 levels deep: %v", err)
	}
	runtime.ReadMemStats(&after)
	if used := after.TotalAlloc - before.TotalAlloc; used > uint64(len(body))*20 {
		t.Fatalf("%d bytes of body cost %d bytes", len(body), used)
	}
}

// An `announce`, a `pair` and a push connector's `pair_result` are read without their
// manifest, which the console reads strictly itself, so that a fault in it is not a
// refused message.
func TestAnAnnounceOrPairWithAMalformedManifestIsReadWithoutIt(t *testing.T) {
	for _, member := range []string{
		`"displayName":"x"`,
		`"max_read_back_page":"200"`,
		`"provider":"p","provider":"p"`,
	} {
		body := `{"op":"announce","manifest":{"protocol_version":"0.1",` + member + `}}`
		for _, m := range []proto.Message{new(v0_1.Announce), new(v0_1.Pair), new(v0_1.PairResult)} {
			if err := decode.Unmarshal([]byte(body), m); err != nil {
				t.Fatalf("%T with %s: %v", m, member, err)
			}
			if m.ProtoReflect().Has(m.ProtoReflect().Descriptor().Fields().ByName("manifest")) {
				t.Fatalf("%T carries the manifest", m)
			}
		}
	}
	// Its syntax is still checked, and so is everything outside it.
	for _, body := range []string{
		`{"manifest":{"a":}}`,
		`{"manifest":{},"limit":3,"generation":3,"protocol_version":"0.1","connection_id":"a","connection_id":"a"}`,
	} {
		if err := decode.Unmarshal([]byte(body), new(v0_1.Announce)); err == nil {
			t.Fatalf("%s: read", body)
		}
	}
	// Another answer is read strictly throughout.
	if err := decode.Unmarshal([]byte(`{"nextCursor":"a"}`), new(v0_1.FeedAnswer)); err == nil {
		t.Fatal("a feed_answer with a lowerCamelCase member was read")
	}
}

// A feed answer's next cursor is a read-back cursor and is checked as one.
func TestAFeedAnswersNextCursorIsChecked(t *testing.T) {
	ok := strings.Repeat("a", decode.MaxReadBackCursor)
	if r := decode.Check(&v0_1.FeedAnswer{NextCursor: ok}); r != nil {
		t.Fatalf("a cursor of %d characters refused: %v", len(ok), r)
	}
	for _, bad := range []string{ok + "a", "a=", "a/b"} {
		if decode.Check(&v0_1.FeedAnswer{NextCursor: bad}) == nil {
			t.Fatalf("next_cursor %q read", bad)
		}
	}
}

// A time and a duration travel in one spelling of Protobuf's JSON mapping: the
// mapping's parser also reads other offsets, a lowercase t or z and any count of
// fractional digits, and a receiver refuses each.
func TestATimeOrDurationInAnotherSpellingIsRefused(t *testing.T) {
	step := func(member string) string {
		return `{"record": {"recipient": {"kind": "person", "id": "p"}, "generation": "1", "entitlements": [{"kind": "limit", "key": "k", "limit": "0", "over_limit": "step", "step": "archived", ` + member + `}]}}`
	}
	coming := func(at string) string {
		return `{"record": {"recipient": {"kind": "person", "id": "p"}, "generation": "1", "entitlements": [{"kind": "limit", "key": "k", "coming_steps": [{"id": "archived", "starts_at": ` + at + `}]}]}}`
	}
	accepted := func(body string) error { return decode.Unmarshal([]byte(body), new(v0_1.Apply)) }
	for _, v := range []string{
		`"2027-03-01T00:00:00+00:00"`, `"2027-03-01T00:00:00+01:00"`, `"2027-03-01T00:00:00-00:00"`,
		`"2027-03-01t00:00:00Z"`, `"2027-03-01T00:00:00z"`, `"2027-03-01T00:00:00.5Z"`,
		`"2027-03-01T00:00:00.12Z"`, `"2027-03-01T00:00:00.1234Z"`, `"2027-03-01T00:00:00.1234567890Z"`,
		`"2027-03-01T00:00:00."`, `"2027-03-01T00:00:00.Z"`, `"2027-03-01 00:00:00Z"`, `"2027-03-01T00:00Z"`,
		`"2027-03-01Z"`, `""`, `"2027-13-01T00:00:00Z"`, `"2027-02-30T00:00:00Z"`, `"2027-03-01T24:00:00Z"`,
		`"2027-03-01T00:60:00Z"`, `"2027-03-01T00:00:60Z"`, `"0000-12-31T23:59:59Z"`,
		`"2027-03-01T00:00:00Z "`, `"２０２７-03-01T00:00:00Z"`, `20270301`,
	} {
		if err := accepted(coming(v)); err == nil {
			t.Errorf("a time %s was read", v)
		} else if strings.Contains(err.Error(), "2027") {
			t.Errorf("the refusal echoes the time: %v", err)
		}
	}
	for _, v := range []string{
		`"0001-01-01T00:00:00Z"`, `"9999-12-31T23:59:59.999999999Z"`, `"2027-03-01T00:00:00Z"`,
		`"2027-03-01T00:00:00.123Z"`, `"2027-03-01T00:00:00.123456Z"`, `"2027-03-01T00:00:00.123456789Z"`,
		`"2027-03-01T00:00:00.000Z"`, `"2028-02-29T00:00:00Z"`, `null`,
	} {
		if err := accepted(coming(v)); err != nil {
			t.Errorf("the time %s was refused: %v", v, err)
		}
	}
	for _, v := range []string{
		`"1.5s"`, `"1.50s"`, `"1.1234s"`, `"1.1234567890s"`, `"1."`, `"1.s"`, `"1"`, `"2592000"`, `"2592000S"`,
		`"2592000 s"`, `" 2592000s"`, `"+1s"`, `"01s"`, `"00s"`, `"-s"`, `"s"`, `""`, `"1e3s"`, `"--1s"`,
		`"-01s"`, `".5s"`, `"315576000001s"`, `"315576000000.000000001s"`, `"-315576000001s"`, `"-0s"`, `"-0.000s"`,
		`"99999999999999999999s"`, `"1m"`, `"1ms"`,
	} {
		if err := accepted(step(`"delete_after": ` + v)); err == nil {
			t.Errorf("a duration %s was read", v)
		}
	}
	for _, v := range []string{
		`"0s"`, `"1s"`, `"2592000s"`, `"1.000s"`, `"1.500s"`, `"1.500000s"`, `"1.500000000s"`, `"-1s"`, `"-0.500s"`,
		`"-1.500s"`, `"0.001s"`, `"315576000000s"`, `"315576000000.000000000s"`, `"-315576000000s"`, `null`,
	} {
		if err := accepted(step(`"delete_after": ` + v)); err != nil {
			t.Errorf("the duration %s was refused: %v", v, err)
		}
	}
}

// In a manifest a time or duration in another spelling is an invalid value at the
// member, as the other wrong-form values are.
func TestAManifestDurationInAnotherSpellingIsAnInvalidValueAtTheMember(t *testing.T) {
	manifest := func(after string) string {
		return `{"protocol_version":"0.1","keys":[{"key":"p.a","steps":[{"id":"s"},{"id":"t","after":` + after + `}]}]}`
	}
	for _, v := range []string{`"1.50s"`, `"1.5s"`, `"86400"`, `"1.1234s"`, `"86400S"`, `"315576000001s"`} {
		_, err := decode.Manifest([]byte(manifest(v)))
		var me *decode.ManifestError
		if !errors.As(err, &me) || me.Problem != decode.ProblemInvalidValue || me.Field != "/keys/0/steps/1/after" {
			t.Errorf("%s: %v", v, err)
		}
	}
	for _, v := range []string{`"86400s"`, `"86400.000s"`, `"1.000000s"`, `"1.000000000s"`} {
		if _, err := decode.Manifest([]byte(manifest(v))); err != nil {
			var me *decode.ManifestError
			if errors.As(err, &me) && me.Problem == decode.ProblemInvalidValue && me.Field == "/keys/0/steps/1/after" {
				t.Errorf("%s: %v", v, err)
			}
		}
	}
}

// Marshal is the writer the signatures cover: a body it writes reads back through
// Unmarshal, with the snake_case names.
func TestMarshalWritesTheCanonicalSpellingUnmarshalReads(t *testing.T) {
	in := &v0_1.ReadBack{ProtocolVersion: v0_1.Version, ConnectionId: "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12", Op: decode.OpReadBack, Limit: 10}
	raw, err := decode.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"protocol_version":"0.1","connection_id":"0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12","op":"read_back","limit":10}`; string(raw) != want {
		t.Errorf("%s", raw)
	}
	var out v0_1.ReadBack
	if err := decode.Unmarshal(raw, &out); err != nil || out.GetLimit() != 10 {
		t.Errorf("%v %+v", err, &out)
	}
}
