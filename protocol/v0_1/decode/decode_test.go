// SPDX-License-Identifier: Apache-2.0

package decode_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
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
	"ReadBack":       func() proto.Message { return new(v0_1.ReadBack) },
	"ReadBackResult": func() proto.Message { return new(v0_1.ReadBackResult) },
	"Feed":           func() proto.Message { return new(v0_1.Feed) },
	"FullRead":       func() proto.Message { return new(v0_1.FullRead) },
}

type messageVectors struct {
	Refusals []struct {
		Name    string          `json:"name"`
		Message string          `json:"message"`
		Body    json.RawMessage `json:"body"`
		Verdict string          `json:"verdict"`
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
			if _, err := read(r.Message, r.Body); err == nil {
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
