// SPDX-License-Identifier: Apache-2.0

package localjson_test

import (
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/sidecar/internal/localjson"
)

// readmeMarker is the comment that names the message the JSON block after it is, and the
// members its top level must carry.
var readmeMarker = regexp.MustCompile(`^<!-- decodes-as: (\w+)(?:; requires: ([a-z_, ]+))? -->$`)

// readmeMessages are the messages the README's examples are.
var readmeMessages = map[string]func() proto.Message{
	"Record":       func() proto.Message { return &v0_1.Record{} },
	"ApplyResult":  func() proto.Message { return &v0_1.ApplyResult{} },
	"ReadBackItem": func() proto.Message { return &v0_1.ReadBackItem{} },
	"Forget":       func() proto.Message { return &v0_1.Forget{} },
	"ForgetResult": func() proto.Message { return &v0_1.ForgetResult{} },
}

type readmeExample struct {
	line     int
	message  string
	requires []string
	body     string
}

// readmeExamples returns the JSON blocks of sidecar/README.md and fails for a block that
// no marker names, so that an example cannot be added that the test does not read.
func readmeExamples(t *testing.T) []readmeExample {
	t.Helper()
	raw, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(raw), "\n")
	var out []readmeExample
	for i := 0; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) != "```json" {
			continue
		}
		if i == 0 {
			t.Fatalf("README.md:%d: a JSON block with no marker before it", i+1)
		}
		m := readmeMarker.FindStringSubmatch(lines[i-1])
		if m == nil {
			t.Fatalf("README.md:%d: a JSON block with no `<!-- decodes-as: Message; requires: a, b -->` line before it", i+1)
		}
		ex := readmeExample{line: i + 1, message: m[1]}
		for _, r := range strings.Split(m[2], ",") {
			if r = strings.TrimSpace(r); r != "" {
				ex.requires = append(ex.requires, r)
			}
		}
		var body []string
		for i++; i < len(lines) && strings.TrimSpace(lines[i]) != "```"; i++ {
			body = append(body, lines[i])
		}
		ex.body = strings.Join(body, "\n")
		out = append(out, ex)
	}
	return out
}

// Each JSON example of the README is read by the sidecar's own decoder as the message it
// is said to be, carries the members the code must write, and is what the sidecar's
// writer writes for what it decoded: a member the definition does not have, which the
// decoder would discard, a misspelt name or a number where a string stands is a failure.
func TestTheReadmesJSONExamplesAreReadAsTheMessagesTheySay(t *testing.T) {
	examples := readmeExamples(t)
	seen := map[string]int{}
	for _, ex := range examples {
		seen[ex.message]++
		mk, ok := readmeMessages[ex.message]
		if !ok {
			t.Errorf("README.md:%d: %q is no message this test knows", ex.line, ex.message)
			continue
		}
		msg := mk()
		if err := localjson.Unmarshal([]byte(ex.body), msg); err != nil {
			t.Errorf("README.md:%d: the sidecar does not read the example as a %s: %v", ex.line, ex.message, err)
			continue
		}
		var top map[string]json.RawMessage
		if err := json.Unmarshal([]byte(ex.body), &top); err != nil {
			t.Errorf("README.md:%d: %v", ex.line, err)
			continue
		}
		for _, name := range ex.requires {
			if _, ok := top[name]; !ok {
				t.Errorf("README.md:%d: the example of a %s has no %q", ex.line, ex.message, name)
			}
		}
		written, err := localjson.Marshal(msg)
		if err != nil {
			t.Errorf("README.md:%d: %v", ex.line, err)
			continue
		}
		var a, b any
		_ = json.Unmarshal([]byte(ex.body), &a)
		_ = json.Unmarshal(written, &b)
		// The writer puts both generations on every answer and item, "0" included, and the
		// code writes neither, so an absent one is the "0" the writer adds.
		if bm, am := b.(map[string]any), a.(map[string]any); bm != nil && am != nil {
			for _, name := range []string{"applied_generation", "begun_generation"} {
				if _, given := am[name]; !given && bm[name] == "0" {
					delete(bm, name)
				}
			}
		}
		if !reflect.DeepEqual(a, b) {
			t.Errorf("README.md:%d: the sidecar writes the example as %s, so it holds a member or a spelling the sidecar does not", ex.line, written)
		}
		checkEntries(t, ex, a)
	}
	// The three calls each have a request and an answer in the README.
	for message, want := range map[string]int{"Record": 1, "ApplyResult": 2, "ReadBackItem": 2, "Forget": 1, "ForgetResult": 1} {
		if seen[message] < want {
			t.Errorf("README.md has %d examples of a %s, want at least %d", seen[message], message, want)
		}
	}
}

// checkEntries checks that each entry of an example names its key, and in a record its
// kind, and that a reported entry carries no member of an entry of a record.
func checkEntries(t *testing.T, ex readmeExample, top any) {
	t.Helper()
	obj, _ := top.(map[string]any)
	list, _ := obj["entitlements"].([]any)
	for _, e := range list {
		entry, _ := e.(map[string]any)
		if entry["key"] == nil || entry["key"] == "" {
			t.Errorf("README.md:%d: an entry of the example has no key", ex.line)
		}
		if ex.message == "Record" {
			if k := entry["kind"]; k != "switch" && k != "limit" {
				t.Errorf("README.md:%d: an entry of the record has kind %v", ex.line, k)
			}
			continue
		}
		for _, name := range []string{"kind", "over_limit", "step", "delete_after", "coming_steps"} {
			if _, ok := entry[name]; ok {
				t.Errorf("README.md:%d: a reported entry carries %q, which only an entry of a record has", ex.line, name)
			}
		}
	}
}

// The members the README lists for a reported entry are the members of the message.
func TestTheReadmeNamesEveryMemberOfAReportedEntry(t *testing.T) {
	raw, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	fields := (&v0_1.ReportedEntry{}).ProtoReflect().Descriptor().Fields()
	for i := 0; i < fields.Len(); i++ {
		name := string(fields.Get(i).Name())
		if !strings.Contains(string(raw), "`"+name+"`") {
			t.Errorf("sidecar/README.md never names `%s`, a member of a reported entry", name)
		}
	}
}
