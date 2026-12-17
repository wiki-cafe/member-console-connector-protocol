// SPDX-License-Identifier: Apache-2.0

package apply_test

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sidecar/internal/localjson"
)

// readmeManifest is spec/sample-manifest.json's key and the key of spec/manifest.md's
// example of a limit, which the README's examples are written for.
const readmeManifest = `{
  "protocol_version": "0.1", "provider": "wikifarm", "display_name": "Wiki farm",
  "classes": [], "max_read_back_page": 500, "identity": ["email"],
  "keys": [
    {"key": "wikifarm_editing", "display_name": "Editing", "recipient": "person", "kind": "switch", "while_off": "The person's sites stay online and read-only."},
    {"key": "wikifarm_sites", "display_name": "Sites", "recipient": "workspace", "kind": "limit", "unit": "sites",
     "enforced_by": "application", "order": "least_recently_used", "through": "wikifarm_editing",
     "steps": [
       {"id": "read_only", "does": "restrict", "sentence": "A site stays online and can no longer be edited."},
       {"id": "archived", "does": "reclaim", "after": "2592000s", "delete_after": "2592000s",
        "sentence": "A site goes offline and is deleted after the delay unless the holder restores it."}
     ]}
  ],
  "on_forget": {"value": "detach", "sentence": "The account stays without the person's name and email address."}
}`

var exampleMarker = regexp.MustCompile(`^<!-- example: ([a-z-]+) -->$`)

// readmeExamples returns the JSON blocks of sidecar/README.md by the identifier of the
// marker line before each, and fails for a block with no marker, so that no example can be
// added that this file does not read.
func readmeExamples(t *testing.T) map[string]string {
	t.Helper()
	raw, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(raw), "\n")
	out := map[string]string{}
	for i := 0; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) != "```json" {
			continue
		}
		m := exampleMarker.FindStringSubmatch(lines[max(i-1, 0)])
		if m == nil {
			t.Fatalf("README.md:%d: a JSON block with no `<!-- example: name -->` line before it", i+1)
		}
		if _, dup := out[m[1]]; dup {
			t.Fatalf("README.md:%d: the example %q is given twice", i+1, m[1])
		}
		var body []string
		for i++; i < len(lines) && strings.TrimSpace(lines[i]) != "```"; i++ {
			body = append(body, lines[i])
		}
		out[m[1]] = strings.Join(body, "\n")
	}
	for _, name := range []string{"records-person", "records-workspace", "applied-person", "applied-workspace", "unlinked", "counts-request", "counts-answer", "forget-request", "forget-answer"} {
		if _, ok := out[name]; !ok {
			t.Errorf("README.md has no example %q", name)
		}
	}
	return out
}

func asAny(t *testing.T, body string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	return v
}

func sameJSON(t *testing.T, what, got, want string) {
	t.Helper()
	if !reflect.DeepEqual(asAny(t, got), asAny(t, want)) {
		t.Errorf("%s\nthe sidecar's body: %s\nthe README's:       %s", what, got, want)
	}
}

func entriesJSON(t *testing.T, e []*v0_1.ReportedEntry) string {
	t.Helper()
	var parts []string
	for _, x := range e {
		b, err := decode.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		parts = append(parts, string(b))
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func entriesOf(t *testing.T, body string) string {
	t.Helper()
	b, err := json.Marshal(asAny(t, body).(map[string]any)["entitlements"])
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func recordOf(t *testing.T, body string) *v0_1.Record {
	t.Helper()
	var rec v0_1.Record
	if err := localjson.Unmarshal([]byte(body), &rec); err != nil {
		t.Fatal(err)
	}
	rec.ContentHash = "aa" // the console's, which the sidecar does not pass on
	return &rec
}

// The sidecar posts to the code exactly the bodies the README shows for each call, built from
// the records the console sends; and the code's answers the README shows are accepted with the
// outcome the README says. Nothing of the README is checked against the schema alone.
func TestTheSidecarPostsTheBodiesTheReadmeShowsAndTakesTheAnswersItShows(t *testing.T) {
	ex := readmeExamples(t)
	r := newRig(t)
	m, err := decode.Manifest([]byte(readmeManifest))
	if err != nil {
		t.Fatal(err)
	}
	r.m = m
	a := r.applier(conn)
	ctx := context.Background()

	// A person's record, and the answer the README shows for it.
	r.code.onRecord = func(int) string { return ex["applied-person"] }
	ans := r.apply(a, recordOf(t, ex["records-person"]))
	if ans.Outcome != decode.OutcomeApplied || ans.AppliedGeneration != 7 {
		t.Fatalf("the README's applied answer for a person was taken as %+v", ans)
	}
	if got, want := entriesJSON(t, ans.Entries), entriesOf(t, ex["applied-person"]); !reflect.DeepEqual(asAny(t, got), asAny(t, want)) {
		t.Errorf("the counts the sidecar passes on are %s, the README's answer holds %s", got, want)
	}
	// A workspace's record: the limit with its step, its length and its coming step.
	r.code.onRecord = func(int) string { return ex["applied-workspace"] }
	ans = r.apply(a, recordOf(t, ex["records-workspace"]))
	if ans.Outcome != decode.OutcomeApplied || ans.AppliedGeneration != 3 {
		t.Fatalf("the README's applied answer for a workspace was taken as %+v", ans)
	}
	if got, want := entriesJSON(t, ans.Entries), entriesOf(t, ex["applied-workspace"]); !reflect.DeepEqual(asAny(t, got), asAny(t, want)) {
		t.Errorf("the counts the sidecar passes on are %s, the README's answer holds %s", got, want)
	}
	posted := r.code.posted()
	if len(posted) != 2 {
		t.Fatalf("the code was posted %d records", len(posted))
	}
	sameJSON(t, "the record of a person", posted[0], ex["records-person"])
	sameJSON(t, "the record of a workspace", posted[1], ex["records-workspace"])

	// The unlinked answer, without a next action, and with the one the README says the code
	// gives when the member signs in to the application with the identity the record carries.
	r.code.onRecord = func(int) string { return ex["unlinked"] }
	other := recordOf(t, ex["records-person"])
	other.Recipient.Id, other.Email = "pr-5", "other@example.org"
	if ans := r.apply(a, other); ans.Outcome != decode.OutcomeUnlinked || ans.NextAction != "" {
		t.Errorf("the README's unlinked answer was taken as %+v", ans)
	}
	r.code.onRecord = func(int) string { return `{"outcome": "unlinked", "next_action": "sign_in"}` }
	other.Recipient.Id = "pr-6"
	if ans := r.apply(a, other); ans.Outcome != decode.OutcomeUnlinked || ans.NextAction != "sign_in" {
		t.Errorf("an unlinked answer with next_action sign_in was taken as %+v", ans)
	}

	// The read-back asks /counts with the README's body for the workspace and reports the
	// README's answer, without `moved`.
	r.code.onCounts = ex["counts-answer"]
	items, _, err := a.ReadBack(ctx, "", 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, it := range items {
		if it.GetRecipient().GetKind() != "workspace" {
			continue
		}
		found = true
		if got, want := entriesJSON(t, it.Entitlements), entriesOf(t, ex["counts-answer"]); !reflect.DeepEqual(asAny(t, got), asAny(t, want)) {
			t.Errorf("the read-back reports %s, the README's answer holds %s", got, want)
		}
	}
	if !found {
		t.Fatal("the read-back lists no workspace")
	}
	var asked []string
	for _, body := range r.code.counts {
		if strings.Contains(body, `"workspace"`) {
			asked = append(asked, body)
		}
	}
	if len(asked) != 1 {
		t.Fatalf("/counts was asked %d times for the workspace", len(asked))
	}
	sameJSON(t, "the body of /counts", asked[0], ex["counts-request"])

	// The forget.
	var rec v0_1.Forget
	if err := localjson.Unmarshal([]byte(ex["forget-request"]), &rec); err != nil {
		t.Fatal(err)
	}
	r.code.onForget = ex["forget-answer"]
	if err := a.Forget(ctx, rec.Recipient); err != nil {
		t.Fatalf("the README's forget answer was not accepted: %v", err)
	}
	if len(r.code.forgets) != 1 {
		t.Fatalf("/forget was posted %d times", len(r.code.forgets))
	}
	sameJSON(t, "the body of /forget", r.code.forgets[0], ex["forget-request"])
}

// An answer the README shows holds only the members the code is told to write, and the ones
// its message needs.
func TestTheReadmesAnswersHoldOnlyWhatTheCodeWritesAndWhatTheSidecarNeeds(t *testing.T) {
	ex := readmeExamples(t)
	m, err := decode.Manifest([]byte(readmeManifest))
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, k := range m.GetKeys() {
		kinds[k.GetKey()] = k.GetKind()
	}
	switchMembers := []string{"key", "granted"}
	limitMembers := []string{"key", "limit", "held", "restricted", "locked", "before_delete", "moved"}
	for _, c := range []struct {
		name     string
		top      []string
		required []string
		noMoved  bool
	}{
		{name: "applied-person", top: []string{"outcome", "next_action", "entitlements"}, required: []string{"outcome", "entitlements"}},
		{name: "applied-workspace", top: []string{"outcome", "next_action", "entitlements"}, required: []string{"outcome", "entitlements"}},
		{name: "unlinked", top: []string{"outcome", "next_action", "entitlements"}, required: []string{"outcome"}},
		{name: "counts-answer", top: []string{"entitlements"}, required: []string{"entitlements"}, noMoved: true},
		{name: "forget-answer", top: []string{"outcome"}, required: []string{"outcome"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			top, ok := asAny(t, ex[c.name]).(map[string]any)
			if !ok {
				t.Fatal("not an object")
			}
			for name := range top {
				if !slices.Contains(c.top, name) {
					t.Errorf("the answer has %q, which the code is not told to write", name)
				}
			}
			for _, name := range c.required {
				if _, ok := top[name]; !ok {
					t.Errorf("the answer has no %q", name)
				}
			}
			list, _ := top["entitlements"].([]any)
			for _, e := range list {
				entry := e.(map[string]any)
				allowed := limitMembers
				switch kinds[entry["key"].(string)] {
				case "switch":
					allowed = switchMembers
				case "limit":
				default:
					t.Errorf("the entry names %v, no key of the manifest", entry["key"])
				}
				for name := range entry {
					if !slices.Contains(allowed, name) || (c.noMoved && name == "moved") {
						t.Errorf("the entry of %v has %q, which an entry of its kind does not carry here", entry["key"], name)
					}
				}
			}
		})
	}
}

// The sentence of the README that lists a reported entry's members names each member of the
// message.
func TestTheReadmeListsEveryMemberOfAReportedEntryWhereItListsThem(t *testing.T) {
	raw, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	i := strings.Index(text, "Its members are `key`")
	if i < 0 {
		t.Fatal("the README no longer has the sentence that lists the members of a reported entry")
	}
	list := text[i:]
	if j := regexp.MustCompile(`\.\s`).FindStringIndex(list); j != nil {
		list = list[:j[0]]
	}
	fields := (&v0_1.ReportedEntry{}).ProtoReflect().Descriptor().Fields()
	for k := 0; k < fields.Len(); k++ {
		if name := string(fields.Get(k).Name()); !strings.Contains(list, "`"+name+"`") {
			t.Errorf("the README's list of a reported entry's members lacks `%s`", name)
		}
	}
}
