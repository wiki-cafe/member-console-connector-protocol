// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"encoding/json"
	"strings"
	"testing"

	"membcons.dev/connector/protocol/v0_1"
)

func testKeys() keyMap {
	return keyMap{person: "app_editing", workspace: "app_hosting", limit: "app_sites", restrictStep: "frozen"}
}

// A vector's keys, steps, recipients and connection become the connector's, and the
// switch a vector names is the switch of the kind of holder the record is for.
func TestAdaptMakesAVectorsBodyTheConnectorsOwn(t *testing.T) {
	vs, err := loadVectors()
	if err != nil {
		t.Fatal(err)
	}
	v, ok := find(vs.messages.Readings, "step with a declared id")
	if !ok {
		t.Fatal("no such vector")
	}
	text, ok := testKeys().adapt(v.text(), "11111111-2222-4333-8444-555555555555", "tag", 7)
	if !ok {
		t.Fatal("adapt refused a body the manifest has keys for")
	}
	for _, want := range []string{`"app_sites"`, `"frozen"`, `"ws-tag-7"`, "11111111-2222-4333-8444-555555555555"} {
		if !strings.Contains(text, want) {
			t.Errorf("the body lacks %s: %s", want, text)
		}
	}
	if strings.Contains(text, "wikifarm_") {
		t.Errorf("a vector key is left: %s", text)
	}
	editing, _ := find(vs.messages.Readings, "switch with granted true")
	text, _ = testKeys().adapt(editing.text(), "11111111-2222-4333-8444-555555555555", "tag", 8)
	if !strings.Contains(text, `"app_hosting"`) {
		t.Errorf("a workspace's record does not list the workspace's switch: %s", text)
	}
	if _, ok := (keyMap{person: "p"}).adapt(v.text(), "x", "t", 1); ok {
		t.Error("a body that needs a limit key was adapted for a manifest that declares none")
	}
}

func TestAMemberAtEveryLevelIsAddedToObjectsAndNotToLists(t *testing.T) {
	out, err := withMember([]byte(`{"a":{"b":[{"c":1}]}}`), "extra", "x")
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatal(err)
	}
	a := v["a"].(map[string]any)
	c := a["b"].([]any)[0].(map[string]any)
	if v["extra"] != "x" || a["extra"] != "x" || c["extra"] != "x" {
		t.Errorf("the member is not at every level: %s", out)
	}
}

func TestAMemberWhoseValueIsAnObjectIsAddedWithoutAddingToItself(t *testing.T) {
	out, err := withMember([]byte(`{"a":{"b":[{"c":1}]}}`), "extra", map[string]any{"in": []any{1}})
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatal(err)
	}
	extra := v["extra"].(map[string]any)
	if len(extra) != 1 || extra["in"] == nil {
		t.Errorf("the member's own value was changed: %s", out)
	}
	if c := v["a"].(map[string]any)["b"].([]any)[0].(map[string]any); c["extra"] == nil {
		t.Errorf("the member is not at every level: %s", out)
	}
}

func TestUnknownMembersNamesWhatTheDefinitionLacks(t *testing.T) {
	body := []byte(`{"protocol_version":"0.1","connection_id":"x","op":"apply_result","in_reply_to":"m","outcome":"applied","recipient":{"kind":"person","id":"p","nickname":"n"},"reason":"no"}`)
	got := unknownMembers(&v0_1.ApplyResult{}, body)
	if len(got) != 2 {
		t.Fatalf("unknown members = %v", got)
	}
	if got := unknownMembers(&v0_1.ApplyResult{}, []byte(`{"outcome":"applied","applied_generation":"0"}`)); len(got) != 0 {
		t.Errorf("a defined member was named: %v", got)
	}
}

// The feed's raw items replace the items the console's reading gave, in the bytes
// they were given, and the answer names the version the item asks for.
func TestARawFeedItemIsServedInTheBytesGiven(t *testing.T) {
	c := &Console{book: map[string]*v0_1.Record{}, wake: make(chan struct{})}
	c.feed.init()
	c.Offer(&v0_1.FeedItem{Id: "msg_1", Op: "apply"}, json.RawMessage(`{"id":"msg_1","op":"apply","record":{"generation":9}}`), "9.9")
	body := []byte(`{"protocol_version":"0.1","connection_id":"c","op":"feed_items","in_reply_to":"m","position":"1","items":[{"id":"msg_1","op":"apply"}]}`)
	out, changed := c.rewriteItems(body)
	if !changed {
		t.Fatal("the answer was not rewritten")
	}
	if !strings.Contains(string(out), `"record":{"generation":9}`) || !strings.Contains(string(out), `"protocol_version":"9.9"`) {
		t.Errorf("rewritten answer: %s", out)
	}
	if got := orderOf(out); len(got) < 3 || got[0] != "protocol_version" {
		t.Errorf("the members lost their order: %v", got)
	}
}

// The suite's own reading of the signature vectors is the specification's: it verifies
// each valid one and refuses each other. No connector is involved, so it is a test of the
// suite and no case of the core.
func TestTheSuiteVerifiesTheSignatureVectorsAsTheyState(t *testing.T) {
	if err := signatureVectors(nil); err != nil {
		t.Fatal(err)
	}
}

// The case of the restart during the first read ends on a poll of the restarted process,
// not on a request of the process that was running before it: that process may send its
// request for records, and poll the feed, until the restarted one announces itself.
func TestOnlyARequestAfterTheAnnouncementEndsTheReadAgainCase(t *testing.T) {
	ev := func(path string) Event { return Event{Path: path} }
	old := []Event{ev(v0_1.PathRecords), ev(v0_1.PathFeed)}
	if pollsAfterReading(old) {
		t.Error("a poll of the process that was running before the restart ended the case")
	}
	if pollsAfterReading(append(old, ev(v0_1.PathManifest), ev(v0_1.PathRecords))) {
		t.Error("the restarted process had not polled the feed, and the case ended")
	}
	if !pollsAfterReading(append(old, ev(v0_1.PathManifest), ev(v0_1.PathRecords), ev(v0_1.PathFeed))) {
		t.Error("the restarted process polled the feed after its request for records, and the case did not end")
	}
}
