// SPDX-License-Identifier: Apache-2.0

package localjson_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/sidecar/internal/localjson"
)

func TestAGenerationAbove2To53IsAJSONString(t *testing.T) {
	rec := &v0_1.Record{Generation: 9007199254740993, Recipient: &v0_1.Recipient{Kind: "person", Id: "p1"}}
	out, err := localjson.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"generation":"9007199254740993"`) {
		t.Errorf("%s", out)
	}
	// It reads back the same.
	var back v0_1.Record
	if err := localjson.Unmarshal(out, &back); err != nil || back.Generation != 9007199254740993 {
		t.Errorf("%v %d", err, back.Generation)
	}
	// A number where a string stands is refused: one spelling.
	if err := localjson.Unmarshal([]byte(`{"generation":9007199254740993}`), &v0_1.Record{}); err == nil {
		t.Error("a JSON number was read as a 64-bit value")
	}
}

func TestACountOrGrantedTheCodeLeavesOutIsAbsentAndAZeroIsKept(t *testing.T) {
	zero, no := int64(0), false
	e := &v0_1.ReportedEntry{Key: "refapp_sites", Held: &zero, Granted: &no}
	out, err := localjson.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.Contains(s, `"held":"0"`) || !strings.Contains(s, `"granted":false`) {
		t.Errorf("a zero and a false are kept: %s", s)
	}
	for _, left := range []string{"restricted", "locked", "before_delete", "limit", "moved"} {
		if strings.Contains(s, left) {
			t.Errorf("%s was written for a count nobody gave: %s", left, s)
		}
	}
	// What the code answers without them reads as absent, not 0 or false.
	var got v0_1.ReportedEntry
	if err := localjson.Unmarshal([]byte(`{"key":"refapp_sites","held":"3"}`), &got); err != nil {
		t.Fatal(err)
	}
	if got.Held == nil || *got.Held != 3 || got.Restricted != nil || got.Locked != nil || got.Granted != nil {
		t.Errorf("%+v", &got)
	}
	again, _ := localjson.Marshal(&got)
	if strings.Contains(string(again), "restricted") || strings.Contains(string(again), "granted") {
		t.Errorf("an absent member came back: %s", again)
	}
}

func TestNoMemberOfTheSignedEnvelopeSurvivesWithoutEnvelope(t *testing.T) {
	apply := &v0_1.Apply{
		ProtocolVersion: "0.1", ConnectionId: "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12", Op: "apply",
		Record: &v0_1.Record{Generation: 5},
	}
	got := localjson.WithoutEnvelope(apply).(*v0_1.Apply)
	if got.ProtocolVersion != "" || got.ConnectionId != "" || got.Op != "" || got.GetRecord().GetGeneration() != 5 {
		t.Errorf("%+v", got)
	}
	if apply.Op != "apply" {
		t.Error("the original changed")
	}
	out, _ := localjson.Marshal(got)
	for _, name := range []string{"protocol_version", "connection_id", `"op"`, "in_reply_to"} {
		if strings.Contains(string(out), name) {
			t.Errorf("%s reaches the code: %s", name, out)
		}
	}
	var _ proto.Message = got
}

func TestReadRequiresJSON(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/records", strings.NewReader(`{"generation":"2"}`))
	if err := localjson.Read(r, &v0_1.Record{}); err == nil {
		t.Error("a body with no content type was read")
	}
	r = httptest.NewRequest(http.MethodPost, "/records", strings.NewReader(`{"generation":"2"}`))
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	var rec v0_1.Record
	if err := localjson.Read(r, &rec); err != nil || rec.Generation != 2 {
		t.Errorf("%v %+v", err, &rec)
	}
}

func TestErrorsAreJSON(t *testing.T) {
	w := httptest.NewRecorder()
	localjson.Error(w, http.StatusTeapot, "no")
	if w.Code != http.StatusTeapot || w.Header().Get("Content-Type") != "application/json" || !strings.Contains(w.Body.String(), `"error":"no"`) {
		t.Errorf("%d %q %q", w.Code, w.Header().Get("Content-Type"), w.Body.String())
	}
}

func TestTheGenerationsOfTheStoreAreNotWrittenForTheCode(t *testing.T) {
	item := &v0_1.ReadBackItem{Recipient: &v0_1.Recipient{Kind: "person", Id: "p1"}, Entitlements: []*v0_1.ReportedEntry{{Key: "refapp_editing"}}}
	body, err := localjson.Marshal(item)
	if err != nil || !strings.Contains(string(body), "applied_generation") {
		t.Fatalf("the writer is expected to write both generations: %s %v", body, err)
	}
	got, err := localjson.WithoutGenerations(body)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(got); strings.Contains(s, "generation") || !strings.Contains(s, `"recipient":{"kind":"person","id":"p1"}`) || !strings.Contains(s, `"key":"refapp_editing"`) {
		t.Errorf("%s", s)
	}
	// A body with none is returned as it is.
	same := []byte(`{"recipient":{"kind":"person","id":"p1"}}`)
	if out, err := localjson.WithoutGenerations(same); err != nil || string(out) != string(same) {
		t.Errorf("%s %v", out, err)
	}
}
