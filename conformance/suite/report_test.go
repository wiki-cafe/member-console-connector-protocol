// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestExitCode(t *testing.T) {
	tests := []struct {
		name    string
		results []Outcome
		want    int
	}{
		{"nothing run", nil, 0},
		{"all passed", []Outcome{Passed, Passed}, 0},
		{"passed or skipped", []Outcome{Passed, Skipped}, 0},
		{"one failed", []Outcome{Passed, Failed, Skipped}, 1},
	}
	t.Run("pairing failed and no case ran", func(t *testing.T) {
		r := Report{Pairing: &Result{ID: "pairing", Outcome: Failed}}
		if got := r.ExitCode(); got != 1 {
			t.Fatalf("ExitCode() = %d, want 1", got)
		}
	})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var r Report
			for _, o := range tc.results {
				r.Results = append(r.Results, Result{ID: "x/y", Outcome: o})
			}
			if got := r.ExitCode(); got != tc.want {
				t.Fatalf("ExitCode() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestReportJSONNamesTheRunAndEachCase(t *testing.T) {
	r := Report{
		Release: "v1.2.3", ProtocolVersion: "0.1", ConnectorVersion: "0.1", Transport: Push,
		Results: []Result{
			{ID: "connector-pairing/a", Outcome: Passed},
			{ID: "connector-obligations/b", Outcome: Skipped, Class: "usage"},
			{ID: "protocol-signatures/c", Outcome: Failed, Capability: "protocol-signatures",
				Message: "accepted", MessageSent: `{"a":1}`, AnswerReceived: `{"b":2}`},
		},
	}
	b, err := r.JSON()
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"release", "protocol_version", "connector_version", "results"} {
		if _, ok := back[k]; !ok {
			t.Errorf("the report has no %q", k)
		}
	}
	rs := back["results"].([]any)
	failed := rs[2].(map[string]any)
	for _, k := range []string{"id", "outcome", "capability", "message_sent", "answer_received"} {
		if failed[k] == nil {
			t.Errorf("a failed result has no %q", k)
		}
	}
	if rs[1].(map[string]any)["class"] != "usage" {
		t.Errorf("a skipped result does not name its class: %v", rs[1])
	}
}

func TestEmptyReportListsNoResultsAsAnArray(t *testing.T) {
	b, err := Report{}.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"results": []`) {
		t.Fatalf("report = %s", b)
	}
}

func TestRedactLeavesOutEverySecret(t *testing.T) {
	r := Report{
		ConnectorVersion: "0.1",
		Results: []Result{{
			ID: "a/b", Outcome: Failed, Message: "code AB0CD-1GHJK refused",
			MessageSent: "ab0cd1ghjk", AnswerReceived: "key SECRETKEY",
		}},
	}
	r.Redact("AB0CD-1GHJK", "ab0cd1ghjk", "SECRETKEY", "")
	b, err := r.JSON()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"AB0CD-1GHJK", "ab0cd1ghjk", "SECRETKEY"} {
		if strings.Contains(string(b), s) {
			t.Errorf("the report still holds %q: %s", s, b)
		}
	}
}

func TestRedactIgnoresLetterCaseAndCoversThePairingResult(t *testing.T) {
	r := Report{
		Pairing: &Result{ID: "pairing", Outcome: Failed, Message: "typed Ab0Cd-1gHjK", AnswerReceived: "ab0cd-1ghjk"},
		Results: []Result{{ID: "a/b", Outcome: Failed, Message: "AB0CD-1GHJK and ab0cd-1ghjk"}},
	}
	r.Redact("ab0cd-1ghjk\n")
	b, err := r.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(b)), "ab0cd-1ghjk") {
		t.Errorf("the report still holds the code: %s", b)
	}
}
