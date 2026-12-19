// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestVerdictAndExitCode(t *testing.T) {
	failedPairing := &Result{ID: "pairing", Outcome: Failed}
	tests := []struct {
		name    string
		pairing *Result
		results []Outcome
		ended   bool
		core    Core
		exit    int
	}{
		{"every case passed", nil, []Outcome{Passed, Passed}, true, CorePassed, 0},
		{"passed or skipped", nil, []Outcome{Passed, Skipped}, true, CorePassed, 0},
		{"every case skipped itself", nil, []Outcome{Skipped, Skipped}, true, CorePassed, 0},
		{"one failed", nil, []Outcome{Passed, Failed, Skipped}, true, CoreFailed, 1},
		{"a failure and cases not run", nil, []Outcome{Passed, Failed, NotRun}, true, CoreFailed, 1},
		{"a failure in a run not ended", nil, []Outcome{Failed}, false, CoreFailed, 1},
		{"pairing failed and no case ran", failedPairing, nil, true, CoreFailed, 1},
		{"pairing failed and every case failed", failedPairing, []Outcome{Failed, Failed}, true, CoreFailed, 1},
		{"pairing failed and cases not run", failedPairing, []Outcome{NotRun}, true, CoreFailed, 1},
		{"a run with no case", nil, nil, true, CoreIncomplete, 3},
		{"a run in which every case was not run", nil, []Outcome{NotRun, NotRun}, true, CoreIncomplete, 3},
		{"cases not run after passes", nil, []Outcome{Passed, NotRun, NotRun}, true, CoreIncomplete, 3},
		{"cases so far all passed, run not ended", nil, []Outcome{Passed, Passed}, false, CoreIncomplete, 3},
		{"a run not ended with no case", nil, nil, false, CoreIncomplete, 3},
		{"an outcome the suite does not know", nil, []Outcome{Passed, "weird"}, true, CoreIncomplete, 3},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := Report{Pairing: tc.pairing, ended: tc.ended}
			for _, o := range tc.results {
				r.Results = append(r.Results, Result{ID: "x/y", Outcome: o})
			}
			if got := r.Verdict(); got != tc.core {
				t.Errorf("Verdict() = %q, want %q", got, tc.core)
			}
			if got := r.ExitCode(); got != tc.exit {
				t.Errorf("ExitCode() = %d, want %d", got, tc.exit)
			}
			b, err := r.JSON()
			if err != nil {
				t.Fatal(err)
			}
			var back struct {
				Core Core `json:"core"`
			}
			if err := json.Unmarshal(b, &back); err != nil || back.Core != tc.core {
				t.Errorf("the report's core = %q (%v), want %q", back.Core, err, tc.core)
			}
		})
	}
}

func TestACoreWithNoKnownValueExitsAsIncomplete(t *testing.T) {
	for _, c := range []Core{"", "weird"} {
		if got := c.ExitCode(); got != ExitIncomplete {
			t.Errorf("Core(%q).ExitCode() = %d, want %d", c, got, ExitIncomplete)
		}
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
	for _, k := range []string{"release", "protocol_version", "connector_version", "core", "results"} {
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
