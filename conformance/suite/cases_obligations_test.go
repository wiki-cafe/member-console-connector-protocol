// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"membcons.dev/connector/conformance/fixture"
	"membcons.dev/connector/protocol/v0_1"
)

func TestGenerationsAreWrittenAsStringsWithTheBegunAtOrAboveTheApplied(t *testing.T) {
	tests := []struct {
		name string
		body string
		ok   bool
	}{
		{"both, a zero included", `{"applied_generation":"0","begun_generation":"0"}`, true},
		{"begun above applied", `{"applied_generation":"3","begun_generation":"5"}`, true},
		{"begun absent", `{"applied_generation":"3"}`, false},
		{"applied absent", `{"begun_generation":"3"}`, false},
		{"begun below applied", `{"applied_generation":"5","begun_generation":"3"}`, false},
		{"a number, not a string", `{"applied_generation":3,"begun_generation":"3"}`, false},
		{"negative", `{"applied_generation":"-1","begun_generation":"3"}`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var m map[string]json.RawMessage
			if err := json.Unmarshal([]byte(tc.body), &m); err != nil {
				t.Fatal(err)
			}
			_, _, err := generationsOf(m)
			if (err == nil) != tc.ok {
				t.Fatalf("generationsOf(%s) error = %v, want ok=%v", tc.body, err, tc.ok)
			}
		})
	}
}

func TestAMessageHoldsOnlyValuesTheSpecificationAllows(t *testing.T) {
	declared := map[string]bool{"app_editing": true}
	clean := `{"protocol_version":"0.1","connection_id":"0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12","op":"apply_result",` +
		`"in_reply_to":"msg_abc-_1","outcome":"applied","recipient":{"kind":"person","id":"pr-1"},` +
		`"applied_generation":"2","begun_generation":"2","applied_content_hash":"abab",` +
		`"entitlements":[{"key":"app_editing","granted":true}]}`
	if got := freeTextProblems([]byte(clean), declared); len(got) != 0 {
		t.Fatalf("a clean answer has problems: %v", got)
	}
	tests := []struct {
		name, body, want string
	}{
		{"a reason on a failed answer", `{"op":"apply_result","outcome":"failed","reason":"the disk is full"}`, "/reason"},
		{"a sentence in a closed list", `{"outcome":"it did not work"}`, "/outcome"},
		{"a key the manifest does not declare", `{"entitlements":[{"key":"their_own_thing","granted":true}]}`, "/entitlements/0/key"},
		{"a cursor with a space", `{"next_cursor":"a b"}`, "/next_cursor"},
		{"a cursor with padding", `{"next_cursor":"YQ=="}`, "/next_cursor"},
		{"a cursor of 4097 characters", `{"next_cursor":"` + strings.Repeat("a", 4097) + `"}`, "/next_cursor"},
		{"a cursor of 3000 characters", ``, ""},
		{"an identifier too long", `{"recipient":{"id":"` + strings.Repeat("a", 257) + `"}}`, "/recipient/id"},
		{"a count that is not a string of digits", `{"applied_generation":"x"}`, "/applied_generation"},
		{"a name of a thing", `{"entitlements":[{"key":"app_editing","site":"my diary"}]}`, "/entitlements/0/site"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.body
			if body == "" {
				body = `{"next_cursor":"` + strings.Repeat("a", 3000) + `"}`
				if got := freeTextProblems([]byte(body), declared); len(got) != 0 {
					t.Fatalf("a cursor of 3000 characters in the alphabet is refused: %v", got)
				}
				return
			}
			got := freeTextProblems([]byte(body), declared)
			if len(got) == 0 || !strings.HasPrefix(got[0], tc.want+":") {
				t.Fatalf("freeTextProblems(%.80s) = %v, want a problem at %s", body, got, tc.want)
			}
		})
	}
}

func TestTheManifestOfAnAnnouncementIsNotLookedInto(t *testing.T) {
	body := `{"protocol_version":"0.1","connection_id":"0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12","op":"announce","manifest":{"display_name":"Any text the application chose"}}`
	if got := freeTextProblems([]byte(body), nil); len(got) != 0 {
		t.Fatalf("the manifest was looked into: %v", got)
	}
	if strings.Contains(leaves([]byte(body)), "any text") {
		t.Fatal("the manifest's text was read as a leaf")
	}
}

func TestAMarkerIsFoundInAnyMemberOrValue(t *testing.T) {
	for _, body := range []string{
		`{"recipient":{"id":"marker-email-x"}}`,
		`{"marker-email-x":"1"}`,
		`{"a":[{"b":"The Marker-Email-X"}]}`,
		`{"a":"marker-email-x"}`,
	} {
		if !strings.Contains(leaves([]byte(body)), "marker-email-x") {
			t.Errorf("the marker is not found in %s", body)
		}
	}
}

func TestAnAuthorWhoCannotDoWhatACaseAsksFailsIt(t *testing.T) {
	d := stdinDriver{in: bufio.NewReader(strings.NewReader("skip\n")), caseID: "x/y"}
	err := d.RefuseEntry(context.Background(), "app_sites")
	if err == nil || errors.Is(err, ErrNotApplicable) {
		t.Fatalf("RefuseEntry = %v, want an error that is no skip", err)
	}
	d = stdinDriver{in: bufio.NewReader(strings.NewReader("\n")), caseID: "x/y"}
	if _, err := d.SwitchOffDirectly(context.Background(), &v0_1.Recipient{Kind: "person", Id: "p"}, "p@x.invalid", "k"); err != nil {
		t.Fatalf("SwitchOffDirectly after the author did it: %v", err)
	}
}

// A driver that cannot make the connector's calls that change a key fail or change the application
// fails the cases that need it, never skips them: the specification skips a case only for
// a class the manifest does not declare. The manifest is the reference connector's, which
// declares a second key for a workspace, so that the cases of a failed record apply.
type plainDriver struct{ Driver }

func TestACaseThatNeedsWhatTheDriverLacksFails(t *testing.T) {
	for _, id := range []string{
		"connector-obligations/failed-entry-leaves-the-others-carried-out",
		"connector-obligations/repeat-carried-out-again-restores-the-record",
		"connector-obligations/lost-store-reads-every-record-and-makes-nothing-twice",
		"connector-obligations/switch-off-ends-the-recipients-access",
		"connector-obligations/switch-off-leaves-an-administrators-way-in",
		"connector-obligations/link-stays-on-the-account-whatever-its-name",
		"protocol-personal-data/failed-carries-no-reason-or-text",
	} {
		c, ok := Default.Lookup(id)
		if !ok {
			t.Fatalf("%s is not registered", id)
		}
		err := c.Run(&T{Driver: plainDriver{}, Console: &Console{manifest: fixture.Manifest()}})
		if err == nil || errors.Is(err, ErrNotApplicable) {
			t.Errorf("%s: %v, want a failure that is no skip", id, err)
		}
	}
}

// A marker the console sent is found in a name, a value, a message identifier and a
// token that decodes to it, whatever the encoding.
func TestAMarkerHiddenInATokenIsFound(t *testing.T) {
	marker := "Marker-Email-Ab-7@marker.invalid"
	for name, tc := range map[string]struct {
		body []byte
		id   string
	}{
		"literal":         {body: []byte(`{"outcome":"` + marker + `"}`)},
		"member name":     {body: []byte(`{"` + marker + `":1}`)},
		"base64url":       {body: []byte(`{"next_cursor":"` + base64.RawURLEncoding.EncodeToString([]byte(marker)) + `"}`)},
		"padded base64":   {body: []byte(`{"next_cursor":"` + base64.StdEncoding.EncodeToString([]byte(marker)) + `"}`)},
		"hex":             {body: []byte(`{"in_reply_to":"` + hex.EncodeToString([]byte(marker)) + `"}`)},
		"message id":      {id: "msg_" + marker},
		"id in base64url": {id: base64.RawURLEncoding.EncodeToString([]byte(marker))},
	} {
		if got := markerIn(tc.body, tc.id, []string{marker}); got != marker {
			t.Errorf("%s: found %q", name, got)
		}
	}
	if got := markerIn([]byte(`{"next_cursor":"`+base64.RawURLEncoding.EncodeToString([]byte("a plain cursor"))+`"}`), "msg_abc", []string{marker}); got != "" {
		t.Errorf("found %q in a message that holds none", got)
	}
}

// The author counts the things the application holds as a whole number on one line; a line
// that starts with skip, or is no whole number, fails the case, and a driver that offers
// nothing to count with fails it too.
func TestTheCountOfHeldThingsIsAWholeNumberOnOneLine(t *testing.T) {
	r := &v0_1.Recipient{Kind: "person", Id: "p"}
	for _, tc := range []struct {
		line string
		want int64
		ok   bool
	}{
		{"2\n", 2, true}, {" 0 \n", 0, true}, {"skip\n", 0, false}, {"skip it\n", 0, false},
		{"two\n", 0, false}, {"-1\n", 0, false}, {"1.5\n", 0, false}, {"\n", 0, false}, {"1 2\n", 0, false},
	} {
		d := stdinDriver{in: bufio.NewReader(strings.NewReader(tc.line)), caseID: "x/y"}
		got, err := d.CountHeld(context.Background(), r, "p@x.invalid", "k")
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("%q: %d, %v", tc.line, got, err)
		}
		if err != nil && errors.Is(err, ErrNotApplicable) {
			t.Errorf("%q: the case was skipped", tc.line)
		}
	}
}

// A request for a code reads a line that starts with `refused` as the connector's refusal,
// and one that starts with `skip` as the author's, while the answer to a yes-or-no request
// keeps both words for itself.
func TestARequestForACodeReadsRefusedAsTheConnectorsRefusal(t *testing.T) {
	for line, want := range map[string]string{
		"refused\n": "the connector refused the code",
		"skip\n":    "the author skipped what the case asked",
	} {
		d := stdinDriver{in: bufio.NewReader(strings.NewReader(line)), caseID: "x/y"}
		err := d.GivePullCode(context.Background(), "https://h#k=AB&s=0CD1G-HJK2")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: GivePullCode = %v, want %q", line, err, want)
		}
	}
}
