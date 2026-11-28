// SPDX-License-Identifier: Apache-2.0

package reserved_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"membcons.dev/connector/reserved"
)

func TestEveryConstantIsTheValueOfReservationsJSON(t *testing.T) {
	b, err := os.ReadFile("../spec/reservations.json")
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
			OIDCSubject struct {
				Iss string `json:"iss"`
				Sub string `json:"sub"`
			} `json:"oidc_subject"`
		} `json:"person_identity"`
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		t.Fatalf("spec/reservations.json holds a value the package does not: %v", err)
	}
	for _, c := range []struct{ name, got, want string }{
		{"FieldName", reserved.FieldName, r.FieldName},
		{"ListValue", reserved.ListValue, r.ListValue},
		{"PersonID", reserved.PersonID, r.PersonID},
		{"WorkspaceID", reserved.WorkspaceID, r.WorkspaceID},
		{"OrganizationID", reserved.OrganizationID, r.OrganizationID},
		{"PersonEmail", reserved.PersonEmail, r.PersonIdentity.Email},
		{"OIDCIssuer", reserved.OIDCIssuer, r.PersonIdentity.OIDCSubject.Iss},
		{"OIDCSubject", reserved.OIDCSubject, r.PersonIdentity.OIDCSubject.Sub},
	} {
		if c.want == "" || c.got != c.want {
			t.Errorf("%s = %q, spec/reservations.json has %q", c.name, c.got, c.want)
		}
	}
}

func TestWithFieldAddsTheFieldToEveryObjectAndKeepsTheRest(t *testing.T) {
	const in = `{"z": 1, "a": {"b": [ {"c": 9223372036854775807}, 2, [ {"d": null} ] ]}, "s": "<&>", "n": 1.50, "e": {}}`
	out, err := reserved.WithField([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	const f = `"reserved_field":"reserved_value"`
	want := `{"z":1,"a":{"b":[{"c":9223372036854775807,` + f + `},2,[{"d":null,` + f + `}]],` + f + `},"s":"<&>","n":1.50,"e":{` + f + `},` + f + `}`
	if string(out) != want {
		t.Errorf("got  %s\nwant %s", out, want)
	}
}

func TestWithFieldDoesNotRoundA64BitNumber(t *testing.T) {
	out, err := reserved.WithField([]byte(`{"generation":9007199254740993}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `9007199254740993`) {
		t.Errorf("the number changed: %s", out)
	}
}

func TestWithFieldReplacesAMemberOfTheReservedName(t *testing.T) {
	out, err := reserved.WithField([]byte(`{"reserved_field":"x","k":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != `{"k":1,"reserved_field":"reserved_value"}` {
		t.Errorf("got %s", out)
	}
}

func TestWithFieldRefusesABodyThatIsNotJSON(t *testing.T) {
	for _, b := range []string{"", "not json", `{"a":`, `{"a":1`, `[1,`, `{"a":1} x`, `{"a":1}{"b":2}`, `{"a" 1}`} {
		if out, err := reserved.WithField([]byte(b)); err == nil {
			t.Errorf("%q was accepted: %s", b, out)
		}
	}
}
