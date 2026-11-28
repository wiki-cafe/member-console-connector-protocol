// SPDX-License-Identifier: Apache-2.0

package reserved

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// The reserved field name and closed-list value (spec/reservations.md).
const (
	// FieldName is the member no definition has, at any level of a message.
	FieldName = "reserved_field"
	// ListValue is the value no closed list has.
	ListValue = "reserved_value"
)

// The reserved recipient identifiers.
const (
	PersonID       = "reserved-test-person"
	WorkspaceID    = "reserved-test-workspace"
	OrganizationID = "reserved-test-organization"
)

// The reserved person's identity: a value for each identity item a manifest can
// name.
const (
	PersonEmail = "reserved-person@reserved.invalid"
	// OIDCIssuer is the `iss` of the reserved person's `oidc_subject`.
	OIDCIssuer = "https://issuer.reserved.invalid"
	// OIDCSubject is the `sub` of the reserved person's `oidc_subject`.
	OIDCSubject = "reserved-test-subject"
)

// WithField returns body with the reserved field, holding the reserved list value, added
// to every JSON object in it: the top one and each one inside another object or a list.
// Every other member is kept as written, in its order, with each number's digits as they
// are, so a 64-bit number is not rounded. A member already named FieldName is replaced.
// White space between the tokens is dropped. A body that is not one JSON value is an
// error.
func WithField(body []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var out bytes.Buffer
	if err := copyValue(dec, &out); err != nil {
		return nil, fmt.Errorf("reserved: the body is not JSON: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("reserved: the body is not JSON: data follows the first value")
	}
	return out.Bytes(), nil
}

// copyValue writes the next value of dec to out, adding the reserved field to each
// object.
func copyValue(dec *json.Decoder, out *bytes.Buffer) error {
	t, err := dec.Token()
	if err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return err
	}
	switch x := t.(type) {
	case json.Delim:
		if x == '{' {
			return copyObject(dec, out)
		}
		out.WriteByte('[')
		for first := true; dec.More(); first = false {
			if !first {
				out.WriteByte(',')
			}
			if err := copyValue(dec, out); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
		out.WriteByte(']')
	case json.Number:
		out.WriteString(x.String())
	default:
		return writeScalar(out, t)
	}
	return nil
}

func copyObject(dec *json.Decoder, out *bytes.Buffer) error {
	out.WriteByte('{')
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return err
		}
		name := k.(string)
		if name == FieldName {
			// Read past the value; the reserved one is written last.
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return err
			}
			continue
		}
		if err := writeScalar(out, name); err != nil {
			return err
		}
		out.WriteByte(':')
		if err := copyValue(dec, out); err != nil {
			return err
		}
		out.WriteByte(',')
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	out.WriteString(`"` + FieldName + `":"` + ListValue + `"}`)
	return nil
}

// writeScalar writes a string, a boolean or a null as JSON, without escaping the
// characters HTML treats specially.
func writeScalar(out *bytes.Buffer, v any) error {
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	out.Truncate(out.Len() - 1) // the newline Encode adds
	return nil
}
