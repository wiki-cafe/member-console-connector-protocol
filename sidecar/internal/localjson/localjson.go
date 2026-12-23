// SPDX-License-Identifier: Apache-2.0

// Package localjson is the JSON the sidecar speaks with its connector's own code. It is
// the wire's spelling: snake_case names, every 64-bit number a JSON string, and a
// member that is not populated left out, so that a count the application does not know
// is absent and never 0 (spec/obligations.md, "The counts every answer and read-back
// carries"). One writer and one reader serve both
// the local interface and the wire, so the same vectors serve both.
package localjson

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sign"
)

// ContentType is the content type of every request and answer of the local interface.
const ContentType = "application/json"

// ErrNotJSON is the refusal of a request or an answer whose content type is not
// `application/json`.
var ErrNotJSON = errors.New("localjson: the content type is not application/json")

// Marshal writes m as the wire writes it.
func Marshal(m proto.Message) ([]byte, error) { return decode.Marshal(m) }

// Unmarshal reads body into m as every receiver of the version does.
func Unmarshal(body []byte, m proto.Message) error { return decode.Unmarshal(body, m) }

// IsJSON reports whether a Content-Type header names JSON.
func IsJSON(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	return err == nil && mt == ContentType
}

// Read reads the body of a request of the local interface into m. The body must be
// JSON and no longer than a message may be.
func Read(r *http.Request, m proto.Message) error {
	if !IsJSON(r.Header.Get("Content-Type")) {
		return ErrNotJSON
	}
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, sign.MaxBodyBytes))
	if err != nil {
		return err
	}
	return Unmarshal(body, m)
}

// Write answers with m as JSON.
func Write(w http.ResponseWriter, status int, m proto.Message) {
	body, err := Marshal(m)
	if err != nil {
		Error(w, http.StatusInternalServerError, "the answer cannot be written")
		return
	}
	send(w, status, body)
}

// Object answers with a JSON object that is no message of the protocol, such as the
// answer of `/pairing`.
func Object(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		Error(w, http.StatusInternalServerError, "the answer cannot be written")
		return
	}
	send(w, status, body)
}

// Error answers with a JSON object that says what is wrong in `error`.
func Error(w http.ResponseWriter, status int, message string) {
	body, _ := json.Marshal(map[string]string{"error": message})
	send(w, status, body)
}

func send(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", ContentType)
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// generationMembers are the members of a read-back item and of an answer that say what the
// sidecar's store holds. The writer puts them on every one, "0" included, and they mean
// nothing to the connector's code.
var generationMembers = []string{"applied_generation", "begun_generation"}

// WithoutGenerations writes body, the JSON of a message the sidecar sends the connector's
// code, without the members that name generations, so that the code is told only what it
// can act on. A message that has none is returned as it is.
func WithoutGenerations(body []byte) ([]byte, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return nil, err
	}
	found := false
	for _, name := range generationMembers {
		if _, ok := top[name]; ok {
			delete(top, name)
			found = true
		}
	}
	if !found {
		return body, nil
	}
	return json.Marshal(top)
}

// envelopeMembers are the members of the protocol's signed envelope. None of them
// reaches the connector's code.
var envelopeMembers = []protoreflect.Name{"protocol_version", "connection_id", "op", "in_reply_to"}

// WithoutEnvelope returns a copy of m without the members of the signed envelope. The
// connector's code is given what the record or the request means and none of what
// signs or routes it.
func WithoutEnvelope(m proto.Message) proto.Message {
	c := proto.Clone(m)
	r := c.ProtoReflect()
	for _, name := range envelopeMembers {
		if fd := r.Descriptor().Fields().ByName(name); fd != nil {
			r.Clear(fd)
		}
	}
	return c
}
