// SPDX-License-Identifier: Apache-2.0

// Package connectapi serves the procedures of protocol 0.1 through connect-go,
// as JSON over HTTP and nothing else.
package connectapi

import (
	"fmt"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"membcons.dev/connector/internal/canonical"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// codec is the JSON codec of the protocol. connect-go's own JSON codec writes
// the lowerCamelCase names by default (protojson.MarshalOptions{} in connect-go
// v1.21.1), and this protocol writes snake_case, so every name on the wire
// comes from here and from no runtime default. It refuses every spelling
// spec/json-spelling.md has a receiver refuse and reads the snake_case name only
// (decode.Unmarshal), and discards a field it does not know: only the console's reading of a
// manifest is strict, and it is done from the raw body.
//
// It writes through internal/canonical, which leaves out an empty field except
// where the JSON spelling requires it (spec/json-spelling.md, "Fields written
// when empty"), so a body it writes is one the console reads. connect-go also
// registers its own codec under the name "json; charset=utf-8", and a request
// with that content type would be answered in lowerCamelCase, so this codec is
// registered under both names.
type codec struct{ name string }

func (c codec) Name() string { return c.name }

func (codec) Marshal(message any) ([]byte, error) {
	m, ok := message.(proto.Message)
	if !ok {
		return nil, fmt.Errorf("connectapi: %T is not a protobuf message", message)
	}
	return canonical.Marshal(m)
}

func (codec) Unmarshal(data []byte, message any) error {
	m, ok := message.(proto.Message)
	if !ok {
		return fmt.Errorf("connectapi: %T is not a protobuf message", message)
	}
	return decode.Unmarshal(data, m)
}

var _ connect.Codec = codec{}

// Codec is the protocol's JSON codec, for a client that builds its own
// connect-go handler or client.
func Codec() connect.Codec { return codec{name: "json"} }
