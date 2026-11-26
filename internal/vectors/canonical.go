// SPDX-License-Identifier: Apache-2.0

// Package vectors builds and checks the test vectors of the repository
// (`vectors/`). The vectors are computed here, from the definitions and from the
// rules the specification states, and a test of this package reads each committed
// vector back and checks it against the same definitions and an independent
// reading of the rules, so a vector that is wrong fails a test.
package vectors

import (
	"google.golang.org/protobuf/proto"

	"membcons.dev/connector/internal/canonical"
)

// Canonical returns the canonical bytes of a message, the bytes a signature
// covers in every vector; see canonical.Marshal.
func Canonical(m proto.Message) ([]byte, error) { return canonical.Marshal(m) }
