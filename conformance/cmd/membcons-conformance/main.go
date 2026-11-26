// SPDX-License-Identifier: Apache-2.0

// Command membcons-conformance checks a connector against the connector protocol.
//
// The cases come with the conformance suite's own tasks; until then the command
// only names the protocol version it speaks.
package main

import (
	"fmt"
	"os"

	v0_1 "membcons.dev/connector/protocol/v0_1"
)

func main() {
	fmt.Fprintf(os.Stderr, "membcons-conformance: no cases yet; protocol %s\n", v0_1.Version)
	os.Exit(2)
}
