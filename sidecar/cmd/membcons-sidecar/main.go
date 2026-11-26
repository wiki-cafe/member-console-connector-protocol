// SPDX-License-Identifier: Apache-2.0

// Command membcons-sidecar runs a connector's protocol side for an application
// that carries out the records itself.
//
// The sidecar comes with its own tasks; until then the command only names the
// protocol version it speaks.
package main

import (
	"fmt"
	"os"

	v0_1 "membcons.dev/connector/protocol/v0_1"
)

func main() {
	fmt.Fprintf(os.Stderr, "membcons-sidecar: not built yet; protocol %s\n", v0_1.Version)
	os.Exit(2)
}
