// SPDX-License-Identifier: Apache-2.0

// Package conformance holds the console's probe: the cases of the conformance suite
// that a console runs against a connection before it approves the connection's
// manifest. The cases are the suite's own, under the same identifiers and code, sent
// to the recipients the specification reserves for tests and to no other.
package conformance

import (
	"context"

	"membcons.dev/connector/conformance/suite"
	"membcons.dev/connector/protocol/v0_1"
)

// Transport reaches one connection. A console implements it with the signing,
// delivery and checking of answers it does for every message it sends.
type Transport = suite.Wire

// Message is a message the probe gives the transport. Case names the case that sends
// it, so that under pull the console can record the run and the case on the feed item.
type Message = suite.WireMessage

// Answer is the connector's answer to a message.
type Answer = suite.WireAnswer

// Options say what a run needs besides the transport and the manifest: the
// connection's identifier, and the highest generation any earlier run sent the
// reserved recipients on the connection.
type Options = suite.ProbeOptions

// Result is the outcome of a run: the cases run and failed, the exchange of each
// failure, the highest generation sent and the version spoken.
type Result = suite.ProbeResult

// Probe runs the probe against the connection the transport reaches, whose approved
// manifest is m. It runs exactly three cases, sends only to the reserved person and
// the reserved workspace, sends generations above o.Highest, and adds the reserved
// test field at every level of each message. The error is non-nil when the probe could
// not run, or when it would have sent a message naming another recipient.
func Probe(ctx context.Context, tr Transport, m *v0_1.Manifest, o Options) (Result, error) {
	return suite.RunProbe(ctx, tr, m, o)
}

// PullItem makes the feed item that carries a message under pull.
var PullItem = suite.PullItem
