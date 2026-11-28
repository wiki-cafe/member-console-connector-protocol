// SPDX-License-Identifier: Apache-2.0

// Command membcons-conformance checks a connector against the connector protocol.
// It plays the console toward one connector; see the conformance suite's
// requirements in the specification repository for the command line.
//
// The program reads SSL_CERT_FILE and SSL_CERT_DIR on every platform, so that a
// connector's author can trust the run's authority wherever the program runs; the
// setting below is what makes Windows and macOS do it.
//
//go:debug x509sslcertoverrideplatform=1
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"membcons.dev/connector/conformance/suite"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// After the first signal the default action comes back, so a second one ends a run
	// that does not stop for the first.
	go func() { <-ctx.Done(); stop() }()
	code := suite.Main(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
