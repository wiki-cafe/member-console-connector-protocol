// SPDX-License-Identifier: Apache-2.0

// Command membcons-conformance checks a connector against the connector protocol.
// It plays the console toward one connector. The repository's README gives its
// command lines and the requests it makes of a connector's author, under "Running
// the conformance suite on your machine".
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
	// The first signal stops the run cleanly: no further case begins, the cases not run
	// are reported not_run, and the report is written. After it the default action comes
	// back, so a second signal ends at once a run that does not stop for the first.
	go func() { <-ctx.Done(); stop() }()
	code := suite.Main(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
