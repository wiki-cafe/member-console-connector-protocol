// SPDX-License-Identifier: Apache-2.0

// Command membcons-sidecar carries the connector protocol for a connector whose own
// code exchanges plain JSON with it on the loopback interface and imports no signing
// or Protobuf code.
//
// The program reads SSL_CERT_FILE and SSL_CERT_DIR on every platform, so that an
// author can trust an authority wherever the program runs; the setting below is what
// makes Windows and macOS do it.
//
//go:debug x509sslcertoverrideplatform=1
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"membcons.dev/connector/sidecar/internal/eventlog"
	"membcons.dev/connector/sidecar/internal/flags"
	"membcons.dev/connector/sidecar/internal/operator"
	"membcons.dev/connector/sidecar/internal/sidecar"
)

func main() { os.Exit(run()) }

func run() int {
	cfg, err := flags.Parse(os.Args[1:], os.Stdin, os.Stderr)
	if err != nil {
		if errors.Is(err, flags.ErrHelp) {
			return 0
		}
		fmt.Fprintf(os.Stderr, "membcons-sidecar: %v\n", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if cfg.Command == flags.Code {
		live, err := sidecar.ShowCode(ctx, cfg.Listen, os.Stdout)
		if err != nil {
			fmt.Fprintf(os.Stderr, "membcons-sidecar: %v\n", err)
			return 1
		}
		if !live {
			return 1
		}
		return 0
	}
	s, err := sidecar.Start(ctx, sidecar.Options{Config: cfg, Show: operator.Writer(os.Stderr), Log: eventlog.New(os.Stderr)})
	if err != nil {
		fmt.Fprintf(os.Stderr, "membcons-sidecar: %v\n", err)
		return 2
	}
	defer s.Close()
	if err := s.Wait(); err != nil {
		fmt.Fprintf(os.Stderr, "membcons-sidecar: %v\n", err)
		return 1
	}
	return 0
}
