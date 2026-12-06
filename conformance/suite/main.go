// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

// Main runs the command line and returns the program's exit status: 0 when every
// case passed or was skipped, 1 when a case failed, and 2 when the run could not
// begin.
func Main(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runMain(ctx, args, Options{Stdin: stdin, Stdout: stdout, Stderr: stderr})
}

// runMain is Main with the options a test sets: the registry and the listener.
func runMain(ctx context.Context, args []string, o Options) int {
	if o.Stdout == nil {
		o.Stdout = io.Discard
	}
	if o.Stderr == nil {
		o.Stderr = io.Discard
	}
	stdout, stderr := o.Stdout, o.Stderr
	if len(args) > 0 && args[0] == "cert" {
		return certMain(args[1:], o)
	}
	cfg, err := ParseArgs(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "membcons-conformance: %v\n", err)
		return 2
	}
	rep, err := Run(ctx, cfg, o)
	if err != nil {
		fmt.Fprintf(stderr, "membcons-conformance: %v\n", err)
		return 2
	}
	out, err := rep.JSON()
	if err != nil {
		fmt.Fprintf(stderr, "membcons-conformance: %v\n", err)
		return 2
	}
	if _, err := stdout.Write(out); err != nil {
		fmt.Fprintf(stderr, "membcons-conformance: %v\n", err)
		return 2
	}
	if cfg.Report != "" {
		if err := os.WriteFile(cfg.Report, out, 0o644); err != nil {
			fmt.Fprintf(stderr, "membcons-conformance: --report: %v\n", err)
			return 2
		}
	}
	return rep.ExitCode()
}

// certMain runs the cert command: 0 when it wrote the files, 2 when it could not.
func certMain(args []string, o Options) int {
	cfg, err := ParseCertArgs(args, o.Stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(o.Stderr, "membcons-conformance cert: %v\n", err)
		return 2
	}
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	if err := Cert(cfg, now(), o.Stdout); err != nil {
		fmt.Fprintf(o.Stderr, "membcons-conformance cert: %v\n", err)
		return 2
	}
	return 0
}
