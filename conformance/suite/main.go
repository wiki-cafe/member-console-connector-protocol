// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// Main runs the command line and returns the program's exit status, which is given by
// the report's core: 0 for passed, when every case ran and none failed; 1 for failed,
// when a case or pairing failed; and 3 for incomplete, when the run stopped before every
// case ran and none had failed. The status is 2 when the run could not begin or its
// report could not be written. Cancelling ctx stops the run: no further case begins, the
// cases not run are reported not_run, and the report is written.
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
	if cfg.Report != "" && o.Progress == nil {
		// The file holds the report from the start of the run and again after every case,
		// so that a run that is killed leaves one that claims no pass.
		o.Progress = func(r Report) error {
			out, err := r.JSON()
			if err != nil {
				return err
			}
			return writeFileAtomic(cfg.Report, out)
		}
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
		if err := writeFileAtomic(cfg.Report, out); err != nil {
			fmt.Fprintf(stderr, "membcons-conformance: --report: %v\n", err)
			return 2
		}
	}
	return rep.ExitCode()
}

// writeFileAtomic replaces the file whole: it writes a temporary file in the same
// directory and renames it into place, so that a reader, or a run killed in the middle
// of the write, finds the file as it was or as it is now and never half of either.
func writeFileAtomic(path string, data []byte) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()           // the write already failed; this error would hide it
			_ = os.Remove(tmp.Name()) // nothing else holds the temporary file
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Chmod(0o644); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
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
