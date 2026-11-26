// SPDX-License-Identifier: Apache-2.0

// Command membcons-vectors writes the test vectors of protocol 0.1 under
// vectors/0.1/, computed from the definitions and the rules of
// internal/vectors, or checks that the committed files are what it computes:
//
//	go run ./cmd/membcons-vectors [-root dir]          write the vectors
//	go run ./cmd/membcons-vectors [-root dir] -check   fail when a file differs
//
// Run from the repository's root, or give -root. A test of internal/vectors reads
// the committed files back and checks each vector against the definitions and an
// independent reading of the rules.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"membcons.dev/connector/internal/vectors"
)

func main() {
	root := flag.String("root", ".", "the repository's root")
	check := flag.Bool("check", false, "fail when a committed vector file differs from what this program computes")
	flag.Parse()
	if err := run(*root, *check); err != nil {
		fmt.Fprintln(os.Stderr, "membcons-vectors:", err)
		os.Exit(1)
	}
}

func run(root string, check bool) error {
	sample, err := os.ReadFile(filepath.Join(root, vectors.SamplePath))
	if err != nil {
		return err
	}
	files, err := vectors.Files(sample)
	if err != nil {
		return err
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	differ := 0
	for _, p := range paths {
		full := filepath.Join(root, p)
		if check {
			have, err := os.ReadFile(full)
			if err != nil || !bytes.Equal(have, files[p]) {
				fmt.Fprintf(os.Stderr, "%s is not what membcons-vectors computes; run `go run ./cmd/membcons-vectors`\n", p)
				differ++
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(full, files[p], 0o644); err != nil {
			return err
		}
	}
	if differ > 0 {
		return fmt.Errorf("%d vector file(s) differ", differ)
	}
	return nil
}
