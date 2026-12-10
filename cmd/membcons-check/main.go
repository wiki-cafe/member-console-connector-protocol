// SPDX-License-Identifier: Apache-2.0

// Command membcons-check runs the repository's own checks of its definitions and
// of its generated files. It is run from CI and by hand:
//
//	go run ./cmd/membcons-check [flags] <command>
//
// Commands: all (the five checks of the definitions), closed-lists,
// scalar-presence, reserved-names, personal-data-marks, version-package-kept,
// generated (the drift check of the generated files), dependencies (no module of
// the repository depends on a Temporal SDK), breaking (buf breaking from 1.0) and
// signoff (the sign-off and the maintainer's directories, for the commits of a pull
// request). Run from the repository's root, or give -root.
package main

import (
	"archive/tar"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"testing/fstest"

	"membcons.dev/connector/cmd/membcons-check/internal/checks"
	"membcons.dev/connector/cmd/membcons-check/internal/defs"
)

func main() {
	root := flag.String("root", ".", "the repository's root")
	against := flag.String("against", "", "the last published tag, as a git ref; from 1.0 the baseline of closed-lists and breaking")
	base := flag.String("base", "", "for signoff, the git ref of the pull request's target branch; by default origin/ and $CI_COMMIT_TARGET_BRANCH")
	update := flag.Bool("update", false, "rewrite the committed list of scalar-presence or version-package-kept")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: membcons-check [-root dir] [-against ref] [-base ref] [-update] all|closed-lists|scalar-presence|reserved-names|personal-data-marks|version-package-kept|generated|dependencies|breaking|signoff")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*root, flag.Arg(0), *against, *base, *update); err != nil {
		var f failed
		if errors.As(err, &f) {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "membcons-check:", err)
		os.Exit(2)
	}
}

type failed struct{ n int }

func (f failed) Error() string { return fmt.Sprintf("%d finding(s)", f.n) }

func report(fs []checks.Finding) error {
	for _, f := range fs {
		fmt.Fprintln(os.Stderr, f)
	}
	if len(fs) > 0 {
		return failed{len(fs)}
	}
	return nil
}

func run(root, cmd, against, base string, update bool) error {
	fsys := os.DirFS(root)
	baseline, err := baselineFS(root, against)
	if err != nil {
		return err
	}
	switch cmd {
	case "all":
		if update {
			return errors.New("-update belongs to one command")
		}
		return reportRun(checks.Run(fsys, checks.Options{Baseline: baseline}))
	case "closed-lists":
		return reportRun(checks.CheckClosedLists(fsys, baseline))
	case "scalar-presence":
		if update {
			set, err := defs.Load(fsys)
			if err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(root, checks.ScalarListPath), checks.ScalarListFile(checks.ScalarEntries(set)), 0o644)
		}
		return reportRun(checks.CheckScalarPresence(fsys))
	case "reserved-names":
		return reportRun(checks.CheckReservedNames(fsys))
	case "personal-data-marks":
		return reportRun(checks.CheckPersonalDataMarks(fsys))
	case "version-package-kept":
		if update {
			b, err := checks.UpdatedVersionRegister(fsys)
			if err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(root, checks.VersionRegisterPath), b, 0o644)
		}
		return reportRun(checks.CheckVersionPackageKept(fsys, baseline))
	case "generated":
		return generated(root)
	case "dependencies":
		return reportRun(checks.CheckDependencies(root))
	case "breaking":
		return breaking(root, against)
	case "signoff":
		return signoff(root, base)
	}
	return fmt.Errorf("unknown command %q", cmd)
}

func reportRun(f []checks.Finding, err error) error {
	if err != nil {
		return err
	}
	return report(f)
}

// baselineFS reads the definitions and the version register of the published ref
// into memory, or returns nil when no ref is given.
func baselineFS(root, ref string) (fs.FS, error) {
	if ref == "" {
		return nil, nil
	}
	cmd := exec.Command("git", "-C", root, "archive", "--format=tar", ref, "proto", checks.VersionRegisterPath)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git archive %s: %v: %s", ref, err, strings.TrimSpace(errb.String()))
	}
	m := fstest.MapFS{}
	tr := tar.NewReader(&out)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		m[path.Clean(h.Name)] = &fstest.MapFile{Data: b}
	}
	return m, nil
}

// generated runs `buf generate` into an empty directory and compares it with the
// committed generated files (task 3.5).
func generated(root string) error {
	return reportRun(checks.Generated(root, func(out string) error {
		cmd := exec.Command("go", "tool", "-modfile=tools.mod", "buf", "generate", "--output", out)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "GOWORK=off")
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("buf generate: %w", err)
		}
		return nil
	}))
}

// breaking runs buf breaking against the last published tag. It is enabled from
// 1.0: while no version folder is v1 or later, there is nothing to hold back.
func breaking(root, against string) error {
	vs, err := checks.Versions(os.DirFS(root))
	if err != nil {
		return err
	}
	if !checks.BreakingEnabled(vs) {
		fmt.Println("breaking: not enabled before 1.0 (no version folder v1 or later)")
		return nil
	}
	if against == "" {
		fmt.Println("breaking: no published tag to compare with")
		return nil
	}
	cmd := exec.Command("go", "tool", "-modfile=tools.mod", "buf", "breaking", "--against", ".git#ref="+against)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOWORK=off")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return failed{1}
	}
	return nil
}

// signoff checks the commits of a pull request: those on HEAD that are not on the
// target branch, which the pipeline has fetched as origin/<target>. The
// maintainer's addresses are read from MEMBCONS_MAINTAINER_EMAILS, which the
// pipeline sets from a secret; they are kept out of the repository.
func signoff(root, base string) error {
	if base == "" {
		target := os.Getenv("CI_COMMIT_TARGET_BRANCH")
		if target == "" {
			return errors.New("signoff: give -base, or run it in a pull request pipeline, which sets CI_COMMIT_TARGET_BRANCH")
		}
		base = "origin/" + target
	}
	maintainers := checks.ParseEmails(os.Getenv(checks.MaintainerEmailsEnv))
	n, fs, err := checks.CheckSignoff(root, base, "HEAD", maintainers)
	if err != nil {
		return err
	}
	if err := report(fs); err != nil {
		return err
	}
	fmt.Printf("signoff: %d commit(s) checked, none refused\n", n)
	return nil
}
