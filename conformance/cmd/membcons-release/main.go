// SPDX-License-Identifier: Apache-2.0

// Command membcons-release builds the conformance suite's programs for a release,
// checks them, and attaches them to the release on the forge. The pipeline runs it on
// a `conformance/vX.Y.Z` tag; see docs/maintainers.md.
//
//	membcons-release build   -tag conformance/vX.Y.Z -out DIR
//	membcons-release check   -dir DIR
//	membcons-release publish -tag conformance/vX.Y.Z -dir DIR
//
// publish reads the forge's address from FORGE_URL, or CI_FORGE_URL where the pipeline
// sets it, the repository (owner/name) from FORGE_REPO or CI_REPO, and the token from
// FORGE_TOKEN.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"membcons.dev/connector/conformance/release"
)

func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "membcons-release:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("a command is needed: build, check or publish")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	tag := fs.String("tag", "", "the tag, conformance/vX.Y.Z")
	dir := fs.String("dir", "", "the directory of the programs")
	out := fs.String("out", "", "the directory to build into")
	module := fs.String("module", ".", "the conformance module's directory")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	switch args[0] {
	case "build":
		version, err := release.VersionOfTag(*tag)
		if err != nil {
			return err
		}
		files, err := release.Build(ctx, release.BuildOptions{ModuleDir: *module, OutDir: *out, Version: version})
		if err != nil {
			return err
		}
		for _, f := range files {
			fmt.Println(f)
		}
		return release.Check(*out)
	case "check":
		return release.Check(*dir)
	case "publish":
		if err := release.Check(*dir); err != nil {
			return err
		}
		return release.Publish(ctx, release.Forge{
			BaseURL: first("FORGE_URL", "CI_FORGE_URL"), Repo: first("FORGE_REPO", "CI_REPO"), Token: os.Getenv("FORGE_TOKEN"),
		}, *tag, *dir)
	}
	return fmt.Errorf("%q is not a command: build, check or publish", args[0])
}

// first returns the first of the environment variables that is set.
func first(names ...string) string {
	for _, n := range names {
		if v := os.Getenv(n); v != "" {
			return v
		}
	}
	return ""
}
