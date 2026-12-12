// SPDX-License-Identifier: Apache-2.0

// Command membcons-release builds the programs of a release, checks them, and attaches
// them, with the files of the licences, to the release on the forge. The pipeline runs
// it on a `conformance/vX.Y.Z` tag for the conformance suite and on a `sidecar/vX.Y.Z`
// tag for the sidecar; see docs/maintainers.md.
//
//	membcons-release build   [-product P] -tag conformance/vX.Y.Z -licences DIR -out DIR
//	membcons-release check   [-product P] -dir DIR
//	membcons-release publish [-product P] -tag conformance/vX.Y.Z -dir DIR
//
// P is conformance, the default, or sidecar. For the sidecar, -module names the
// sidecar's module, ../sidecar from the conformance module. -licences names the
// repository's root, .. from the conformance module, where the licence files are: build
// copies them into the output directory, and a release holds them beside the programs.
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
	tag := fs.String("tag", "", "the tag, conformance/vX.Y.Z or sidecar/vX.Y.Z")
	name := fs.String("product", "conformance", "the program: conformance or sidecar")
	dir := fs.String("dir", "", "the directory of the programs")
	out := fs.String("out", "", "the directory to build into")
	licences := fs.String("licences", "", "the directory of the licence files, the repository's root")
	module := fs.String("module", ".", "the module's directory")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	var product *release.Product
	for _, p := range release.Products() {
		if p.TagPrefix == *name {
			product = &p
		}
	}
	if product == nil {
		return fmt.Errorf("%q is not a product: conformance or sidecar", *name)
	}
	switch args[0] {
	case "build":
		version, err := product.VersionOfTag(*tag)
		if err != nil {
			return err
		}
		files, err := release.Build(ctx, release.BuildOptions{ModuleDir: *module, OutDir: *out, LicenceDir: *licences, Version: version, Product: product})
		if err != nil {
			return err
		}
		for _, f := range files {
			fmt.Println(f)
		}
		return product.Check(*out)
	case "check":
		return product.Check(*dir)
	case "publish":
		if err := product.Check(*dir); err != nil {
			return err
		}
		return product.Publish(ctx, release.Forge{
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
