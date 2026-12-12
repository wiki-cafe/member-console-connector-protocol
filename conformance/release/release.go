// SPDX-License-Identifier: Apache-2.0

// Package release builds the conformance suite as ready-made programs, checks them,
// and attaches them, with the files of the licences they are under, to the release of
// a `conformance/vX.Y.Z` tag on the forge, so that a connector's author needs no Go
// toolchain to run the suite.
package release

import (
	"context"
	"debug/buildinfo"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Product is a program the repository releases: the conformance suite and the sidecar
// are built, checked and attached the same way, each on a tag of its own.
type Product struct {
	// Program is the program's name, the start of every attached file's name.
	Program string
	// TagPrefix is the start of the product's tags: `conformance` for `conformance/vX.Y.Z`.
	TagPrefix string
	// Package is the program's main package, relative to its module.
	Package string
	// ReleaseVar, when set, is the variable the release's version is written to.
	ReleaseVar string
}

// Conformance is the conformance suite's program.
var Conformance = Product{
	Program: "membcons-conformance", TagPrefix: "conformance", Package: "./cmd/membcons-conformance",
	ReleaseVar: "membcons.dev/connector/conformance/suite.Release",
}

// Sidecar is the sidecar's program, which carries the protocol for a connector that
// speaks plain JSON on the loopback interface.
var Sidecar = Product{Program: "membcons-sidecar", TagPrefix: "sidecar", Package: "./cmd/membcons-sidecar"}

// Products lists what the repository releases.
func Products() []Product { return []Product{Conformance, Sidecar} }

// Program is the name of the conformance program.
const Program = "membcons-conformance"

// Package is the main package of the conformance program, relative to its module.
const Package = "./cmd/membcons-conformance"

// Target is one platform a program is built for.
type Target struct{ OS, Arch string }

// Targets are the platforms of a release: Linux and macOS on amd64 and arm64, and
// Windows on amd64.
func Targets() []Target {
	return []Target{
		{"linux", "amd64"}, {"linux", "arm64"},
		{"darwin", "amd64"}, {"darwin", "arm64"},
		{"windows", "amd64"},
	}
}

// Asset is the name the program of a target is attached to a release under: the
// program's name, the platform, and `.exe` on Windows.
func (t Target) Asset() string { return Conformance.Asset(t) }

// assetOf is the name the product's program of the target is attached under.
func (t Target) assetOf(p Product) string { return p.Asset(t) }

// Asset is the name the product's program of a target is attached to a release under.
func (p Product) Asset(t Target) string {
	name := p.Program + "_" + t.OS + "_" + t.Arch
	if t.OS == "windows" {
		name += ".exe"
	}
	return name
}

// LicenceFiles are the files of the licences that every release carries beside its
// programs, named as they are at the repository's root: the Community Specification
// License 1.0, which the specification the programs implement is under, and the
// Apache-2.0 licence of the programs' own code. See Apache-2.0 section 4(a) and section
// 2.1.3.2 of the Community Specification License 1.0. The nested modules cannot embed
// files of the repository's root, so the release step copies them from there.
func LicenceFiles() []string {
	return []string{"01-community-specification-license-v1.md", "LICENSE"}
}

// Programs lists the names of the conformance programs of a release, sorted.
func Programs() []string { return Conformance.Programs() }

// Programs lists the names of the programs of a release of the product, sorted.
func (p Product) Programs() []string {
	var out []string
	for _, t := range Targets() {
		out = append(out, p.Asset(t))
	}
	sort.Strings(out)
	return out
}

// Assets lists the names of the files of a release, sorted: the programs and the
// licence files.
func Assets() []string { return Conformance.Assets() }

// Assets lists the names of the files of a release of the product, sorted: its
// programs and the licence files.
func (p Product) Assets() []string {
	out := append(p.Programs(), LicenceFiles()...)
	sort.Strings(out)
	return out
}

const versionShape = `(v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?)`

// VersionOfTag returns the release a conformance tag names: `conformance/v1.2.3` is
// `v1.2.3`.
func VersionOfTag(tag string) (string, error) { return Conformance.VersionOfTag(tag) }

// VersionOfTag returns the release a tag of the product names: `sidecar/v1.2.3` is
// `v1.2.3` for the sidecar.
func (p Product) VersionOfTag(tag string) (string, error) {
	m := regexp.MustCompile(`^` + regexp.QuoteMeta(p.TagPrefix) + `/` + versionShape + `$`).FindStringSubmatch(tag)
	if m == nil {
		return "", fmt.Errorf("release: %q is not a tag of the form %s/vX.Y.Z", tag, p.TagPrefix)
	}
	return m[1], nil
}

// BuildOptions say how the programs are built.
type BuildOptions struct {
	// ModuleDir is the conformance module's directory.
	ModuleDir string
	// OutDir receives one file for each target, and the licence files.
	OutDir string
	// LicenceDir is the directory that holds the licence files, the repository's root;
	// each is copied into OutDir unchanged.
	LicenceDir string
	// Version is the release the programs name in their reports, `vX.Y.Z`.
	Version string
	// Go is the go command; it defaults to `go`.
	Go string
	// Product is what is built; it defaults to the conformance suite.
	Product *Product
}

func (o BuildOptions) product() Product {
	if o.Product != nil {
		return *o.Product
	}
	return Conformance
}

// Build copies the licence files from LicenceDir into OutDir and builds the program for
// every target there, with no C toolchain, with file paths trimmed and the release
// named in the program. It returns the files' paths.
func Build(ctx context.Context, o BuildOptions) ([]string, error) {
	p := o.product()
	if o.Go == "" {
		o.Go = "go"
	}
	if o.Version == "" || o.ModuleDir == "" || o.OutDir == "" || o.LicenceDir == "" {
		return nil, errors.New("release: a module directory, a directory of the licence files, an output directory and a version are needed")
	}
	if err := os.MkdirAll(o.OutDir, 0o755); err != nil {
		return nil, err
	}
	out, err := filepath.Abs(o.OutDir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, name := range LicenceFiles() {
		b, err := os.ReadFile(filepath.Join(o.LicenceDir, name))
		if err != nil {
			return files, fmt.Errorf("release: a release carries %s: %v", name, err)
		}
		file := filepath.Join(out, name)
		if err := os.WriteFile(file, b, 0o644); err != nil {
			return files, err
		}
		files = append(files, file)
	}
	for _, t := range Targets() {
		file := filepath.Join(out, p.Asset(t))
		ldflags := "-s -w"
		if p.ReleaseVar != "" {
			ldflags += " -X " + p.ReleaseVar + "=" + o.Version
		}
		cmd := exec.CommandContext(ctx, o.Go, "build", "-trimpath", "-ldflags", ldflags, "-o", file, p.Package)
		cmd.Dir = o.ModuleDir
		cmd.Env = append(os.Environ(), "GOOS="+t.OS, "GOARCH="+t.Arch, "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			return files, fmt.Errorf("release: building %s: %v\n%s", p.Asset(t), err, b)
		}
		files = append(files, file)
	}
	return files, nil
}

// Listing returns the names of the files of a directory, and an error unless they are
// exactly the programs and the licence files of a release.
func Listing(dir string) ([]string, error) { return Conformance.Listing(dir) }

// Listing returns the names of the files of a directory, and an error unless they are
// exactly the programs and the licence files of a release of the product.
func (p Product) Listing(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	sort.Strings(got)
	want := p.Assets()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		return got, fmt.Errorf("release: %s holds %v, and a release holds exactly %v", dir, got, want)
	}
	return got, nil
}

// minGo is the first Go release the programs may be built by: the one that reads
// SSL_CERT_FILE and SSL_CERT_DIR on every platform when asked to.
const minGoMinor = 27

var goVersionShape = regexp.MustCompile(`^go1\.([0-9]+)`)

// goMinor reads the minor release of a Go version as `go version -m` prints it:
// 27 for go1.27.1 and go1.27rc1. A version that is not go1.N, such as a development
// build, has none.
func goMinor(version string) (int, bool) {
	m := goVersionShape.FindStringSubmatch(version)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	return n, err == nil
}

// Check reads each program's build information, as `go version -m` does, and fails
// unless it was built by Go 1.27 or later with the setting x509sslcertoverrideplatform
// at 1, so that it reads SSL_CERT_FILE and SSL_CERT_DIR on every platform.
func Check(dir string) error { return Conformance.Check(dir) }

// Check reads each program's build information, as `go version -m` does, and fails
// unless it was built by Go 1.27 or later with the setting x509sslcertoverrideplatform
// at 1, so that it reads SSL_CERT_FILE and SSL_CERT_DIR on every platform.
func (p Product) Check(dir string) error {
	if _, err := p.Listing(dir); err != nil {
		return err
	}
	var problems []string
	for _, t := range Targets() {
		name := p.Asset(t)
		info, err := buildinfo.ReadFile(filepath.Join(dir, name))
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		if minor, ok := goMinor(info.GoVersion); !ok || minor < minGoMinor {
			problems = append(problems, fmt.Sprintf("%s: built by %s, and a release is built by go1.%d or later", name, info.GoVersion, minGoMinor))
		}
		setting := map[string]string{}
		for _, s := range info.Settings {
			setting[s.Key] = s.Value
		}
		if setting["GOOS"] != t.OS || setting["GOARCH"] != t.Arch || setting["CGO_ENABLED"] != "0" {
			problems = append(problems, fmt.Sprintf("%s: built for %s/%s with CGO_ENABLED=%s, not for %s/%s with no C toolchain", name, setting["GOOS"], setting["GOARCH"], setting["CGO_ENABLED"], t.OS, t.Arch))
		}
		var godebug string
		for _, s := range info.Settings {
			if s.Key == "DefaultGODEBUG" {
				godebug = s.Value
			}
		}
		settings := map[string]string{}
		for _, kv := range strings.Split(godebug, ",") {
			if k, v, ok := strings.Cut(kv, "="); ok {
				settings[k] = v
			}
		}
		if settings["x509sslcertoverrideplatform"] != "1" {
			problems = append(problems, fmt.Sprintf("%s: x509sslcertoverrideplatform is %q in its default GODEBUG %q, not 1", name, settings["x509sslcertoverrideplatform"], godebug))
		}
	}
	if len(problems) > 0 {
		return errors.New("release: " + strings.Join(problems, "; "))
	}
	return nil
}
