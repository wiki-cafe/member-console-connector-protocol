// SPDX-License-Identifier: Apache-2.0

// Package release builds the conformance suite as ready-made programs, checks them,
// and attaches them to the release of a `conformance/vX.Y.Z` tag on the forge, so
// that a connector's author needs no Go toolchain to run the suite.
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

// Program is the name of the conformance program.
const Program = "membcons-conformance"

// Package is the main package of the program, relative to the conformance module.
const Package = "./cmd/membcons-conformance"

// releasePackage is the package whose `Release` variable names the release a report
// carries.
const releasePackage = "membcons.dev/connector/conformance/suite"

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
func (t Target) Asset() string {
	name := Program + "_" + t.OS + "_" + t.Arch
	if t.OS == "windows" {
		name += ".exe"
	}
	return name
}

// Assets lists the names of the programs of a release, sorted.
func Assets() []string {
	var out []string
	for _, t := range Targets() {
		out = append(out, t.Asset())
	}
	sort.Strings(out)
	return out
}

var tagShape = regexp.MustCompile(`^conformance/(v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?)$`)

// VersionOfTag returns the release a tag names: `conformance/v1.2.3` is `v1.2.3`.
func VersionOfTag(tag string) (string, error) {
	m := tagShape.FindStringSubmatch(tag)
	if m == nil {
		return "", fmt.Errorf("release: %q is not a tag of the form conformance/vX.Y.Z", tag)
	}
	return m[1], nil
}

// BuildOptions say how the programs are built.
type BuildOptions struct {
	// ModuleDir is the conformance module's directory.
	ModuleDir string
	// OutDir receives one file for each target.
	OutDir string
	// Version is the release the programs name in their reports, `vX.Y.Z`.
	Version string
	// Go is the go command; it defaults to `go`.
	Go string
}

// Build builds the program for every target into OutDir, with no C toolchain, with
// file paths trimmed and the release named in the program. It returns the files'
// paths.
func Build(ctx context.Context, o BuildOptions) ([]string, error) {
	if o.Go == "" {
		o.Go = "go"
	}
	if o.Version == "" || o.ModuleDir == "" || o.OutDir == "" {
		return nil, errors.New("release: a module directory, an output directory and a version are needed")
	}
	if err := os.MkdirAll(o.OutDir, 0o755); err != nil {
		return nil, err
	}
	out, err := filepath.Abs(o.OutDir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, t := range Targets() {
		file := filepath.Join(out, t.Asset())
		cmd := exec.CommandContext(ctx, o.Go, "build", "-trimpath",
			"-ldflags", "-s -w -X "+releasePackage+".Release="+o.Version, "-o", file, Package)
		cmd.Dir = o.ModuleDir
		cmd.Env = append(os.Environ(), "GOOS="+t.OS, "GOARCH="+t.Arch, "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			return files, fmt.Errorf("release: building %s: %v\n%s", t.Asset(), err, b)
		}
		files = append(files, file)
	}
	return files, nil
}

// Listing returns the names of the files of a directory, and an error unless they are
// exactly the programs of a release.
func Listing(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	sort.Strings(got)
	want := Assets()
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
func Check(dir string) error {
	if _, err := Listing(dir); err != nil {
		return err
	}
	var problems []string
	for _, t := range Targets() {
		name := t.Asset()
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
