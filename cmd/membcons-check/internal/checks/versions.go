// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
)

// VersionRegisterPath lists the protocol versions' package names, one per line.
const VersionRegisterPath = "spec/protocol-packages.txt"

// versionDir is the spelling of a version's folder: `v0_1`, `v1`, `v1_2`.
var versionDir = regexp.MustCompile(`^v[0-9]+(_[0-9]+)*$`)

const (
	protoVersionsDir = "proto/membcons/connector"
	goVersionsDir    = "protocol"
)

// Versions returns, sorted, the version folders that hold a definition under
// proto/membcons/connector.
func Versions(root fs.FS) ([]string, error) {
	ents, err := fs.ReadDir(root, protoVersionsDir)
	if err != nil {
		if isNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() && versionDir.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

func hasFiles(root fs.FS, dir, suffix string) bool {
	ents, err := fs.ReadDir(root, dir)
	if err != nil {
		return false
	}
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), suffix) {
			return true
		}
	}
	return false
}

// CheckVersionPackageKept is the check `version-package-kept`: every version the
// register lists keeps its directory under proto/, a definition in it that
// declares the package membcons.connector.<version>, and its committed Go code. A
// package is never deleted or renamed (design.md, ruling 44), and buf has no rule
// for it. A version on disk that the register does not list yet is not a failure;
// the register's -update adds it and never removes one.
//
// baseline is the last published version's repository root, or nil. A version
// its register lists, or whose folder it holds under proto/, is kept as well, so a
// change that deletes a version and edits the register to match still fails.
func CheckVersionPackageKept(root, baseline fs.FS) ([]Finding, error) {
	listed, err := readList(root, VersionRegisterPath)
	if err != nil {
		return nil, err
	}
	if baseline != nil {
		old, err := readList(baseline, VersionRegisterPath)
		if err != nil {
			return nil, err
		}
		onDisk, err := Versions(baseline)
		if err != nil {
			return nil, err
		}
		listed = unionSorted(listed, old, onDisk)
	}
	var out []Finding
	for _, v := range listed {
		protoDir := path.Join(protoVersionsDir, v)
		if !hasFiles(root, protoDir, ".proto") {
			out = append(out, finding(VersionPackageKept, v, "the definitions' directory %s is deleted or renamed", protoDir))
		} else if !declaresPackage(root, protoDir, "membcons.connector."+v) {
			out = append(out, finding(VersionPackageKept, v, "no definition under %s declares the package membcons.connector.%s", protoDir, v))
		}
		goDir := path.Join(goVersionsDir, v)
		if !hasFiles(root, goDir, ".go") {
			out = append(out, finding(VersionPackageKept, v, "the committed Go code %s is deleted or renamed", goDir))
		}
	}
	return sortFindings(out), nil
}

// unionSorted returns the distinct entries of the lists, sorted.
func unionSorted(lists ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range lists {
		for _, v := range l {
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	sort.Strings(out)
	return out
}

// UpdatedVersionRegister is the register's content after -update: the versions it
// lists and the ones on disk, none removed.
func UpdatedVersionRegister(root fs.FS) ([]byte, error) {
	listed, err := readList(root, VersionRegisterPath)
	if err != nil {
		return nil, err
	}
	onDisk, err := Versions(root)
	if err != nil {
		return nil, err
	}
	return VersionRegisterFile(unionSorted(listed, onDisk)), nil
}

// publishedDir is the spelling of the folder of a published major: v1, v2_1.
var publishedDir = regexp.MustCompile(`^v[1-9][0-9]*(_[0-9]+)*$`)

// BreakingEnabled reports whether buf breaking is enforced: from 1.0, that is,
// once a version folder is v1 or later. Before it there is nothing to hold back.
func BreakingEnabled(versions []string) bool {
	for _, v := range versions {
		if publishedDir.MatchString(v) {
			return true
		}
	}
	return false
}

func declaresPackage(root fs.FS, dir, pkg string) bool {
	ents, _ := fs.ReadDir(root, dir)
	re := regexp.MustCompile(`(?m)^\s*package\s+` + regexp.QuoteMeta(pkg) + `\s*;`)
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".proto") {
			continue
		}
		if b, err := fs.ReadFile(root, path.Join(dir, e.Name())); err == nil && re.Match(b) {
			return true
		}
	}
	return false
}

// VersionRegisterFile renders the register for versions.
func VersionRegisterFile(versions []string) []byte {
	return []byte(listHeader("# The protocol versions' packages. A package is never deleted or renamed\n"+
		"# (spec/versions.md); the check `version-package-kept` fails when a listed\n"+
		"# version loses its directory under proto/ or its committed Go code under\n"+
		"# protocol/. `go run ./cmd/membcons-check version-package-kept -update` adds a\n"+
		"# version that exists and is not listed.\n") + strings.Join(versions, "\n") + "\n")
}
