// SPDX-License-Identifier: Apache-2.0

package checks_test

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// officialFiles are the copies of the Community Specification License's official files,
// each with the git blob hash the official repository gives it at commit
// 8a05e46d768ac0525af882b619c42f3380a9e869, the commit the README names.
var officialFiles = []struct{ path, blob string }{
	{"01-community-specification-license-v1.md", "49257e166be79a90f8364b4dfebd5bfecd713817"},
	{"community-specification/00-contributor-license-agreement.md", "ff58344bbd1d783cd9dfb396a3902690cfdb53f7"},
	{"community-specification/05-governance.md", "b36de2168285cf0f510f4e213e396e4b9b7b2374"},
	{"community-specification/06-contributing.md", "d3658da2f4709aabc82c5f0883d6d37d40206a3a"},
	{"community-specification/08-code-of-conduct.md", "20b9a29fc3a27fcb366780faf95d8f9fca302269"},
}

// gitBlobHash is what `git hash-object` prints for a file with these bytes.
func gitBlobHash(b []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(b))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// The README says the copies are byte for byte the official files, whose line endings
// are CRLF. A copy whose bytes differ, a converted line ending included, is no longer
// the official file the README says it is.
func TestTheOfficialCopiesAreTheOfficialFilesByteForByte(t *testing.T) {
	for _, f := range officialFiles {
		if got := gitBlobHash(realFile(t, f.path)); got != f.blob {
			t.Errorf("%s has the git blob hash %s, and the official file's is %s", f.path, got, f.blob)
		}
	}
}

// A checkout converts line endings of a file that git treats as text, so each copy is
// marked `-text` in .gitattributes.
func TestTheOfficialCopiesAreMarkedAsNotText(t *testing.T) {
	marked := map[string]bool{}
	for _, line := range strings.Split(string(realFile(t, ".gitattributes")), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		for _, attr := range fields[1:] {
			if attr == "-text" {
				marked[filepath.ToSlash(strings.TrimPrefix(fields[0], "/"))] = true
			}
		}
	}
	for _, f := range officialFiles {
		if !marked[f.path] {
			t.Errorf(".gitattributes does not mark %s as -text", f.path)
		}
	}
}
