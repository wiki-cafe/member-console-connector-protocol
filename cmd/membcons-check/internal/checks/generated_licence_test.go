// SPDX-License-Identifier: Apache-2.0

package checks_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The definitions in proto/ are under the Community Specification License 1.0, and the
// generated code in protocol/ is under Apache-2.0. protoc-gen-go copies the comment
// that precedes a definition's `syntax` or `package` statement into the generated file,
// and a licence line after the statement on the same line is not copied, so no
// committed .pb.go file may name the identifier of the definitions' licence.
func TestNoGeneratedGoFileNamesTheDefinitionsLicence(t *testing.T) {
	root := repoRoot(t)
	var seen int
	err := filepath.WalkDir(filepath.Join(root, "protocol"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".pb.go") {
			return err
		}
		seen++
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), "Community-Spec-1.0") {
			rel, _ := filepath.Rel(root, path)
			t.Errorf("%s names Community-Spec-1.0, the licence of the definitions it is generated from", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen == 0 {
		t.Fatal("no generated .pb.go file under protocol/")
	}
}
