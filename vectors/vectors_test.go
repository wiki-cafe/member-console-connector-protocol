// SPDX-License-Identifier: Apache-2.0

package vectors_test

import (
	"os"
	"path/filepath"
	"testing"

	"membcons.dev/connector/vectors"
)

// The embedded files are the files committed under vectors/0.1/.
func TestTheEmbeddedFilesAreTheCommittedOnes(t *testing.T) {
	for _, name := range []string{"messages.json", "signatures.json", "pairing.json", "manifest/valid.json", "manifest/refused.json", "manifest/sample.json"} {
		got, err := vectors.File(vectors.Dir + "/" + name)
		if err != nil || len(got) == 0 {
			t.Fatalf("%s: %v", name, err)
		}
		want, err := os.ReadFile(filepath.Join("0.1", name))
		if err != nil || string(got) != string(want) {
			t.Errorf("%s differs from the file on disk: %v", name, err)
		}
	}
	if _, err := vectors.File("vectors/0.1/none.json"); err == nil {
		t.Error("a file that is not there was read")
	}
}
