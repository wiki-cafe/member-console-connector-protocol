// SPDX-License-Identifier: Apache-2.0

// Package vectors holds the test vectors of protocol 0.1 as the files committed
// under 0.1/, for a module outside this one that may not import a package under
// internal/ (design.md, ruling 61). `membcons-vectors -check` keeps each file what
// the generator computes.
package vectors

import (
	"embed"
	"io/fs"
	"strings"
)

//go:embed 0.1
var files embed.FS

// Dir is where the vectors of protocol 0.1 are, from the repository's root.
const Dir = "vectors/0.1"

// File returns a vector file by its path from the repository's root, such as
// "vectors/0.1/messages.json".
func File(path string) ([]byte, error) {
	return fs.ReadFile(files, strings.TrimPrefix(path, "vectors/"))
}
