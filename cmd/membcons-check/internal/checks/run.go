// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"io/fs"

	"membcons.dev/connector/cmd/membcons-check/internal/defs"
)

// Options configure Run.
type Options struct {
	// Baseline is the last published version's repository root, or nil.
	Baseline fs.FS
}

// LoadSet compiles the definitions under the repository root.
func LoadSet(root fs.FS) (*defs.Set, error) { return defs.Load(root) }

// Run runs every repository check of the definitions and returns every finding.
func Run(root fs.FS, o Options) ([]Finding, error) {
	var all []Finding
	for _, c := range []func() ([]Finding, error){
		func() ([]Finding, error) { return CheckClosedLists(root, o.Baseline) },
		func() ([]Finding, error) { return CheckScalarPresence(root) },
		func() ([]Finding, error) { return CheckReservedNames(root) },
		func() ([]Finding, error) { return CheckPersonalDataMarks(root) },
		func() ([]Finding, error) { return CheckVersionPackageKept(root, o.Baseline) },
	} {
		f, err := c()
		if err != nil {
			return nil, err
		}
		all = append(all, f...)
	}
	return all, nil
}
