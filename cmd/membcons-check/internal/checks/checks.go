// SPDX-License-Identifier: Apache-2.0

// Package checks holds the repository's own checks of its definitions: the rules
// buf's lint and breaking rules do not see. Each check takes the repository's root
// as an fs.FS and returns findings; no finding means the check passes.
package checks

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
)

// Names of the checks, as the command and the workflow spell them.
const (
	ClosedLists        = "closed-lists"
	ScalarPresence     = "scalar-presence"
	ReservedNames      = "reserved-names"
	PersonalDataMarks  = "personal-data-marks"
	VersionPackageKept = "version-package-kept"
)

// Finding is one failure of one check.
type Finding struct {
	Check string
	Where string
	Msg   string
}

func (f Finding) String() string {
	return fmt.Sprintf("%s: %s: %s", f.Check, f.Where, f.Msg)
}

func finding(check, where, format string, args ...any) Finding {
	return Finding{Check: check, Where: where, Msg: fmt.Sprintf(format, args...)}
}

func sortFindings(fs []Finding) []Finding {
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].Check != fs[j].Check {
			return fs[i].Check < fs[j].Check
		}
		if fs[i].Where != fs[j].Where {
			return fs[i].Where < fs[j].Where
		}
		return fs[i].Msg < fs[j].Msg
	})
	return fs
}

// readList reads a committed list: one entry per line, blank lines and lines
// starting with # ignored. A missing file is an empty list.
func readList(fsys fs.FS, path string) ([]string, error) {
	b, err := fs.ReadFile(fsys, path)
	if err != nil {
		if isNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, sc.Err()
}

func isNotExist(err error) bool { return errors.Is(err, fs.ErrNotExist) }

// listHeader is written at the top of a committed list.
func listHeader(what string) string {
	return "# SPDX-License-Identifier: Community-Spec-1.0\n" + what
}
