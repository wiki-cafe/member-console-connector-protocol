// SPDX-License-Identifier: Apache-2.0

package suite

import (
	_ "embed"
	"fmt"
	"strings"
)

// publishedText lists the identifiers a release of the specification has published,
// each with its group. A published identifier never changes or is reused for
// another check; a later version adds lines.
//
//go:embed published.txt
var publishedText string

// Published is one published identifier and its group.
type Published struct {
	ID    string
	Group Group
}

// PublishedCases reads the published list.
func PublishedCases() ([]Published, error) { return ParsePublished(publishedText) }

// ParsePublished reads lines of `<identifier> <group>`; blank lines and lines that
// begin with `#` are ignored.
func ParsePublished(text string) ([]Published, error) {
	var out []Published
	seen := map[string]bool{}
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 {
			return nil, fmt.Errorf("published line %d: want <identifier> <group>", i+1)
		}
		if seen[f[0]] {
			return nil, fmt.Errorf("published line %d: %q is listed twice", i+1, f[0])
		}
		seen[f[0]] = true
		out = append(out, Published{ID: f[0], Group: Group(f[1])})
	}
	return out, nil
}

// CheckPublished returns one problem for each published identifier that the
// registry no longer holds, or holds in another group: a removed identifier, or one
// reused for a check of another capability.
func CheckPublished(published []Published, r *Registry) []string {
	var out []string
	for _, p := range published {
		c, ok := r.Lookup(p.ID)
		switch {
		case !ok:
			out = append(out, fmt.Sprintf("%s: published and removed", p.ID))
		case c.Group != p.Group:
			out = append(out, fmt.Sprintf("%s: published in group %s and now in %s", p.ID, p.Group, c.Group))
		}
	}
	return out
}
