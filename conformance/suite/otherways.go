// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"membcons.dev/connector/protocol/v0_1"
)

// The bounds of what a driver says of the other ways in: how many, and how long and in what
// characters a name is, which the report lists.
const otherWaysMax = 16

var otherWayName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _-]{0,39}$`)

// parseOtherWays reads the answers to try-other-access, one to each part: a lone none, a lone
// yes or no for one way with no name, or a name and yes or no for each way, no name twice.
func parseOtherWays(parts []string) (map[string]bool, bool) {
	answers := map[string]bool{"yes": true, "no": false}
	if len(parts) == 1 {
		part := strings.ToLower(strings.TrimSpace(parts[0]))
		if part == "none" {
			return nil, true
		}
		if worked, ok := answers[part]; ok {
			return map[string]bool{"": worked}, true
		}
	}
	if len(parts) == 0 || len(parts) > otherWaysMax {
		return nil, false
	}
	ways := map[string]bool{}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		i := strings.LastIndexByte(part, ' ')
		if i < 0 {
			return nil, false
		}
		name := strings.TrimSpace(part[:i])
		worked, ok := answers[strings.ToLower(part[i+1:])]
		if _, twice := ways[name]; twice || !ok || !otherWayName.MatchString(name) {
			return nil, false
		}
		ways[name] = worked
	}
	return ways, true
}

// tryOtherWays asks the driver to try the other ways in, and holds what a Go driver returns to
// the bounds the answers of a driver program are read by: at most sixteen ways, each with a
// name, save one way alone, which may have none.
func (t *T) tryOtherWays(c OtherAccessChecker, r *v0_1.Recipient, email, key string) (map[string]bool, error) {
	ways, err := c.TryOtherAccess(t.dctx(r), r, email, key)
	if err != nil {
		return nil, err
	}
	if len(ways) > otherWaysMax {
		return nil, fmt.Errorf("the driver's try of the other ways in answered for %d ways, more than %d", len(ways), otherWaysMax)
	}
	for name := range ways {
		if !otherWayName.MatchString(name) && (name != "" || len(ways) > 1) {
			return nil, errors.New("the driver's try of the other ways in returned a name that is not up to 40 letters, digits, spaces, hyphens and underscores, the first a letter or a digit, or left one way of several with no name")
		}
	}
	return ways, nil
}

// otherWayOf words the try of the act with the other way in of a name.
func otherWayOf(name string) string {
	if name == "" {
		return otherWay
	}
	return otherWay + " and named " + quoted(name)
}

// wayNames are the names of the ways, in order.
func wayNames(ways map[string]bool) []string {
	return slices.Sorted(maps.Keys(ways))
}

// listNames words the names of the ways for a message or a note.
func listNames(ways map[string]bool) string {
	var out []string
	for _, n := range wayNames(ways) {
		if n == "" {
			n = "one with no name"
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ", ")
}
