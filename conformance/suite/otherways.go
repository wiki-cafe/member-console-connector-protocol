// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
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
func parseOtherWays(parts []string) ([]OtherWay, bool) {
	if len(parts) == 1 {
		switch part := strings.TrimSpace(parts[0]); strings.ToLower(part) {
		case OtherNone:
			return nil, true
		case OtherWorked, OtherRefused:
			return []OtherWay{{Worked: strings.EqualFold(part, OtherWorked)}}, true
		}
	}
	if len(parts) == 0 || len(parts) > otherWaysMax {
		return nil, false
	}
	var ways []OtherWay
	for _, part := range parts {
		part = strings.TrimSpace(part)
		i := strings.LastIndexByte(part, ' ')
		if i < 0 {
			return nil, false
		}
		name, answer := strings.TrimSpace(part[:i]), strings.ToLower(part[i+1:])
		if !otherWayName.MatchString(name) || (answer != OtherWorked && answer != OtherRefused) ||
			slices.ContainsFunc(ways, func(w OtherWay) bool { return w.Name == name }) {
			return nil, false
		}
		ways = append(ways, OtherWay{Name: name, Worked: answer == OtherWorked})
	}
	return ways, true
}

// oneAnswer is the answer of TryOtherAccess for the ways: none where there is none, yes where
// any of them worked and no otherwise.
func oneAnswer(ways []OtherWay) string {
	switch {
	case len(ways) == 0:
		return OtherNone
	case slices.ContainsFunc(ways, func(w OtherWay) bool { return w.Worked }):
		return OtherWorked
	}
	return OtherRefused
}

// otherWaysTry returns the driver's try of the other ways in, through OtherWaysChecker where it
// offers it and OtherAccessChecker, whose one answer is one way with no name, where it does not.
func (t *T) otherWaysTry() (func(ctx context.Context, r *v0_1.Recipient, email, key string) ([]OtherWay, error), bool) {
	if d, ok := t.Driver.(OtherWaysChecker); ok {
		return d.TryOtherWays, true
	}
	d, ok := t.Driver.(OtherAccessChecker)
	if !ok {
		return nil, false
	}
	return func(ctx context.Context, r *v0_1.Recipient, email, key string) ([]OtherWay, error) {
		got, err := d.TryOtherAccess(ctx, r, email, key)
		switch {
		case err != nil:
			return nil, err
		case got == OtherNone:
			return nil, nil
		}
		return []OtherWay{{Worked: got == OtherWorked}}, nil
	}, true
}

// otherWayOf words the try of the act with one other way in.
func otherWayOf(w OtherWay) string {
	if w.Name == "" {
		return otherWay
	}
	return otherWay + " and named " + quoted(w.Name)
}

// wayNames are the names of the ways in order, and whether any has one.
func wayNames(ways []OtherWay) []string {
	names := make([]string, len(ways))
	for i, w := range ways {
		names[i] = w.Name
	}
	slices.Sort(names)
	return names
}

// listNames words the names of the ways for a message or a note.
func listNames(ways []OtherWay) string {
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
