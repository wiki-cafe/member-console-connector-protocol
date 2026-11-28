// SPDX-License-Identifier: Apache-2.0

package pair

import (
	"strings"
	"unicode"
)

// shownText prepares a string that came from the console for the operator's terminal:
// control characters are dropped and the length is bounded.
func shownText(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
