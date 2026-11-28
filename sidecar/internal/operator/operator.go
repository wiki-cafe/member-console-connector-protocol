// SPDX-License-Identifier: Apache-2.0

// Package operator is where the sidecar shows its operator what an answer or a refusal
// says. A line shown here is for a person at a terminal; it never holds a secret, an
// identity item or a key.
package operator

import (
	"fmt"
	"io"
	"sync"
)

// Show is the function that shows a line.
type Show func(format string, args ...any)

// Writer returns a Show that writes each line to w.
func Writer(w io.Writer) Show {
	var mu sync.Mutex
	return func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(w, "membcons-sidecar: "+format+"\n", args...)
	}
}

// Discard is a Show that shows nothing.
func Discard(string, ...any) {}
