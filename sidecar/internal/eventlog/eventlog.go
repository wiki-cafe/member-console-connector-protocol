// SPDX-License-Identifier: Apache-2.0

// Package eventlog is the sidecar's log. A line names the connection identifier, the
// operation, the outcome and the generation, and nothing else: it holds no identity
// item, no text of a record or an answer, no secret and no key. What a person at a
// terminal needs to read of an answer or a refusal goes through package operator, which
// holds the same promise.
package eventlog

import (
	"fmt"
	"io"
	"strings"
	"sync"
)

// Logger writes one line for each event. A nil Logger writes nothing.
type Logger struct {
	mu sync.Mutex
	w  io.Writer
}

// New returns a Logger that writes its lines to w.
func New(w io.Writer) *Logger { return &Logger{w: w} }

// Event logs that the operation op of the connection ended with outcome. generation is
// the generation the operation carried, and 0 for one that carried none.
func (l *Logger) Event(connection, op, outcome string, generation int64) {
	if l == nil || l.w == nil {
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "membcons-sidecar: connection=%s op=%s outcome=%s", word(connection), word(op), word(outcome))
	if generation > 0 {
		fmt.Fprintf(&b, " generation=%d", generation)
	}
	b.WriteByte('\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = io.WriteString(l.w, b.String())
}

// word keeps a value to the characters an identifier, an operation and an outcome are
// written in and to a bounded length, so that a value a peer chose cannot break a line
// or carry text into it. A connection identifier names a message before its signature
// is verified, and is one such value.
func word(s string) string {
	if s == "" {
		return "-"
	}
	if len(s) > 64 {
		s = s[:64]
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			return r
		}
		return '?'
	}, s)
}
