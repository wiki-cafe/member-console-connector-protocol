// SPDX-License-Identifier: Apache-2.0

package eventlog_test

import (
	"bytes"
	"strings"
	"testing"

	"membcons.dev/connector/sidecar/internal/eventlog"
)

func TestALineNamesTheConnectionTheOperationTheOutcomeAndTheGeneration(t *testing.T) {
	var out bytes.Buffer
	eventlog.New(&out).Event("0b8c7a14", "apply", "applied", 7)
	want := "membcons-sidecar: connection=0b8c7a14 op=apply outcome=applied generation=7\n"
	if out.String() != want {
		t.Errorf("%q", out.String())
	}
}

func TestAnOperationWithoutAGenerationNamesNone(t *testing.T) {
	var out bytes.Buffer
	eventlog.New(&out).Event("c", "read_back", "answered", 0)
	if strings.Contains(out.String(), "generation") {
		t.Errorf("%q", out.String())
	}
}

func TestAValueAPeerChoseCannotBreakTheLine(t *testing.T) {
	var out bytes.Buffer
	eventlog.New(&out).Event("a b\nconnection=x", "apply", "", 1)
	if strings.Count(out.String(), "\n") != 1 || strings.Contains(out.String(), "a b") {
		t.Errorf("%q", out.String())
	}
}

func TestANilLoggerWritesNothing(t *testing.T) {
	var l *eventlog.Logger
	l.Event("c", "apply", "applied", 1)
}
