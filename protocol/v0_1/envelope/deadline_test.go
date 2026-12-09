// SPDX-License-Identifier: Apache-2.0

package envelope

import (
	"testing"
	"time"
)

func TestAZeroReadDeadlineMeansThirtySeconds(t *testing.T) {
	if DefaultReadDeadline != 30*time.Second {
		t.Fatalf("the default is %v", DefaultReadDeadline)
	}
	if got := (Config{}).readDeadline(); got != 30*time.Second {
		t.Fatalf("a zero deadline reads as %v", got)
	}
	if got := (Config{ReadDeadline: 2 * time.Second}).readDeadline(); got != 2*time.Second {
		t.Fatalf("a configured deadline reads as %v", got)
	}
}
