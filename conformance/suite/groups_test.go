// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"strings"
	"testing"
)

// runGroup runs the cases of one group against the reference connector under a
// transport, and fails the test for each case that does not pass or is skipped for a
// reason other than a case that is about the other transport.
func runGroup(t *testing.T, transport, group string) {
	t.Helper()
	// The case of the five minutes is run by TestTheProgramExitsZeroAgainstTheReferenceConnector.
	rep := runReference(t, transport, func(id string) bool { return strings.HasPrefix(id, group+"/") && id != longRetryAfterCase })
	if len(rep.Results) == 0 {
		t.Fatalf("no case of the group %s is registered", group)
	}
	for _, r := range rep.Results {
		switch r.Outcome {
		case Passed:
		case Skipped:
			if !strings.Contains(r.Message, "the case is about") {
				t.Errorf("%s was skipped: %s", r.ID, r.Message)
			}
		default:
			t.Errorf("%s failed: %s\nsent: %s\nreceived: %s", r.ID, r.Message, r.MessageSent, r.AnswerReceived)
		}
	}
}

func TestTheSignatureCasesPassTheReferenceConnector(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) { t.Parallel(); runGroup(t, tr, "protocol-signatures") })
	}
}

func TestTheTransportCasesPassTheReferenceConnector(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) { t.Parallel(); runGroup(t, tr, "protocol-transports") })
	}
}

func TestTheManifestCasesPassTheReferenceConnector(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) { t.Parallel(); runGroup(t, tr, "connector-manifest") })
	}
}

func TestTheObligationCasesPassTheReferenceConnector(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) { t.Parallel(); runGroup(t, tr, "connector-obligations") })
	}
}

func TestThePersonalDataCasesPassTheReferenceConnector(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) { t.Parallel(); runGroup(t, tr, "protocol-personal-data") })
	}
}

func TestTheSpecificationCasesPassTheReferenceConnector(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) { t.Parallel(); runGroup(t, tr, "protocol-specification") })
	}
}

func TestTheVersionCasesPassTheReferenceConnector(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) { t.Parallel(); runGroup(t, tr, "protocol-versions") })
	}
}

func TestThePairingCasesPassTheReferenceConnector(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) { t.Parallel(); runGroup(t, tr, "connector-pairing") })
	}
}
