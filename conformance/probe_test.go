// SPDX-License-Identifier: Apache-2.0

package conformance_test

import (
	"context"
	"testing"

	"membcons.dev/connector/conformance"
	"membcons.dev/connector/conformance/fixture"
)

type noTransport struct{}

func (noTransport) Transport() string { return "push" }

func (noTransport) Send(context.Context, conformance.Message) (conformance.Answer, error) {
	return conformance.Answer{}, nil
}

// The probe needs the connection's identifier, and a connector that answers nothing
// fails every case it runs rather than passing.
func TestProbeNeedsAConnectionAndFailsASilentConnector(t *testing.T) {
	if _, err := conformance.Probe(context.Background(), noTransport{}, fixture.Manifest(), conformance.Options{}); err == nil {
		t.Error("a probe with no connection identifier ran")
	}
	res, err := conformance.Probe(context.Background(), noTransport{}, fixture.Manifest(),
		conformance.Options{ConnectionID: "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12", Highest: 7})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "failed" || len(res.Run) != 3 || len(res.Failed) != 3 {
		t.Errorf("result = %+v", res)
	}
	if res.HighestGeneration < 8 {
		t.Errorf("the probe sent generation %d, not above 7", res.HighestGeneration)
	}
}
