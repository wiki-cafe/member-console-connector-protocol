// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"errors"
	"strings"
	"testing"

	"membcons.dev/connector/conformance/fixture"
)

// brokenCodes is a driver of the reference connector that cannot give it a code once the run
// has paired, as a driver program that exits 1 cannot.
type brokenCodes struct{ *fixture.Connector }

func (brokenCodes) GivePullCode(context.Context, string) error {
	return &driverFailure{msg: `the driver program failed on "give-code": exit status 1`}
}

// A driver that fails to give a code is not the connector refusing it: every case that gives a
// code says that the driver failed, and none passes for want of a code.
func TestADriverThatCannotGiveACodeIsNotTheConnectorRefusingIt(t *testing.T) {
	ids := map[string]bool{}
	for _, name := range []string{
		"store-lost-paired-again-same-counts", "code-forms-pair", "short-code-or-u-sends-no-proof",
		"wrong-proof-pins-nothing", "second-key-first-drops-the-console-key", "lost-answer-retried-under-the-same-key",
		"code-given-again-after-a-restart-is-proved-under-its-first-key",
		"pairing-call-unanswered-six-times-keeps-its-identifier", "unaccepted-authority-pairs-nothing",
	} {
		ids["connector-pairing/"+name] = true
	}
	cfg, o, conn := startReference(t, Pull, func(id string) bool { return ids[id] }, fixture.Faults{})
	o.Driver = brokenCodes{conn}
	rep, err := Run(context.Background(), cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != len(ids) {
		t.Fatalf("%d cases ran, want %d", len(rep.Results), len(ids))
	}
	for _, res := range rep.Results {
		if res.Outcome != Failed || !strings.Contains(res.Message, `the driver did not give the connector the code`) ||
			!strings.Contains(res.Message, "exit status 1") || strings.Contains(res.Message, "refused the code") {
			t.Errorf("%s: %s: %s", res.ID, res.Outcome, res.Message)
		}
	}
}

// The two refusals are the driver program's exit status 4 on give-code and a line that starts
// with refused; the reference connector refuses a code it cannot read, as a driver of its own
// says it.
func TestOnlyARefusalIsReadAsTheConnectorsRefusal(t *testing.T) {
	d, dir := recorded(t)
	for status, want := range map[string]bool{"1": false, "3": false, "4": true, "64": false} {
		put(t, dir, "exit", status)
		if got := isCodeRefusal(d.GivePullCode(context.Background(), "https://h#k=AB0CD1GHJK")); got != want {
			t.Errorf("exit status %s: refusal = %v", status, got)
		}
	}
	if isCodeRefusal(errors.New("refused")) {
		t.Error("an error that only says refused is read as a refusal")
	}
}

// The reference connector refuses the codes it cannot read before any call, and passes the
// case that gives it such codes.
func TestTheReferenceConnectorsRefusalOfACodeItCannotReadPasses(t *testing.T) {
	rep := runReference(t, Pull, func(id string) bool {
		return id == "connector-pairing/code-forms-pair" || id == "connector-pairing/short-code-or-u-sends-no-proof"
	})
	if len(rep.Results) != 2 || rep.Core != CorePassed {
		t.Errorf("results = %+v", rep.Results)
	}
}

// plainGoDriver is a Go program's own driver that refuses a code with the suite's error.
type plainGoDriver struct{ *fixture.Connector }

func (d plainGoDriver) GivePullCode(ctx context.Context, code string) error {
	if err := d.Connector.GivePullCode(ctx, code); err != nil {
		return &RefusedCodeError{Reason: errors.New(err.Error())}
	}
	return nil
}

// A Go driver says that the connector refused a code with the exported error, and a case that
// gives a code the connector cannot read passes.
func TestAGoDriverSaysARefusalWithTheExportedError(t *testing.T) {
	const id = "connector-pairing/short-code-or-u-sends-no-proof"
	res := runCaseWith(t, Pull, id, fixture.Faults{}, func(c *fixture.Connector) Driver { return plainGoDriver{c} })
	if res.Outcome != Passed {
		t.Errorf("%s: %s", res.Outcome, res.Message)
	}
}
