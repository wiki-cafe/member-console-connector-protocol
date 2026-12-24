// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// A run whose standard input ends while a case asks the author for something stops at that
// request: the case and those after it are not run, the report says the run is incomplete and
// not that the connector failed, and one sentence says what was asked and that --driver
// answers it.
func TestEndOfStandardInputStopsTheRunAtTheRequest(t *testing.T) {
	ran := func(*T) error { return nil }
	restarts := func(c *T) error { return c.Driver.Restart(c.Ctx) }
	// A case may go on past a request it could not make, and the run stops all the same.
	swallows := func(c *T) error { _ = c.Driver.LoseStore(c.Ctx); return nil }
	signsUp := func(c *T) error {
		_, err := c.Driver.(stdinDriver).SignUp(c.Ctx, "p@example.org", "k")
		return err
	}
	liveCodeCase := func(c *T) error { c.Codes.Ended(); _, err := c.Codes.Live(c.Ctx, c.ID); return err }
	for name, tc := range map[string]struct {
		asks  func(*T) error
		stdin string
		what  string
	}{
		"a restart":                {restarts, "", "restart the connector, keeping its key and its store"},
		"a request a case drops":   {swallows, "", "restart the connector with its key, its pairing and its store deleted"},
		"a request asked again":    {signsUp, "maybe\n", "sign up to the application as a stranger with the address p@example.org"},
		"a further code of a push": {liveCodeCase, "", "enter the code the connector shows"},
	} {
		t.Run(name, func(t *testing.T) {
			conn := newTestConnector(t, trustedAuthority, sampleManifest(t), "")
			ln, public := consoleAt(t)
			var stderr bytes.Buffer
			rep, err := Run(context.Background(), pushConfig(t, conn, public), Options{
				Registry: registryOf(t,
					Case{ID: "connector-pairing/first", Group: ConnectorPairing, Run: ran},
					Case{ID: "connector-pairing/asks", Group: ConnectorPairing, Run: tc.asks},
					Case{ID: "connector-pairing/last", Group: ConnectorPairing, Run: ran},
				),
				Listener: ln, Stdin: strings.NewReader(tc.stdin), Stderr: &stderr,
			})
			if err != nil {
				t.Fatal(err)
			}
			got := outcomes(rep)
			if got["connector-pairing/first"].Outcome != Passed || got["connector-pairing/asks"].Outcome != NotRun || got["connector-pairing/last"].Outcome != NotRun {
				t.Fatalf("results = %+v", rep.Results)
			}
			if rep.Core != CoreIncomplete || rep.ExitCode() != ExitIncomplete {
				t.Errorf("core %q, exit status %d", rep.Core, rep.ExitCode())
			}
			message := got["connector-pairing/asks"].Message
			for _, want := range []string{tc.what, "standard input has ended", "--driver"} {
				if !strings.Contains(message, want) {
					t.Errorf("the message %q does not say %q", message, want)
				}
			}
			if n := strings.Count(stderr.String(), "standard input has ended"); n != 1 {
				t.Errorf("standard error says %d times that standard input has ended:\n%s", n, stderr.String())
			}
		})
	}
}
