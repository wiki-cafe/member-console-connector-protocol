// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"membcons.dev/connector/conformance/fixture"
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/reserved"
	"membcons.dev/connector/retry"
)

var probeCases = []string{
	"connector-obligations/absent-key-reads-as-not-held",
	"connector-obligations/granted-absent-and-null",
	"protocol-versions/reserved-field",
}

// recordingWire passes every message to a wire and keeps what it was given.
type recordingWire struct {
	Wire
	mu   sync.Mutex
	sent []WireMessage
}

func (w *recordingWire) Send(ctx context.Context, m WireMessage) (WireAnswer, error) {
	w.mu.Lock()
	w.sent = append(w.sent, m)
	w.mu.Unlock()
	return w.Wire.Send(ctx, m)
}

func (w *recordingWire) messages() []WireMessage {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]WireMessage(nil), w.sent...)
}

// pairedWire pairs a reference connector with a console that is not run through the
// suite, and returns the wire that console reaches it by.
func pairedWire(t *testing.T, transport string, faults fixture.Faults) (*recordingWire, *Console) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	pool := func() *x509.CertPool {
		for i := 0; i < 200; i++ {
			if pem, err := os.ReadFile(caFile); err == nil && len(pem) > 0 {
				p := x509.NewCertPool()
				p.AppendCertsFromPEM(pem)
				return p
			}
			time.Sleep(10 * time.Millisecond)
		}
		return x509.NewCertPool()
	}
	cert, err := trustedAuthority.Issue("127.0.0.1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := fixture.New(fixture.Options{
		Transport: transport, Certificate: &cert, Prefix: "/hooks", ConsolePool: pool, Faults: faults, Wait: retry.Floor,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	console, err := NewConsole(ConsoleOptions{
		Transport: transport, PublicURL: "https://" + ln.Addr().String() + "/console", Listener: ln, Now: time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = console.Close() })
	if err := os.WriteFile(caFile, console.Trusted.PEM, 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var pusher *Pusher
	if transport == Push {
		pusher, err = NewPusher(console, conn.Address(), nil)
		if err != nil {
			t.Fatal(err)
		}
		codes, err := NewCodes(conn.Code(), nil, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if ps := pairPush(ctx, console, pusher, codes); !ps.ok {
			t.Fatalf("pairing: %v", ps.err)
		}
	} else {
		if err := conn.GivePullCode(ctx, console.PullCode()); err != nil {
			t.Fatal(err)
		}
		if ps := waitPull(ctx, console, 20*time.Second); !ps.ok {
			t.Fatalf("pairing: %v", ps.err)
		}
	}
	return &recordingWire{Wire: NewConsoleWire(console, pusher, transport)}, console
}

func runProbe(t *testing.T, w Wire, console *Console, highest int64) ProbeResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := RunProbe(ctx, w, console.Manifest(), ProbeOptions{ConnectionID: console.ConnectionID(), Highest: highest})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res.Results {
		// Only Run reports a case not_run, when a signal stopped the run.
		if r.Outcome == NotRun {
			t.Errorf("the probe reported %s not_run", r.ID)
		}
	}
	return res
}

func TestTheProbesCaseListIsExactlyTheThreeCases(t *testing.T) {
	var got []string
	for _, c := range Default.Probe() {
		got = append(got, c.ID)
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, probeCases) {
		t.Fatalf("the probe's cases are %v, want %v", got, probeCases)
	}
}

// A connector that passes passes the probe, which runs the three cases and sends only
// to the reserved recipients, above the generation it was given, with the reserved
// field at every level.
func TestTheProbePassesAConnectorThatPasses(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			w, console := pairedWire(t, tr, fixture.Faults{})
			first := runProbe(t, w, console, 0)
			if first.Outcome != Passed || len(first.Failed) != 0 {
				t.Fatalf("the probe: %+v", first)
			}
			ran := append([]string(nil), first.Run...)
			sort.Strings(ran)
			if !reflect.DeepEqual(ran, probeCases) {
				t.Errorf("cases run = %v", ran)
			}
			if first.ProtocolVersion != "0.1" || first.HighestGeneration < 4 {
				t.Errorf("version %q, highest %d", first.ProtocolVersion, first.HighestGeneration)
			}
			firstMessages := len(w.messages())

			// A second run starts above everything the first sent, so that the connector, which
			// holds the first run's generations, does not answer it stale.
			second := runProbe(t, w, console, first.HighestGeneration)
			if second.Outcome != Passed {
				t.Fatalf("the second probe: %+v", second)
			}
			if second.HighestGeneration <= first.HighestGeneration {
				t.Errorf("the second run's highest generation %d is not above the first's %d", second.HighestGeneration, first.HighestGeneration)
			}
			lowest := int64(0)
			for _, m := range w.messages()[firstMessages:] {
				if m.Op != decode.OpApply {
					continue
				}
				if g := generationOf(m.Body); lowest == 0 || g < lowest {
					lowest = g
				}
			}
			if lowest <= first.HighestGeneration {
				t.Errorf("the second run's first record is at generation %d, not above the first run's highest %d", lowest, first.HighestGeneration)
			}
			ids := map[string]bool{}
			highestSent := int64(0)
			for _, m := range w.messages() {
				ids[m.Case] = true
				want := int64(0)
				if m.Op == decode.OpApply {
					want = generationOf(m.Body)
					if want == 0 {
						t.Errorf("an apply of case %s carries no generation: %s", m.Case, m.Body)
					}
				}
				if m.Generation != want {
					t.Errorf("%s message of case %s has Generation %d, its body says %d", m.Op, m.Case, m.Generation, want)
				}
				highestSent = max(highestSent, m.Generation)
				checkEveryLevel(t, m)
				if m.Case == recheckCase {
					// The re-check goes under the record's identifier and `-recheck`; the
					// other cases' records go under identifiers of their own.
					kind, id := recipientOfMessage(m.Body)
					if want := id + "-" + strconv.FormatInt(m.Generation, 10) + "-recheck"; kind == "" || m.ID != want {
						t.Errorf("the re-check was sent under %q, want %q", m.ID, want)
					}
				} else if strings.HasSuffix(m.ID, "-recheck") {
					t.Errorf("a message of case %s was sent under %q, which a re-check's identifier ends in", m.Case, m.ID)
				}
				if m.Op == decode.OpApply || m.Op == decode.OpForget {
					if kind, id := recipientOfMessage(m.Body); !reservedRecipient(kind, id) {
						t.Errorf("the probe sent a message naming the %s %q", kind, id)
					}
				}
			}
			if highestSent != second.HighestGeneration {
				t.Errorf("the highest Generation of the messages is %d, the run reports %d", highestSent, second.HighestGeneration)
			}
			for _, id := range probeCases {
				if !ids[id] {
					t.Errorf("no message carried the case %s", id)
				}
			}
			if len(ids) != len(probeCases) {
				t.Errorf("messages named the cases %v", ids)
			}
		})
	}
}

// checkEveryLevel fails when an object of a message lacks the reserved field.
func checkEveryLevel(t *testing.T, m WireMessage) {
	t.Helper()
	var v any
	if err := json.Unmarshal(m.Body, &v); err != nil {
		t.Fatal(err)
	}
	var walk func(v any, at string)
	walk = func(v any, at string) {
		switch x := v.(type) {
		case map[string]any:
			if x[reserved.FieldName] != reserved.ListValue {
				t.Errorf("%s message %s has no %s at %q: %s", m.Op, m.Case, reserved.FieldName, at, m.Body)
			}
			for k, e := range x {
				walk(e, at+"/"+k)
			}
		case []any:
			for i, e := range x {
				walk(e, at+"/"+strconv.Itoa(i))
			}
		}
	}
	walk(v, "")
}

// probeRows are the faults the probe fails, and the cases it fails under each.
var probeRows = []struct {
	name   string
	faults fixture.Faults
	failed []string
}{
	{"keeps an old grant", fixture.Faults{KeepsMissingKey: true}, []string{"connector-obligations/absent-key-reads-as-not-held"}},
	{"answers the re-check under the record's identifier", fixture.Faults{AnswersTheRecheckUnderTheRecordsIdentifier: true}, []string{recheckCase}},
	{"refuses the reserved field", fixture.Faults{RefusesReservedField: true}, probeCases},
	{"reads a field it should discard", fixture.Faults{ActsOnReservedField: true}, []string{
		"connector-obligations/absent-key-reads-as-not-held",
		"connector-obligations/granted-absent-and-null",
		"protocol-versions/reserved-field",
	}},
}

func TestTheProbeFailsTheConnectorsThatBreakItsCases(t *testing.T) {
	rows := probeRows
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, console := pairedWire(t, Push, tc.faults)
			res := runProbe(t, w, console, 0)
			got := append([]string(nil), res.Failed...)
			sort.Strings(got)
			if res.Outcome != Failed || !reflect.DeepEqual(got, tc.failed) {
				t.Fatalf("outcome %q, failed %v, want %v", res.Outcome, got, tc.failed)
			}
			for _, r := range res.Results {
				if r.Outcome == Failed && r.MessageSent == "" {
					t.Errorf("%s failed without the message sent", r.ID)
				}
			}
		})
	}
}

// The probe sends no record that names another recipient: a message it was about to send
// to one is refused and fails the run.
func TestTheProbeRefusesToSendToAnotherRecipient(t *testing.T) {
	w, console := pairedWire(t, Push, fixture.Faults{})
	p := &probeRun{wire: w}
	tt := &T{Ctx: context.Background(), ID: "protocol-versions/reserved-field", Console: console, probe: p}
	other := tt.record(&v0_1.Recipient{Kind: decode.RecipientPerson, Id: "pr-somebody"}, 1)
	body, err := tt.ApplyBody(other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tt.Send(decode.OpApply, body, time.Second); err == nil {
		t.Fatal("the probe sent a record for another recipient")
	}
	if len(w.messages()) != 0 {
		t.Errorf("the transport was given %d messages", len(w.messages()))
	}
	if len(p.problems) != 1 {
		t.Errorf("problems = %v", p.problems)
	}
}
