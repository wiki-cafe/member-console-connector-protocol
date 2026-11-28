// SPDX-License-Identifier: Apache-2.0

package sidecar_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"membcons.dev/connector/pairing"
	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/applyloop"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sidecar/internal/flags"
	"membcons.dev/connector/sidecar/internal/sidecar"
	"membcons.dev/connector/sidecar/internal/store"
	"membcons.dev/connector/sidecar/internal/testconsole"
)

const otherConnID = "1c9d8b25-6e4f-4071-8b2c-3d5e7f901b23"

// stub is a connector's code that does only what the local interface gives it: it
// answers every record `applied` and keeps what it was posted.
type stub struct {
	srv *httptest.Server
	mu  sync.Mutex
	got []string
}

func newStub(t *testing.T) *stub {
	t.Helper()
	s := &stub{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/records" {
			s.mu.Lock()
			s.got = append(s.got, string(raw))
			s.mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"outcome":"applied"}`))
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *stub) posted() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.got...)
}

func (s *stub) address() string { return s.srv.Listener.Addr().String() }

func switchRecord(id string, generation int64) *v0_1.Record {
	on := true
	return &v0_1.Record{
		Recipient: &v0_1.Recipient{Kind: "person", Id: id}, Generation: generation, ContentHash: "aa",
		Entitlements: []*v0_1.Entry{{Kind: "switch", Key: "refapp_editing", Granted: &on}},
		Email:        id + "@example.org",
	}
}

// push makes the console's apply to the sidecar, signed by key for connection id.
func (r *rig) push(sc *sidecar.Sidecar, key pairKey, id string, rec *v0_1.Record) (int, *v0_1.ApplyResult) {
	r.t.Helper()
	status, _, raw, err := r.console.Call(context.Background(), pushURL(sc, "/connectors/apply"), id, key.priv,
		&v0_1.Apply{ProtocolVersion: v0_1.Version, ConnectionId: id, Op: decode.OpApply, Record: rec})
	if err != nil {
		r.t.Fatal(err)
	}
	var res v0_1.ApplyResult
	if status == http.StatusOK {
		if err := decode.Unmarshal(raw, &res); err != nil {
			r.t.Fatalf("%s: %v", raw, err)
		}
	}
	return status, &res
}

func TestARecordIsPostedToTheCodeAndAnOlderOneIsStaleAcrossARestart(t *testing.T) {
	r := newRig(t)
	code := newStub(t)
	sc := r.start(r.args(flags.Push, "--connector", code.address())...)
	k := r.pairPush(sc)

	status, res := r.push(sc, k, connID, switchRecord("p1", 5))
	if status != http.StatusOK || res.Outcome != decode.OutcomeApplied || res.AppliedGeneration != 5 || res.BegunGeneration != 5 || res.ConnectionId != connID {
		t.Fatalf("%d %+v", status, res)
	}
	if got := code.posted(); len(got) != 1 || !strings.Contains(got[0], `"generation":"5"`) {
		t.Fatalf("%v", got)
	}
	// The record the code was posted carries no field of the signed envelope.
	var body map[string]any
	_ = json.Unmarshal([]byte(code.posted()[0]), &body)
	for _, name := range []string{"protocol_version", "connection_id", "op", "in_reply_to"} {
		if _, ok := body[name]; ok {
			t.Errorf("%s reached the connector's code", name)
		}
	}

	// A restart keeps the generations: generation 4 is stale and reaches no code.
	sc.Close()
	sc = r.start(r.args(flags.Push, "--connector", code.address())...)
	status, res = r.push(sc, k, connID, switchRecord("p1", 4))
	if status != http.StatusOK || res.Outcome != decode.OutcomeStale || res.BegunGeneration != 5 {
		t.Fatalf("%d %+v", status, res)
	}
	if len(code.posted()) != 1 {
		t.Errorf("a stale record reached the code: %v", code.posted())
	}
}

func TestARecordForTheReservedPersonStaysInTheSidecar(t *testing.T) {
	r := newRig(t)
	code := newStub(t)
	sc := r.start(r.args(flags.Push, "--connector", code.address())...)
	k := r.pairPush(sc)
	status, res := r.push(sc, k, connID, switchRecord("reserved-test-person", 1))
	if status != http.StatusOK || res.Outcome != decode.OutcomeApplied || len(res.Entitlements) != 1 || res.Entitlements[0].Granted == nil || !*res.Entitlements[0].Granted {
		t.Fatalf("%d %+v", status, res)
	}
	if len(code.posted()) != 0 {
		t.Errorf("%v", code.posted())
	}
}

func TestASecondSidecarOnTheStoreAnotherHoldsRefusesToStartAndNamesTheStore(t *testing.T) {
	r := newRig(t)
	r.start(r.args(flags.Push)...)
	_, err := sidecar.Start(context.Background(), r.options(r.args(flags.Push)))
	if err == nil || !strings.Contains(err.Error(), r.store) || !strings.Contains(err.Error(), "stop the old process") {
		t.Fatalf("%v", err)
	}
}

func TestAStoreIsFreeAgainOnceTheSidecarThatHeldItIsClosed(t *testing.T) {
	r := newRig(t)
	sc := r.start(r.args(flags.Push)...)
	sc.Close()
	sc2, err := sidecar.Start(context.Background(), r.options(r.args(flags.Push)))
	if err != nil {
		t.Fatalf("%v", err)
	}
	sc2.Close()
}

func TestASidecarPairedToASecondConnectionAppliesNothingOfTheFirst(t *testing.T) {
	r := newRig(t)
	code := newStub(t)
	sc := r.start(r.args(flags.Push, "--connector", code.address())...)
	k := r.pairPush(sc)
	if status, res := r.push(sc, k, connID, switchRecord("p1", 7)); status != http.StatusOK || res.Outcome != decode.OutcomeApplied {
		t.Fatalf("%d %+v", status, res)
	}
	sc.Close()

	// Paired again onto another connection identifier.
	sc = r.start(r.args(flags.Push, "--repair", "--connector", code.address())...)
	if _, v, raw := getJSON(t, http.MethodPost, localURL(sc, "/pairing")); v.State != "live" {
		t.Fatalf("%s", raw)
	}
	derived, err := pairing.DeriveKey(r.secret, otherConnID)
	if err != nil {
		t.Fatal(err)
	}
	proof := pairing.CallerProof(derived, k.pub, otherConnID)
	status, _, raw, err := r.console.Call(context.Background(), pushURL(sc, "/connectors/pair"), otherConnID, k.priv,
		testconsole.PairBody(otherConnID, pairing.EncodeKey(k.pub), proof, r.console.Base()))
	if err != nil || status != http.StatusOK || !strings.Contains(string(raw), "paired") {
		t.Fatalf("pairing the second connection: %d %v %s", status, err, raw)
	}
	eventually(t, "the second connection to be kept", func() bool {
		s, _ := store.Peek(r.store)
		id, _ := s.Active()
		return id == otherConnID
	})

	before := len(code.posted())
	// A record of the first connection is refused and applied by nothing.
	status, res := r.push(sc, k, connID, switchRecord("p1", 8))
	if status == http.StatusOK && res.Outcome == decode.OutcomeApplied {
		t.Errorf("a record of the first connection was applied: %+v", res)
	}
	if len(code.posted()) != before {
		t.Errorf("a record of the first connection reached the code: %v", code.posted())
	}
	// The second connection starts from nothing: generation 2 is not stale there.
	status, res = r.push(sc, k, otherConnID, switchRecord("p1", 2))
	if status != http.StatusOK || res.Outcome != decode.OutcomeApplied || res.AppliedGeneration != 2 {
		t.Fatalf("%d %+v", status, res)
	}
	// And the first connection's generation is kept untouched in the store.
	s, _ := store.Peek(r.store)
	if st, _ := s.Recipients(connID).Load(context.Background(), keyOf("p1")); st.Begun != 7 {
		t.Errorf("%+v", st)
	}
}

func keyOf(id string) applyloop.Key { return applyloop.Key{Kind: "person", ID: id} }

// reservedRecord is a record for the reserved person with a switch.
func reservedRecord(generation int64, on bool) *v0_1.Record {
	r := switchRecord("reserved-test-person", generation)
	r.Entitlements[0].Granted = &on
	return r
}

// The connector's code is given each entry as the specification reads it: a limit below
// 0 is a limit of 0 with no step, and a switch carries `granted` either way.
func TestTheCodeIsGivenEntriesAsTheSpecificationReadsThem(t *testing.T) {
	r := newRig(t)
	r.writeManifest(strings.Replace(manifestBody("0.1", ""), `"kind": "switch", "while_off": "Read-only."}]`,
		`"kind": "switch", "while_off": "Read-only."},
  {"key": "refapp_sites", "display_name": "Sites", "recipient": "person", "kind": "limit", "unit": "sites", "enforced_by": "application", "order": "least_recently_used",
   "steps": [{"id": "read_only", "does": "restrict", "sentence": "Sites stay online."}]}]`, 1))
	code := newStub(t)
	sc := r.start(r.args(flags.Push, "--connector", code.address())...)
	k := r.pairPush(sc)
	below := int64(-1)
	on := true
	rec := &v0_1.Record{
		Recipient: &v0_1.Recipient{Kind: "person", Id: "p9"}, Generation: 1, ContentHash: "aa", Email: "p9@example.org",
		Entitlements: []*v0_1.Entry{
			{Kind: "switch", Key: "refapp_editing", Granted: &on},
			{Kind: "limit", Key: "refapp_sites", Limit: &below, OverLimit: "step", Step: "read_only"},
		},
	}
	if status, res := r.push(sc, k, connID, rec); status != http.StatusOK || res.Outcome != decode.OutcomeApplied {
		t.Fatalf("%d %+v", status, res)
	}
	var body struct {
		Entitlements []map[string]any `json:"entitlements"`
	}
	if err := json.Unmarshal([]byte(code.posted()[0]), &body); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range body.Entitlements {
		if e["key"] == "refapp_sites" {
			found = true
			if e["limit"] != "0" || e["step"] != nil || e["over_limit"] != "keep" {
				t.Errorf("the limit below 0 reached the code as %v", e)
			}
		}
	}
	if !found {
		t.Errorf("the limit entry did not reach the code: %s", code.posted()[0])
	}
}
