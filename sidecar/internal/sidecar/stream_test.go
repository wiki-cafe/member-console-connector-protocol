// SPDX-License-Identifier: Apache-2.0

package sidecar_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sidecar/internal/flags"
	"membcons.dev/connector/sidecar/internal/sidecar"
)

// code is a connector's code that answers each path as the test sets it.
type code struct {
	srv    *httptest.Server
	mu     sync.Mutex
	counts string
	forget string
	posted map[string][]string
	// gate, when set, holds every request to /records until it is closed or the sidecar
	// gives the request up.
	gate chan struct{}
}

func newCode(t *testing.T) *code {
	t.Helper()
	c := &code{counts: `{}`, forget: `{"outcome":"forgotten"}`, posted: map[string][]string{}}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.posted[r.URL.Path] = append(c.posted[r.URL.Path], string(raw))
		counts, forget, gate := c.counts, c.forget, c.gate
		c.mu.Unlock()
		if r.URL.Path == "/records" && gate != nil {
			select {
			case <-gate:
			case <-r.Context().Done():
			}
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/counts":
			_, _ = w.Write([]byte(counts))
		case "/forget":
			if forget == "" {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(forget))
		default:
			_, _ = w.Write([]byte(`{"outcome":"applied"}`))
		}
	}))
	t.Cleanup(c.srv.Close)
	return c
}

func (c *code) address() string { return c.srv.Listener.Addr().String() }

func (c *code) count(path string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.posted[path])
}

// hold makes the code hold every request to /records until release.
func (c *code) hold() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gate = make(chan struct{})
}

// release answers the requests held and every one after.
func (c *code) release() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gate != nil {
		close(c.gate)
		c.gate = nil
	}
}

func (c *code) set(counts, forget string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.counts, c.forget = counts, forget
}

// readBack makes the console's read-back call to a push sidecar.
func (r *rig) readBack(sc *sidecar.Sidecar, k pairKey, cursor string, limit int32) (int, *v0_1.ReadBackResult) {
	r.t.Helper()
	status, _, raw, err := r.console.Call(context.Background(), pushURL(sc, "/connectors/read_back"), connID, k.priv,
		&v0_1.ReadBack{ProtocolVersion: v0_1.Version, ConnectionId: connID, Op: decode.OpReadBack, Cursor: cursor, Limit: limit})
	if err != nil {
		r.t.Fatal(err)
	}
	var res v0_1.ReadBackResult
	if status == http.StatusOK {
		if err := decode.Unmarshal(raw, &res); err != nil {
			r.t.Fatalf("%s: %v", raw, err)
		}
	}
	return status, &res
}

func (r *rig) forget(sc *sidecar.Sidecar, k pairKey, id string) (int, *v0_1.ForgetResult) {
	r.t.Helper()
	status, _, raw, err := r.console.Call(context.Background(), pushURL(sc, "/connectors/forget"), connID, k.priv,
		&v0_1.Forget{ProtocolVersion: v0_1.Version, ConnectionId: connID, Op: decode.OpForget, Recipient: &v0_1.Recipient{Kind: "person", Id: id}})
	if err != nil {
		r.t.Fatal(err)
	}
	var res v0_1.ForgetResult
	if status == http.StatusOK {
		if err := decode.Unmarshal(raw, &res); err != nil {
			r.t.Fatalf("%s: %v", raw, err)
		}
	}
	return status, &res
}

func TestAReadBackPassesCountsThroughAndLeavesOutOneTheCodeDidNotGive(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	sc := r.start(r.args(flags.Push, "--connector", cd.address())...)
	k := r.pairPush(sc)
	if status, res := r.push(sc, k, connID, switchRecord("p1", 1)); status != http.StatusOK || res.Outcome != decode.OutcomeApplied {
		t.Fatalf("%d %+v", status, res)
	}

	// A switch that is off is passed on as false.
	cd.set(`{"entitlements":[{"key":"refapp_editing","granted":false}]}`, "")
	_, res := r.readBack(sc, k, "", 10)
	if len(res.Items) != 1 || len(res.Items[0].Entitlements) != 1 || res.Items[0].Entitlements[0].Granted == nil || *res.Items[0].Entitlements[0].Granted {
		t.Fatalf("%+v", res)
	}
	if cd.count("/counts") != 1 {
		t.Errorf("the code was asked %d times", cd.count("/counts"))
	}
	// A value the code left out is absent, not false.
	cd.set(`{"entitlements":[{"key":"refapp_editing"}]}`, "")
	_, res = r.readBack(sc, k, "", 10)
	if len(res.Items) != 1 || res.Items[0].Entitlements[0].Granted != nil {
		t.Errorf("a granted the code left out was supplied: %+v", res.Items[0].Entitlements[0])
	}
	if res.NextCursor != "" {
		t.Errorf("the last page names a next cursor %q", res.NextCursor)
	}
}

func TestAReadBackOfMoreRecipientsThanTheLimitIsPagedWithACursorOfItsOwn(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	sc := r.start(r.args(flags.Push, "--connector", cd.address())...)
	k := r.pairPush(sc)
	for i, id := range []string{"p1", "p2", "p3"} {
		if status, res := r.push(sc, k, connID, switchRecord(id, int64(i+1))); status != http.StatusOK || res.Outcome != decode.OutcomeApplied {
			t.Fatalf("%d %+v", status, res)
		}
	}
	seen := map[string]bool{}
	cursor, pages := "", 0
	for {
		status, res := r.readBack(sc, k, cursor, 2)
		if status != http.StatusOK || len(res.Items) > 2 {
			t.Fatalf("%d %+v", status, res)
		}
		for _, it := range res.Items {
			seen[it.Recipient.Id] = true
		}
		pages++
		if res.NextCursor == "" {
			break
		}
		if strings.ContainsAny(res.NextCursor, "=+/") {
			t.Errorf("the cursor is outside the cursor alphabet: %q", res.NextCursor)
		}
		cursor = res.NextCursor
		if pages > 5 {
			t.Fatal("no last page")
		}
	}
	if pages != 2 || len(seen) != 3 {
		t.Errorf("%d pages, %v", pages, seen)
	}
}

func TestAForgetAnswersForgottenOnlyOnceTheCodeFinishedAndLaterRecordsAreNotApplied(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	sc := r.start(r.args(flags.Push, "--connector", cd.address())...)
	k := r.pairPush(sc)
	r.push(sc, k, connID, switchRecord("p1", 1))

	// The code has not finished: no answer, so the console sends the forget again.
	cd.set(`{}`, `{"outcome":"pending"}`)
	if status, _ := r.forget(sc, k, "p1"); status != http.StatusServiceUnavailable {
		t.Errorf("an unfinished forget was answered %d", status)
	}
	cd.set(`{}`, "")
	if status, _ := r.forget(sc, k, "p1"); status != http.StatusServiceUnavailable {
		t.Errorf("a forget the code failed was answered %d", status)
	}
	// It completes.
	cd.set(`{}`, `{"outcome":"forgotten"}`)
	status, res := r.forget(sc, k, "p1")
	if status != http.StatusOK || res.Outcome != decode.OutcomeForgotten {
		t.Fatalf("%d %+v", status, res)
	}
	// A record for the identifier is answered forgotten and reaches nothing.
	before := cd.count("/records")
	status, ap := r.push(sc, k, connID, switchRecord("p1", 9))
	if status != http.StatusOK || ap.Outcome != decode.OutcomeForgotten {
		t.Fatalf("%d %+v", status, ap)
	}
	if cd.count("/records") != before {
		t.Error("a record for a forgotten identifier reached the code")
	}
	// The read-back lists nothing of it.
	if _, rb := r.readBack(sc, k, "", 10); len(rb.Items) != 0 {
		t.Errorf("%+v", rb.Items)
	}
}

func TestAPushAtAPathEndingInConnectorsOpIsHandledAsThatOperation(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	sc := r.start(r.args(flags.Push, "--connector", cd.address())...)
	k := r.pairPush(sc)

	apply := &v0_1.Apply{ProtocolVersion: v0_1.Version, ConnectionId: connID, Op: decode.OpApply, Record: switchRecord("p1", 1)}
	status, _, raw, err := r.console.Call(context.Background(), pushURL(sc, "/apps/forum/connectors/apply"), connID, k.priv, apply)
	if err != nil || status != http.StatusOK || !strings.Contains(string(raw), `"outcome":"applied"`) {
		t.Fatalf("%d %v %s", status, err, raw)
	}
	// A forget body sent to the apply path is refused and nothing is forgotten.
	forget := &v0_1.Forget{ProtocolVersion: v0_1.Version, ConnectionId: connID, Op: decode.OpForget, Recipient: &v0_1.Recipient{Kind: "person", Id: "p1"}}
	status, _, raw, err = r.console.Call(context.Background(), pushURL(sc, "/apps/forum/connectors/apply"), connID, k.priv, forget)
	if err != nil || status == http.StatusOK {
		t.Errorf("a forget body at the apply path: %d %v %s", status, err, raw)
	}
	if cd.count("/forget") != 0 {
		t.Error("the forget was carried out")
	}
	// A path that does not end in an operation of the connector is not served.
	status, _, _, _ = r.console.Call(context.Background(), pushURL(sc, "/apps/forum/connectors/other"), connID, k.priv, apply)
	if status != http.StatusNotFound {
		t.Errorf("%d", status)
	}
}

func TestAPushConsoleReachesTheSidecarOverHTTPSFromTheCertificateFiles(t *testing.T) {
	r := newRig(t)
	cd := newCode(t)
	certFile, keyFile := writePair(t, r.dir, "push")
	sc := r.start(r.args(flags.Push, "--connector", cd.address(), "--tls-cert", certFile, "--tls-key", keyFile)...)
	r.console.SetConnectorKey(r.sidecarKey())
	getJSON(t, http.MethodPost, localURL(sc, "/pairing"))
	k := r.consoleKey()
	body := pairBodyFor(k, k.proof(t, r.secret), r.console.Base())
	status, _, raw, err := r.console.Call(context.Background(), "https://"+sc.PushAddr+"/connectors/pair", connID, k.priv, body)
	if err != nil || status != http.StatusOK || !strings.Contains(string(raw), "paired") {
		t.Fatalf("%d %v %s", status, err, raw)
	}
	// Plain HTTP on the address of an HTTPS listener gets no answer.
	if resp, err := (&http.Client{Timeout: 2 * time.Second}).Post("http://"+sc.PushAddr+"/connectors/apply", "application/json", strings.NewReader("{}")); err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("plain HTTP was served on an HTTPS listener")
		}
	}
	// Announcing goes to the console the call named.
	eventually(t, "the announcement", func() bool { return len(r.console.Announces()) == 1 })
}
