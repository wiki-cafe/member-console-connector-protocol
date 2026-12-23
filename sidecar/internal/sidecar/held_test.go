// SPDX-License-Identifier: Apache-2.0

package sidecar_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sidecar/internal/flags"
	"membcons.dev/connector/sidecar/internal/store"
)

// realCode is a connector's code that links an account only for a record that holds something.
type realCode struct {
	srv    *httptest.Server
	mu     sync.Mutex
	linked map[string]bool
	on     map[string]bool
	log    []string
}

func newRealCode(t *testing.T) *realCode {
	c := &realCode{linked: map[string]bool{}, on: map[string]bool{}}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		c.mu.Lock()
		defer c.mu.Unlock()
		if r.URL.Path != "/records" {
			_, _ = w.Write([]byte(`{}`))
			return
		}
		var rec v0_1.Record
		_ = decode.Unmarshal(raw, &rec)
		id, granted := rec.Recipient.Id, false
		for _, e := range rec.Entitlements {
			granted = granted || e.GetGranted()
		}
		c.log = append(c.log, id+" generation "+itoa(rec.Generation)+" granted "+map[bool]string{true: "true", false: "false"}[granted])
		if granted {
			c.linked[id] = true
		}
		if !c.linked[id] {
			_, _ = w.Write([]byte(`{"outcome":"unlinked"}`))
			return
		}
		c.on[id] = granted
		_, _ = w.Write([]byte(`{"outcome":"applied"}`))
	}))
	t.Cleanup(c.srv.Close)
	return c
}

func itoa(n int64) string { return string(rune('0'+n/10)) + string(rune('0'+n%10)) }

func offRecord(id string, g int64) *v0_1.Record {
	r := switchRecord(id, g)
	off := false
	r.Entitlements[0].Granted = &off
	return r
}

// A person is switched off while a sidecar that lost its store (or was just paired) reads
// the pages: the feed brings generation 18 off, answered unlinked; the held page then
// carries generation 17 on.
func TestASwitchOffFromTheFeedIsNotUndoneByAHeldPageOfTheFullRead(t *testing.T) {
	r := newRig(t)
	cd := newRealCode(t)
	r.console.SetPages("p0", []*v0_1.Record{switchRecord("ann", 17)}, []*v0_1.Record{switchRecord("bob", 1)})
	r.console.SetFeed(applyItem("R-18", offRecord("ann", 18)))
	r.console.DelayRecords(500 * time.Millisecond)
	r.console.SetConnectorKey(r.sidecarKey())
	r.pullStart("--connector", cd.srv.Listener.Addr().String())
	eventually(t, "the feed's answer", func() bool { return r.answered("R-18") != nil })
	eventually(t, "the end of the read", func() bool { cd.mu.Lock(); defer cd.mu.Unlock(); return cd.on["bob"] })
	time.Sleep(100 * time.Millisecond)
	cd.mu.Lock()
	defer cd.mu.Unlock()
	if cd.on["ann"] {
		t.Errorf("ann is switched off at the console (generation 18, answered %s) and has access:\n%s", r.answered("R-18").Outcome, strings.Join(cd.log, "\n"))
	}
}

type only500 struct {
	next   http.RoundTripper
	status int
	id     string
	mu     sync.Mutex
	n      int
}

func (o *only500) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.HasSuffix(req.URL.Path, "/connectors/feed/answers") {
		b, _ := io.ReadAll(req.Body)
		req.Body = io.NopCloser(bytes.NewReader(b))
		if bytes.Contains(b, []byte(`"in_reply_to":"`+o.id+`"`)) {
			o.mu.Lock()
			o.n++
			o.mu.Unlock()
			return &http.Response{StatusCode: o.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
		}
	}
	return o.next.RoundTrip(req)
}

// One answer the console, or something in front of it, does not take with a status such as
// 500, 403 or 413 stops every later item, a cut-off among them.
func TestAnAnswerThatIsNotTakenHoldsUpNoLaterItem(t *testing.T) {
	for _, status := range []int{400, 403, 413, 500} {
		r := newRig(t)
		cd := newRealCode(t)
		r.console.SetPages("p0", []*v0_1.Record{switchRecord("bob", 1)})
		r.console.SetFeed(applyItem("BAD-1", switchRecord("cyn", 1)), applyItem("R-2", offRecord("bob", 2)))
		tr := &only500{next: r.console.HTTP.Transport, status: status, id: "BAD-1"}
		hc := *r.console.HTTP
		hc.Transport = tr
		r.console.HTTP = &hc
		r.console.SetConnectorKey(r.sidecarKey())
		r.pullStart("--connector", cd.srv.Listener.Addr().String())
		eventually(t, "bob on or answered", func() bool { tr.mu.Lock(); defer tr.mu.Unlock(); return tr.n > 0 })
		time.Sleep(700 * time.Millisecond)
		tr.mu.Lock()
		n := tr.n
		tr.mu.Unlock()
		if r.answered("R-2") == nil {
			t.Errorf("%d: bob's cut-off was never carried out; the refused answer was sent %d times", status, n)
		}
	}
}

// The first proof verifies and the store cannot be written once; the console repeats its call.
func TestAPairingTheStoreCouldNotKeepIsKeptWhenTheCallIsRepeated(t *testing.T) {
	r := newRig(t)
	sc := r.start(r.args(flags.Push)...)
	getJSON(t, http.MethodPost, localURL(sc, "/pairing"))
	k := r.consoleKey()
	r.console.SetConnectorKey(r.sidecarKey())
	if err := os.Chmod(r.dir, 0o500); err != nil {
		t.Fatal(err)
	}
	st, res := r.callPair(sc, k, k.proof(t, r.secret), r.console.Base())
	t.Logf("the store cannot be written: %d %v", st, res)
	_ = os.Chmod(r.dir, 0o700)
	st, res = r.callPair(sc, k, k.proof(t, r.secret), r.console.Base())
	s, _ := store.Peek(r.store)
	c, _ := s.Connection(connID)
	if res != nil && res.Outcome == decode.PairPaired && len(c.ConsoleKeys) == 0 {
		t.Errorf("the repeat is answered %d %s and the store holds no pairing", st, res.Outcome)
	}
	st, ans := r.push(sc, k, connID, switchRecord("p1", 1))
	t.Logf("a record after it: %d %+v", st, ans)
}

// The console still sends records under the approved manifest, which has a key the file
// dropped; the sidecar's store is new.
func TestAKeyTheFileDroppedIsPostedOffOnceARecordListedIt(t *testing.T) {
	r := newRig(t)
	code := newStub(t)
	sc := r.start(r.args(flags.Push, "--connector", code.address())...)
	k := r.pairPush(sc)
	rec := switchRecord("p1", 1)
	on := true
	rec.Entitlements = append(rec.Entitlements, &v0_1.Entry{Kind: "switch", Key: "refapp_old", Granted: &on})
	r.push(sc, k, connID, rec)
	r.push(sc, k, connID, switchRecord("p1", 2))
	got := code.posted()
	if len(got) != 2 || !strings.Contains(got[1], `"refapp_old"`) {
		t.Errorf("the record that omits refapp_old was posted without an off entry for it:\n%s", strings.Join(got, "\n"))
	}
}
