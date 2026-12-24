// SPDX-License-Identifier: Apache-2.0

package sidecar_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sidecar/internal/flags"
)

// queued is a connector's code in which the record of generation 1 waits, as in a queue,
// before the code takes its lock, and which keeps the order in which it acted.
type queued struct {
	release chan struct{}
	arrived chan struct{}
	mu      sync.Mutex
	acted   []string
}

func (q *queued) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var body struct {
		Generation string `json:"generation"`
	}
	_ = json.Unmarshal(raw, &body)
	act, answer := "", `{"entitlements":[]}`
	switch r.URL.Path {
	case "/records":
		act, answer = "record "+body.Generation, `{"outcome":"applied"}`
		if body.Generation == "1" {
			q.arrived <- struct{}{}
			<-q.release
		}
	case "/forget":
		act, answer = "forget", `{"outcome":"forgotten"}`
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if act != "" {
		q.acted = append(q.acted, act)
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(answer))
}

func (q *queued) order() []string {
	q.mu.Lock()
	defer q.mu.Unlock()
	return slices.Clone(q.acted)
}

// A console that hangs up on a push ends no call to the code: the recipient stays locked
// until the code has answered, so that a newer record or a forget is not posted before an
// older record that the code has yet to carry out.
func TestAConsoleThatHangsUpDoesNotLetALaterCallPassAnOlderRecord(t *testing.T) {
	for name, then := range map[string]struct {
		call func(r *rig, url string, k pairKey) (int, []byte, error)
		want []string
	}{
		"a newer record": {func(r *rig, url string, k pairKey) (int, []byte, error) {
			rec := switchRecord("p1", 2)
			off := false
			rec.Entitlements[0].Granted = &off
			status, _, raw, err := r.console.Call(context.Background(), url+"/connectors/apply", connID, k.priv,
				&v0_1.Apply{ProtocolVersion: v0_1.Version, ConnectionId: connID, Op: decode.OpApply, Record: rec})
			return status, raw, err
		}, []string{"record 1", "record 2"}},
		"a forget": {func(r *rig, url string, k pairKey) (int, []byte, error) {
			status, _, raw, err := r.console.Call(context.Background(), url+"/connectors/forget", connID, k.priv,
				&v0_1.Forget{ProtocolVersion: v0_1.Version, ConnectionId: connID, Op: decode.OpForget,
					Recipient: &v0_1.Recipient{Kind: "person", Id: "p1"}})
			return status, raw, err
		}, []string{"record 1", "forget"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			code := &queued{release: make(chan struct{}), arrived: make(chan struct{}, 1)}
			srv := httptest.NewServer(code)
			defer srv.Close()
			sc := r.start(r.args(flags.Push, "--connector", srv.Listener.Addr().String())...)
			k := r.pairPush(sc)

			// The console's push timeout.
			ctx, hangUp := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer hangUp()
			_, _, _, err := r.console.Call(ctx, pushURL(sc, "/connectors/apply"), connID, k.priv,
				&v0_1.Apply{ProtocolVersion: v0_1.Version, ConnectionId: connID, Op: decode.OpApply, Record: switchRecord("p1", 1)})
			if err == nil {
				t.Fatal("the first push was answered")
			}
			<-code.arrived
			later := make(chan int, 1)
			go func() {
				status, raw, err := then.call(r, "http://"+sc.PushAddr, k)
				if err != nil {
					t.Errorf("%v %s", err, raw)
				}
				later <- status
			}()
			time.Sleep(300 * time.Millisecond)
			close(code.release)
			if status := <-later; status != http.StatusOK {
				t.Errorf("the later call: %d", status)
			}
			eventually(t, "both", func() bool { return len(code.order()) == 2 })
			if got := code.order(); !slices.Equal(got, then.want) {
				t.Errorf("the code acted in the order %v, want %v", got, then.want)
			}
		})
	}
}
