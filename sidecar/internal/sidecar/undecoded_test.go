// SPDX-License-Identifier: Apache-2.0

package sidecar_test

import (
	"bytes"
	"crypto/ed25519"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/sidecar/internal/flags"
	"membcons.dev/connector/sidecar/internal/store"
	"membcons.dev/connector/sign"
)

type rewrite struct {
	next http.RoundTripper
	key  ed25519.PrivateKey
	path string
	f    func([]byte) []byte
	mu   sync.Mutex
	n    int
}

func (o *rewrite) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := o.next.RoundTrip(req)
	if err != nil || !strings.HasSuffix(req.URL.Path, o.path) || resp.StatusCode != 200 {
		return resp, err
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	o.mu.Lock()
	o.n++
	o.mu.Unlock()
	b = o.f(b)
	h, err := sign.SignMessage([]ed25519.PrivateKey{o.key}, connID, resp.Header.Get("webhook-id"), time.Now(), b)
	if err != nil {
		return nil, err
	}
	resp.Header.Set("webhook-timestamp", h.Timestamp)
	resp.Header.Set("webhook-signature", h.Signature)
	resp.Header.Del("Content-Length")
	resp.ContentLength = int64(len(b))
	resp.Body = io.NopCloser(bytes.NewReader(b))
	return resp, nil
}

func (r *rig) through(path string, f func([]byte) []byte) *rewrite {
	tr := &rewrite{next: r.console.HTTP.Transport, key: r.console.Key, path: path, f: f}
	hc := *r.console.HTTP
	hc.Transport = tr
	r.console.HTTP = &hc
	return tr
}

func TestAPageThatDoesNotDecodeIsAskedForAgain(t *testing.T) {
	r := newRig(t)
	cd := newRealCode(t)
	r.console.SetPages("p0", []*v0_1.Record{switchRecord("bob", 1)})
	first := true
	r.through("/connectors/records", func(b []byte) []byte {
		if first {
			first = false
			return bytes.Replace(b, []byte(`"generation":"1"`), []byte(`"generation":true`), 1)
		}
		return b
	})
	r.console.SetConnectorKey(r.sidecarKey())
	r.pullStart("--connector", cd.srv.Listener.Addr().String())
	time.Sleep(1500 * time.Millisecond)
	cd.mu.Lock()
	defer cd.mu.Unlock()
	if !cd.on["bob"] {
		t.Errorf("one page that did not decode, and the records are never read again: %s", r.shown.all())
	}
}

func TestTheFeedIsReadWhileTheFirstPageDoesNotDecode(t *testing.T) {
	r := newRig(t)
	cd := newRealCode(t)
	r.console.SetPages("p0", []*v0_1.Record{switchRecord("amy", 1)})
	r.console.SetFeed(applyItem("X-1", switchRecord("bob", 1)))
	r.through("/connectors/records", func(b []byte) []byte {
		return bytes.Replace(b, []byte(`"generation":"1"`), []byte(`"generation":true`), 1)
	})
	r.console.SetConnectorKey(r.sidecarKey())
	r.pullStart("--connector", cd.srv.Listener.Addr().String())
	eventually(t, "the feed item carried out while no page decodes", func() bool {
		cd.mu.Lock()
		defer cd.mu.Unlock()
		return cd.on["bob"]
	})
}

func TestAFeedAnswerThatDoesNotDecodeIsAskedForAfterTheBackoff(t *testing.T) {
	r := newRig(t)
	waited := 0
	var mu sync.Mutex
	r.wait = func(a int, _ time.Duration) time.Duration { mu.Lock(); waited++; mu.Unlock(); return time.Second }
	cd := newRealCode(t)
	r.console.SetPages("p0")
	r.console.SetFeed(applyItem("X-1", switchRecord("bob", 1)))
	tr := r.through("/connectors/feed", func(b []byte) []byte {
		return bytes.Replace(b, []byte(`"generation":"1"`), []byte(`"generation":true`), 1)
	})
	r.console.SetConnectorKey(r.sidecarKey())
	r.pullStart("--connector", cd.srv.Listener.Addr().String())
	time.Sleep(time.Second)
	mu.Lock()
	defer mu.Unlock()
	if waited == 0 {
		t.Errorf("%d polls in a second and no wait of the backoff", tr.n)
	}
}

func TestAKeyDroppedForASecondOneStaysDroppedThoughTheStoreCouldNotBeWritten(t *testing.T) {
	r := newRig(t)
	sc := r.start(r.args(flags.Push)...)
	k := r.pairPush(sc)
	eventually(t, "the read", func() bool { s, _ := store.Peek(r.store); c, _ := s.Connection(connID); return c.Read })
	other := newPairKey(t)
	_ = os.Chmod(r.dir, 0o500)
	st, res := r.callPair(sc, other, other.proof(t, r.secret), r.console.Base())
	t.Logf("%d %v", st, res)
	_ = os.Chmod(r.dir, 0o700)
	st, res = r.callPair(sc, other, other.proof(t, r.secret), r.console.Base())
	t.Logf("repeat %d %v", st, res)
	sc.Close()
	s, _ := store.Peek(r.store)
	c, _ := s.Connection(connID)
	if len(c.ConsoleKeys) != 0 {
		t.Errorf("the console key two keys proved the code of is kept: a restart accepts it again")
	}
	_ = k
}
