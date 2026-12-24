// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A request of the console that got no answer says what was asked and how long the suite
// waited, under each transport; under pull there is no HTTP status to name.
func TestAnAnswerThatDidNotComeSaysWhatWasAskedAndHowLongTheSuiteWaited(t *testing.T) {
	t.Run("pull", func(t *testing.T) {
		t.Parallel()
		tc := &T{Ctx: context.Background(), Console: newPullPeer(t).c, Config: Config{Transport: Pull}}
		_, err := tc.ReadBack("", 20)
		// The console's peer polls no feed, so that the item is never fetched.
		const want = "did not fetch from the feed, within 15s, the item that carries a read-back page of up to 20 recipients"
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "status 0") {
			t.Errorf("%v, want %q", err, want)
		}
	})
	t.Run("push", func(t *testing.T) {
		t.Parallel()
		release := make(chan struct{})
		srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
		t.Cleanup(srv.Close)
		t.Cleanup(func() { close(release) })
		console := newPullPeer(t).c
		push, err := NewPusher(console, srv.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		push.client = srv.Client()
		push.client.Timeout = 100 * time.Millisecond
		tc := &T{Ctx: context.Background(), Console: console, Push: push, Config: Config{Transport: Push}}
		_, err = tc.ReadBack("", 20)
		const want = "no answer within 100ms"
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want %q", err, want)
		}
	})
}

// What came in place of an answer is named: a refusal is not called no answer, under pull an
// answer the console refused and an item never fetched are not called silence, and an address
// that was never reached is not a connector that gave no answer.
func TestWhatCameInPlaceOfAnAnswerIsNamed(t *testing.T) {
	tc := &T{Console: &Console{}}
	for _, row := range []struct {
		rep  Reply
		want string
	}{
		{Reply{Status: http.StatusBadRequest}, "refused a record with HTTP status 400"},
		{Reply{Status: http.StatusUnauthorized}, "refused a record with HTTP status 401"},
		{Reply{Status: http.StatusRequestEntityTooLarge}, "refused a record with HTTP status 413"},
		{Reply{Status: http.StatusServiceUnavailable}, "HTTP status 503, which is no answer"},
		{Reply{refusedAnswer: http.StatusBadRequest}, "the console refused the connector's answer to a record with HTTP status 400"},
		{Reply{unfetched: true}, "did not fetch from the feed"},
		{Reply{}, "gave no answer within 15s to a record"},
	} {
		if err := tc.noAnswer(&row.rep, "a record", patience); !strings.Contains(err.Error(), row.want) {
			t.Errorf("%v, want %q", err, row.want)
		}
	}
	t.Run("never reached", func(t *testing.T) {
		console := newPullPeer(t).c
		push, err := NewPusher(console, "https://192.0.2.1", nil)
		if err != nil {
			t.Fatal(err)
		}
		push.client = &http.Client{Timeout: time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: ctx.Err()}
		}}}
		tc := &T{Ctx: context.Background(), Console: console, Push: push, Config: Config{Transport: Push}}
		if _, err = tc.ReadBack("", 20); err == nil || !strings.Contains(err.Error(), "could not be reached") {
			t.Errorf("%v", err)
		}
	})
}
