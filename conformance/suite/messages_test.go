// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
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
		const want = "no answer within 15s to a read-back page of up to 20 recipients"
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
