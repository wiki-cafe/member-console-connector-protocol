// SPDX-License-Identifier: Apache-2.0

package sidecar_test

import (
	"bytes"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/retry"
	"membcons.dev/connector/sidecar/internal/flags"
	"membcons.dev/connector/sidecar/internal/store"
)

// ownKey reads the key of the connection the sidecar serves, from the store file.
func (r *rig) ownKey() []byte {
	r.t.Helper()
	s, err := store.Peek(r.store)
	if err != nil {
		r.t.Fatal(err)
	}
	id, ok := s.Active()
	if !ok {
		r.t.Fatal("the store holds no connection")
	}
	c, _ := s.Connection(id)
	return c.OwnKey
}

// waits records the waits the client asked for, and returns at once: a virtual clock.
type waits struct {
	mu    sync.Mutex
	asked [][2]time.Duration // attempt, Retry-After
}

func (w *waits) wait(attempt int, retryAfter time.Duration) time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.asked = append(w.asked, [2]time.Duration{time.Duration(attempt), retryAfter})
	return time.Millisecond
}

func (w *waits) all() [][2]time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([][2]time.Duration(nil), w.asked...)
}

// tenMinutes is how many attempts the backoff allows while a console refuses for ten
// minutes: the attempts whose least waits come to ten minutes.
func tenMinutes() int {
	n, sum := 0, time.Duration(0)
	for sum < 10*time.Minute {
		n++
		sum += retry.Floor(n, 0)
	}
	return n
}

// A console that answers 401 for ten minutes and then serves: the full read's second
// page is refused and sent again under its identifier, with the waits of the backoff
// that grow attempt by attempt, no more often than it allows; once the refusals stop the
// page is read from its cursor and the feed is read and answered, with the sidecar's key
// and store as they were.
func TestARequestRefused401ForTenMinutesIsSentAgainWithTheBackoffAndResumes(t *testing.T) {
	r := newRig(t)
	w := &waits{}
	r.wait = w.wait
	cd := newCode(t)
	r.console.SetPages("p0", []*v0_1.Record{switchRecord("p1", 1)}, []*v0_1.Record{switchRecord("p2", 1)})
	r.console.SetFeed(applyItem("R1-1", switchRecord("p3", 1)))
	n := tenMinutes()
	statuses := []int{0}
	for i := 0; i < n; i++ {
		statuses = append(statuses, 401)
	}
	r.console.RefuseWith("", statuses...)
	r.pullWith(cd)
	eventually(t, "the pairing", func() bool { return len(r.console.Events()) > 0 })
	key := r.ownKey()
	eventually(t, "the feed's item answered", func() bool { return r.answered("R1-1") != nil })

	// The full read's second page and the feed's poll, which run at once, are each refused
	// and each sent again under its own identifier.
	ids := map[string]string{}
	count := 0
	for _, e := range r.console.Events() {
		if !strings.HasPrefix(e, "refused:401:") {
			continue
		}
		count++
		f := strings.Split(strings.TrimPrefix(e, "refused:401:"), ":")
		if prev, ok := ids[f[0]]; ok && prev != f[1] {
			t.Fatalf("a refused request to %s was sent again under another identifier: %v", f[0], r.console.Events())
		}
		ids[f[0]] = f[1]
	}
	if count != n {
		t.Fatalf("%d refusals, not %d", count, n)
	}
	// Each refused request asked for the wait of its next attempt: its count never began
	// again, so the waits grow to the cap as the backoff allows and no faster.
	first := 0
	for _, a := range w.all() {
		if a[0] == 1 {
			first++
		}
	}
	if first > len(ids) {
		t.Fatalf("the waits began again from the first attempt %d times, for %d requests: %v", first, len(ids), w.all())
	}
	// The page was read from its cursor once the refusals stopped.
	served := false
	for _, e := range r.console.Events() {
		served = served || e == "records:c1"
	}
	if !served {
		t.Errorf("the second page was not read from its cursor: %v", r.console.Events())
	}
	if !bytes.Equal(r.ownKey(), key) {
		t.Error("the sidecar's key changed")
	}
	for _, line := range []string{"refused with HTTP status 401"} {
		if !strings.Contains(r.shown.all(), line) {
			t.Errorf("the operator was not shown %q: %s", line, r.shown.all())
		}
	}
}

// An announcement refused with 401 is kept and sent again, under its identifier, until
// the refusals stop, with the sidecar's key unchanged; one refused with 413, its body
// within the bound, is shown with its size and sent again at the backoff's cap of five
// minutes.
func TestARefusedAnnouncementIsSentAgainAndA413AtTheCap(t *testing.T) {
	for _, status := range []int{401, 413} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			r := newRig(t)
			w := &waits{}
			r.wait = w.wait
			sc := r.start(r.args(flags.Push)...)
			r.pairPush(sc)
			eventually(t, "the first announcement", func() bool { return len(r.console.Announces()) == 1 })
			sc.Close()
			key := r.ownKey()
			r.console.RefuseFirst, r.console.RefuseStatus = 3, status
			r.start(r.args(flags.Push)...)
			eventually(t, "the announcement after the refusals", func() bool { return len(r.console.Announces()) == 2 })
			if !bytes.Equal(r.ownKey(), key) {
				t.Error("the sidecar's key changed")
			}
			if !strings.Contains(r.shown.all(), "refused with HTTP status "+strconv.Itoa(status)) {
				t.Errorf("the refusal was not shown: %s", r.shown.all())
			}
			capped := 0
			for _, a := range w.all() {
				if a[1] == retry.MaxWait {
					capped++
				}
			}
			if status == 413 && (capped != 3 || !strings.Contains(r.shown.all(), "for a body of")) {
				t.Errorf("%d waits at the cap after three 413s: %v; shown %s", capped, w.all(), r.shown.all())
			}
			if status == 401 && capped != 0 {
				t.Errorf("a 401 was met at the cap: %v", w.all())
			}
		})
	}
}
