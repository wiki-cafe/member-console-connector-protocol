// SPDX-License-Identifier: Apache-2.0

package retry_test

import (
	"crypto/ed25519"
	"errors"
	"net/http"
	"testing"
	"time"

	"membcons.dev/connector/protocol/v0_1/envelope"
	"membcons.dev/connector/retry"
	"membcons.dev/connector/sign"
)

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func TestNoAnswer(t *testing.T) {
	for _, c := range []struct {
		status int
		err    error
		want   bool
	}{
		{429, nil, true}, {503, nil, true}, {0, errors.New("deadline exceeded"), true},
		{200, nil, false}, {204, nil, true}, {302, nil, true}, {400, nil, true}, {401, nil, true},
		{404, nil, true}, {500, nil, true}, {502, nil, true},
	} {
		if got := retry.NoAnswer(c.status, c.err); got != c.want {
			t.Errorf("status %d err %v: %v", c.status, c.err, got)
		}
	}
}

func TestOwnWaitDoublesFromOneSecondToFiveMinutes(t *testing.T) {
	want := []time.Duration{1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300}
	for i, w := range want {
		if got := retry.OwnWait(i + 1); got != w*time.Second {
			t.Errorf("attempt %d: %v", i+1, got)
		}
	}
	if retry.OwnWait(0) != time.Second || retry.OwnWait(100000) != 5*time.Minute {
		t.Error("out of range attempts")
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		in   string
		d    time.Duration
		ok   bool
		name string
	}{
		{"2", 2 * time.Second, true, "seconds"},
		{"0", 0, true, "zero"},
		{" 120 ", 2 * time.Minute, true, "white space"},
		{"300", 5 * time.Minute, true, "five minutes"},
		{"301", 5 * time.Minute, true, "above five minutes"},
		{"86400", 5 * time.Minute, true, "a day"},
		{"99999999999999999999999", 5 * time.Minute, true, "huge"},
		{"000000000000000000007", 7 * time.Second, true, "leading zeros"},
		{"Thu, 01 Jan 2026 00:01:00 GMT", time.Minute, true, "http date"},
		{"Thu, 01 Jan 2026 02:00:00 GMT", 5 * time.Minute, true, "http date over the cap"},
		{"Wed, 31 Dec 2025 23:00:00 GMT", 0, true, "http date in the past"},
		{"", 0, false, "empty"},
		{"soon", 0, false, "word"},
		{"1.5", 0, false, "fraction"},
		{"-1", 0, false, "negative"},
		{"+5", 0, false, "plus"},
		{"5s", 0, false, "unit"},
		{"1e3", 0, false, "exponent"},
		{"2026-01-01T00:01:00Z", 0, false, "ISO date"},
	} {
		d, ok := retry.ParseRetryAfter(c.in, now)
		if d != c.d || ok != c.ok {
			t.Errorf("%s (%q): %v, %v", c.name, c.in, d, ok)
		}
	}
}

// A Retry-After of 2 under a fourth attempt's own wait of 8 seconds: no sooner than
// 4 seconds after the answer.
func TestShortRetryAfterUnderALongerBackoff(t *testing.T) {
	ra, _ := retry.ParseRetryAfter("2", t0)
	if got := retry.Floor(4, ra); got != 4*time.Second {
		t.Fatalf("floor %v", got)
	}
	for _, j := range []float64{0, 0.25, 0.999} {
		w := retry.Wait(4, ra, j)
		if w < 4*time.Second || w > 8*time.Second {
			t.Errorf("jitter %v: wait %v", j, w)
		}
		if at := retry.At(t0, 4, ra, j, nil); at.Before(t0.Add(4 * time.Second)) {
			t.Errorf("attempt at %v", at.Sub(t0))
		}
	}
}

// Retry-After of 86400 counts as five minutes, and a connector that runs on a
// schedule sends at its first run after that.
func TestLongRetryAfterCountsAsFive(t *testing.T) {
	ra, ok := retry.ParseRetryAfter("86400", t0)
	if !ok || ra != 5*time.Minute {
		t.Fatalf("%v %v", ra, ok)
	}
	if got := retry.Wait(1, ra, 0.5); got != 5*time.Minute {
		t.Errorf("wait %v", got)
	}
	// Runs every 7 minutes from t0: the first run after five minutes is at 7.
	sched := retry.Every(7*time.Minute, t0)
	if at := retry.At(t0, 1, ra, 0, sched); !at.Equal(t0.Add(7 * time.Minute)) {
		t.Errorf("scheduled at %v", at.Sub(t0))
	}
	// A run exactly at five minutes is the first run after it.
	if at := retry.At(t0, 1, ra, 0, retry.Every(5*time.Minute, t0)); !at.Equal(t0.Add(5 * time.Minute)) {
		t.Errorf("scheduled at %v", at.Sub(t0))
	}
}

func TestBare503IsMetByTheOwnBackoff(t *testing.T) {
	_, ok := retry.ParseRetryAfter("", t0)
	if ok {
		t.Fatal("a missing header is absent")
	}
	for attempt := 1; attempt <= 12; attempt++ {
		own := retry.OwnWait(attempt)
		for _, j := range []float64{0, 0.5, 0.9999} {
			w := retry.Wait(attempt, 0, j)
			if w < own/2 || w > own {
				t.Errorf("attempt %d jitter %v: %v not within [%v, %v]", attempt, j, w, own/2, own)
			}
		}
	}
	if retry.Wait(1, 0, 0) < 500*time.Millisecond {
		t.Error("below half the first wait")
	}
}

// A connector that runs only every five minutes and gets no answer sends the
// request at its next run.
func TestNoAnswerForAScheduledConnector(t *testing.T) {
	sched := retry.Every(5*time.Minute, t0)
	now := t0.Add(time.Minute) // a run happened at t0, and this request got no answer at t0+1m
	r := &retry.Request{ConnectionID: "c", WebhookID: "msg_1", Attempts: 1}
	at, again := r.Next(now, 0, errors.New("deadline exceeded"), "", 0.5, sched)
	if !again || !at.Equal(t0.Add(5*time.Minute)) {
		t.Errorf("again %v at %v", again, at.Sub(t0))
	}
}

func TestOnlyAnAnswerOf200EndsARequest(t *testing.T) {
	r := &retry.Request{ConnectionID: "c", WebhookID: "msg_1", Attempts: 1}
	if _, again := r.Next(t0, 200, nil, "2", 0, nil); again {
		t.Error("200 sent again")
	}
	for _, s := range []int{204, 302, 403, 404, 429, 500, 502, 503} {
		at, again := r.Next(t0, s, nil, "2", 0, nil)
		if !again || at.Sub(t0) != 2*time.Second {
			t.Errorf("status %d: again %v after %v, want the Retry-After", s, again, at.Sub(t0))
		}
	}
}

// A 400 waits the backoff's cap, whatever the attempt and the Retry-After, and ends
// only a request that says so.
func TestA400IsSentAgainAtTheCap(t *testing.T) {
	r := &retry.Request{ConnectionID: "c", WebhookID: "msg_1", Attempts: 1}
	for _, ra := range []string{"", "2"} {
		if at, again := r.Next(t0, http.StatusBadRequest, nil, ra, 0, nil); !again || at.Sub(t0) != retry.MaxWait {
			t.Errorf("Retry-After %q: again %v after %v", ra, again, at.Sub(t0))
		}
	}
	if at, again := r.Next(t0, http.StatusBadRequest, nil, "", 0, retry.Every(7*time.Minute, t0)); !again || at.Sub(t0) != 7*time.Minute {
		t.Errorf("on a schedule: again %v after %v", again, at.Sub(t0))
	}
	r.EndsOn400 = true
	if _, again := r.Next(t0, http.StatusBadRequest, nil, "", 0, nil); again {
		t.Error("a request that ends on 400 is sent again")
	}
}

// A request refused with 401 is sent again with the wait of one that got no answer, its
// own wait doubling from one second to five minutes; a refusal never ends a key.
func TestARequestRefused401IsSentAgainWithTheOwnBackoff(t *testing.T) {
	r := &retry.Request{ConnectionID: "c", WebhookID: "msg_1", Body: []byte("{}")}
	for attempt := 1; attempt <= 10; attempt++ {
		r.Attempts = attempt
		at, again := r.Next(t0, http.StatusUnauthorized, nil, "", 0, nil)
		if !again || at.Sub(t0) != retry.OwnWait(attempt)/2 {
			t.Errorf("attempt %d: again %v after %v, want %v", attempt, again, at.Sub(t0), retry.OwnWait(attempt)/2)
		}
	}
	if !retry.Refused(401) || retry.Refused(400) || retry.Refused(403) {
		t.Error("Refused names another status than 401")
	}
}

// A body within the bound refused with 413 is sent again at the backoff's cap, since only
// something in front of the receiver with a lower limit refuses it, at a scheduled
// connector's first run after that; a body above the bound is not sent again.
func TestABodyRefused413IsSentAgainAtTheCapOnlyWithinTheBound(t *testing.T) {
	within := &retry.Request{ConnectionID: "c", WebhookID: "msg_1", Body: make([]byte, sign.MaxBodyBytes), Attempts: 1}
	if at, again := within.Next(t0, http.StatusRequestEntityTooLarge, nil, "", 0, nil); !again || at.Sub(t0) != retry.MaxWait {
		t.Errorf("a body of 1 MiB: again %v after %v", again, at.Sub(t0))
	}
	sched := retry.Every(7*time.Minute, t0)
	if at, again := within.Next(t0, http.StatusRequestEntityTooLarge, nil, "", 0, sched); !again || at.Sub(t0) != 7*time.Minute {
		t.Errorf("a scheduled connector: again %v after %v", again, at.Sub(t0))
	}
	// A 413 whose own body could not be read is still a 413.
	if at, again := within.Next(t0, http.StatusRequestEntityTooLarge, errors.New("the body is larger than 1 MiB"), "", 0, nil); !again || at.Sub(t0) != retry.MaxWait {
		t.Errorf("a 413 whose body could not be read: again %v after %v", again, at.Sub(t0))
	}
	above := &retry.Request{ConnectionID: "c", WebhookID: "msg_1", Body: make([]byte, sign.MaxBodyBytes+1), Attempts: 1}
	if _, again := above.Next(t0, http.StatusRequestEntityTooLarge, nil, "", 0, nil); again {
		t.Error("a body above the bound is sent again")
	}
}

// An answer Answers.Verify refused counts as not done: the request is sent again,
// whatever status the answer carried.
func TestARefusedAnswerIsSentAgain(t *testing.T) {
	r := &retry.Request{ConnectionID: "c", WebhookID: "msg_1", Attempts: 1}
	for _, err := range []error{envelope.ErrInReplyTo, sign.ErrSignature, envelope.ErrOperation} {
		if !retry.NoAnswer(200, err) {
			t.Errorf("%v: a refused answer is an answer", err)
		}
		if _, again := r.Next(t0, 200, err, "", 0, nil); !again {
			t.Errorf("%v: a refused answer is not sent again", err)
		}
	}
}

// Every attempt is signed afresh under the first identifier, and no signed bytes
// are kept: a later attempt's headers differ in timestamp and signature, and the
// first attempt's signature does not verify once its timestamp is stale.
func TestEachAttemptIsSignedAfresh(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	cid := "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"
	r := &retry.Request{ConnectionID: cid, WebhookID: "push_7", Body: []byte(`{"op":"apply"}`)}
	h1, err := r.Sign([]ed25519.PrivateKey{priv}, t0)
	if err != nil {
		t.Fatal(err)
	}
	later := t0.Add(retry.MaxWait + time.Minute)
	h2, err := r.Sign([]ed25519.PrivateKey{priv}, later)
	if err != nil {
		t.Fatal(err)
	}
	if r.Attempts != 2 || h1.ID != "push_7" || h2.ID != h1.ID {
		t.Errorf("attempts %d, ids %q %q", r.Attempts, h1.ID, h2.ID)
	}
	if h1.Timestamp == h2.Timestamp || h1.Signature == h2.Signature {
		t.Error("the retry reused the first attempt's signature")
	}
	msg := func(h sign.Headers) sign.Message {
		return sign.Message{ConnectionID: cid, WebhookID: h.ID, Timestamp: h.Timestamp, Signature: h.Signature, Body: r.Body}
	}
	keys := sign.Keys{pub}
	if err := keys.Verify(msg(h2), later); err != nil {
		t.Errorf("fresh attempt: %v", err)
	}
	if err := keys.Verify(msg(h1), later); !errors.Is(err, sign.ErrTimestamp) {
		t.Errorf("stored bytes of the first attempt: %v", err)
	}
}

func TestSignRefusesABadIdentifier(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	r := &retry.Request{ConnectionID: "c", WebhookID: "a.b"}
	if _, err := r.Sign([]ed25519.PrivateKey{priv}, t0); err == nil || r.Attempts != 0 {
		t.Errorf("signed with a full stop in the identifier: %v", err)
	}
}
