// SPDX-License-Identifier: Apache-2.0

package retry

import (
	"crypto/ed25519"
	"net/http"
	"strings"
	"time"

	"membcons.dev/connector/sign"
)

const (
	// InitialWait is a sender's own wait before its first retry.
	InitialWait = time.Second
	// MaxWait is the longest own wait, and the longest Retry-After that counts.
	MaxWait = 5 * time.Minute
)

// NoAnswer reports whether a request has no answer: the status is not 200, or err is
// not nil because the sender's deadline passed or the request did not reach the other
// side, or because the answer was refused by the checks every answer passes (a
// signature that does not verify, an `in_reply_to` that names another request:
// Answers.Verify's error). A refused answer counts as not done, so a caller that got a
// status of 200 and a refusal passes the refusal as err. Only a status of 200 with no
// err is an answer, whatever it says; an answer with another status is no message,
// read for its status and never for a signature. The sender keeps its key and its
// state and sends the request again, at the time Next gives.
func NoAnswer(status int, err error) bool {
	return err != nil || status != http.StatusOK
}

// Refused reports whether a request was refused at the signature layer, HTTP status
// 401: the message was not accepted. A refusal never ends a key, so the sender keeps its
// key and its state, shows the refusal, and sends the request again as it sends one that
// got no answer (spec/transports.md). Next does so.
func Refused(status int) bool { return status == http.StatusUnauthorized }

// TooLarge reports whether a request was refused for the size of its body, HTTP status
// 413, by the receiver or by something in front of it. A body above sign.MaxBodyBytes is
// not sent again; one within it is sent again at MaxWait (Next).
func TooLarge(status int) bool { return status == http.StatusRequestEntityTooLarge }

// OwnWait is a sender's own wait after its attempt-th attempt, counted from 1: one
// second, doubling on each attempt up to five minutes. An attempt below 1 counts as
// the first.
func OwnWait(attempt int) time.Duration {
	w := InitialWait
	for i := 1; i < attempt && w < MaxWait; i++ {
		w *= 2
	}
	return min(w, MaxWait)
}

// ParseRetryAfter reads a Retry-After value (RFC 9110, section 10.2.3): whole
// seconds as a non-negative decimal integer, or an HTTP date, which counts as the
// time from now until it (zero when it is past). A value above five minutes counts
// as five. A value that is neither counts as absent, and so does an empty one: ok
// is false.
func ParseRetryAfter(value string, now time.Time) (d time.Duration, ok bool) {
	value = strings.Trim(value, " \t")
	if value == "" {
		return 0, false
	}
	if isDigits(value) {
		// More than seven digits is more than five minutes however it is written.
		if len(strings.TrimLeft(value, "0")) > 7 {
			return MaxWait, true
		}
		var n int64
		for _, c := range value {
			n = n*10 + int64(c-'0')
		}
		return min(time.Duration(n)*time.Second, MaxWait), true
	}
	t, err := http.ParseTime(value)
	if err != nil {
		return 0, false
	}
	return min(max(t.Sub(now), 0), MaxWait), true
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// Floor is the earliest delay after an answer that the rules allow before the next
// attempt: the longer of half the sender's own wait and the Retry-After it was
// given (zero when absent; a longer value than MaxWait counts as MaxWait).
func Floor(attempt int, retryAfter time.Duration) time.Duration {
	return max(OwnWait(attempt)/2, min(max(retryAfter, 0), MaxWait))
}

// Wait is the delay the sender uses: its own wait spread over its upper half by
// jitter, a number in [0, 1), and never below Floor. With a jitter of 0 it is the
// floor of the own wait; the caller draws jitter from a random source so that many
// senders do not retry together.
func Wait(attempt int, retryAfter time.Duration, jitter float64) time.Duration {
	jitter = min(max(jitter, 0), 1)
	own := OwnWait(attempt)
	spread := own/2 + time.Duration(float64(own/2)*jitter)
	return max(spread, Floor(attempt, retryAfter))
}

// NextRun is a connector's schedule: the first run at or after t.
type NextRun func(t time.Time) time.Time

// Every is the schedule of a connector that runs every period, the first run at
// anchor: the first run at or after t.
func Every(period time.Duration, anchor time.Time) NextRun {
	return func(t time.Time) time.Time {
		if !t.After(anchor) {
			return anchor
		}
		n := (t.Sub(anchor) + period - 1) / period
		return anchor.Add(n * period)
	}
}

// At is the time of the next attempt for a request answered, or not answered, at
// answeredAt: the end of Wait, and for a connector that runs on a schedule, its
// first run at or after that. A nil schedule is a connector that runs continuously.
func At(answeredAt time.Time, attempt int, retryAfter time.Duration, jitter float64, schedule NextRun) time.Time {
	at := answeredAt.Add(Wait(attempt, retryAfter, jitter))
	if schedule != nil {
		return schedule(at)
	}
	return at
}

// Request is one request that may be sent more than once. Its identifier is fixed
// when it is made and every attempt carries it; each attempt is signed when it is
// sent and no signed bytes are kept.
type Request struct {
	ConnectionID string
	WebhookID    string
	Body         []byte
	// Attempts counts the attempts already sent.
	Attempts int
	// EndsOn400 is set for the two requests that are not sent again after HTTP status
	// 400: a `pair`, which is then a malformed call, and an answer to a feed item,
	// which the console offers again.
	EndsOn400 bool
}

// Sign signs the next attempt afresh, with the timestamp now, and counts it. The
// identifier is the first attempt's. A signature made for an earlier attempt is
// never returned again: its timestamp would be outside the tolerance.
func (r *Request) Sign(keys []ed25519.PrivateKey, now time.Time) (sign.Headers, error) {
	h, err := sign.SignMessage(keys, r.ConnectionID, r.WebhookID, now, r.Body)
	if err != nil {
		return sign.Headers{}, err
	}
	r.Attempts++
	return h, nil
}

// atCap is the time of an attempt that waits the backoff's cap.
func atCap(now time.Time, schedule NextRun) time.Time {
	at := now.Add(MaxWait)
	if schedule != nil {
		at = schedule(at)
	}
	return at
}

// Next is the time of the attempt after the answer the request just got, and false
// when the request is not sent again. status is the answer's status, err the failure
// when there was none, retryAfter the Retry-After header's value as received, jitter a
// number in [0, 1) and schedule the connector's runs. A caller whose answer was refused
// by Answers.Verify passes that error as err.
//
// Only an answer of status 200 with no err ends a request. One answered 413 is sent
// again at MaxWait when its body is within sign.MaxBodyBytes, since only something in
// front of the receiver whose limit is set lower refuses such a body, and never when
// the body is above the bound. One answered 400 is sent again at MaxWait, unless
// EndsOn400; the sender's other requests go on meanwhile. Every other, a 401, a 404, a
// 500, a 502 or no answer at all, is sent again after Wait, as after a 503.
func (r *Request) Next(now time.Time, status int, err error, retryAfter string, jitter float64, schedule NextRun) (time.Time, bool) {
	// A refusal's status counts whether or not its body could be read.
	switch {
	case TooLarge(status):
		if len(r.Body) > sign.MaxBodyBytes {
			return time.Time{}, false
		}
		return atCap(now, schedule), true
	case status == http.StatusBadRequest:
		if r.EndsOn400 {
			return time.Time{}, false
		}
		return atCap(now, schedule), true
	case NoAnswer(status, err):
		ra, _ := ParseRetryAfter(retryAfter, now)
		return At(now, max(r.Attempts, 1), ra, jitter, schedule), true
	}
	return time.Time{}, false
}
