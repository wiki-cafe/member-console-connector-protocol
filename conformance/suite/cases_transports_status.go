// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/retry"
)

func init() {
	for _, c := range []Case{
		{ID: "protocol-transports/another-status-is-no-answer-and-sent-again", Group: ProtocolTransports, Run: otherStatusSentAgain},
		{ID: "protocol-transports/content-type-is-application-json", Group: ProtocolTransports, Run: contentTypeIsJSON},
	} {
		Register(c)
	}
}

// refusedTwice is one request the console answers 502 and then 400: the first request to a
// path after the script is set, or, where once is set, the first one after it returns true.
type refusedTwice struct {
	what, path string
	once       func(id string) bool
	id         string
	seen       int
}

// otherStatusSentAgain checks that a request answered with another status than 200 is sent
// again, under its identifier: after a 502 as after a 503, and after a 400 at the backoff's
// cap, while the connector's other requests go on. Under push the announcement is left out
// where none follows the pairing, since only a restart asks for one. An announcement, a page of the full read
// and, under pull, a poll of the feed are answered 502 and then 400, all at about one time,
// and under pull an answer to a feed item is answered 400, which is not sent again.
func otherStatusSentAgain(t *T) error {
	pull := t.Config.Transport == Pull
	rec, _, err := appliedRecord(t)
	if err != nil {
		return err
	}
	if err := awaitNothingInFlight(t, "refuse its requests"); err != nil {
		return err
	}
	return afterRefusals(t, func() error {
		defer t.Console.SetScript(Script{})
		var mu sync.Mutex
		refused := []*refusedTwice{
			{what: "announcement", path: v0_1.PathManifest},
			{what: "page of the full read", path: v0_1.PathRecords},
		}
		answerID, answerRefused := "", time.Time{}
		intercept := func(path, id string) *Canned {
			mu.Lock()
			defer mu.Unlock()
			if strings.HasSuffix(path, v0_1.PathFeedAnswers) {
				if answerID != "" {
					return nil
				}
				answerID, answerRefused = id, time.Now()
				return &Canned{Status: http.StatusBadRequest, Code: "invalid_argument", Message: "the request is refused"}
			}
			for _, r := range refused {
				if !strings.HasSuffix(path, r.path) {
					continue
				}
				if r.id == "" {
					if r.once != nil && !r.once(id) {
						return nil
					}
					r.id = id
				}
				if r.id != id {
					return nil
				}
				switch r.seen++; r.seen {
				case 1:
					return &Canned{Status: http.StatusBadGateway}
				case 2:
					return &Canned{Status: http.StatusBadRequest, Code: "invalid_argument", Message: "the request is refused"}
				}
				return nil
			}
			return nil
		}
		// held names, in the failure of a request that did not come, the refusal of the
		// announcement that a connector may be holding it behind.
		held := func() string {
			mu.Lock()
			defer mu.Unlock()
			if refused[0].path != v0_1.PathManifest || refused[0].seen < 2 {
				return ""
			}
			return "; its announcement had been answered with HTTP status 400 and waited to be sent again, and a 400 holds up no other request"
		}
		var start int
		refuse := func() {
			t.Console.SetScript(Script{Intercept: intercept})
			start = t.Console.EventCount()
		}

		if pull {
			// The page the console refuses is the first one of the read that follows the lost
			// position. A connector restarted before its full read ended reads every record again
			// at once, and the lost position ends that read, whose requests it rightly never sends
			// again: the condition stands before that read can ask.
			var lost atomic.Bool
			refused[1].once = func(id string) bool {
				if !lost.Load() {
					return false
				}
				// The page the console looks at, by its identifier: another may have come meanwhile.
				for _, e := range eventsOn(t.Console.Events(), v0_1.PathRecords) {
					if e.ID == id {
						cursor, _ := bodyMember(e.Body, "cursor")
						return cursor == ""
					}
				}
				return false
			}
			refuse()
			// The connector restarts first, for its announcement: an answer it sends again from
			// memory after the refusal below is then caught.
			if err := t.Driver.Restart(t.Ctx); err != nil {
				return err
			}
			if !t.Console.Await(t.Ctx, t.patienceForArrival(), func([]Event) bool {
				mu.Lock()
				defer mu.Unlock()
				return refused[0].id != ""
			}) {
				return fmt.Errorf("the connector, restarted, sent no announcement for the console to refuse")
			}
			// Then the answer to a feed item is refused, and the feed is polled after it. A
			// connector restarted before its full read ended asks for the first page again and
			// reads the feed from that page's feed_position, before which an item offered earlier
			// lies: such an item is offered again once the page was answered.
			var answered bool
			for offers := 1; !answered && offers <= 3; offers++ {
				fresh, body, err := freshApply(t)
				if err != nil {
					return err
				}
				raw, _, err := pullItem(decode.OpApply, recordID(fresh), body)
				if err != nil {
					return err
				}
				offered, readAgain := t.Console.EventCount(), false
				t.Console.Offer(&v0_1.FeedItem{Id: recordID(fresh), Op: decode.OpApply}, raw, "")
				t.Console.Await(t.Ctx, t.patienceForArrival(), func([]Event) bool {
					mu.Lock()
					answered = answerID != ""
					mu.Unlock()
					for _, e := range eventsOn(t.Console.EventsFrom(offered), v0_1.PathRecords) {
						cursor, _ := bodyMember(e.Body, "cursor")
						readAgain = readAgain || cursor == ""
					}
					return answered || readAgain
				})
				if !answered && readAgain {
					t.Console.AwaitQuiet(t.Ctx, 30*time.Second, 500*time.Millisecond, v0_1.PathFeed)
				}
				t.Console.Withdraw(recordID(fresh))
				if !readAgain {
					break
				}
			}
			if !answered {
				return fmt.Errorf("the connector sent no answer to a feed item for the console to refuse%s", held())
			}
			after := t.Console.EventCount()
			if !t.Console.Await(t.Ctx, t.patienceForArrival(), func([]Event) bool {
				return len(eventsOn(t.Console.EventsFrom(after), v0_1.PathFeed)) > 0
			}) {
				return fmt.Errorf("the connector did not poll the feed again after its answer to a feed item was answered with HTTP status 400: the refusal stops nothing else%s", held())
			}
			// The full read comes with a feed position the console says it lost. A poll of the feed
			// is refused once the read has asked for a page.
			mu.Lock()
			// The page's identifier is noted before the console looks at the next poll.
			refused = append(refused, &refusedTwice{what: "poll of the feed", path: v0_1.PathFeed, once: func(string) bool { return refused[1].id != "" }})
			mu.Unlock()
			t.Console.SetScript(Script{Intercept: intercept, FeedLost: 1, Rewrite: func(path string, a *Answer) {
				if strings.HasSuffix(path, v0_1.PathFeed) && bytes.Contains(a.Body, []byte(decode.OpPositionLost)) {
					lost.Store(true)
				}
			}})
		} else {
			if _, err := readAgainUnder(t, refuse); err != nil {
				return err
			}
			arrived := func(r *refusedTwice) func([]Event) bool {
				return func([]Event) bool {
					mu.Lock()
					defer mu.Unlock()
					return r.id != ""
				}
			}
			// An announcement that follows a pairing comes before the read or beside it.
			if t.Console.Await(t.Ctx, t.patienceForArrival(), arrived(refused[1])) && !t.Console.Await(t.Ctx, 10*time.Second, arrived(refused[0])) {
				mu.Lock()
				refused = refused[1:]
				mu.Unlock()
				t.note("The refused announcement was not tried: the connector sent none after it was paired again.")
			}
		}

		attempts := func(r *refusedTwice) []Event {
			mu.Lock()
			id := r.id
			mu.Unlock()
			return attemptsOf(t, start, r.path, func() string { return id })
		}
		mu.Lock()
		all := append([]*refusedTwice(nil), refused...)
		mu.Unlock()
		for i, r := range all {
			for n := 2; n <= 3; n++ {
				// After the 400 the connector waits the backoff's cap, which no setting of the
				// suite shortens.
				patience := t.patienceForRetry()
				if n == 3 {
					patience = retryPatience
				}
				if !t.Console.Await(t.Ctx, patience, func([]Event) bool { return len(attempts(r)) >= n }) {
					got := attempts(r)
					if len(got) == 0 {
						return fmt.Errorf("the connector sent no %s for the console to refuse%s", r.what, held())
					}
					return &Failure{Message: fmt.Sprintf("the connector sent its %s %d times under its identifier and not again within %v of an answer of HTTP status %d: an answer with another status than 200 is no answer, and the request is sent again", r.what, len(got), patience, []int{http.StatusBadGateway, http.StatusBadRequest}[len(got)-1]), Sent: got[len(got)-1].Body}
				}
				got := attempts(r)
				floor := retry.Floor(1, 0)
				if n == 3 {
					floor = retry.MaxWait
				}
				if err := retriedAfter(t, r.what, got[n-2], &got[n-1], 0, floor, patience); err != nil {
					return err
				}
			}
			// While the announcement waits its five minutes, the other requests go on.
			if i == 0 && r.what == "announcement" {
				got := attempts(r)
				between := false
				for _, e := range t.Console.EventsFrom(start) {
					if e.ID != got[0].ID && e.At.After(got[0].At) && e.At.Before(got[2].At.Add(-time.Minute)) {
						between = true
					}
				}
				// Under push the connector may have nothing left to send once it has sent its
				// announcement: its read may have met both refusals before. It then held nothing back.
				if !between && !pull {
					between = sentTwiceBefore(all[1:], attempts, got[2].At.Add(-time.Minute))
				}
				if !between {
					return &Failure{Message: "the connector sent no other request while its announcement, answered with HTTP status 400, waited to be sent again: a 400 holds up no other request", Sent: got[1].Body}
				}
			}
		}
		if pull {
			// The answer that was refused is not sent again, for longer than the wait after a 400.
			mu.Lock()
			id, at := answerID, answerRefused
			mu.Unlock()
			t.Console.Settle(t.Ctx, time.Until(at.Add(retry.MaxWait+10*time.Second)))
			if n := len(attemptsOf(t, 0, v0_1.PathFeedAnswers, func() string { return id })); n != 1 {
				return fmt.Errorf("the connector sent an answer to a feed item %d times after it was answered with HTTP status 400: such an answer is not sent again, since the console offers the item again", n)
			}
		}
		t.Console.SetScript(Script{})
		if !pull {
			return readEveryRecord(t)
		}
		return storeKept(t, rec)
	}())
}

// sentTwiceBefore says whether there is another request the case refused and each was sent
// a second time before until: none of them waited behind the announcement.
func sentTwiceBefore(others []*refusedTwice, attempts func(*refusedTwice) []Event, until time.Time) bool {
	for _, r := range others {
		if got := attempts(r); len(got) < 2 || !got[1].At.Before(until) {
			return false
		}
	}
	return len(others) > 0
}

// isJSONContentType says whether a content type is application/json, with or without
// charset=utf-8.
func isJSONContentType(value string) bool {
	kind, params, err := mime.ParseMediaType(value)
	if err != nil || kind != "application/json" || len(params) > 1 {
		return false
	}
	charset, ok := params["charset"]
	return len(params) == 0 || (ok && strings.EqualFold(charset, "utf-8"))
}

// contentTypeIsJSON checks the content type of every request the connector has sent and,
// under push, of every signed answer it gave.
func contentTypeIsJSON(t *T) error {
	if _, _, err := appliedRecord(t); err != nil {
		return err
	}
	if _, _, err := t.ReadBackAll(); err != nil {
		return err
	}
	for _, e := range t.Console.Events() {
		if !isJSONContentType(e.ContentType) {
			return &Failure{Message: fmt.Sprintf("the connector sent a request to %s with the content type %q: every message has the content type application/json, with or without charset=utf-8", e.Path, e.ContentType), Sent: e.Body}
		}
	}
	for _, a := range t.Console.signedAnswerTypes() {
		if !isJSONContentType(a.contentType) {
			return fmt.Errorf("the connector answered a call to %s with the content type %q: every message has the content type application/json, with or without charset=utf-8", a.path, a.contentType)
		}
	}
	return nil
}
