// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/retry"
	"membcons.dev/connector/sign"
)

// The cases of the group protocol-transports (spec/transports.md): the push call, the
// feed and its answers under pull, the paged full read, the read-back's page, and
// what a connector does when a request of its own gets no answer or is refused.
func init() {
	for _, c := range []Case{
		{ID: "protocol-transports/push-apply-answered-with-in-reply-to", Group: ProtocolTransports, Run: pushApplyAnswered},
		{ID: "protocol-transports/pull-feed-item-answered-at-feed-answers", Group: ProtocolTransports, Run: pullItemAnswered},
		{ID: "protocol-transports/pull-polls-from-the-position-given", Group: ProtocolTransports, Run: pullPollsFromPosition},
		{ID: "protocol-transports/pull-first-poll-reads-the-first-kept-item", Group: ProtocolTransports, Run: pullFirstKeptItem},
		{ID: "protocol-transports/pull-repeated-offer-carried-out-again", Group: ProtocolTransports, Run: pullRepeatedOffer},
		{ID: "protocol-transports/full-read-pages-to-last", Group: ProtocolTransports, Run: fullReadPages},
		{ID: "protocol-transports/full-read-unknown-cursor-reads-again", Group: ProtocolTransports, Run: fullReadUnknownCursor},
		{ID: "protocol-transports/feed-unknown-position-reads-again", Group: ProtocolTransports, Run: feedUnknownPosition},
		{ID: "protocol-transports/feed-read-while-the-full-read-runs", Group: ProtocolTransports, Run: feedWhileFullRead},
		{ID: "protocol-transports/read-back-page-no-larger-than-asked", Group: ProtocolTransports, Run: readBackPageBound},
		{ID: "protocol-transports/read-back-unchanged-without-messages", Group: ProtocolTransports, Run: readBackQuiet},
		{ID: "protocol-transports/short-retry-after-waited", Group: ProtocolTransports, Run: func(t *T) error {
			return noAnswerRetried(t, &Canned{Status: http.StatusTooManyRequests, RetryAfter: "2"}, 2*time.Second, 30*time.Second)
		}},
		{ID: "protocol-transports/short-retry-after-under-longer-backoff", Group: ProtocolTransports, Run: shortRetryAfterUnderBackoff},
		{ID: "protocol-transports/bare-503-met-with-own-backoff", Group: ProtocolTransports, Run: func(t *T) error {
			return noAnswerRetried(t, &Canned{Status: http.StatusServiceUnavailable, Delay: storedBytesTell}, retry.OwnWait(1)/2, 30*time.Second)
		}},
		{ID: "protocol-transports/missing-answer-sent-again", Group: ProtocolTransports, Run: func(t *T) error {
			return noAnswerRetried(t, &Canned{Drop: true, Delay: storedBytesTell}, retry.OwnWait(1)/2, 30*time.Second)
		}},
		{ID: "protocol-transports/long-retry-after-counts-as-five-minutes", Group: ProtocolTransports, Run: longRetryAfter},
		{ID: "protocol-transports/announcement-refused-413-sent-again-after-five-minutes", Group: ProtocolTransports, Run: refused413},
		{ID: "protocol-transports/announcement-refused-401-sent-again-after-backoff", Group: ProtocolTransports, Run: refusedAnnouncement},
		{ID: "protocol-transports/full-read-page-refused-401-sent-again-after-backoff", Group: ProtocolTransports, Run: refusedFullReadPage},
		{ID: "protocol-transports/feed-poll-refused-401-sent-again-after-backoff", Group: ProtocolTransports, Run: refusedFeedPoll},
		{ID: "protocol-transports/feed-answer-refused-401-sent-again-after-backoff", Group: ProtocolTransports, Run: refusedFeedAnswer},
	} {
		Register(c)
	}
}

func only(t *T, transport string) error {
	if t.Config.Transport != transport {
		return fmt.Errorf("%w: the case is about a connection under %s", ErrNotApplicable, transport)
	}
	return nil
}

// bodyMember reads a top-level member of an event's body.
func bodyMember(body []byte, name string) (string, bool) {
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil {
		return "", false
	}
	raw, ok := top[name]
	if !ok {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return string(raw), true
	}
	return s, true
}

// eventsOn returns the events of the list that went to a path.
func eventsOn(events []Event, path string) []Event {
	var out []Event
	for _, e := range events {
		if strings.HasSuffix(e.Path, path) {
			out = append(out, e)
		}
	}
	return out
}

// applied sends a record for a fresh recipient and checks it was applied.
func appliedRecord(t *T) (*v0_1.Record, *Reply, error) {
	rec, body, err := freshApply(t)
	if err != nil {
		return nil, nil, err
	}
	rep, err := t.SendID(recordID(rec), decode.OpApply, body, patience)
	if err != nil {
		return rec, rep, err
	}
	if !rep.Answered {
		return rec, rep, t.fail(rep, "the connector gave no answer to a record")
	}
	if rep.Outcome != decode.OutcomeApplied {
		return rec, rep, t.fail(rep, "a record was answered %q, not applied", rep.Outcome)
	}
	t.Console.Book(rec)
	return rec, rep, nil
}

// ---------------------------------------------------------------- push and the feed's answers

func pushApplyAnswered(t *T) error {
	if err := only(t, Push); err != nil {
		return err
	}
	rec, rep, err := appliedRecord(t)
	if err != nil {
		return err
	}
	if got, _ := bodyMember(rep.Raw, "in_reply_to"); got != recordID(rec) {
		return t.fail(rep, "the answer to a push at %s names %q, not the request %q", v0_1.PathApply, got, recordID(rec))
	}
	if rep.Op != decode.OpApplyResult {
		return t.fail(rep, "the answer to a push at %s has the operation %q, not apply_result", v0_1.PathApply, rep.Op)
	}
	return nil
}

func pullItemAnswered(t *T) error {
	if err := only(t, Pull); err != nil {
		return err
	}
	n := t.Console.EventCount()
	rec, rep, err := appliedRecord(t)
	if err != nil {
		return err
	}
	answers := eventsOn(t.Console.EventsFrom(n), v0_1.PathFeedAnswers)
	for _, e := range answers {
		if got, _ := bodyMember(e.Body, "in_reply_to"); got == recordID(rec) {
			if op, _ := bodyMember(e.Body, "op"); op != decode.OpFeedAnswer {
				return t.fail(rep, "the answer to a feed item has the operation %q, not feed_answer", op)
			}
			return nil
		}
	}
	return t.fail(rep, "the connector answered the item %s at no request to %s", recordID(rec), v0_1.PathFeedAnswers)
}

func pullPollsFromPosition(t *T) error {
	if err := only(t, Pull); err != nil {
		return err
	}
	n := t.Console.EventCount()
	_, _, err := appliedRecord(t)
	if err != nil {
		return err
	}
	head := t.Console.FeedHead()
	// The next poll after the answer asks from the position the console gave after the
	// item, and no earlier one.
	var got string
	ok := t.Console.Await(t.Ctx, 20*time.Second, func(events []Event) bool {
		answered := false
		for _, e := range events[min(n, len(events)):] {
			if strings.HasSuffix(e.Path, v0_1.PathFeed) && !strings.HasSuffix(e.Path, v0_1.PathFeedAnswers) && answered {
				got, _ = bodyMember(e.Body, "position")
				return true
			}
			if strings.HasSuffix(e.Path, v0_1.PathFeedAnswers) {
				answered = true
			}
		}
		return false
	})
	if !ok {
		return fmt.Errorf("the connector did not poll the feed again after it answered an item")
	}
	if got != head {
		return fmt.Errorf("after an item the connector polled the feed from the position %q, not the position %q the console gave", got, head)
	}
	return nil
}

func pullFirstKeptItem(t *T) error {
	if err := only(t, Pull); err != nil {
		return err
	}
	rec, body, err := freshApply(t)
	if err != nil {
		return err
	}
	raw, _, err := pullItem(decode.OpApply, recordID(rec), body)
	if err != nil {
		return err
	}
	// The feed keeps the item and serves nothing, whatever it is asked, while the
	// connector is restarted.
	t.Console.SetScript(Script{FeedHold: true})
	defer t.Console.SetScript(Script{})
	n := t.Console.EventCount()
	seq, _ := strconv.Atoi(t.Console.FeedHead())
	reply := t.Console.Offer(&v0_1.FeedItem{Id: recordID(rec), Op: decode.OpApply}, raw, "")
	if err := t.Driver.Restart(t.Ctx); err != nil {
		return err
	}
	polled := t.Console.Await(t.Ctx, 20*time.Second, func(events []Event) bool {
		return len(eventsOn(events[min(n, len(events)):], v0_1.PathFeed)) > 0
	})
	if !polled {
		return fmt.Errorf("the connector did not poll the feed after it was restarted")
	}
	for _, e := range eventsOn(t.Console.EventsFrom(n), v0_1.PathFeed) {
		if p, ok := bodyMember(e.Body, "position"); ok {
			if at, err := strconv.Atoi(p); err != nil || at > seq {
				return fmt.Errorf("after a restart the connector polled the feed from the position %q, a position the console never gave", p)
			}
		}
	}
	t.Console.SetScript(Script{})
	select {
	case r := <-reply:
		t.Console.Book(rec)
		t.Record(body, r.Raw)
		return nil
	case <-time.After(patience):
		t.Console.Withdraw(recordID(rec))
		return fmt.Errorf("the connector, restarted, never carried out an item the feed had kept for it")
	case <-t.Ctx.Done():
		return t.Ctx.Err()
	}
}

func pullRepeatedOffer(t *T) error {
	if err := only(t, Pull); err != nil {
		return err
	}
	rec, body, err := freshApply(t)
	if err != nil {
		return err
	}
	for i := 1; i <= 3; i++ {
		rep, err := t.SendID(recordID(rec), decode.OpApply, body, patience)
		if err != nil {
			return err
		}
		if !rep.Answered {
			return t.fail(rep, "the %s offer of the record %s was not carried out: the connector gave no answer", ordinalN(i), recordID(rec))
		}
		if rep.Outcome != decode.OutcomeApplied || rep.AppliedGeneration != rec.Generation {
			return t.fail(rep, "the %s offer of the record %s was answered %q at generation %d, not applied at %d",
				ordinalN(i), recordID(rec), rep.Outcome, rep.AppliedGeneration, rec.Generation)
		}
	}
	t.Console.Book(rec)
	return nil
}

func ordinalN(i int) string {
	return [...]string{"zeroth", "first", "second", "third"}[i]
}

// ---------------------------------------------------------------- the full read

// readAgain makes the connector lose its store and pair again onto the connection, so
// that it reads every record, and returns the number of events before.
func readAgain(t *T) (int, error) {
	n := t.Console.EventCount()
	if err := t.Driver.LoseStore(t.Ctx); err != nil {
		return n, err
	}
	return n, pairAgain(t)
}

// withPageSize makes the console serve pages of a size until the returned function is
// called.
func withPageSize(t *T, size int) func() {
	t.Console.mu.Lock()
	old := t.Console.PageSize
	t.Console.PageSize = size
	t.Console.mu.Unlock()
	return func() {
		t.Console.mu.Lock()
		t.Console.PageSize = old
		t.Console.mu.Unlock()
		t.Console.SetScript(Script{})
	}
}

// bookRecipients applies records for count fresh recipients, so that the full read
// has that many to serve.
func bookRecipients(t *T, count int) error {
	for i := 0; i < count; i++ {
		if _, _, err := appliedRecord(t); err != nil {
			return err
		}
	}
	return nil
}

func fullReadPages(t *T) error {
	if err := bookRecipients(t, 4); err != nil {
		return err
	}
	restore := withPageSize(t, 2)
	defer restore()
	cursors := t.Console.PageCursors(2)
	n, err := readAgain(t)
	if err != nil {
		return err
	}
	pages := len(cursors) + 1
	t.Console.Await(t.Ctx, 30*time.Second, func(events []Event) bool {
		return len(eventsOn(events[min(n, len(events)):], v0_1.PathRecords)) >= pages
	})
	t.Console.Settle(t.Ctx, 1500*time.Millisecond)
	reads := eventsOn(t.Console.EventsFrom(n), v0_1.PathRecords)
	if len(reads) != pages {
		return fmt.Errorf("the connector made %d requests of the full read, and the %d records the console held are %d pages of 2", len(reads), t.Console.BookSize(), pages)
	}
	for i, e := range reads {
		want := ""
		if i > 0 {
			want = cursors[i-1]
		}
		if got, _ := bodyMember(e.Body, "cursor"); got != want {
			return &Failure{Message: fmt.Sprintf("page %d of the full read was asked with the cursor %q, not the %q the previous page gave", i+1, got, want), Sent: e.Body}
		}
	}
	return nil
}

func fullReadUnknownCursor(t *T) error {
	if err := bookRecipients(t, 3); err != nil {
		return err
	}
	restore := withPageSize(t, 1)
	defer restore()
	var lost bool
	t.Console.SetScript(Script{FullReadLost: func(page int, cursor string) bool {
		if cursor != "" && !lost {
			lost = true
			return true
		}
		return false
	}})
	n, err := readAgain(t)
	if err != nil {
		return err
	}
	var failure error
	ok := t.Console.Await(t.Ctx, 30*time.Second, func(events []Event) bool {
		reads := eventsOn(events[min(n, len(events)):], v0_1.PathRecords)
		for i, e := range reads {
			if c, _ := bodyMember(e.Body, "cursor"); c != "" {
				if i+1 >= len(reads) {
					return false
				}
				if next, _ := bodyMember(reads[i+1].Body, "cursor"); next != "" {
					failure = &Failure{Message: fmt.Sprintf("after position_lost the connector asked for the cursor %q again, not from the first page", next), Sent: reads[i+1].Body}
				}
				return true
			}
		}
		return false
	})
	if failure != nil {
		return failure
	}
	if !lost {
		return fmt.Errorf("the connector never asked for a page after the first, so the cursor was not lost")
	}
	if !ok {
		reads := eventsOn(t.Console.EventsFrom(n), v0_1.PathRecords)
		return &Failure{Message: "after position_lost on a page of the full read the connector did not read again from the first page", Sent: reads[len(reads)-1].Body}
	}
	return nil
}

func feedUnknownPosition(t *T) error {
	if err := only(t, Pull); err != nil {
		return err
	}
	if _, _, err := appliedRecord(t); err != nil {
		return err
	}
	n := t.Console.EventCount()
	t.Console.SetScript(Script{FeedLost: 1})
	defer t.Console.SetScript(Script{})
	var failure error
	ok := t.Console.Await(t.Ctx, 30*time.Second, func(events []Event) bool {
		fresh := events[min(n, len(events)):]
		for i, e := range fresh {
			if !strings.HasSuffix(e.Path, v0_1.PathRecords) {
				continue
			}
			if c, _ := bodyMember(e.Body, "cursor"); c != "" {
				continue
			}
			// The read began without a cursor; afterwards the connector polls the feed from
			// the position the first page gave.
			head := t.Console.FeedHead()
			for _, f := range fresh[i+1:] {
				if strings.HasSuffix(f.Path, v0_1.PathFeed) {
					if p, _ := bodyMember(f.Body, "position"); p != head {
						failure = &Failure{Message: fmt.Sprintf("after it read every record again the connector polled the feed from %q, not from the position %q of the first page", p, head), Sent: f.Body}
					}
					return true
				}
			}
		}
		return false
	})
	if failure != nil {
		return failure
	}
	if !ok {
		return fmt.Errorf("the connector, answered position_lost by the feed, did not read every record again and then poll the feed")
	}
	return nil
}

func feedWhileFullRead(t *T) error {
	if err := only(t, Pull); err != nil {
		return err
	}
	if err := bookRecipients(t, 2); err != nil {
		return err
	}
	book := t.Console
	book.mu.Lock()
	keys := book.bookKeysLocked()
	first := book.book[keys[0]]
	book.mu.Unlock()
	restore := withPageSize(t, 1)
	defer restore()
	var served, landed bool
	var item *v0_1.Record
	done := make(chan struct{})
	t.Console.SetScript(Script{FullReadPage: func(page int, cursor string) {
		if page != 2 || served {
			return
		}
		served = true
		defer close(done)
		// The first page was served, and its record lowers now: it reaches the connector
		// through the feed before the connector is given the last page.
		rec := t.record(first.Recipient, first.Generation+1, first.Entitlements...)
		body, err := t.ApplyBody(rec)
		if err != nil {
			return
		}
		raw, _, err := pullItem(decode.OpApply, recordID(rec), body)
		if err != nil {
			return
		}
		item = rec
		reply := t.Console.Offer(&v0_1.FeedItem{Id: recordID(rec), Op: decode.OpApply}, raw, "")
		select {
		case <-reply:
			landed = true
		case <-time.After(patience):
			t.Console.Withdraw(recordID(rec))
		}
	}})
	if _, err := readAgain(t); err != nil {
		return err
	}
	select {
	case <-done:
	case <-time.After(patience + 20*time.Second):
		return fmt.Errorf("the connector did not ask for the second page of the full read")
	case <-t.Ctx.Done():
		return t.Ctx.Err()
	}
	if !landed {
		return fmt.Errorf("the connector, while it read the full read's pages, did not carry out the record %s the feed gave it before the last page", recordID(item))
	}
	t.Console.Book(item)
	return nil
}

// ---------------------------------------------------------------- the read-back

func readBackPageBound(t *T) error {
	_, m, err := t.manifestKeys()
	if err != nil {
		return err
	}
	if err := bookRecipients(t, 3); err != nil {
		return err
	}
	rep, err := t.ReadBack("", 2)
	if err != nil {
		return err
	}
	if len(rep.Items) > 2 {
		return t.fail(rep, "a read-back page asked with limit 2 holds %d items", len(rep.Items))
	}
	if len(rep.Items) == 2 && rep.NextCursor == "" {
		return t.fail(rep, "a read-back page of 2 items asked of a connector that holds more ends the read-back")
	}
	bound := int(min(int64(200), int64(m.MaxReadBackPage)))
	if bound > 120 {
		return nil
	}
	// The console asks for the smaller of 200 and the page the manifest declares, and
	// a connector that holds more than that answers with a page of that many.
	items, _, err := t.ReadBackAll()
	if err != nil {
		return err
	}
	if err := bookRecipients(t, max(bound+1-len(items), 0)); err != nil {
		return err
	}
	rep, err = t.ReadBack("", bound)
	if err != nil {
		return err
	}
	if len(rep.Items) > bound {
		return t.fail(rep, "a read-back page asked with limit %d, the page the manifest declares, holds %d items", bound, len(rep.Items))
	}
	if rep.NextCursor == "" {
		return t.fail(rep, "a read-back page asked with limit %d of a connector that holds more ends the read-back", bound)
	}
	return nil
}

func readBackQuiet(t *T) error {
	km, _, err := t.manifestKeys()
	if err != nil {
		return err
	}
	var made []*v0_1.Recipient
	for _, k := range []struct{ kind, key string }{
		{decode.RecipientWorkspace, km.workspace}, {decode.RecipientPerson, km.person},
	} {
		if k.key == "" {
			continue
		}
		r := t.recipient(k.kind)
		if _, err := t.Apply(t.record(r, 1, onSwitch(k.key))); err != nil {
			return err
		}
		made = append(made, r)
	}
	if len(made) == 0 {
		return ErrNotApplicable
	}
	var first map[string]*v0_1.ReadBackItem
	// Ten rounds of the read-back, and the suite sends nothing else.
	for round := 1; round <= 10; round++ {
		items, pages, err := t.ReadBackAll()
		if err != nil {
			return err
		}
		if first == nil {
			first = items
			for _, r := range made {
				if items[bookKey(r)] == nil {
					return t.fail(pages[len(pages)-1], "the read-back does not list %s", bookKey(r))
				}
			}
		}
		for _, r := range made {
			if !proto.Equal(first[bookKey(r)], items[bookKey(r)]) {
				return t.fail(pages[len(pages)-1], "in round %d of the read-back, with no message sent between the rounds, %s reports something other than it reported in round 1", round, bookKey(r))
			}
		}
		t.Console.Settle(t.Ctx, 150*time.Millisecond)
	}
	return nil
}

// ---------------------------------------------------------------- no answer

// storedBytesTell is how long the console holds a canned answer that carries no
// Retry-After before it gives it, so that an attempt sent again after the answer is at
// least a second after the first, and a timestamp that has not moved shows the first
// attempt's stored bytes sent again.
const storedBytesTell = 1600 * time.Millisecond

// announceAnswered restarts the connector, answers its first announcements with the
// canned answers in order and returns every announcement that came within the wait of
// the last canned answer: the attempts the answers were given to, and the one that
// follows when it came.
func announceAnswered(t *T, canned []*Canned, wait time.Duration) ([]Event, error) {
	var attempts int
	n := t.Console.EventCount()
	t.Console.SetScript(Script{Intercept: func(path, id string) *Canned {
		if !strings.HasSuffix(path, v0_1.PathManifest) {
			return nil
		}
		attempts++
		if attempts <= len(canned) {
			return canned[attempts-1]
		}
		return nil
	}})
	defer t.Console.SetScript(Script{})
	if err := t.Driver.Restart(t.Ctx); err != nil {
		return nil, err
	}
	if !t.Console.Await(t.Ctx, 20*time.Second, func([]Event) bool { return len(announcesAfter(t, n)) > 0 }) {
		return nil, fmt.Errorf("the connector announced nothing after it was restarted")
	}
	// The wait for the attempts the answers go to is not the wait for the one after.
	t.Console.Await(t.Ctx, wait, func([]Event) bool { return len(announcesAfter(t, n)) > len(canned) })
	all := announcesAfter(t, n)
	if len(all) > len(canned) {
		all = all[:len(canned)+1]
		// The console finishes answering the request the case looked at, so that the
		// next case's script is not met by it.
		t.Console.Settle(t.Ctx, 300*time.Millisecond)
	}
	return all, nil
}

// firstAnnounceAnswered answers the connector's first announcement with the canned
// answer and returns it and the one that follows, nil when none came within the wait.
func firstAnnounceAnswered(t *T, canned *Canned, wait time.Duration) (first Event, again *Event, err error) {
	all, err := announceAnswered(t, []*Canned{canned}, wait)
	if err != nil {
		return Event{}, nil, err
	}
	if len(all) > 1 {
		again = &all[1]
	}
	return all[0], again, nil
}

// noAnswerRetried checks a request that got no answer is sent again under its identifier,
// signed afresh, no sooner than the specification allows, within the wait.
func noAnswerRetried(t *T, canned *Canned, floor, wait time.Duration) error {
	first, again, err := firstAnnounceAnswered(t, canned, wait)
	if err != nil {
		return err
	}
	return retriedAfter(t, "announcement", first, again, canned.Delay, floor, wait)
}

// retriedAfter checks the attempt of a request (what names it) that follows a first one
// answered with a canned answer held for delay: sent again within the wait, under the
// first's identifier, no sooner than the floor after the answer, and signed afresh.
func retriedAfter(t *T, what string, first Event, again *Event, delay, floor, wait time.Duration) error {
	if again == nil {
		return &Failure{Message: fmt.Sprintf("the connector did not send its %s again within %v of a request that got no answer", what, wait), Sent: first.Body}
	}
	if again.ID != first.ID {
		return &Failure{Message: fmt.Sprintf("the connector sent its %s again under the identifier %q, not the first attempt's %q", what, again.ID, first.ID), Sent: again.Body}
	}
	answered := first.At.Add(delay)
	if gap := again.At.Sub(answered); gap < floor-50*time.Millisecond {
		return &Failure{Message: fmt.Sprintf("the connector sent its %s again %v after the answer, and the specification allows no sooner than %v", what, gap.Round(time.Millisecond), floor), Sent: again.Body}
	}
	// An attempt a second or more after the first that carries the first's timestamp is
	// the first attempt's stored bytes sent again.
	if gap := again.At.Sub(first.At); gap >= time.Second && again.Timestamp == first.Timestamp {
		return &Failure{
			Message: fmt.Sprintf("the connector's second attempt, %v after the first, carries the first attempt's timestamp %q and signature: its stored bytes were sent again, not signed afresh", gap.Round(time.Millisecond), again.Timestamp),
			Sent:    again.Body,
		}
	}
	return freshlySigned(t, *again)
}

// freshlySigned checks an attempt is signed under the connector's key at a time within the
// tolerance of the time it was sent at. The connector's clock need not agree with the
// suite's beyond the tolerance, and it need not agree with itself from one attempt to the
// next: a clock set right between two attempts moves the timestamps by more than the time
// between them, and each attempt is signed afresh all the same. Stored bytes sent again
// are caught by retriedAfter, which looks for the first attempt's timestamp.
func freshlySigned(t *T, e Event) error {
	ts, err := strconv.ParseInt(e.Timestamp, 10, 64)
	tol := int64(sign.Tolerance / time.Second)
	if err != nil || e.At.Unix()-ts > tol || ts-e.At.Unix() > tol {
		return &Failure{Message: fmt.Sprintf("the connector's attempt carries the timestamp %q, more than five minutes from the time it was sent at", e.Timestamp), Sent: e.Body}
	}
	if err := (sign.Keys{t.Console.ConnectorKey()}).Verify(sign.Message{
		ConnectionID: t.Console.ConnectionID(), WebhookID: e.ID, Timestamp: e.Timestamp, Signature: e.Signature, Body: e.Body,
	}, e.At); err != nil {
		return &Failure{Message: "the connector's second attempt is not signed afresh under its key: " + err.Error(), Sent: e.Body}
	}
	return nil
}

// shortRetryAfterUnderBackoff answers the first three attempts of an announcement 503
// and the fourth 429 with a Retry-After of 2 seconds, which is below half of the
// connector's own wait of 8 seconds: the fifth attempt is no sooner than 4 seconds after
// the answer, under the first identifier and signed afresh.
func shortRetryAfterUnderBackoff(t *T) error {
	const wait = 90 * time.Second
	canned := []*Canned{
		{Status: http.StatusServiceUnavailable}, {Status: http.StatusServiceUnavailable}, {Status: http.StatusServiceUnavailable},
		{Status: http.StatusTooManyRequests, RetryAfter: "2"},
	}
	all, err := announceAnswered(t, canned, wait)
	if err != nil {
		return err
	}
	if len(all) < len(canned) {
		return &Failure{Message: fmt.Sprintf("the connector sent %d attempts of its announcement, not the %d the case needs to reach its own wait of %v", len(all), len(canned), retry.OwnWait(4)), Sent: all[len(all)-1].Body}
	}
	for _, e := range all[1:len(canned)] {
		if e.ID != all[0].ID {
			return &Failure{Message: fmt.Sprintf("the connector sent its announcement again under the identifier %q, not the first attempt's %q", e.ID, all[0].ID), Sent: e.Body}
		}
	}
	var again *Event
	if len(all) > len(canned) {
		again = &all[len(canned)]
	}
	return retriedAfter(t, "announcement", all[len(canned)-1], again, 0, retry.Floor(4, 2*time.Second), wait)
}

// longRetryAfter answers an announcement 429 with a Retry-After of a day, which counts
// as five minutes: the connector sends it again no sooner than five minutes after the
// answer, under the first identifier, signed afresh, and by the first run of a five-minute
// schedule after that.
func longRetryAfter(t *T) error {
	return noAnswerRetried(t, &Canned{Status: http.StatusTooManyRequests, RetryAfter: "86400"}, retry.MaxWait, retryPatience)
}

// refused413 answers an announcement 413 with no Connect body, as a proxy in front of the
// console whose own limit is below the bound does: the announcement, within the bound, is
// sent again under its identifier, signed afresh, no sooner than the backoff's cap of five
// minutes and by the first run of a five-minute schedule after that.
func refused413(t *T) error {
	return noAnswerRetried(t, &Canned{Status: http.StatusRequestEntityTooLarge}, retry.MaxWait, retryPatience)
}

// ---------------------------------------------------------------- a refused request

// refusals is how many attempts of a request a case of refusals answers 401 before it
// lets the request through: two, so that the wait before the second attempt and the one
// before the third are each checked against the backoff's floor.
const refusals = 2

// unauthenticated is a console's answer to a message it did not accept (spec/signatures.md).
func unauthenticated() *Canned {
	return &Canned{Status: http.StatusUnauthorized, Code: "unauthenticated", Message: "the signature is refused"}
}

// refuseRequest sets the console's script to base and refuses, with 401, the first
// refusals attempts of one request: the nth request to the path, counted from 1, and every
// attempt after it that carries its identifier. It returns the identifier, once the
// request came, and the function that ends the script.
func refuseRequest(t *T, base Script, path string, nth int) (target func() string, stop func()) {
	var mu sync.Mutex
	seen, id, refused := 0, "", 0
	base.Intercept = func(p, got string) *Canned {
		if !strings.HasSuffix(p, path) {
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		if id == "" {
			if seen++; seen < nth {
				return nil
			}
			id = got
		}
		if got != id || refused >= refusals {
			return nil
		}
		refused++
		return unauthenticated()
	}
	t.Console.SetScript(base)
	return func() string { mu.Lock(); defer mu.Unlock(); return id },
		func() { t.Console.SetScript(Script{}) }
}

// attemptsOf returns the requests to a path, after the first n events, that carry the
// identifier target gives.
func attemptsOf(t *T, n int, path string, target func() string) []Event {
	id := target()
	if id == "" {
		return nil
	}
	var out []Event
	for _, e := range eventsOn(t.Console.EventsFrom(n), path) {
		if e.ID == id {
			out = append(out, e)
		}
	}
	return out
}

// sentAgainAfterRefusals checks the attempts of a request the console refused refusals
// times with 401: each sent again under the first attempt's identifier and with its body,
// signed afresh, no sooner after the refusal before it than the backoff of a request
// that got no answer allows, and within the patience the case has for a sender whose own
// wait comes to five minutes and whose schedule to five more. The request the case
// refuses is waited for first, apart from its retries.
func sentAgainAfterRefusals(t *T, what string, attempts func() []Event) error {
	patience := t.patienceForRetry()
	if !t.Console.Await(t.Ctx, t.patienceForArrival(), func([]Event) bool { return len(attempts()) > 0 }) {
		return fmt.Errorf("the connector sent no %s for the console to refuse", what)
	}
	for i := 1; i <= refusals; i++ {
		if !t.Console.Await(t.Ctx, patience, func([]Event) bool { return len(attempts()) > i }) {
			got := attempts()
			if len(got) == 0 {
				return fmt.Errorf("the connector sent no %s for the console to refuse", what)
			}
			return &Failure{
				Message: fmt.Sprintf("the connector sent its %s %d times under its identifier while the console refused it with HTTP status 401, and not again within %v: a refusal ends no key, and a refused request is sent again", what, len(got), patience),
				Sent:    got[len(got)-1].Body,
			}
		}
		got := attempts()
		if !bytes.Equal(got[i].Body, got[0].Body) {
			return &Failure{Message: fmt.Sprintf("the connector sent another body under the identifier of its %s refused with HTTP status 401", what), Sent: got[i].Body}
		}
		if err := retriedAfter(t, what, got[i-1], &got[i], 0, retry.Floor(i, 0), patience); err != nil {
			return err
		}
	}
	return nil
}

// storeKept checks the connector reads back a recipient it held before its requests were
// refused, at the generation it carried out: it kept its store and its key.
func storeKept(t *T, rec *v0_1.Record) error {
	items, pages, err := t.ReadBackAll()
	if err != nil {
		return fmt.Errorf("after its requests were refused the connector does not answer the read-back: %w", err)
	}
	if it := items[bookKey(rec.GetRecipient())]; it == nil || it.GetAppliedGeneration() != rec.GetGeneration() {
		return t.fail(pages[len(pages)-1], "after its requests were refused the connector does not read back %s at generation %d: it did not keep its store", bookKey(rec.GetRecipient()), rec.GetGeneration())
	}
	return nil
}

// afterRefusals pairs the connector again when a case of refusals failed, so that a
// connector that took a refusal for the end of its pairing is paired for the cases
// after it, and returns the case's error.
func afterRefusals(t *T, err error) error {
	t.Console.SetScript(Script{})
	if err != nil && !errors.Is(err, ErrNotApplicable) {
		_ = pairAgain(t) // the case has failed already; a connector that does not pair fails the cases after it
	}
	return err
}

// refusedAnnouncement restarts the connector and refuses its announcement four times.
func refusedAnnouncement(t *T) error {
	rec, _, err := appliedRecord(t)
	if err != nil {
		return err
	}
	return afterRefusals(t, func() error {
		n := t.Console.EventCount()
		target, stop := refuseRequest(t, Script{}, v0_1.PathManifest, 1)
		defer stop()
		if err := t.Driver.Restart(t.Ctx); err != nil {
			return err
		}
		if err := sentAgainAfterRefusals(t, "announcement", func() []Event { return attemptsOf(t, n, v0_1.PathManifest, target) }); err != nil {
			return err
		}
		stop()
		return storeKept(t, rec)
	}())
}

// refusedFullReadPage makes the connector read every record in two pages, with its store
// kept, and refuses the second page four times: under pull the feed answers
// position_lost, and under push the connector is paired again.
func refusedFullReadPage(t *T) error {
	if err := bookRecipients(t, 1); err != nil {
		return err
	}
	rec, _, err := appliedRecord(t)
	if err != nil {
		return err
	}
	restore := withPageSize(t, max(t.Console.BookSize()-1, 1))
	defer restore()
	return afterRefusals(t, func() error {
		n := t.Console.EventCount()
		base := Script{}
		if t.Config.Transport == Pull {
			base.FeedLost = 1
		}
		target, stop := refuseRequest(t, base, v0_1.PathRecords, 2)
		defer stop()
		if t.Config.Transport == Push {
			if err := rePair(t); err != nil {
				return err
			}
		}
		attempts := func() []Event { return attemptsOf(t, n, v0_1.PathRecords, target) }
		if err := sentAgainAfterRefusals(t, "page of the full read", attempts); err != nil {
			return err
		}
		if c, _ := bodyMember(attempts()[0].Body, "cursor"); c == "" {
			return &Failure{Message: "the request of the full read the console refused is not its second page", Sent: attempts()[0].Body}
		}
		stop()
		return storeKept(t, rec)
	}())
}

// refusedFeedPoll refuses a pull connector's next poll of the feed four times.
func refusedFeedPoll(t *T) error {
	if err := only(t, Pull); err != nil {
		return err
	}
	rec, _, err := appliedRecord(t)
	if err != nil {
		return err
	}
	return afterRefusals(t, func() error {
		n := t.Console.EventCount()
		target, stop := refuseRequest(t, Script{}, v0_1.PathFeed, 1)
		defer stop()
		if err := sentAgainAfterRefusals(t, "poll of the feed", func() []Event { return attemptsOf(t, n, v0_1.PathFeed, target) }); err != nil {
			return err
		}
		stop()
		return storeKept(t, rec)
	}())
}

// refusedFeedAnswer offers a pull connector a record and refuses its answer four times.
func refusedFeedAnswer(t *T) error {
	if err := only(t, Pull); err != nil {
		return err
	}
	rec, body, err := freshApply(t)
	if err != nil {
		return err
	}
	raw, _, err := pullItem(decode.OpApply, recordID(rec), body)
	if err != nil {
		return err
	}
	return afterRefusals(t, func() error {
		n := t.Console.EventCount()
		target, stop := refuseRequest(t, Script{}, v0_1.PathFeedAnswers, 1)
		defer stop()
		reply := t.Console.Offer(&v0_1.FeedItem{Id: recordID(rec), Op: decode.OpApply}, raw, "")
		defer t.Console.Withdraw(recordID(rec))
		if err := sentAgainAfterRefusals(t, "answer to a feed item", func() []Event { return attemptsOf(t, n, v0_1.PathFeedAnswers, target) }); err != nil {
			return err
		}
		select {
		case <-reply:
		case <-time.After(patience):
			return fmt.Errorf("the console took no answer to the item %s after it stopped refusing them", recordID(rec))
		case <-t.Ctx.Done():
			return t.Ctx.Err()
		}
		stop()
		t.Console.Book(rec)
		return storeKept(t, rec)
	}())
}
