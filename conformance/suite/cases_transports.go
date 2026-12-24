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
		{ID: "protocol-transports/pull-first-poll-after-a-restart-names-the-kept-position", Group: ProtocolTransports, Run: pullKeepsItsPosition},
		{ID: "protocol-transports/pull-first-poll-after-a-restart-does-not-skip-an-item-the-connector-refused", Group: ProtocolTransports, Run: pullRefusedItemIsNotSkipped},
		{ID: "protocol-transports/pull-first-poll-after-a-restart-passes-an-item-with-an-unknown-op", Group: ProtocolTransports, Run: pullUnknownOpIsPassed},
		{ID: "protocol-transports/pull-first-poll-after-a-restart-passes-an-item-a-later-item-of-its-record-settled", Group: ProtocolTransports, Run: pullSettledItemIsPassed},
		{ID: "protocol-transports/pull-feed-read-while-a-later-page-of-the-full-read-is-answered-400", Group: ProtocolTransports, Run: pullFeedWhileALaterPageAnswered400},
		{ID: "protocol-transports/pull-feed-read-while-the-first-page-of-the-full-read-is-refused", Group: ProtocolTransports, Run: pullFeedWhileFirstPageRefused},
		{ID: "protocol-transports/pull-feed-read-while-every-record-is-read-again-after-position-lost", Group: ProtocolTransports, Run: pullFeedWhileReadingAgain},
		// The case of the restart during the first read comes after every case that checks a
		// position the connector saved: the connector it restarts may still be carrying out
		// the records of its read when the case ends, and a case that restarts it next would
		// then find a read that is not over, and no position saved.
		{ID: "protocol-transports/pull-restart-during-the-first-read-reads-every-record-again", Group: ProtocolTransports, Run: pullRestartDuringFirstRead},
		{ID: "protocol-transports/pull-repeated-offer-carried-out-again", Group: ProtocolTransports, Run: pullRepeatedOffer},
		{ID: "protocol-transports/full-read-pages-to-last", Group: ProtocolTransports, Run: fullReadPages},
		{ID: "protocol-transports/full-read-unknown-cursor-reads-again", Group: ProtocolTransports, Run: fullReadUnknownCursor},
		{ID: "protocol-transports/feed-unknown-position-reads-again", Group: ProtocolTransports, Run: feedUnknownPosition},
		{ID: "protocol-transports/feed-read-while-the-full-read-runs", Group: ProtocolTransports, Run: feedWhileFullRead},
		// The case pairs the connector again, which begins a full read; many cases follow it.
		{ID: "protocol-transports/pull-first-page-position-serves-a-read-back-and-a-forget-item-that-wait", Group: ProtocolTransports, Run: pullServesWaitingItems},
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
		{ID: "protocol-transports/feed-poll-refused-401-then-unanswered-keeps-its-identifier", Group: ProtocolTransports, Run: feedPollKeepsItsIdentifier},
		{ID: "protocol-transports/announcement-unanswered-six-times-keeps-its-identifier", Group: ProtocolTransports, Run: announcementPastSixAttempts},
		{ID: "protocol-transports/first-full-read-unanswered-eight-times-reads-every-page-once-let-through", Group: ProtocolTransports, Run: fullReadPastEightAttempts},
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
		return rec, rep, t.noAnswer(rep, "a record", patience)
	}
	if rep.Outcome != decode.OutcomeApplied {
		return rec, rep, t.fail(rep, "a record was answered %q, not applied%s", rep.Outcome, t.givenNote(rep))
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
	return emptyAnswerGivesAPosition(t)
}

// emptyAnswerGivesAPosition answers one poll with no item and a position later than the
// one it asked from, which the console gave: an item the console withdrew before any
// connector was served it left the head of the feed past the connector's position. An
// empty answer carries "a position the connector sends next" (spec/transports.md, "The
// feed"), so the next poll names it, and not the position the connector asked from.
func emptyAnswerGivesAPosition(t *T) error {
	next := t.Console.PassUnserved()
	n := t.Console.EventCount()
	t.Console.SetScript(Script{FeedEmptyAt: next})
	defer t.Console.SetScript(Script{})
	var polled []Event
	ok := t.Console.Await(t.Ctx, 20*time.Second, func(events []Event) bool {
		polled = polled[:0]
		for _, e := range events[min(n, len(events)):] {
			if strings.HasSuffix(e.Path, v0_1.PathFeed) && !strings.HasSuffix(e.Path, v0_1.PathFeedAnswers) {
				if p, _ := bodyMember(e.Body, "position"); p == next {
					return true
				}
				polled = append(polled, e)
			}
		}
		return false
	})
	if ok {
		return nil
	}
	if len(polled) == 0 {
		return fmt.Errorf("the connector did not poll the feed again")
	}
	last := polled[len(polled)-1]
	got, _ := bodyMember(last.Body, "position")
	return &Failure{Message: fmt.Sprintf("after an empty answer that gave the position %q the connector polled the feed from %q", next, got), Sent: last.Body}
}

// pullFirstKeptItem restarts the connector while the feed holds an item for it and checks
// that its first poll after the restart names no position past the item: a connector
// that restarts must not skip an item the feed kept. It accepts a poll with no position
// and an earlier one; that the poll names the position the connector kept is checked by
// pull-first-poll-after-a-restart-names-the-kept-position. A poll with no kept position,
// the first after a pairing, is not what this case reads.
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

// afterAnnouncement returns the events that follow the first announcement of a manifest
// in events, and nil when there is none. The process that was running before a restart
// may send requests until the restarted one starts, as it does when an author restarts it
// by hand: only what follows the restarted process's announcement is its own.
func afterAnnouncement(events []Event) []Event {
	for i, e := range events {
		if strings.HasSuffix(e.Path, v0_1.PathManifest) {
			return events[i:]
		}
	}
	return nil
}

// pollsAfterReading says whether the restarted process polled the feed after its first
// request for records: events are what the console received from the restart on, and the
// process that was running before may have sent requests among them until the restarted
// one announced itself.
func pollsAfterReading(events []Event) bool {
	own := afterAnnouncement(events)
	for i, e := range own {
		if strings.HasSuffix(e.Path, v0_1.PathRecords) {
			return len(eventsOn(own[i:], v0_1.PathFeed)) > 0
		}
	}
	return false
}

// restartedAndPolling restarts the connector and waits until the restarted process has
// announced its manifest and polled the feed. It returns the position that first poll
// names, and the number of events the console held when the restart began.
func restartedAndPolling(t *T) (position string, from int, err error) {
	from = t.Console.EventCount()
	if err := t.Driver.Restart(t.Ctx); err != nil {
		return "", from, err
	}
	var poll *Event
	if !t.Console.Await(t.Ctx, t.patienceForArrival(), func([]Event) bool {
		if polls := eventsOn(afterAnnouncement(t.Console.EventsFrom(from)), v0_1.PathFeed); len(polls) > 0 {
			poll = &polls[0]
		}
		return poll != nil
	}) {
		return "", from, fmt.Errorf("the connector did not announce its manifest and poll the feed after it was restarted")
	}
	got, _ := bodyMember(poll.Body, "position")
	return got, from, nil
}

// answeredAndPolledFrom offers the connector an item for a fresh recipient and waits
// until the console took the connector's answer and the connector polled the feed from the
// position after the item. The connector is restarted first, and the case reads nothing
// of what it did before: whatever an earlier case left unanswered is not owed by the
// restarted process, and the position this returns comes from what this case served and
// saw answered.
func answeredAndPolledFrom(t *T) (position string, err error) {
	if _, _, err := restartedAndPolling(t); err != nil {
		return "", err
	}
	n := t.Console.EventCount()
	if _, _, err := appliedRecord(t); err != nil {
		return "", err
	}
	position = t.Console.FeedHead()
	if err := awaitPolledFrom(t, n, position); err != nil {
		return "", err
	}
	return position, nil
}

// awaitPolledFrom waits until the connector polled the feed from position, after the
// console took an answer, among the events that follow the first n. The connector has
// then read the feed past the items it served and saved the position it keeps.
func awaitPolledFrom(t *T, n int, position string) error {
	if !t.Console.Await(t.Ctx, 20*time.Second, func(events []Event) bool {
		answered := false
		for _, e := range events[min(n, len(events)):] {
			if strings.HasSuffix(e.Path, v0_1.PathFeedAnswers) {
				answered = true
			}
			if answered && strings.HasSuffix(e.Path, v0_1.PathFeed) {
				if p, _ := bodyMember(e.Body, "position"); p == position {
					return true
				}
			}
		}
		return false
	}) {
		return fmt.Errorf("the connector did not poll the feed from the position %q after it answered an item", position)
	}
	return nil
}

// pullKeepsItsPosition restarts the connector, gives it an item and waits until the
// console took its answer and the connector polled from the position after it. It then
// offers a second item and refuses the answers to it with 503, which the connector sends
// again, until the restarted process announces its manifest; it restarts the connector
// while the second item has no answer taken, and checks the
// first poll the restarted process sends after its announcement: it names exactly the
// position after the first item. A position after the second item would skip an item the
// console took no answer to, and no position, or an earlier one, would read the first
// item again.
func pullKeepsItsPosition(t *T) error {
	if err := only(t, Pull); err != nil {
		return err
	}
	kept, err := answeredAndPolledFrom(t)
	if err != nil {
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
	// The console refuses every answer to the second item until the restarted process has
	// announced its manifest. Restart may return long after the process was restarted, as
	// it does when an author restarts it by hand and presses Enter later, and the
	// restarted process's answers must not meet a refusal meanwhile.
	n := t.Console.EventCount()
	t.Console.SetScript(Script{Intercept: func(path, _ string) *Canned {
		if strings.HasSuffix(path, v0_1.PathFeedAnswers) && afterAnnouncement(t.Console.EventsFrom(n)) == nil {
			return &Canned{Status: http.StatusServiceUnavailable}
		}
		return nil
	}})
	defer t.Console.SetScript(Script{})
	reply := t.Console.Offer(&v0_1.FeedItem{Id: recordID(rec), Op: decode.OpApply}, raw, "")
	defer t.Console.Withdraw(recordID(rec))
	if !t.Console.Await(t.Ctx, t.patienceForArrival(), func(events []Event) bool {
		return len(eventsOn(events[min(n, len(events)):], v0_1.PathFeedAnswers)) > 0
	}) {
		return fmt.Errorf("the connector sent no answer to the item %s", recordID(rec))
	}

	got, _, err := restartedAndPolling(t)
	if err != nil {
		return err
	}
	if got != kept {
		return &Failure{Message: fmt.Sprintf("the connector's first poll of the feed after a restart names the position %q, not %q, the position it polled from after the console took its answer to an item; the console took no answer to the item %s", got, kept, recordID(rec))}
	}
	select {
	case r := <-reply:
		t.Console.Book(rec)
		t.Record(body, r.Raw)
		return nil
	case <-time.After(patience):
		return fmt.Errorf("the connector, restarted, never answered the item %s it had left unanswered", recordID(rec))
	case <-t.Ctx.Done():
		return t.Ctx.Err()
	}
}

// pullRefusedItemIsNotSkipped restarts the connector, gives it an item it answers and
// waits until it polled from the position after it, then serves a record whose generation
// is below 1, which it refuses and answers nothing for (spec/obligations.md), and an item
// of another record, which it answers. It restarts the connector and checks that the
// first poll the restarted process sends after its announcement names the position
// before the refused record: a position after it skips an item the connector never
// answered.
func pullRefusedItemIsNotSkipped(t *T) error {
	if err := only(t, Pull); err != nil {
		return err
	}
	kept, err := answeredAndPolledFrom(t)
	if err != nil {
		return err
	}
	rec, _, err := freshApply(t)
	if err != nil {
		return err
	}
	body, err := t.editedApply(rec, func(record map[string]any) { record["generation"] = "0" })
	if err != nil {
		return err
	}
	rep, err := t.Send(decode.OpApply, body, refusing)
	if err != nil {
		return err
	}
	if rep.Answered {
		return t.fail(rep, "the connector answered %q to a record with generation 0", rep.Outcome)
	}
	n := t.Console.EventCount()
	if _, _, err := appliedRecord(t); err != nil {
		return err
	}
	// The connector polls from the position after the item it answered: it has then
	// read the feed past the refused record.
	if err := awaitPolledFrom(t, n, t.Console.FeedHead()); err != nil {
		return err
	}
	got, _, err := restartedAndPolling(t)
	if err != nil {
		return err
	}
	if got != kept {
		return &Failure{Message: fmt.Sprintf("the connector's first poll of the feed after a restart names the position %q, not %q, the position it polled from after the console took its answer to an item that came before a record it refused and gave no answer to", got, kept), Sent: body}
	}
	return nil
}

// pullUnknownOpIsPassed restarts the connector, gives it an item it answers, an item
// whose `op` is outside the list and another item it answers, waits until it polled from
// the position after the last, restarts it and checks that the first poll the restarted
// process sends after its announcement names that position: a connector answers nothing
// for the item with the unknown `op`, and holds no position back for it.
func pullUnknownOpIsPassed(t *T) error {
	if err := only(t, Pull); err != nil {
		return err
	}
	if _, _, err := restartedAndPolling(t); err != nil {
		return err
	}
	n := t.Console.EventCount()
	if _, _, err := appliedRecord(t); err != nil {
		return err
	}
	id := newID()
	raw := json.RawMessage(`{"id":"` + id + `","op":"an_operation_of_a_later_minor"}`)
	rep, err := t.offerPull(id, "an_operation_of_a_later_minor", raw, "", refusing)
	if err != nil {
		return err
	}
	if rep.Answered {
		return t.fail(rep, "the connector answered a feed item whose operation is outside the list")
	}
	if _, _, err := appliedRecord(t); err != nil {
		return err
	}
	want := t.Console.FeedHead()
	if err := awaitPolledFrom(t, n, want); err != nil {
		return err
	}
	got, _, err := restartedAndPolling(t)
	if err != nil {
		return err
	}
	if got != want {
		return &Failure{Message: fmt.Sprintf("the connector's first poll of the feed after a restart names the position %q, not %q, the position after the item it answered last; an item whose operation is outside the list, which it answered nothing for, came before that item", got, want), Sent: raw}
	}
	return nil
}

// pullSettledItemIsPassed restarts the connector, serves a record whose generation is
// below 1, which it refuses and answers nothing for, then the same record at generation 1,
// which it answers, waits until it polled from the position after that item, restarts it
// and checks that the first poll the restarted process sends after its announcement names
// that position: the later item of the record carried what the refused item held, in an
// answer the connector gave.
func pullSettledItemIsPassed(t *T) error {
	if err := only(t, Pull); err != nil {
		return err
	}
	if _, _, err := restartedAndPolling(t); err != nil {
		return err
	}
	rec, body, err := freshApply(t)
	if err != nil {
		return err
	}
	refused, err := t.editedApply(rec, func(record map[string]any) { record["generation"] = "0" })
	if err != nil {
		return err
	}
	n := t.Console.EventCount()
	rep, err := t.Send(decode.OpApply, refused, refusing)
	if err != nil {
		return err
	}
	if rep.Answered {
		return t.fail(rep, "the connector answered %q to a record with generation 0", rep.Outcome)
	}
	rep, err = t.SendID(recordID(rec), decode.OpApply, body, patience)
	if err != nil {
		return err
	}
	if !rep.Answered || rep.Outcome != decode.OutcomeApplied {
		return t.fail(rep, "the connector did not apply the record at generation 1 that followed a refused item of the record")
	}
	t.Console.Book(rec)
	want := t.Console.FeedHead()
	if err := awaitPolledFrom(t, n, want); err != nil {
		return err
	}
	got, _, err := restartedAndPolling(t)
	if err != nil {
		return err
	}
	if got != want {
		return &Failure{Message: fmt.Sprintf("the connector's first poll of the feed after a restart names the position %q, not %q, the position after an item it answered for a record whose earlier item it had refused", got, want), Sent: body}
	}
	return nil
}

// pullFeedWhileFirstPageRefused makes the connector read every record after it pairs
// again, and has the console answer every request of that read with 503, as a console
// does before its operator approves the connection, while the feed holds an item for the
// connector. The connector must poll the feed and answer the item while its read is still
// refused: the approval's probe reaches it through the feed. The console then lets the
// read through, and the connector must read it to its last page. The first page it gives
// names a feed position from before the item, which the connector has answered by then:
// the connector goes on from the position its feed gave it, and a connector that polls
// from the first page's position instead would read the item again.
func pullFeedWhileFirstPageRefused(t *T) error {
	if err := only(t, Pull); err != nil {
		return err
	}
	if err := bookRecipients(t, 2); err != nil {
		return err
	}
	restore := withPageSize(t, 1)
	defer restore()
	rec, body, err := freshApply(t)
	if err != nil {
		return err
	}
	raw, _, err := pullItem(decode.OpApply, recordID(rec), body)
	if err != nil {
		return err
	}
	var (
		mu       sync.Mutex
		refusing = true
		// before is the feed's head before the item is offered, "" until then.
		before string
	)
	// The console refuses every request of the full read, whatever page it asks for, until
	// the case lets it through, and its first page then names the feed position taken
	// before the item was offered, which the feed's head is past.
	t.Console.SetScript(Script{
		Intercept: func(path, _ string) *Canned {
			mu.Lock()
			defer mu.Unlock()
			if refusing && strings.HasSuffix(path, v0_1.PathRecords) {
				return &Canned{Status: http.StatusServiceUnavailable}
			}
			return nil
		},
		FirstPageFeedPosition: func(head string) string {
			mu.Lock()
			defer mu.Unlock()
			if before != "" {
				return before
			}
			return head
		},
	})
	letThrough := func() {
		mu.Lock()
		refusing = false
		mu.Unlock()
	}
	n, err := readAgain(t)
	if err != nil {
		letThrough()
		return err
	}
	// Whatever way the case ends, the console lets the read through and the case waits for
	// the connector to poll the feed again, so that a connector that read the feed only
	// after its first page is not still refused when the next case begins.
	defer func() {
		at := t.Console.EventCount()
		letThrough()
		t.Console.Await(t.Ctx, t.patienceForRetry(), func(events []Event) bool {
			return len(eventsOn(events[min(at, len(events)):], v0_1.PathFeed)) > 0
		})
	}()
	// The item is offered once the connector's read has begun and met its first refusal:
	// the feed loop of the process that ran before the pairing is ended by then, and does
	// not answer it.
	if !t.Console.Await(t.Ctx, t.patienceForArrival(), func(events []Event) bool {
		return len(eventsOn(events[min(n, len(events)):], v0_1.PathRecords)) > 0
	}) {
		return fmt.Errorf("the connector did not ask for the records after it paired again")
	}
	mu.Lock()
	before = t.Console.FeedHead()
	mu.Unlock()
	reply := t.Console.Offer(&v0_1.FeedItem{Id: recordID(rec), Op: decode.OpApply}, raw, "")
	defer t.Console.Withdraw(recordID(rec))
	select {
	case r := <-reply:
		t.Record(body, r.Raw)
	case <-time.After(t.patienceForArrival()):
		return &Failure{Message: fmt.Sprintf("the console answered every request of the connector's full read with 503, and the connector did not answer the item %s the feed held for it: a connector reads the feed while the first request of its full read is refused", recordID(rec)), Sent: raw}
	case <-t.Ctx.Done():
		return t.Ctx.Err()
	}
	// The console lets the read through. The connector, which sends the refused request
	// again, must read every page.
	released := t.Console.EventCount()
	letThrough()
	want := t.Console.BookSize() - 1
	if !t.Console.Await(t.Ctx, t.patienceForRetry(), func(events []Event) bool {
		cursors := 0
		for _, e := range eventsOn(events[min(released, len(events)):], v0_1.PathRecords) {
			if c, _ := bodyMember(e.Body, "cursor"); c != "" {
				cursors++
			}
		}
		return cursors >= want
	}) {
		return &Failure{Message: "the connector did not read the pages of its full read after the console stopped answering it with 503", Sent: raw}
	}
	t.Console.Book(rec)
	// The first page named the position before the item. A connector that goes on from it
	// polls from there once it has answered another item, and one that goes on from its
	// feed's position polls from the position after the item it answered last.
	if _, _, err := appliedRecord(t); err != nil {
		return err
	}
	var polls []string
	if !t.Console.Await(t.Ctx, t.patienceForRetry(), func(events []Event) bool {
		polls = polls[:0]
		answered := false
		for _, e := range events[min(released, len(events)):] {
			if strings.HasSuffix(e.Path, v0_1.PathFeedAnswers) {
				answered = true
			}
			if strings.HasSuffix(e.Path, v0_1.PathFeed) {
				p, _ := bodyMember(e.Body, "position")
				polls = append(polls, p)
				if answered {
					return true
				}
			}
		}
		return false
	}) {
		return fmt.Errorf("the connector did not poll the feed after it answered an item once its read was let through")
	}
	for _, p := range polls {
		if p == before {
			return &Failure{Message: fmt.Sprintf("the connector polled the feed from the position %q, the feed_position of the first page of its full read, after it had read the item %s that came after that position while the read was refused: it goes on from the position its feed last gave it", p, recordID(rec)), Sent: raw}
		}
	}
	return nil
}

// pullFeedWhileALaterPageAnswered400 makes the connector read every record after it pairs
// again, in pages of one record, and has the console answer 400 to every request of that read
// but the first, while the feed holds an item for the connector. The first page came with the
// position the connector reads the feed from, and it reads the feed while it reads the pages
// (spec/transports.md, "The paged full read"). A request answered 400 is sent again only at the
// backoff's cap, while the sender's other requests go on ("A refused request, and what a sender
// does"), so that the connector must poll the feed and answer the item meanwhile. The case does
// not wait the five minutes: the connector then loses its store and pairs again, and must read
// every record. A first page answered 400 is not tried: the connector has no feed_position
// then, and the text does not require it to have begun its feed. A status read as no answer,
// such as 404 or 500, is not tried either: the text requires the feed beside a read it refuses
// that way only for 503.
func pullFeedWhileALaterPageAnswered400(t *T) error {
	if err := only(t, Pull); err != nil {
		return err
	}
	if err := bookRecipients(t, 2); err != nil {
		return err
	}
	restore := withPageSize(t, 1)
	defer restore()
	rec, body, err := freshApply(t)
	if err != nil {
		return err
	}
	raw, _, err := pullItem(decode.OpApply, recordID(rec), body)
	if err != nil {
		return err
	}
	var (
		mu      sync.Mutex
		pages   int
		refused bool
	)
	err = func() error {
		n, err := readAgainUnder(t, func() {
			t.Console.SetScript(Script{Intercept: func(path, _ string) *Canned {
				if !strings.HasSuffix(path, v0_1.PathRecords) {
					return nil
				}
				mu.Lock()
				defer mu.Unlock()
				if pages++; pages == 1 {
					return nil
				}
				refused = true
				return &Canned{Status: http.StatusBadRequest, Code: "invalid_argument", Message: "the request is refused"}
			}})
		})
		if err != nil {
			return err
		}
		if !t.Console.Await(t.Ctx, t.patienceForArrival(), func([]Event) bool {
			mu.Lock()
			defer mu.Unlock()
			return refused
		}) {
			if len(eventsOn(t.Console.EventsFrom(n), v0_1.PathRecords)) == 0 {
				return fmt.Errorf("the connector did not ask for the records after it paired again")
			}
			return fmt.Errorf("the connector did not ask for the second page of its full read")
		}
		// The connector reads the console's answer before the item is offered.
		t.Console.Settle(t.Ctx, time.Second)
		reply := t.Console.Offer(&v0_1.FeedItem{Id: recordID(rec), Op: decode.OpApply}, raw, "")
		defer t.Console.Withdraw(recordID(rec))
		select {
		case r := <-reply:
			t.Record(body, r.Raw)
			t.Console.Book(rec)
			return nil
		case <-time.After(t.patienceForArrival()):
			return &Failure{Message: fmt.Sprintf("the console answered a later page of the connector's full read with HTTP status 400, and the connector did not answer the item %s the feed held for it: its other requests go on while a request answered 400 waits to be sent again", recordID(rec)), Sent: raw}
		case <-t.Ctx.Done():
			return t.Ctx.Err()
		}
	}()
	// Whatever the case found, the read that waits out its five minutes is ended with the
	// process that holds it, so that no later case meets it.
	t.Console.SetScript(Script{})
	if again := readAgainWhole(t); err == nil {
		err = again
	}
	return err
}

// pullFeedWhileReadingAgain answers the feed `position_lost`, as a console does that no
// longer holds the position the connector named, which makes the connector read every
// record again. The console answers every request of that read with 503 and the feed
// holds an item for the connector: the connector must poll the feed and answer the item
// while the read is under way, as it does while its first read is, since it reads the feed
// from `feed_position` while it reads the pages (spec/transports.md). The console then
// lets the read through, and the connector must read every page.
func pullFeedWhileReadingAgain(t *T) error {
	if err := only(t, Pull); err != nil {
		return err
	}
	if err := bookRecipients(t, 2); err != nil {
		return err
	}
	restore := withPageSize(t, 1)
	defer restore()
	rec, body, err := freshApply(t)
	if err != nil {
		return err
	}
	raw, _, err := pullItem(decode.OpApply, recordID(rec), body)
	if err != nil {
		return err
	}
	var (
		mu       sync.Mutex
		refusing = true
	)
	letThrough := func() {
		mu.Lock()
		refusing = false
		mu.Unlock()
	}
	n := t.Console.EventCount()
	t.Console.SetScript(Script{
		FeedLost: 1,
		Intercept: func(path, _ string) *Canned {
			mu.Lock()
			defer mu.Unlock()
			if refusing && strings.HasSuffix(path, v0_1.PathRecords) {
				return &Canned{Status: http.StatusServiceUnavailable}
			}
			return nil
		},
	})
	// Whatever way the case ends, the console lets the read through and the case waits for
	// the connector to poll the feed again, so that a connector that reads the feed only
	// after its read is not still refused when the next case begins.
	defer func() {
		at := t.Console.EventCount()
		letThrough()
		t.Console.Await(t.Ctx, t.patienceForRetry(), func(events []Event) bool {
			return len(eventsOn(events[min(at, len(events)):], v0_1.PathFeed)) > 0
		})
	}()
	// The item is offered once the connector's read has begun and met its first refusal.
	if !t.Console.Await(t.Ctx, t.patienceForArrival(), func(events []Event) bool {
		return len(eventsOn(events[min(n, len(events)):], v0_1.PathRecords)) > 0
	}) {
		return fmt.Errorf("the connector did not read every record again after the console answered its feed position_lost")
	}
	reply := t.Console.Offer(&v0_1.FeedItem{Id: recordID(rec), Op: decode.OpApply}, raw, "")
	defer t.Console.Withdraw(recordID(rec))
	select {
	case r := <-reply:
		t.Record(body, r.Raw)
	case <-time.After(t.patienceForArrival()):
		return &Failure{Message: fmt.Sprintf("the console answered every request of the connector's full read, begun again after position_lost, with 503, and the connector did not answer the item %s the feed held for it: a connector reads the feed while it reads the pages again", recordID(rec)), Sent: raw}
	case <-t.Ctx.Done():
		return t.Ctx.Err()
	}
	released := t.Console.EventCount()
	letThrough()
	want := t.Console.BookSize() - 1
	if !t.Console.Await(t.Ctx, t.patienceForRetry(), func(events []Event) bool {
		cursors := 0
		for _, e := range eventsOn(events[min(released, len(events)):], v0_1.PathRecords) {
			if c, _ := bodyMember(e.Body, "cursor"); c != "" {
				cursors++
			}
		}
		return cursors >= want
	}) {
		return &Failure{Message: "the connector did not read the pages of its full read after the console stopped answering it with 503", Sent: raw}
	}
	t.Console.Book(rec)
	return readEveryRecord(t)
}

// pullRestartDuringFirstRead makes the connector read every record after it pairs again,
// holds the console's answer to the second page of that read, restarts the connector
// while the read is unfinished, and checks that the restarted process reads every record
// again from the first page: a position its first read never kept is none to resume from.
// The console holds every request for the second page that the process running before the
// restart sends, however often it sends it, until the case ends, so that the first read
// is never finished; it does not hold the restarted process's own.
func pullRestartDuringFirstRead(t *T) error {
	if err := only(t, Pull); err != nil {
		return err
	}
	if err := bookRecipients(t, 2); err != nil {
		return err
	}
	restore := withPageSize(t, 1)
	defer restore()
	var (
		mu          sync.Mutex
		pageTwo     string // the cursor the first request for the second page names
		restartedAt = -1   // the number of events the console held when the restart began
	)
	reached := make(chan struct{})
	release := make(chan struct{})
	t.Console.SetScript(Script{FullReadPage: func(_ int, cursor string) {
		if cursor == "" {
			return
		}
		mu.Lock()
		if pageTwo == "" {
			pageTwo = cursor
			close(reached)
		}
		same, from := cursor == pageTwo, restartedAt
		mu.Unlock()
		if !same {
			return
		}
		if from >= 0 && afterAnnouncement(t.Console.EventsFrom(from)) != nil {
			// The restarted process has announced itself: this request is its own.
			return
		}
		select {
		case <-release:
		case <-t.Ctx.Done():
		}
	}})
	defer close(release)
	if _, err := readAgain(t); err != nil {
		return err
	}
	select {
	case <-reached:
	case <-time.After(patience):
		return fmt.Errorf("the connector did not ask for the second page of the full read")
	case <-t.Ctx.Done():
		return t.Ctx.Err()
	}
	n := t.Console.EventCount()
	mu.Lock()
	restartedAt = n
	mu.Unlock()
	if err := t.Driver.Restart(t.Ctx); err != nil {
		return err
	}
	var failure error
	if !t.Console.Await(t.Ctx, t.patienceForArrival(), func([]Event) bool {
		// The restarted process's own requests follow its announcement.
		for _, r := range eventsOn(afterAnnouncement(t.Console.EventsFrom(n)), v0_1.PathRecords) {
			if c, _ := bodyMember(r.Body, "cursor"); c != "" {
				failure = &Failure{Message: fmt.Sprintf("the restarted connector asked for the cursor %q, not from the first page", c), Sent: r.Body}
			}
			return true
		}
		return false
	}) {
		return &Failure{Message: "the connector, restarted before its first full read finished, did not read every record again"}
	}
	if failure != nil {
		return failure
	}
	// The console gives the position of the feed with the first page: the case ends once
	// the connector polls the feed from it, so that an item the next case offers comes
	// after that position. Only a poll after the restarted process's first request for
	// records is its own.
	if !t.Console.Await(t.Ctx, t.patienceForArrival(), func([]Event) bool {
		return pollsAfterReading(t.Console.EventsFrom(n))
	}) {
		return fmt.Errorf("the restarted connector did not poll the feed after it began to read every record again")
	}
	// The case waits for the last page and no longer: no case that follows it checks a
	// position the connector saved, so none depends on how fast the connector carries out
	// the records the pages held.
	if !t.Console.Await(t.Ctx, t.patienceForArrival(), func([]Event) bool {
		return t.Console.FullReadPages() >= t.Console.BookSize()
	}) {
		return fmt.Errorf("the restarted connector did not ask for the last page of the full read")
	}
	return nil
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
			return t.noAnswer(rep, fmt.Sprintf("the %s offer of the record %s, which was not carried out", ordinalN(i), recordID(rec)), patience)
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

// readAgainWhole makes the connector lose its store and pair again, as readAgain does, and
// waits until the full read the pairing began has served its last page and the connector's
// requests, but those of the feed, have been quiet. Under either transport no request of
// the connector answers the records of a full read (spec/transports.md, "The paged full
// read"), so that the wait ends when the last page is served, and the connector may still
// be carrying out its records. It returns an error when the read does not end within 30
// seconds.
func readAgainWhole(t *T) error {
	ended := t.Console.FullReadsEnded()
	if _, err := readAgain(t); err != nil {
		return err
	}
	if !t.Console.AwaitFullReadsEnded(t.Ctx, 30*time.Second, ended+1) {
		if t.Ctx.Err() != nil {
			return t.Ctx.Err()
		}
		return fmt.Errorf("the connector, paired again with its store deleted, did not read every record of the connection to its last page within 30 seconds")
	}
	if !t.Console.AwaitQuiet(t.Ctx, 30*time.Second, 500*time.Millisecond, v0_1.PathFeed) {
		return fmt.Errorf("the connector's requests did not end within 30 seconds of the last page of its full read")
	}
	return nil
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
	// The feed's head moves past the position the connector polls from, by an item
	// withdrawn before anything was served, so that the position the first page gives
	// is not the position that is lost: a connector that polls on from the lost position
	// would be told apart from one that polls from the first page's.
	t.Console.PassUnserved()
	n := t.Console.EventCount()
	t.Console.SetScript(Script{FeedLost: 1})
	defer t.Console.SetScript(Script{})
	var failure error
	ok := t.Console.Await(t.Ctx, 30*time.Second, func(events []Event) bool {
		fresh := events[min(n, len(events)):]
		first := -1
		for i, e := range fresh {
			if strings.HasSuffix(e.Path, v0_1.PathRecords) {
				if c, _ := bodyMember(e.Body, "cursor"); c == "" {
					first = i
					break
				}
			}
		}
		if first < 0 {
			return false
		}
		// The read began without a cursor, and it ends with its last request for a page.
		// While it runs the connector reads the feed from the position the first page
		// gave, and when it is over it goes on from there: a connector that returns to
		// the position that was lost polls from it, and the console answers it
		// position_lost again. Two polls after the last page are the first one that began
		// after the read and one more.
		last := first
		for i := first; i < len(fresh); i++ {
			if strings.HasSuffix(fresh[i].Path, v0_1.PathRecords) {
				last = i
			}
		}
		head := t.Console.FeedHead()
		polls := 0
		for _, f := range fresh[last+1:] {
			if strings.HasSuffix(f.Path, v0_1.PathFeed) && !strings.HasSuffix(f.Path, v0_1.PathFeedAnswers) {
				polls++
				if p, _ := bodyMember(f.Body, "position"); p != head {
					failure = &Failure{Message: fmt.Sprintf("after it read every record again the connector polled the feed from %q, not from the position %q of the first page", p, head), Sent: f.Body}
					return true
				}
			}
		}
		return polls >= 2
	})
	if failure != nil {
		return failure
	}
	if !ok {
		return fmt.Errorf("the connector, answered position_lost by the feed, did not read every record again and then poll the feed")
	}
	return nil
}

// feedWhileFullRead offers an item through the feed when the connector asks for the second
// page of a full read of three pages or more, and holds every request for the last page until the
// item has been served to the connector, so that only a connector that reads the feed
// while it reads the pages is given the last page: a record that changed after its page
// was served reaches the connector before the last page is asked for (spec/transports.md,
// "The paged full read"). The case sets no time at which the connector answers the item:
// it requires an answer, `applied` at the item's generation, within the time a case waits
// for an answer after the item was served, during the read or after it. The item is a new
// generation of the first record with its entitlements and a switch on: a record that holds
// only switches that are off, as an earlier case may have left it, is rightly answered
// `unlinked` by a connector that lost its store before the read (spec/obligations.md,
// "Linking an account to a recipient").
func feedWhileFullRead(t *T) error {
	if err := only(t, Pull); err != nil {
		return err
	}
	km, _, err := t.manifestKeys()
	if err != nil {
		return err
	}
	if err := bookRecipients(t, 3); err != nil {
		return err
	}
	book := t.Console
	book.mu.Lock()
	keys := book.bookKeysLocked()
	first := book.book[keys[0]]
	book.mu.Unlock()
	restore := withPageSize(t, 1)
	defer restore()
	// The requests for the second and for the last page, named by their cursors. The book
	// holds the records of the cases that ran before this one, so the read has three pages
	// or more.
	cursors := t.Console.PageCursors(1)
	if len(cursors) < 2 {
		return fmt.Errorf("the case reads %d pages of one record, not 3 or more", len(cursors)+1)
	}
	lastPage := cursors[len(cursors)-1]
	var (
		mu        sync.Mutex
		item      *v0_1.Record
		itemBody  []byte
		reply     <-chan FeedReply
		offeredAt time.Time
		lastAsked bool
		over      bool
		offer     sync.Once
	)
	offered := make(chan struct{})
	state := func() (*v0_1.Record, []byte, <-chan FeedReply, time.Time) {
		mu.Lock()
		defer mu.Unlock()
		return item, itemBody, reply, offeredAt
	}
	// Whatever was offered and not answered is taken out when the case ends, which also
	// releases a request for the last page that is still held.
	defer func() {
		mu.Lock()
		over = true
		rec := item
		mu.Unlock()
		if rec != nil {
			t.Console.Withdraw(recordID(rec))
		}
	}()
	t.Console.SetScript(Script{FullReadPage: func(_ int, cursor string) {
		switch cursor {
		case cursors[0]:
			// The first page was served: the record of its recipient changes now, and the
			// request for the second page is answered as it is asked.
			offer.Do(func() {
				defer close(offered)
				rec := t.record(first.Recipient, first.Generation+1, withSwitchOn(first.Entitlements, switchKeyFor(km, first.Recipient.GetKind()))...)
				body, err := t.ApplyBody(rec)
				if err != nil {
					return
				}
				raw, _, err := pullItem(decode.OpApply, recordID(rec), body)
				if err != nil {
					return
				}
				ch := t.Console.Offer(&v0_1.FeedItem{Id: recordID(rec), Op: decode.OpApply}, raw, "")
				mu.Lock()
				item, itemBody, reply, offeredAt = rec, raw, ch, time.Now()
				mu.Unlock()
			})
		case lastPage:
			// Every request for the last page waits here until the item has been served,
			// or until the case gave up waiting for it.
			mu.Lock()
			lastAsked = true
			rec, at := item, offeredAt
			mu.Unlock()
			if rec == nil {
				return
			}
			id := recordID(rec)
			t.Console.Await(t.Ctx, time.Until(at.Add(patience)), func([]Event) bool {
				mu.Lock()
				defer mu.Unlock()
				return over || !t.Console.ServedAt(id).IsZero()
			})
			if t.Console.ServedAt(id).IsZero() {
				t.Console.Withdraw(id)
			}
		}
	}})
	n, err := readAgain(t)
	if err != nil {
		return err
	}
	select {
	case <-offered:
	case <-time.After(patience + 20*time.Second):
		return fmt.Errorf("the connector did not ask for the second page of the full read")
	case <-t.Ctx.Done():
		return t.Ctx.Err()
	}
	rec, raw, ch, at := state()
	if rec == nil {
		return fmt.Errorf("the case could not make the item it offers")
	}
	id := recordID(rec)
	t.Console.Await(t.Ctx, time.Until(at.Add(patience))+2*time.Second, func([]Event) bool { return !t.Console.ServedAt(id).IsZero() })
	servedAt := t.Console.ServedAt(id)
	if servedAt.IsZero() {
		mu.Lock()
		asked := lastAsked
		mu.Unlock()
		if asked {
			return &Failure{Message: fmt.Sprintf("the record %s, which changed after its page of the full read was served, had not reached the connector when it asked for the last page: the console held the request for %v and the connector had not read the feed", id, patience), Sent: raw}
		}
		return &Failure{Message: fmt.Sprintf("the connector had not read the record %s from the feed %v after it was offered, and had not asked for the last page of its full read", id, patience), Sent: raw}
	}
	var answer FeedReply
	select {
	case answer = <-ch:
	default:
		select {
		case answer = <-ch:
		case <-time.After(time.Until(servedAt.Add(patience))):
			return &Failure{Message: fmt.Sprintf("the connector gave no answer to the record %s within %v of being served it", id, patience), Sent: raw}
		case <-t.Ctx.Done():
			return t.Ctx.Err()
		}
	}
	// The connector lost its store before this read: an account an operator gave, whose link it
	// kept there alone and finds no other way, it rightly answers `unlinked`.
	if a := answer.Answer; a.GetOutcome() == decode.OutcomeUnlinked && t.mayStayUnlinked(bookKey(rec.Recipient)) {
		t.noteGivenUnlinked()
	} else if a.GetOutcome() != decode.OutcomeApplied || a.GetAppliedGeneration() != rec.Generation {
		lost := ""
		if a.GetOutcome() == decode.OutcomeUnlinked {
			lost = "; the driver deleted the connector's store before this read"
		}
		return &Failure{
			Message: fmt.Sprintf("the connector answered the record %s %q at generation %d, not applied at generation %d%s%s", id, a.GetOutcome(), a.GetAppliedGeneration(), rec.Generation,
				t.givenNote(&Reply{Outcome: a.GetOutcome(), Recipient: rec.Recipient}), lost),
			Sent: raw, Received: answer.Raw,
		}
	}
	// The read ends with its last page, which the console answers once the item was served.
	t.Console.Await(t.Ctx, patience, func([]Event) bool {
		return len(eventsOn(t.Console.EventsFrom(n), v0_1.PathRecords)) >= len(cursors)+1
	})
	t.Console.Book(rec)
	return nil
}

// withSwitchOn returns the entries with the switch key on; an empty key, of a kind of
// recipient the manifest declares no switch for, leaves them as they are.
func withSwitchOn(entries []*v0_1.Entry, key string) []*v0_1.Entry {
	if key == "" {
		return entries
	}
	out := []*v0_1.Entry{onSwitch(key)}
	for _, e := range entries {
		if e.GetKey() != key {
			out = append(out, e)
		}
	}
	return out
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
		return errNoSwitch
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
	announcedAndQuiet(t)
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
	if !t.Console.Await(t.Ctx, restartPatience, func([]Event) bool { return len(announcesAfter(t, n)) > 0 }) {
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
// lets the request through: three, so that the wait before each of the next three attempts
// is checked against the backoff's floor, half a second, one second and two, and the last
// is above the one second that a sender that waits a constant second keeps to.
const refusals = 3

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

// awaitNothingInFlight waits until the connector's requests but its polls of the feed have
// ended, so that a request of a pairing or of a case before, still sent or sent again, is not
// taken for the request the case refuses, which the case counts from the script it sets next.
// An announcement answered otherwise than 200 is waited for until it was sent again and taken,
// and so, under push, is the first one of a connector that has sent none yet: what a process has still to
// send when a case ends it may reach the console after the case set its script.
// The poll of the feed is left out: it is held open and never ends.
func awaitNothingInFlight(t *T, what string) error {
	// Only under push does an announcement follow a pairing. A connector that announces only
	// after a restart is waited for in vain, and one that never sends a refused announcement
	// again fails the case about that and no other.
	if t.Config.Transport == Push {
		t.Console.Await(t.Ctx, restartPatience, func([]Event) bool { return len(announcesAfter(t, 0)) > 0 })
	}
	t.Console.AwaitAnnouncementTaken(t.Ctx, t.patienceForRetry())
	if !t.Console.AwaitQuiet(t.Ctx, 30*time.Second, 500*time.Millisecond, v0_1.PathFeed) {
		return fmt.Errorf("the connector's requests did not end within 30 seconds, so that the case could %s with nothing else in flight", what)
	}
	return nil
}

// refusedAnnouncement restarts the connector and refuses its announcement the times of refusals.
func refusedAnnouncement(t *T) error {
	rec, _, err := appliedRecord(t)
	if err != nil {
		return err
	}
	if err := awaitNothingInFlight(t, "refuse the announcement of its restart"); err != nil {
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

// refusedFullReadPage makes the connector read every record in two pages and refuses the
// second page the times of refusals. Under pull the feed answers position_lost, which asks for
// a full read with the store kept, and the case checks the connector kept its store. Under push
// a pairing again with the store kept asks for no read, and only a lost store does
// (spec/transports.md, "The paged full read"), so that the connector loses its store and is
// paired again. The store is then gone and the case checks what it is for, that the refused
// page is sent again and that the read it belongs to then ends with the records carried out: once
// the read has served its last page the read-back lists every recipient the console holds, within
// the time a refused request is waited for, as a connector that carries its records out after the
// last page, slowly or all at once, does, and a connector that gave the read up does not. The
// case asks that each recipient is listed and not at what generation, so that the application's
// refusal of an entry fails nothing here.
func refusedFullReadPage(t *T) error {
	if err := bookRecipients(t, 1); err != nil {
		return err
	}
	rec, _, err := appliedRecord(t)
	if err != nil {
		return err
	}
	// A read the connector began when it was paired, or one of the cases before this, may
	// still be asking for pages: its next page would be counted as the second request
	// below, and the page the case refuses would be the first page of the read it begins.
	if err := awaitNothingInFlight(t, "refuse the second page of its full read"); err != nil {
		return err
	}
	// Under pull the read the case asks for leaves the process running, and a read begun
	// before it may be carrying out a page, with nothing in flight meanwhile. Under push the
	// case stops the process.
	if t.Config.Transport == Pull && !t.Console.AwaitFullReadEnd(t.Ctx, 30*time.Second) {
		return fmt.Errorf("the connector's full read, begun before the case, did not reach its last page within 30 seconds, so that the case could refuse the second page of its full read")
	}
	restore := withPageSize(t, max(t.Console.BookSize()-1, 1))
	defer restore()
	return afterRefusals(t, func() error {
		n := t.Console.EventCount()
		ended := t.Console.FullReadsEnded()
		base := Script{}
		if t.Config.Transport == Pull {
			base.FeedLost = 1
		}
		var (
			target func() string
			stop   = func() {}
		)
		defer func() { stop() }()
		refuse := func() { target, stop = refuseRequest(t, base, v0_1.PathRecords, 2) }
		if t.Config.Transport == Push {
			if _, err := readAgainUnder(t, refuse); err != nil {
				return err
			}
		} else {
			refuse()
		}
		attempts := func() []Event { return attemptsOf(t, n, v0_1.PathRecords, target) }
		if err := sentAgainAfterRefusals(t, "page of the full read", attempts); err != nil {
			return err
		}
		if c, _ := bodyMember(attempts()[0].Body, "cursor"); c == "" {
			return &Failure{Message: "the request of the full read the console refused is not its second page", Sent: attempts()[0].Body}
		}
		stop()
		if t.Config.Transport == Push {
			return readEndedWithTheRecords(t, ended)
		}
		return storeKept(t, rec)
	}())
}

// readAgainUnder makes the connector lose its store, sets what the console is to do and pairs
// the connector again: what the process that was stopped had still to send is met by no
// script of the case.
func readAgainUnder(t *T, script func()) (int, error) {
	if err := t.Driver.LoseStore(t.Ctx); err != nil {
		return t.Console.EventCount(), err
	}
	script()
	n := t.Console.EventCount()
	return n, pairAgain(t)
}

// readEndedWithTheRecords checks that the full read the refused page belonged to, the one after
// the full reads that had ended, served its last page and that the connector then carries every
// record out, as readEveryRecord waits for it: a connector that gave the read up after the
// refusals carried out none of the records it had not reached.
func readEndedWithTheRecords(t *T, ended int) error {
	if !t.Console.AwaitFullReadsEnded(t.Ctx, 30*time.Second, ended+1) {
		if t.Ctx.Err() != nil {
			return t.Ctx.Err()
		}
		return fmt.Errorf("the connector did not read every record to the last page within 30 seconds of sending the page the console refused again")
	}
	return readEveryRecord(t)
}

// refusedFeedPoll refuses a pull connector's next poll of the feed the times of refusals.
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

// refusedFeedAnswer offers a pull connector a record and refuses its answer the times of refusals.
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
	if err := awaitNothingInFlight(t, "refuse its answer to a feed item"); err != nil {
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

// ---------------------------------------------------------------- a request sent until it is answered

// readEveryRecord waits until the connector's read-back lists every recipient the console
// holds, which it does once its full read has carried every record out: a case that ends
// when the last page was asked for leaves the connector in the middle of its read for the
// case after it.
func readEveryRecord(t *T) error {
	t.Console.mu.Lock()
	keys := t.Console.bookKeysLocked()
	t.Console.mu.Unlock()
	deadline := time.Now().Add(t.patienceForRetry())
	for {
		items, pages, err := t.ReadBackAll()
		if err != nil {
			return err
		}
		complete := true
		for _, k := range keys {
			complete = complete && items[k] != nil
		}
		if complete {
			return nil
		}
		if time.Now().After(deadline) || t.Ctx.Err() != nil {
			return t.fail(pages[len(pages)-1], "the connector did not carry out every record of its full read, though it asked for every page")
		}
		t.Console.Settle(t.Ctx, 200*time.Millisecond)
	}
}

// backoffThrough is the least time a sender that waits the specification's floor takes to
// send a request n times: the floor after each attempt before the last.
func backoffThrough(n int) time.Duration {
	var total time.Duration
	for i := 1; i < n; i++ {
		total += retry.Floor(i, 0)
	}
	return total
}

// feedPollKeepsItsIdentifier answers a poll of the feed 401 and its next attempt 503, and
// lets the third through: all three carry the identifier of the first. A request is sent
// again under its first identifier until it is answered (spec/transports.md), and a refusal
// before an attempt that got no answer does not end it.
func feedPollKeepsItsIdentifier(t *T) error {
	if err := only(t, Pull); err != nil {
		return err
	}
	return afterRefusals(t, feedPollAfterRefusal(t))
}

// feedPollAfterRefusal is the body of feedPollKeepsItsIdentifier: the connector of a case
// of refusals is paired again when the case fails, in case the refusal ended its pairing.
func feedPollAfterRefusal(t *T) error {
	var (
		mu   sync.Mutex
		id   string
		seen int
	)
	n := t.Console.EventCount()
	t.Console.SetScript(Script{Intercept: func(path, got string) *Canned {
		if !strings.HasSuffix(path, v0_1.PathFeed) {
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		if id == "" {
			id = got
		}
		if got != id {
			return nil
		}
		switch seen++; seen {
		case 1:
			return unauthenticated()
		case 2:
			return &Canned{Status: http.StatusServiceUnavailable}
		}
		return nil
	}})
	defer t.Console.SetScript(Script{})
	polls := func() []Event { return eventsOn(t.Console.EventsFrom(n), v0_1.PathFeed) }
	target := func() string { mu.Lock(); defer mu.Unlock(); return id }
	// The poll the console refuses and the two after it.
	ofTarget := func() []Event {
		var out []Event
		for _, e := range polls() {
			if e.ID == target() {
				out = append(out, e)
			}
		}
		return out
	}
	if !t.Console.Await(t.Ctx, t.patienceForArrival(), func([]Event) bool { return len(ofTarget()) >= 2 }) {
		f := &Failure{Message: "the connector did not send its poll of the feed again after the console refused it with HTTP status 401: a refusal ends no key, and a refused request is sent again"}
		if got := ofTarget(); len(got) > 0 {
			f.Sent = got[0].Body
		} else if got := polls(); len(got) > 0 {
			f.Message, f.Sent = "the connector sent no poll of the feed for the console to refuse", got[0].Body
		} else {
			return fmt.Errorf("the connector sent no poll of the feed for the console to refuse")
		}
		return f
	}
	// The attempt that follows the second: under the first identifier, or the connector
	// gave the poll up.
	var after *Event
	if !t.Console.Await(t.Ctx, t.patienceForRetry(), func([]Event) bool {
		seenTwo := 0
		for _, e := range polls() {
			if seenTwo >= 2 {
				e := e
				after = &e
				return true
			}
			if e.ID == target() {
				seenTwo++
			}
		}
		return false
	}) {
		return &Failure{Message: fmt.Sprintf("the connector did not poll the feed again within %v of a poll answered 401 and then 503", t.patienceForRetry()), Sent: ofTarget()[1].Body}
	}
	if after.ID != target() {
		return &Failure{Message: fmt.Sprintf("the connector polled the feed again under the identifier %q after its poll %q was answered 401 and then 503, not under the first attempt's: a request that got no answer is sent again under its first identifier", after.ID, target()), Sent: after.Body}
	}
	return nil
}

// announcementPastSixAttempts restarts the connector and answers its first six attempts at
// the announcement 503: the seventh comes under the first identifier. A request is sent
// again under its first identifier until it is answered, however many attempts that takes,
// so a connector that gives an announcement up after six attempts sends nothing more.
func announcementPastSixAttempts(t *T) error {
	const unanswered = 6
	canned := make([]*Canned, unanswered)
	for i := range canned {
		canned[i] = &Canned{Status: http.StatusServiceUnavailable}
	}
	// The wait for the attempts the answers go to is the floor of each, and one patience
	// for the attempt after the last.
	all, err := announceAnswered(t, canned, backoffThrough(unanswered+1)+t.patienceForRetry())
	if err != nil {
		return err
	}
	for _, e := range all[1:] {
		if e.ID != all[0].ID {
			return &Failure{Message: fmt.Sprintf("the connector sent its announcement again under the identifier %q, not the first attempt's %q", e.ID, all[0].ID), Sent: e.Body}
		}
	}
	if len(all) > unanswered {
		return nil
	}
	// The connector gave the announcement up: it announces again after a restart, so that
	// the cases after this one find it announced.
	n := t.Console.EventCount()
	if err := t.Driver.Restart(t.Ctx); err == nil {
		t.Console.Await(t.Ctx, 20*time.Second, func([]Event) bool { return len(announcesAfter(t, n)) > 0 })
	}
	return &Failure{Message: fmt.Sprintf("the connector sent its announcement %d times, each answered 503, and not a %dth time: a request that got no answer is sent again until it is answered", len(all), unanswered+1), Sent: all[len(all)-1].Body}
}

// fullReadPastEightAttempts makes the connector read every record after it pairs again
// and answers the first request of that read 503 eight times: the ninth attempt comes under
// the first identifier, and once the console lets it through the connector reads every
// page. A console refuses the read until its operator approves the connection, and an
// approval later than the connector's attempts take must still be read.
func fullReadPastEightAttempts(t *T) error {
	const unanswered = 8
	if err := bookRecipients(t, 3); err != nil {
		return err
	}
	restore := withPageSize(t, 1)
	defer restore()
	var (
		mu      sync.Mutex
		id      string
		refused int
	)
	return afterRefusals(t, func() error {
		n, err := readAgainUnder(t, func() {
			t.Console.SetScript(Script{Intercept: func(path, got string) *Canned {
				if !strings.HasSuffix(path, v0_1.PathRecords) {
					return nil
				}
				mu.Lock()
				defer mu.Unlock()
				if id == "" {
					id = got
				}
				if got != id || refused >= unanswered {
					return nil
				}
				refused++
				return &Canned{Status: http.StatusServiceUnavailable}
			}})
		})
		if err != nil {
			return err
		}
		target := func() string { mu.Lock(); defer mu.Unlock(); return id }
		attempts := func() []Event { return attemptsOf(t, n, v0_1.PathRecords, target) }
		if !t.Console.Await(t.Ctx, t.patienceForArrival(), func([]Event) bool { return len(attempts()) > 0 }) {
			return fmt.Errorf("the connector did not ask for the records after it paired again")
		}
		// Each attempt is waited for from the one before it, by the floor of the backoff and
		// a patience.
		for i := 1; i <= unanswered; i++ {
			if !t.Console.Await(t.Ctx, retry.Floor(i, 0)+t.patienceForRetry(), func([]Event) bool { return len(attempts()) > i }) {
				got := attempts()
				return &Failure{Message: fmt.Sprintf("the connector asked for the first page of its full read %d times, each answered 503, and not a %dth time: a request that got no answer is sent again until it is answered", len(got), i+1), Sent: got[len(got)-1].Body}
			}
		}
		for _, e := range attempts()[1:] {
			if e.ID != target() {
				return &Failure{Message: fmt.Sprintf("the connector sent the first page of its full read again under the identifier %q, not the first attempt's %q", e.ID, target()), Sent: e.Body}
			}
		}
		released := len(attempts())
		want := t.Console.BookSize() - 1
		if !t.Console.Await(t.Ctx, t.patienceForRetry(), func(events []Event) bool {
			cursors := 0
			for _, e := range eventsOn(events[min(n, len(events)):], v0_1.PathRecords) {
				if c, _ := bodyMember(e.Body, "cursor"); c != "" {
					cursors++
				}
			}
			return cursors >= want
		}) {
			got := attempts()
			return &Failure{Message: fmt.Sprintf("the connector, answered 503 eight times and then let through at its %dth attempt, did not read the pages that follow the first", released), Sent: got[len(got)-1].Body}
		}
		return readEveryRecord(t)
	}())
}
