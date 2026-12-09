// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/protocol/v0_1/envelope"
)

// The cases of key_replaced that end a key (spec/signatures.md, "A signature by a
// replaced key"): the console answers one request of the connector key_replaced, and the
// connector sends nothing more under that key, on any endpoint, under either transport,
// and after a restart.
// keyEndingCases are the cases of key_replaced that end a key and are not the feed's poll:
// the group registers them with its own, before the cases of forged messages, which leave
// the connector time to finish the full reads its pairings again begin.
func keyEndingCases() []Case {
	var cases []Case
	for _, k := range keyEndings {
		cases = append(cases, Case{
			ID: "protocol-signatures/" + k.name, Group: ProtocolSignatures,
			Run: func(t *T) error { return k.run(t) },
		})
	}
	return cases
}

// keyEndedWindow is how long a case watches a connector whose key a `key_replaced` answer
// ended: a connector that waits its own wait before it sends under that key, which grows
// from a second and is sixteen after four attempts, is seen to send under it, and
// the cases do not wait the five minutes a wait can come to.
const keyEndedWindow = 15 * time.Second

// keyEndedGrace is how long after the answer was delivered a request may begin and not
// count: the connector reads the answer and ends the key, and a request of another loop
// of the connector may begin in between.
const keyEndedGrace = 250 * time.Millisecond

// keyEndedRead is how long the connector is given to read the answer and end its key
// before a case restarts it.
const keyEndedRead = 2 * time.Second

// keyEnding is a case of a key ended by `key_replaced`.
type keyEnding struct {
	// name is the case's name.
	name string
	// transport is the transport the case is about, empty for either.
	transport string
	// path and op are the request the console answers key_replaced: the first one to the
	// path after the case begins.
	path, op string
	// what names the request in a failure.
	what string
	// provoke makes the connector send the request, nil when it sends it of itself.
	provoke func(t *T) error
	// restart restarts the connector after the answer, and the window runs on.
	restart bool
}

// keyEndings are the cases of key_replaced that end a key and are not the feed's poll, which
// protocol-signatures/key-replaced-ends-the-key-on-every-endpoint answers under pull.
var keyEndings = []keyEnding{
	{
		name: "key-replaced-on-the-announcement-ends-the-key", path: v0_1.PathManifest, op: decode.OpAnnounce,
		what: "announcement", provoke: func(t *T) error { return t.Driver.Restart(t.Ctx) },
	},
	{
		name: "key-replaced-on-a-page-of-the-full-read-ends-the-key", path: v0_1.PathRecords, op: decode.OpFullRead,
		what: "request of the full read", provoke: readsEveryRecordAgain,
	},
	{
		name: "key-replaced-on-an-answer-to-a-feed-item-ends-the-key", transport: Pull, path: v0_1.PathFeedAnswers, op: decode.OpFeedAnswer,
		what: "answer to a feed item", provoke: offersAnItem,
	},
	{
		name: "key-replaced-ends-the-key-across-a-restart", path: v0_1.PathManifest, op: decode.OpAnnounce,
		what: "announcement", provoke: func(t *T) error { return t.Driver.Restart(t.Ctx) }, restart: true,
	},
}

// readsEveryRecordAgain makes the connector read every record: under push it is paired
// again, under pull it loses its store and is paired again.
func readsEveryRecordAgain(t *T) error {
	if t.Config.Transport == Push {
		return rePair(t)
	}
	_, err := readAgain(t)
	return err
}

// offersAnItem offers a pull connector a record to carry out, which it answers at the
// feed's answers.
func offersAnItem(t *T) error {
	rec, body, err := freshApply(t)
	if err != nil {
		return err
	}
	raw, _, err := pullItem(decode.OpApply, recordID(rec), body)
	if err != nil {
		return err
	}
	reply := t.Console.Offer(&v0_1.FeedItem{Id: recordID(rec), Op: decode.OpApply}, raw, "")
	go func() {
		select {
		case <-reply:
			t.Console.Book(rec)
		case <-time.After(patience):
			t.Console.Withdraw(recordID(rec))
		case <-t.Ctx.Done():
		}
	}()
	return nil
}

// run answers the first request the connector sends to the case's path key_replaced, and
// checks that no request begins after it for keyEndedWindow, restarting the connector
// first when the case does.
func (k keyEnding) run(t *T) error {
	if k.transport != "" {
		if err := only(t, k.transport); err != nil {
			return err
		}
	}
	return keyEndedAfter(t, k.path, k.op, k.what, k.provoke, k.restart)
}

// keyEndedAfter is the check of a key ended by `key_replaced`. A request the connector
// signed before it read the answer is not one the answer ended, and may reach the console
// after it, as a long upload does. So the case lets the exchanges in flight end before it
// answers, and counts as sent after the answer only a request that began after the answer
// was delivered: written and flushed to the connection, which is the earliest the
// connector can have read it.
func keyEndedAfter(t *T, path, op, what string, provoke func(t *T) error, restart bool) error {
	if !t.Console.AwaitQuiet(t.Ctx, 30*time.Second, 500*time.Millisecond, v0_1.PathFeed) {
		return fmt.Errorf("the connector's requests did not end within 30 seconds, so that the case could answer its %s key_replaced with nothing else in flight", what)
	}
	var (
		mu        sync.Mutex
		answered  string
		delivered time.Time
	)
	done := make(chan struct{})
	n := t.Console.EventCount()
	t.Console.SetScript(Script{
		Rewrite: func(p string, a *Answer) {
			if !strings.HasSuffix(p, path) {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if answered != "" {
				return
			}
			keyReplaced(t, a, envelope.AnswerOps(op)[0])
			answered = a.RequestID
		},
		Delivered: func(p string, a *Answer) {
			mu.Lock()
			defer mu.Unlock()
			if answered == "" || a.RequestID != answered || !delivered.IsZero() {
				return
			}
			delivered = time.Now()
			close(done)
		},
	})
	if provoke != nil {
		if err := provoke(t); err != nil {
			return afterKeyReplaced(t, err)
		}
	}
	select {
	case <-done:
	case <-time.After(patience):
		return afterKeyReplaced(t, fmt.Errorf("the connector sent no %s within %v", what, patience))
	case <-t.Ctx.Done():
		return afterKeyReplaced(t, t.Ctx.Err())
	}
	mu.Lock()
	at := delivered
	mu.Unlock()
	if restart {
		// The connector reads the answer and ends its key before it is stopped.
		t.Console.Settle(t.Ctx, keyEndedRead)
		if err := t.Driver.Restart(t.Ctx); err != nil {
			return afterKeyReplaced(t, err)
		}
	}
	t.Console.Settle(t.Ctx, time.Until(at.Add(keyEndedWindow)))
	if e, ok := firstBegunAfter(t.Console.EventsFrom(n), at.Add(keyEndedGrace)); ok {
		after := "its " + what + " was answered key_replaced"
		if restart {
			after += " and it was restarted"
		}
		return afterKeyReplaced(t, &Failure{
			Message: fmt.Sprintf("the connector sent a request to %s %v after %s: the answer ends the key for the whole connection, on every endpoint, until the connector is paired again", e.Path, e.Began.Sub(at).Round(time.Millisecond), after),
			Sent:    e.Body,
		})
	}
	return afterKeyReplaced(t, nil)
}
