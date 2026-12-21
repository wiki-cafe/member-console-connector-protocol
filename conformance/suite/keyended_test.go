// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	"membcons.dev/connector/conformance/fixture"
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sign"
)

// A request that began before the answer was delivered and was read whole after it, as a
// long upload is, is no activity after the answer; one that began after it is.
func TestARequestThatBeganBeforeTheAnswerWasDeliveredIsNoLaterActivity(t *testing.T) {
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	inFlight := Event{Path: "/connectors/records", Began: at.Add(-300 * time.Millisecond), At: at.Add(200 * time.Millisecond)}
	if e, ok := firstBegunAfter([]Event{inFlight}, at); ok {
		t.Fatalf("a request that began 300 ms before the delivery and ended 200 ms after it was counted: %+v", e)
	}
	later := Event{Path: "/connectors/feed", Began: at.Add(time.Millisecond), At: at.Add(2 * time.Millisecond)}
	if e, ok := firstBegunAfter([]Event{inFlight, later}, at); !ok || e.Path != later.Path {
		t.Fatalf("a request that began after the delivery was not found: %+v, %v", e, ok)
	}
}

// The console lets the exchanges in flight end before it answers: a request being
// handled holds it, the feed's long poll does not, and a quiet that is broken starts again.
func TestTheConsoleWaitsForExchangesInFlightToEndButNotForTheFeed(t *testing.T) {
	c := &Console{wake: make(chan struct{})}
	const feed, records = "/connectors/feed", "/connectors/records"
	c.begin(feed)
	if !c.AwaitQuiet(context.Background(), time.Second, 50*time.Millisecond, feed) {
		t.Fatal("the feed's poll held the console")
	}
	c.begin(records)
	start := time.Now()
	go func() {
		time.Sleep(300 * time.Millisecond)
		c.end(records)
	}()
	if c.AwaitQuiet(context.Background(), 100*time.Millisecond, 50*time.Millisecond, feed) {
		t.Fatal("the console was quiet while a request was in flight")
	}
	if !c.AwaitQuiet(context.Background(), 5*time.Second, 200*time.Millisecond, feed) {
		t.Fatal("the console never became quiet")
	}
	if got := time.Since(start); got < 500*time.Millisecond {
		t.Fatalf("the console was quiet %v after a request began, 200 ms short of the request's end and its quiet", got)
	}
}

// The cases of a key ended by key_replaced, beside the one that answers a pull connector's poll of
// the feed.
const (
	keyEndedFeedCase         = "protocol-signatures/key-replaced-ends-the-key-on-every-endpoint"
	keyEndedAnnouncementCase = "protocol-signatures/key-replaced-on-the-announcement-ends-the-key"
	keyEndedFullReadCase     = "protocol-signatures/key-replaced-on-a-page-of-the-full-read-ends-the-key"
	keyEndedFeedAnswerCase   = "protocol-signatures/key-replaced-on-an-answer-to-a-feed-item-ends-the-key"
	keyEndedRestartCase      = "protocol-signatures/key-replaced-ends-the-key-across-a-restart"
	keyEndedPushCallCase     = "protocol-signatures/key-replaced-push-connector-answers-503-until-paired-again"
)

// newKeyCase checks that a new code is proved under a key the connection never had.
const newKeyCase = "connector-pairing/each-new-code-proved-under-a-new-key"

// waitingItemsCase checks a connector answers a read-back item and a forget item that
// waited in the feed before its full read.
const waitingItemsCase = "protocol-transports/pull-first-page-position-serves-a-read-back-and-a-forget-item-that-wait"

// An announcement that began before the refusal was delivered, or carried the refused
// request's identifier, is no sign that the connector read the refusal: only one of another
// identifier that began after the delivery is.
func TestOnlyAnAnnouncementOfANewIdentifierAfterTheDeliveryIsAReaction(t *testing.T) {
	at := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	announce := func(id string, began time.Duration) Event {
		return Event{Path: "/connectors/manifest", ID: id, Began: at.Add(began), At: at.Add(began + time.Millisecond)}
	}
	c := &Console{wake: make(chan struct{})}
	T := &T{Console: c}
	c.events = []Event{
		announce("stale", -2*time.Second), announce("refused", -time.Second),
		announce("stale", time.Millisecond*-1), announce("refused", 2*time.Second),
	}
	if others, again := announcedAfter(T, 0, "refused", at); len(others) != 0 || again != 1 {
		t.Fatalf("others %v, again %d, want none and the first identifier sent again once", others, again)
	}
	c.events = append(c.events, announce("reaction", 3*time.Second), announce("reaction", 4*time.Second))
	if others, _ := announcedAfter(T, 0, "refused", at); len(others) != 1 || others[0] != "reaction" {
		t.Fatalf("others %v, want the one reaction", others)
	}
}

// The connector can read an answer once the console began to write it, and send its next
// announcement before the console's goroutine runs again to take the time it finished: the
// refusal is dated from the beginning of the write, so that announcement is a reaction.
func TestARefusalIsDatedFromTheBeginningOfItsWrite(t *testing.T) {
	writing := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	note := newRefusalNote()
	note.id = "refused"
	note.delivered("/connectors/manifest", &Answer{RequestID: "refused", Writing: writing})
	if id, at, ok := note.await(&T{Ctx: context.Background()}); !ok || id != "refused" || !at.Equal(writing) {
		t.Fatalf("id %q at %v ok %v, want the refusal dated %v", id, at, ok, writing)
	}
}

// A full read that has served its first page and not its last is not over, however long
// the connector takes between pages: the console waits for the last page and not for a
// stretch with nothing in flight.
func TestTheConsoleWaitsForTheLastPageOfTheFullReadAndNotForQuiet(t *testing.T) {
	c := &Console{wake: make(chan struct{}), book: map[string]*v0_1.Record{}, PageSize: 1}
	for _, id := range []string{"a", "b", "c"} {
		c.Book(&v0_1.Record{Recipient: &v0_1.Recipient{Kind: "person", Id: id}})
	}
	if !c.AwaitFullReadEnd(context.Background(), 50*time.Millisecond) {
		t.Fatal("the console waited for a read that never began")
	}
	svc := consoleService{c: c}
	page := func(cursor string) *v0_1.FullReadPage {
		t.Helper()
		res, err := svc.FullRead(context.Background(), connect.NewRequest(&v0_1.FullRead{Cursor: cursor}))
		if err != nil {
			t.Fatal(err)
		}
		return res.Msg
	}
	first := page("")
	if c.AwaitFullReadEnd(context.Background(), 100*time.Millisecond) {
		t.Fatal("the console took a read with pages to come as over")
	}
	// The connector carries out the page's record for longer than any quiet the console
	// could wait for, and asks for the next page.
	go func() {
		time.Sleep(700 * time.Millisecond)
		second := page(first.NextCursor)
		page(second.NextCursor)
	}()
	start := time.Now()
	if !c.AwaitFullReadEnd(context.Background(), 10*time.Second) {
		t.Fatal("the console never saw the last page")
	}
	if got := time.Since(start); got < 600*time.Millisecond {
		t.Fatalf("the console took the read as over after %v, before its last page", got)
	}
}

// The count of a key ended by key_replaced leaves out a request signed under a key the console
// pinned after the one the answer ended once the console pinned it, and counts a request signed
// under the ended key, one that began before the console pinned the key it is signed under, one
// signed under a key the console never pinned, and one without a signature.
func TestOnlyARequestOfALaterPairingIsLeftOutOfTheCountAfterKeyReplaced(t *testing.T) {
	const connection = "7f1c2b9e-5d0a-4a8e-9a39-0d0f6c2d4e11"
	pinned := time.Now()
	newKey := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return pub, priv
	}
	endedPub, endedPriv := newKey()
	laterPub, laterPriv := newKey()
	_, strangerPriv := newKey()
	signed := func(priv ed25519.PrivateKey, path, id string, body string, began time.Time) Event {
		h, err := sign.SignMessage([]ed25519.PrivateKey{priv}, connection, id, began, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		return Event{Path: path, ID: id, Body: []byte(body), Timestamp: h.Timestamp, Signature: h.Signature, At: began, Began: began}
	}
	later := []KeyPin{{Key: laterPub, At: pinned}}
	events := []Event{
		signed(laterPriv, "/connectors/manifest", "after_pin", `{}`, pinned.Add(time.Second)),
		signed(laterPriv, "/connectors/manifest", "just_before_pin", `{}`, pinned.Add(-100*time.Millisecond)),
		signed(laterPriv, "/connectors/records", "before_pin", `{}`, pinned.Add(-time.Second)),
		signed(endedPriv, "/connectors/records", "ended", `{}`, pinned.Add(time.Second)),
		signed(strangerPriv, "/connectors/feed", "stranger", `{}`, pinned.Add(time.Second)),
		{Path: "/connectors/feed", ID: "unsigned", Began: pinned.Add(time.Second), At: pinned.Add(time.Second)},
	}
	ids := func(es []Event) (out []string) {
		for _, e := range es {
			out = append(out, e.ID)
		}
		return out
	}
	want := []string{"just_before_pin", "before_pin", "ended", "stranger", "unsigned"}
	if got := ids(notOfALaterPairing(connection, endedPub, later, events)); !reflect.DeepEqual(got, want) {
		t.Fatalf("counted %v, want %v", got, want)
	}
	// With no pairing after the answer, the requests under the later key are counted too.
	if got := ids(notOfALaterPairing(connection, endedPub, nil, events[:1])); len(got) != 1 {
		t.Fatalf("a request under a key no pairing gave was not counted: %v", got)
	}
	// A key the console pinned again after the ended one is a later key too, and a request
	// signed under it after that pin is signed under the ended key as well: it counts, where a
	// request signed under another later key from then on does not.
	again := []KeyPin{{Key: laterPub, At: pinned.Add(-time.Hour)}, {Key: endedPub, At: pinned.Add(-time.Hour)}}
	both := signed(endedPriv, "/connectors/records", "both", `{}`, pinned.Add(time.Second))
	if got := ids(notOfALaterPairing(connection, endedPub, again, []Event{both, events[0]})); !reflect.DeepEqual(got, []string{"both"}) {
		t.Fatalf("counted %v, want the request signed under the ended key, which a later pairing pinned again, and not the one under the other later key", got)
	}
	// A pairing call under pull is signed under the key its body names as the caller's, and
	// is the connector's of the later pairing when that key is a later one.
	callBody := func(k ed25519.PublicKey) string { return `{"caller_key":"` + sign.EncodeKey(k) + `"}` }
	// The pairing call of a pull connector begins before the console pins the key it carries, since
	// the console pins inside the call.
	pair := signed(laterPriv, v0_1.PathPair+"/"+connection, "pair_later", callBody(laterPub), pinned.Add(-5*time.Millisecond))
	pairEnded := signed(endedPriv, v0_1.PathPair+"/"+connection, "pair_ended", callBody(endedPub), pinned.Add(time.Second))
	pairForged := signed(strangerPriv, v0_1.PathPair+"/"+connection, "pair_forged", callBody(laterPub), pinned.Add(time.Second))
	if got := ids(notOfALaterPairing(connection, endedPub, later, []Event{pair, pairEnded, pairForged})); !reflect.DeepEqual(got, []string{"pair_ended", "pair_forged"}) {
		t.Fatalf("counted %v of the pairing calls, want the one under the ended key and the one that is not signed by the key it names", got)
	}
}

// The key the answer ended is the key the answered request was signed under, as the console
// pinned it, and its position among them; a request signed under none gives the key the console
// holds.
func TestTheKeyAnAnswerEndedIsTheKeyTheAnsweredRequestWasSignedUnder(t *testing.T) {
	const connection = "7f1c2b9e-5d0a-4a8e-9a39-0d0f6c2d4e11"
	now := time.Now()
	var pubs []ed25519.PublicKey
	var privs []ed25519.PrivateKey
	for range 3 {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pubs, privs = append(pubs, pub), append(privs, priv)
	}
	h, err := sign.SignMessage([]ed25519.PrivateKey{privs[1]}, connection, "second", now, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	c := &Console{wake: make(chan struct{}), ID: connection, connectorKey: pubs[2], keysHad: pubs, keysPinned: []time.Time{now, now, now},
		events: []Event{{Path: "/connectors/records", ID: "second", Body: []byte(`{}`), Timestamp: h.Timestamp, Signature: h.Signature, At: now, Began: now}}}
	got := &T{Console: c}
	if key, position := endedKey(got, "second"); !key.Equal(pubs[1]) || position != 2 {
		t.Fatalf("the ended key is %x at %d, want the second key at 2", key, position)
	}
	if key, position := endedKey(got, "no request"); !key.Equal(pubs[2]) || position != 3 {
		t.Fatalf("the ended key is %x at %d, want the key the console holds at 3", key, position)
	}
}

// raceOptions make a push connector whose application takes long over the records of a page,
// which the case before leaves reading when the next begins, and which the driver restarts to
// show a code, so that its store says it was not read since its pairing: it announces and reads
// every record again at once, under the key it still holds, before the pairing the case provokes
// gives it another.
func raceOptions(o *fixture.Options) {
	o.SlowPages = 3 * time.Second
	o.ResumesAnUnfinishedFullRead = true
	o.RestartsToShowACode = time.Second
}

// pairingAgainCase is a case of the test, which pairs the connector again with its store kept and
// answers the read that follows, as a connector does that reads every record after a pairing,
// which the full-read case of the suite asks only after a lost store. It answers the first request to the records signed under the key the console
// holds once the pairing's key is pinned, and lets the requests under the old key through.
const pairingAgainCase = "protocol-signatures/test-full-read-after-a-pairing-again"

// answerNote is one answer a key-ended case gave, and how many requests to its path it let through
// before.
type answerNote struct {
	ans        keyAnswer
	letThrough int
}

// runRace runs the announcement case, the case of the test and the full-read case of the suite
// under push against a connector with raceOptions, the edits and the faults, and returns the
// outcome of each and the answers the cases gave, in the order they ran.
func runRace(t *testing.T, faults fixture.Faults, edits ...func(*fixture.Options)) (map[string]Result, []answerNote) {
	t.Helper()
	keep := func(id string) bool {
		return id == keyEndedAnnouncementCase || id == keyEndedFullReadCase
	}
	cfg, o, _ := startReference(t, Push, keep, faults, append([]func(*fixture.Options){raceOptions}, edits...)...)
	err := o.Registry.Add(Case{ID: pairingAgainCase, Group: ProtocolSignatures, Run: func(t *T) error {
		return keyEndedAfter(t, v0_1.PathRecords, decode.OpFullRead, "request of the full read", rePair, false, true)
	}})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var notes []answerNote
	o.keyAnswered = func(ans keyAnswer, letThrough int) {
		mu.Lock()
		defer mu.Unlock()
		notes = append(notes, answerNote{ans, letThrough})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	rep, err := Run(ctx, cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	results := map[string]Result{}
	for _, r := range rep.Results {
		results[r.ID] = r
	}
	if len(results) != 3 {
		t.Fatalf("%d of the three cases ran", len(results))
	}
	mu.Lock()
	defer mu.Unlock()
	return results, notes
}

// The answers of runRace, in the order of the cases: the announcement case, the full-read case of
// the suite and the case of the test.
const (
	announcementAnswer = iota
	fullReadAnswer
	pairingAgainAnswer
)

// A push connector whose application takes long over the records of a page is read by the case
// before the last record is carried out; the driver then restarts it to show a code, and its
// store says it was not read since its pairing, so that it announces and reads every record
// again at once, under the key it still holds, and then is paired again, reads under its new
// key and announces under it. The case answers no request signed under the key it held before
// the pairing: it answers the read the new pairing begins, and the connector's announcement
// under its new key is no request under the key the answer ended. The full-read case of the
// suite, which loses the store, passes beside it.
func TestAReadResumedUnderTheOldKeyAfterARestartDoesNotFailTheKeyEndedCase(t *testing.T) {
	results, notes := runRace(t, fixture.Faults{})
	for id, r := range results {
		if r.Outcome != Passed {
			t.Errorf("%s: %s: %s", id, r.Outcome, r.Message)
		}
	}
	// The race happened: the case let a request to the path through, the resumed read under the
	// old key, and answered the read of the pairing it provoked.
	if len(notes) != 3 {
		t.Fatalf("the cases gave %d answers, want 3", len(notes))
	}
	if notes[fullReadAnswer].letThrough != 0 {
		t.Errorf("the full-read case, which loses the store, let %d requests through", notes[fullReadAnswer].letThrough)
	}
	if notes[pairingAgainAnswer].letThrough < 1 {
		t.Fatalf("the case let %d requests to the path through before its answer: the connector resumed no read, and the case tested nothing of the race", notes[pairingAgainAnswer].letThrough)
	}
}

// A connector whose answer fell to a read it began under a key that a pairing replaced, and that
// signs its request again under the key it holds once its wait has passed, is seen to send under
// the key the case ended: the case answers the read of the pairing and not the one the pairing
// replaced, so that the key it ends is one no pairing follows.
func TestAConnectorThatSendsUnderItsCurrentKeyAfterAWaitFailsTheCaseThroughTheRace(t *testing.T) {
	faults := fixture.Faults{SendsUnderAnEndedKeyAfterAWait: true, SendsUnderItsCurrentKeyAfterAWait: true}
	results, notes := runRace(t, faults)
	if len(notes) < 3 || notes[pairingAgainAnswer].letThrough < 1 {
		t.Fatalf("the race did not happen: %+v", notes)
	}
	r := results[pairingAgainCase]
	if r.Outcome != Failed || !strings.Contains(r.Message, "/connectors/records") {
		t.Fatalf("%s: %s: %s, want it failed for a request to the records", pairingAgainCase, r.Outcome, r.Message)
	}
}

// The console holds the requests that arrive while it reads the answer to its pairing call until
// it pinned the key of the pairing, so that a request signed under the old key, which a connector
// that takes long over the call still signs with, is answered after the pin. The case answers
// none that is not signed under the key the console holds then: it lets the old-key read
// through, which the console refuses, and answers the read the connector sends again under its
// new key.
func TestARequestUnderTheOldKeyThatArrivesDuringThePairingIsNotAnswered(t *testing.T) {
	faults := fixture.Faults{SendsUnderAnEndedKeyAfterAWait: true, SendsUnderItsCurrentKeyAfterAWait: true}
	results, notes := runRace(t, faults, func(o *fixture.Options) {
		// The read resumes 200 ms after the code is shown, inside the pairing call, which the
		// connector takes a second to answer.
		o.ResumeDelay = 1200 * time.Millisecond
		o.PairAnswerDelay = time.Second
	})
	if len(notes) < 3 || notes[pairingAgainAnswer].letThrough < 1 {
		t.Fatalf("the request under the old key was not let through: %+v", notes)
	}
	r := results[pairingAgainCase]
	if r.Outcome != Failed || !strings.Contains(r.Message, "/connectors/records") {
		t.Fatalf("%s: %s: %s, want it failed for a request to the records", pairingAgainCase, r.Outcome, r.Message)
	}
}

// A push connector that reads every record only after a lost store, and when it is paired again
// with its store kept announces, as every pairing does, and reads nothing, as the specification
// allows, passes the full-read case, which loses its store.
func TestAConnectorThatReadsNothingAfterAPairingWithItsStoreKeptPassesTheFullReadCase(t *testing.T) {
	keep := func(id string) bool { return id == keyEndedAnnouncementCase || id == keyEndedFullReadCase }
	cfg, o, _ := startReference(t, Push, keep, fixture.Faults{}, func(o *fixture.Options) { o.ReadsOnlyAfterALostStore = true })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	rep, err := Run(ctx, cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != 2 {
		t.Fatalf("%d of the two cases ran", len(rep.Results))
	}
	for _, r := range rep.Results {
		if r.Outcome != Passed {
			t.Errorf("%s: %s: %s", r.ID, r.Outcome, r.Message)
		}
	}
}

// A push connector that reads every record only after a lost store, and when it is paired again
// with its store kept announces, as every pairing does, and reads nothing, as the specification
// allows, passes the case of a refused page of the full read: the case loses the connector's
// store before it refuses the page.
func TestAConnectorThatReadsNothingAfterAPairingWithItsStoreKeptPassesTheRefusedPageCase(t *testing.T) {
	res := runCaseWith(t, Push, refusedFullReadCase, fixture.Faults{}, nil, func(o *fixture.Options) { o.ReadsOnlyAfterALostStore = true })
	if res.Outcome != Passed {
		t.Fatalf("%s: %s", res.Outcome, res.Message)
	}
}

// A push connector that carries the records of a page out slowly, after the last page is served and
// with nothing sent to the console meanwhile, passes the case of a refused page of the full read: the
// read-back lists every record once the connector has carried it out, and the case waits for that.
func TestASlowConnectorCarriesItsRecordsOutAfterTheLastPageOfTheRefusedPageCase(t *testing.T) {
	for _, slow := range []time.Duration{time.Second, 3 * time.Second} {
		t.Run(slow.String(), func(t *testing.T) {
			t.Parallel()
			res := runCaseWith(t, Push, refusedFullReadCase, fixture.Faults{}, nil, func(o *fixture.Options) { o.SlowPages = slow })
			if res.Outcome != Passed {
				t.Fatalf("%s: %s", res.Outcome, res.Message)
			}
		})
	}
}
