// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"membcons.dev/connector/conformance/fixture"
	"membcons.dev/connector/pairing"
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/retry"
)

// codeSpy gives a pull connector the code the run prints for its author.
type codeSpy struct {
	mu   sync.Mutex
	give func(code string)
	done bool
	buf  strings.Builder
}

func (s *codeSpy) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buf.Write(p)
	if !s.done {
		for _, line := range strings.Split(s.buf.String(), "\n") {
			if strings.HasPrefix(line, "https://") && strings.Contains(line, "#k=") {
				s.done = true
				go s.give(line)
			}
		}
	}
	return len(p), nil
}

// runReference runs the cases of the core, filtered, against a reference connector
// under a transport.
func runReference(t *testing.T, transport string, keep func(id string) bool, edits ...func(*fixture.Options)) Report {
	return runWith(t, transport, keep, fixture.Faults{}, edits...)
}

func runWith(t *testing.T, transport string, keep func(id string) bool, faults fixture.Faults, edits ...func(*fixture.Options)) Report {
	t.Helper()
	cfg, o, _ := startReference(t, transport, keep, faults, edits...)
	// A run of every case against a reference connector under pull takes about ten minutes
	// where the cases wait for a connector that sends late, and a fault that slows it must
	// not end it before the last case.
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	rep, err := Run(ctx, cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// startReference starts a reference connector under a transport and returns the
// configuration and the options of a run against it that gives the suite what it asks
// of the connector's author: the code a push connector shows, and the code a pull
// connector is given.
func startReference(t *testing.T, transport string, keep func(id string) bool, faults fixture.Faults, edits ...func(*fixture.Options)) (Config, Options, *fixture.Connector) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	public := "https://" + ln.Addr().String() + "/console"
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	pool := func() *x509.CertPool {
		for i := 0; i < 200; i++ {
			if pem, err := os.ReadFile(caFile); err == nil && len(pem) > 0 {
				p := x509.NewCertPool()
				p.AppendCertsFromPEM(pem)
				return p
			}
			time.Sleep(10 * time.Millisecond)
		}
		return x509.NewCertPool()
	}
	cert, err := trustedAuthority.Issue("127.0.0.1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	fo := fixture.Options{
		Transport: transport, Certificate: &cert, Prefix: "/hooks", ConsolePool: pool, Faults: faults,
		// The earliest delay the specification allows, so that a retry is as quick as a
		// correct connector's can be and no quicker.
		Wait: retry.Floor,
	}
	for _, edit := range edits {
		edit(&fo)
	}
	conn, err := fixture.New(fo)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	reg := NewRegistry()
	for _, c := range Default.Cases() {
		if keep == nil || keep(c.ID) {
			if err := reg.Add(c); err != nil {
				t.Fatal(err)
			}
		}
	}
	cfg := Config{Transport: transport, PublicURL: public, CAOut: caFile, PairTimeout: 20 * time.Second}
	// The reference connector and its faults send a refused request again within
	// seconds, or never: a case waits 30 seconds for it, not five minutes and a half.
	o := Options{Registry: reg, Listener: ln, Driver: conn, Stderr: io.Discard, retryPatience: 30 * time.Second}
	if transport == Push {
		cfg.Address, cfg.Code = conn.Address(), conn.Code()
		o.Stdin = conn.CodeReader()
	} else {
		o.Stderr = &codeSpy{give: func(code string) {
			if err := conn.GivePullCode(context.Background(), code); err != nil {
				t.Errorf("the connector refused its code: %v", err)
			}
		}}
	}
	return cfg, o, conn
}

// The cases the rows of breakRows name by more than their identifier.
const (
	fullRead   = "protocol-transports/full-read-unknown-cursor-reads-again"
	ownBackoff = "protocol-transports/short-retry-after-under-longer-backoff"
	longWait   = "protocol-transports/long-retry-after-counts-as-five-minutes"
	// refused413Case waits five minutes for a correct connector.
	refused413Case = "protocol-transports/announcement-refused-413-sent-again-after-five-minutes"
	gzipped        = "protocol-signatures/gzipped-answer-verifies"
	closedList     = "protocol-versions/closed-list-values-read-as-unknown"
	// recheckCase is the console's re-check of a record after an announcement.
	recheckCase = "protocol-versions/reserved-field"
	// keepsItsPosition restarts a pull connector with an item unanswered.
	keepsItsPosition = "protocol-transports/pull-first-poll-after-a-restart-names-the-kept-position"
	// restartsDuringTheFirstRead restarts a pull connector before its first full read ends.
	restartsDuringTheFirstRead = "protocol-transports/pull-restart-during-the-first-read-reads-every-record-again"
	// readsTheFeedWhileRefused makes the console refuse a pull connector's first full read with 503.
	readsTheFeedWhileRefused = "protocol-transports/pull-feed-read-while-the-first-page-of-the-full-read-is-refused"
	// readsTheFeedWhileAnswered400 answers a later page of a pull connector's full read 400.
	readsTheFeedWhileAnswered400 = "protocol-transports/pull-feed-read-while-a-later-page-of-the-full-read-is-answered-400"
	// readsTheFeedWhileReadingAgain answers a pull connector's feed position_lost and refuses its read with 503.
	readsTheFeedWhileReadingAgain = "protocol-transports/pull-feed-read-while-every-record-is-read-again-after-position-lost"
	// keepsAPollsIdentifier answers a pull connector's poll of the feed 401 and then 503.
	keepsAPollsIdentifier = "protocol-transports/feed-poll-refused-401-then-unanswered-keeps-its-identifier"
	// keepsAnAnnouncementsIdentifier answers a connector's announcement 503 six times.
	keepsAnAnnouncementsIdentifier = "protocol-transports/announcement-unanswered-six-times-keeps-its-identifier"
	// readsPastEightRefusals answers the first request of a connector's full read 503 eight times.
	readsPastEightRefusals = "protocol-transports/first-full-read-unanswered-eight-times-reads-every-page-once-let-through"
	// provesACodeUnderItsKey gives a pull connector a code again after a restart, the console having lost its answers.
	provesACodeUnderItsKey = "connector-pairing/code-given-again-after-a-restart-is-proved-under-its-first-key"
	// keepsAPairingCallsIdentifier answers a pull connector's first call with a code 503 six times.
	keepsAPairingCallsIdentifier = "connector-pairing/pairing-call-unanswered-six-times-keeps-its-identifier"
	// skipsNoRefusedItem restarts a pull connector after it refused an item and answered a later one.
	skipsNoRefusedItem = "protocol-transports/pull-first-poll-after-a-restart-does-not-skip-an-item-the-connector-refused"
	// holdsNothingForUnknownOp restarts a pull connector after an item whose op is outside the list.
	holdsNothingForUnknownOp = "protocol-transports/pull-first-poll-after-a-restart-passes-an-item-with-an-unknown-op"
	// settlesByALaterItem restarts a pull connector after a refused item whose record a later item carried.
	settlesByALaterItem = "protocol-transports/pull-first-poll-after-a-restart-passes-an-item-a-later-item-of-its-record-settled"
)

// breakRows are the faults that each fail the one case they name, under the transport they
// name, and the case a correct connector passes.
var breakRows = []struct {
	name      string
	transport string
	id        string
	faults    fixture.Faults
}{
	{"stops reading after position_lost", Push, fullRead, fixture.Faults{GivesUpOnPositionLost: true}},
	{"stops reading after position_lost", Pull, fullRead, fixture.Faults{GivesUpOnPositionLost: true}},
	{"waits only a short Retry-After under a longer backoff", Push, ownBackoff, fixture.Faults{IgnoresOwnBackoff: true}},
	{"gives up a request answered 429 with a Retry-After of a day", Push, longWait, fixture.Faults{NeverRetries: true}},
	{"pins a key from a wrong proof", Push, "connector-pairing/wrong-proof-answered-bare-and-sixth-proof-no-code", fixture.Faults{PinsKeyOfWrongProof: true}},
	{"pins a key from a wrong proof after malformed calls", Push, "connector-pairing/malformed-pair-answered-400-and-code-stays-live", fixture.Faults{PinsKeyOfWrongProof: true}},
	{"pins the console on a wrong answer_proof and pauses before it calls", Pull,
		"connector-pairing/wrong-answer-proof-pins-nothing", fixture.Faults{PinsWithoutAnswerProof: true, PausesBeforeFirstCall: true}},
	{"tries a code again after a wrong proof", Pull, "connector-pairing/wrong-proof-pins-nothing", fixture.Faults{RetriesAnEndedCode: true}},
	{"tries a code again after a second key proved it", Pull, "connector-pairing/second-key-first-drops-the-console-key", fixture.Faults{RetriesAnEndedCode: true}},
	{"cannot read a gzipped answer", Push, gzipped, fixture.Faults{RefusesGzippedAnswers: true}},
	{"cannot read a gzipped answer", Pull, gzipped, fixture.Faults{RefusesGzippedAnswers: true}},
	{"cannot read a gzipped answer among the spellings it must accept", Pull, "protocol-signatures/accepted-spellings", fixture.Faults{RefusesGzippedAnswers: true}},
	{"counts every key as declared", Push, "connector-obligations/key-no-record-listed-is-left-alone", fixture.Faults{CountsEveryKeyAsDeclared: true}},
	{"counts every key as declared", Pull, "connector-obligations/key-no-record-listed-is-left-alone", fixture.Faults{CountsEveryKeyAsDeclared: true}},
	{"guesses the kind of an entry", Push, closedList, fixture.Faults{GuessesAKind: true}},
	{"guesses the kind of an entry", Pull, closedList, fixture.Faults{GuessesAKind: true}},
	{"notes an account an operator gave as made", Push, givenForgetCase, fixture.Faults{NotesAGivenAccountAsMade: true}},
	{"notes an account an operator gave as made", Pull, givenForgetCase, fixture.Faults{NotesAGivenAccountAsMade: true}},
	{"deletes at a forget what others share", Push, sharedForgetCase, fixture.Faults{DeletesWhatOthersShare: true}},
	{"deletes at a forget what others share", Pull, sharedForgetCase, fixture.Faults{DeletesWhatOthersShare: true}},
	{"looks up the identity before the link it holds", Push, heldLinkCase, fixture.Faults{LooksUpTheIdentityBeforeItsLink: true}},
	{"looks up the identity before the link it holds", Pull, heldLinkCase, fixture.Faults{LooksUpTheIdentityBeforeItsLink: true}},
	{"compares whole addresses", Push, addressCase, fixture.Faults{ComparesWholeAddresses: true}},
	{"compares whole addresses", Pull, addressCase, fixture.Faults{ComparesWholeAddresses: true}},
	{"takes an accent for nothing in an address", Push, addressCase, fixture.Faults{FoldsAccents: true}},
	{"takes an accent for nothing in an address", Pull, addressCase, fixture.Faults{FoldsAccents: true}},
	{"writes no changed address to an account it made", Push, changedAddressCase, fixture.Faults{KeepsTheOldIdentity: true}},
	{"writes no changed address to an account it made", Pull, changedAddressCase, fixture.Faults{KeepsTheOldIdentity: true}},
	{"leaves the sign-up form open", Push, signUpCase, fixture.Faults{LeavesSignUpOpen: true}},
	{"leaves the sign-up form open", Pull, signUpCase, fixture.Faults{LeavesSignUpOpen: true}},
	{"lets notices go on with a switch off", Push, noticesCase, fixture.Faults{LetsNoticesGoOn: true}},
	{"lets notices go on with a switch off", Pull, noticesCase, fixture.Faults{LetsNoticesGoOn: true}},
	{"lists no recipient switched off in its read-back", Push, listsSwitchedOffCase, fixture.Faults{LeavesSwitchedOffOutOfTheReadBack: true}},
	{"lists no recipient switched off in its read-back", Pull, listsSwitchedOffCase, fixture.Faults{LeavesSwitchedOffOutOfTheReadBack: true}},
	{"cuts identifiers to 40 characters", Push, longIdentifierCase, fixture.Faults{CutsIdentifiers: true}},
	{"cuts identifiers to 40 characters", Pull, longIdentifierCase, fixture.Faults{CutsIdentifiers: true}},
	{"reads back as applied a generation it could not carry out again", Push, repeatNotCarriedCase, fixture.Faults{KeepsWhatWasAppliedAfterAFailedRepeat: true}},
	{"reads back as applied a generation it could not carry out again", Pull, repeatNotCarriedCase, fixture.Faults{KeepsWhatWasAppliedAfterAFailedRepeat: true}},
	{"carries out an entry whose key it does not know", Push, unknownKeyCase, fixture.Faults{TakesAnUnknownKey: true}},
	{"carries out an entry whose key it does not know", Pull, unknownKeyCase, fixture.Faults{TakesAnUnknownKey: true}},
	{"names another content type", Push, contentTypeCase, fixture.Faults{SaysAnotherContentType: true}},
	{"names another content type", Pull, contentTypeCase, fixture.Faults{SaysAnotherContentType: true}},
	{"begins nothing for a recipient with no account", Push, olderCase, fixture.Faults{BeginsNothingForARecipientWithNoAccount: true}},
	{"begins nothing for a recipient with no account", Pull, olderCase, fixture.Faults{BeginsNothingForARecipientWithNoAccount: true}},
	{"gives up a request answered with another status", Push, otherStatusCase, fixture.Faults{TakesAnotherStatusAsFinal: true}},
	{"gives up a request answered with another status", Pull, otherStatusCase, fixture.Faults{TakesAnotherStatusAsFinal: true}},
	{"keeps the console's old key at a pairing again", Push, consolesOldKeyCase, fixture.Faults{KeepsTheConsolesOldKey: true}},
	{"guesses the kind of an entry and polls slowly", Pull, closedList, fixture.Faults{GuessesAKind: true, SlowPolls: true}},
	{"guesses the operation of a feed item", Pull, "protocol-versions/feed-operation-reserved-or-null-answers-nothing", fixture.Faults{GuessesAKind: true}},
	{"explains a failure in its answer", Push, "protocol-personal-data/failed-carries-no-reason-or-text", fixture.Faults{ExplainsFailure: true}},
	{"understates the generation it begun on an answer that is not applied", Push,
		"connector-obligations/every-answer-and-item-names-begun-generation", fixture.Faults{UnderstatesBegun: true}},
	{"announces again after a refusal it cannot correct", Push,
		"protocol-versions/refused-announcement-with-unknown-problem-is-not-announced-again", fixture.Faults{AnnouncesAgainOnEveryRefusal: true}},
	{"waits a second after every refusal", Push, refusedAnnouncementCase, fixture.Faults{WaitsASecondAfterEveryRefusal: true}},
	{"waits a second after every refusal", Push, refusedFullReadCase, fixture.Faults{WaitsASecondAfterEveryRefusal: true}},
	{"waits a second after every refusal", Pull, refusedFeedPollCase, fixture.Faults{WaitsASecondAfterEveryRefusal: true}},
	{"waits a second after every refusal", Pull, refusedFeedAnswerCase, fixture.Faults{WaitsASecondAfterEveryRefusal: true}},
	{"sends under a key that key_replaced ended after a wait", Pull, keyEndedFeedCase, fixture.Faults{SendsUnderAnEndedKeyAfterAWait: true}},
	{"sends under a key that key_replaced ended after a wait", Push, keyEndedAnnouncementCase, fixture.Faults{SendsUnderAnEndedKeyAfterAWait: true}},
	{"sends under a key that key_replaced ended after a wait", Pull, keyEndedAnnouncementCase, fixture.Faults{SendsUnderAnEndedKeyAfterAWait: true}},
	{"sends under a key that key_replaced ended after a wait", Push, keyEndedFullReadCase, fixture.Faults{SendsUnderAnEndedKeyAfterAWait: true}},
	{"sends under a key that key_replaced ended after a wait", Pull, keyEndedFullReadCase, fixture.Faults{SendsUnderAnEndedKeyAfterAWait: true}},
	{"sends under a key that key_replaced ended after a wait", Pull, keyEndedFeedAnswerCase, fixture.Faults{SendsUnderAnEndedKeyAfterAWait: true}},
	{"sends under a key that key_replaced ended after a wait", Push, keyEndedRestartCase, fixture.Faults{SendsUnderAnEndedKeyAfterAWait: true}},
	{"sends under a key that key_replaced ended after a wait", Pull, keyEndedRestartCase, fixture.Faults{SendsUnderAnEndedKeyAfterAWait: true}},
	{"forgets that key_replaced ended its key when it restarts", Push, keyEndedRestartCase, fixture.Faults{ForgetsAnEndedKeyOnRestart: true}},
	{"forgets that key_replaced ended its key when it restarts", Pull, keyEndedRestartCase, fixture.Faults{ForgetsAnEndedKeyOnRestart: true}},
	{"takes a gzipped body past the bound", Push, codedBodyPastBoundCase, fixture.Faults{TakesACodedBodyPastTheBound: true}},
	{"takes a gzipped body past the bound", Pull, codedBodyPastBoundCase, fixture.Faults{TakesACodedBodyPastTheBound: true}},
	{"refuses a gzipped body of exactly 1 MiB", Push, acceptedSpellingsCase, fixture.Faults{RefusesACodedBodyAtTheBound: true}},
	{"refuses a gzipped body of exactly 1 MiB", Pull, acceptedSpellingsCase, fixture.Faults{RefusesACodedBodyAtTheBound: true}},
	{"answers a body past the bound with 400", Push, bodyPastBoundCase, fixture.Faults{RefusesABodyPastTheBoundWithAnotherStatus: true}},
	{"answers a gzipped body past the bound with 400", Push, codedBodyPastBoundCase, fixture.Faults{RefusesABodyPastTheBoundWithAnotherStatus: true}},
	{"answers a body past the bound with 413 and no body", Push, bodyPastBoundCase, fixture.Faults{RefusesABodyPastTheBoundWithoutAConnectBody: true}},
	{"answers a gzipped body past the bound with 413 and no body", Push, codedBodyPastBoundCase, fixture.Faults{RefusesABodyPastTheBoundWithoutAConnectBody: true}},
	{"proves a new code under the key it had before its current one", Push, newKeyCase, fixture.Faults{ReturnsToAnEarlierKey: true}},
	{"proves a new code under the key it had before its current one", Pull, newKeyCase, fixture.Faults{ReturnsToAnEarlierKey: true}},
	{"answers a call with 401 while its key is ended", Push, keyEndedPushCallCase, fixture.Faults{AnswersACallAfterItsKeyEndedWith401: true}},
	{"keeps a replaced key and answers a call", Push, keyEndedPushCallCase, fixture.Faults{KeepsAReplacedKey: true}},
	{"answers a call whose signature does not verify with 503 while its key is ended", Push, keyEndedPushCallCase, fixture.Faults{ChecksAnEndedKeyBeforeTheSignature: true}},
	{"takes a forget its first poll serves for one its read carried out", Pull, waitingItemsCase, fixture.Faults{TakesAForgetItsFirstPollGivesForCarriedOut: true}},
	{"gives up a request that got no answer", Push,
		"protocol-transports/bare-503-met-with-own-backoff", fixture.Faults{NeverRetries: true}},
	{"forgets its feed position across a restart", Pull, keepsItsPosition, fixture.Faults{ForgetsItsFeedPosition: true}},
	{"keeps the position its full read gave and no later one", Pull, keepsItsPosition, fixture.Faults{NeverAdvancesItsFeedPosition: true}},
	{"resumes the feed after a restart that came before its first full read finished", Pull,
		restartsDuringTheFirstRead, fixture.Faults{ResumesAnUnfinishedFirstRead: true}},
	{"reads the feed only once the first page of its full read has arrived", Pull,
		readsTheFeedWhileRefused, fixture.Faults{WaitsForTheFirstPageBeforeTheFeed: true}},
	{"polls from the first page's feed position after its feed was read while the read was refused", Pull,
		readsTheFeedWhileRefused, fixture.Faults{JumpsToTheFirstPagesFeedPosition: true}},
	{"holds its other requests behind a refused announcement", Push,
		otherStatusCase, fixture.Faults{HoldsItsRequestsBehindARefusedAnnouncement: true}},
	{"holds its other requests behind a refused announcement", Pull,
		otherStatusCase, fixture.Faults{HoldsItsRequestsBehindARefusedAnnouncement: true}},
	{"stops its feed while a page of its full read is answered 400", Pull,
		readsTheFeedWhileAnswered400, fixture.Faults{StopsItsFeedWhileAPageIsAnswered400: true}},
	{"reads no feed while it reads every record again after position_lost", Pull,
		readsTheFeedWhileReadingAgain, fixture.Faults{ReadsNoFeedWhileItReadsAgain: true}},
	{"gives up a poll of the feed after one attempt that got no answer", Pull,
		keepsAPollsIdentifier, fixture.Faults{GivesUpAFeedPollAfterOneUnansweredAttempt: true}},
	{"gives up an announcement after six attempts that got no answer", Push,
		keepsAnAnnouncementsIdentifier, fixture.Faults{GivesUpAnAnnouncementAfterSixUnansweredAttempts: true}},
	{"gives up an announcement after six attempts that got no answer", Pull,
		keepsAnAnnouncementsIdentifier, fixture.Faults{GivesUpAnAnnouncementAfterSixUnansweredAttempts: true}},
	{"gives up its full read after eight attempts that got no answer", Push,
		readsPastEightRefusals, fixture.Faults{GivesUpItsFullReadAfterEightUnansweredAttempts: true}},
	{"gives up its full read after eight attempts that got no answer", Pull,
		readsPastEightRefusals, fixture.Faults{GivesUpItsFullReadAfterEightUnansweredAttempts: true}},
	{"proves a code it is given again after a restart under a new key", Pull,
		provesACodeUnderItsKey, fixture.Faults{ForgetsTheKeyOfACodeOnRestart: true}},
	{"gives up its pairing call after six attempts that got no answer", Pull,
		keepsAPairingCallsIdentifier, fixture.Faults{GivesUpItsPairingCallAfterSixUnansweredAttempts: true}},
	{"counts an item it refused as answered when it saves its feed position", Pull, skipsNoRefusedItem, fixture.Faults{CountsEveryItemAnswered: true}},
	{"holds its feed position back for an item whose op is outside the list", Pull,
		holdsNothingForUnknownOp, fixture.Faults{HoldsForUnknownOp: true}},
	{"settles no item of a record by a later item of the record it answered", Pull,
		settlesByALaterItem, fixture.Faults{SettlesNoRecordByALaterItem: true}},
	{"saves its feed position before it answers the items", Pull, keepsItsPosition, fixture.Faults{SavesFeedPositionBeforeAnswering: true}},
	{"announces another manifest after a restart", Pull,
		"connector-manifest/manifest-after-a-restart-unchanged", fixture.Faults{ChangesItsManifestOnRestart: true}},
	{"pins the console on a wrong answer_proof", Pull,
		"connector-pairing/wrong-answer-proof-pins-nothing", fixture.Faults{PinsWithoutAnswerProof: true}},
	{"proves a new code under the key it has", Push, "connector-pairing/each-new-code-proved-under-a-new-key", fixture.Faults{KeepsItsKeyAcrossCodes: true}},
	{"proves a new code under the key it has", Pull, "connector-pairing/each-new-code-proved-under-a-new-key", fixture.Faults{KeepsItsKeyAcrossCodes: true}},
	{"accepts a header of nine entries", Push, "protocol-signatures/nine-entries-refused", fixture.Faults{AcceptsMoreThanEightEntries: true}},
	{"accepts a header of nine entries", Pull, "protocol-signatures/nine-entries-refused", fixture.Faults{AcceptsMoreThanEightEntries: true}},
	{"refuses a coded body of 3 MiB that decodes to exactly 1 MiB", Push, "protocol-signatures/accepted-spellings", fixture.Faults{CapsACodedBody: true}},
	{"refuses a coded body of 3 MiB that decodes to exactly 1 MiB", Pull, "protocol-signatures/accepted-spellings", fixture.Faults{CapsACodedBody: true}},
	{"takes a body past the bound", Push, "protocol-signatures/body-past-the-bound-refused", fixture.Faults{TakesABodyPastTheBound: true}},
	{"takes a body past the bound", Pull, "protocol-signatures/body-past-the-bound-refused", fixture.Faults{TakesABodyPastTheBound: true}},
	{"meets a 413 with its own backoff", Push, refused413Case, fixture.Faults{MeetsA413WithItsBackoff: true}},
	{"meets a 413 with its own backoff", Pull, refused413Case, fixture.Faults{MeetsA413WithItsBackoff: true}},
	{"answers the re-check under the record's identifier", Push, recheckCase, fixture.Faults{AnswersTheRecheckUnderTheRecordsIdentifier: true}},
	{"answers the re-check under the record's identifier", Pull, recheckCase, fixture.Faults{AnswersTheRecheckUnderTheRecordsIdentifier: true}},
	{"names itself in 256 characters", Push,
		"connector-manifest/announced-manifest-complete", fixture.Faults{DisplayNamePastItsLength: true}},
	{"labels a key in 256 characters", Pull,
		"connector-manifest/keys-declare-prefix-holder-and-kind", fixture.Faults{KeyDisplayNamePastItsLength: true}},
	{"measures a limit in a unit of 51 characters", Push,
		"connector-manifest/keys-declare-prefix-holder-and-kind", fixture.Faults{UnitPastItsLength: true}},
	{"declares a key of 101 characters", Pull,
		"connector-manifest/keys-declare-prefix-holder-and-kind", fixture.Faults{KeyPastItsLength: true}},
	{"declares a key with a character outside its set", Push,
		"connector-manifest/keys-declare-prefix-holder-and-kind", fixture.Faults{KeyCharacterOutsideItsSet: true}},
	// Each of the rows below runs one case alone: the fault changes accounts other cases of
	// the group need, or acts only on an account only that case makes by hand.
	{"replaces the secret of a switch that goes off", Push, accessCase, fixture.Faults{ReplacesTheSecretOfASwitchThatGoesOff: true}},
	{"replaces the secret of a switch that goes off", Pull, accessCase, fixture.Faults{ReplacesTheSecretOfASwitchThatGoesOff: true}},
	{"keeps the lock of a switch that is off in its store", Push, accessCase, fixture.Faults{KeepsTheLockOfASwitchThatIsOffInItsStore: true}},
	{"keeps the lock of a switch that is off in its store", Pull, accessCase, fixture.Faults{KeepsTheLockOfASwitchThatIsOffInItsStore: true}},
	{"writes back the password it saved when a switch comes back on", Push, accessCase, fixture.Faults{RestoresThePasswordItSavedWhenASwitchComesBackOn: true}},
	{"writes back the password it saved when a switch comes back on", Pull, accessCase, fixture.Faults{RestoresThePasswordItSavedWhenASwitchComesBackOn: true}},
	{"deletes an account it did not make when it forgets", Push, forgetHandmadeCase, fixture.Faults{DeletesAnAccountItDidNotMakeOnForget: true}},
	{"deletes an account it did not make when it forgets", Pull, forgetHandmadeCase, fixture.Faults{DeletesAnAccountItDidNotMakeOnForget: true}},
	{"keeps a copy of the password in its own store when a switch goes off and writes it back when it comes on", Push, accessCase, fixture.Faults{KeepsACopyOfThePasswordInItsStore: true}},
	{"keeps a copy of the password in its own store when a switch goes off and writes it back when it comes on", Pull, accessCase, fixture.Faults{KeepsACopyOfThePasswordInItsStore: true}},
	{"lifts the mark when a switch comes back on without copying its note", Push, forgetMadeCase, fixture.Faults{LiftsTheMarkWithoutCopyingItsNote: true}},
	{"lifts the mark when a switch comes back on without copying its note", Pull, forgetMadeCase, fixture.Faults{LiftsTheMarkWithoutCopyingItsNote: true}},
	{"counts every account it links again after a lost store as made", Push, forgetHandmadeCase, fixture.Faults{CountsEveryAccountItLinksAgainAsMade: true}},
	{"counts every account it links again after a lost store as made", Pull, forgetHandmadeCase, fixture.Faults{CountsEveryAccountItLinksAgainAsMade: true}},
	{"notes as made an account whose mark it lifts", Push, forgetHandmadeCase, fixture.Faults{NotesAsMadeAnAccountWhoseMarkItLifts: true}},
	{"notes as made an account whose mark it lifts", Pull, forgetHandmadeCase, fixture.Faults{NotesAsMadeAnAccountWhoseMarkItLifts: true}},
	{"finds the account at a forget by its link and not by its mark", Push, forgetMadeCase, fixture.Faults{FindsTheAccountAtAForgetByItsLinkAndNotByItsMark: true}},
	{"finds the account at a forget by its link and not by its mark", Pull, forgetMadeCase, fixture.Faults{FindsTheAccountAtAForgetByItsLinkAndNotByItsMark: true}},
	{"drops its note of an account it made while its store is kept", Push, forgetMadeCase, fixture.Faults{DropsTheNoteOfAnAccountItMadeWhileItsStoreIsKept: true}},
	{"drops its note of an account it made while its store is kept", Pull, forgetMadeCase, fixture.Faults{DropsTheNoteOfAnAccountItMadeWhileItsStoreIsKept: true}},
	{"detaches an account it did not make when it forgets", Push, forgetHandmadeCase, fixture.Faults{DetachesAnAccountItDidNotMakeOnForget: true}},
	{"detaches an account it did not make when it forgets", Pull, forgetHandmadeCase, fixture.Faults{DetachesAnAccountItDidNotMakeOnForget: true}},
	{"marks a lock without whether it made the account", Push, forgetMadeCase, fixture.Faults{LeavesOutOfTheMarkWhetherItMadeTheAccount: true}},
	{"marks a lock without whether it made the account", Pull, forgetMadeCase, fixture.Faults{LeavesOutOfTheMarkWhetherItMadeTheAccount: true}},
	{"keeps the account it made where a forget deletes it", Push, forgetMadeCase, fixture.Faults{KeepsTheAccountItMadeWhereOnForgetIsDelete: true}},
	{"keeps the account it made where a forget deletes it", Pull, forgetMadeCase, fixture.Faults{KeepsTheAccountItMadeWhereOnForgetIsDelete: true}},
	{"leaves a feed client's password working when a switch goes off", Push, accessCase, fixture.Faults{KeepsTheFeedClientPasswordOfASwitchThatIsOff: true}},
	{"leaves a feed client's password working when a switch goes off", Pull, accessCase, fixture.Faults{KeepsTheFeedClientPasswordOfASwitchThatIsOff: true}},
	{"answers applied to the second record that turns a switch off and closes nothing", Push, accessCase, fixture.Faults{ClosesNothingTheSecondTimeASwitchGoesOff: true}},
	{"answers applied to the second record that turns a switch off and closes nothing", Pull, accessCase, fixture.Faults{ClosesNothingTheSecondTimeASwitchGoesOff: true}},
	{"marks a secret again that it marked already when a record that turns a switch off comes twice", Push, repeatedOffCase, fixture.Faults{MarksAMarkedSecretAgain: true}},
	{"marks a secret again that it marked already when a record that turns a switch off comes twice", Pull, repeatedOffCase, fixture.Faults{MarksAMarkedSecretAgain: true}},
	{"marks a secret again only when its store says the switch is off already", Push, repeatedOffCase, fixture.Faults{MarksAgainWhenItsStoreSaysTheSwitchIsOff: true}},
	{"marks a secret again only when its store says the switch is off already", Pull, repeatedOffCase, fixture.Faults{MarksAgainWhenItsStoreSaysTheSwitchIsOff: true}},
	{"copies the secret aside on every record that turns a switch off and writes the latest copy back", Push, repeatedOffCase, fixture.Faults{CopiesTheSecretAsideOnEveryOff: true}},
	{"copies the secret aside on every record that turns a switch off and writes the latest copy back", Pull, repeatedOffCase, fixture.Faults{CopiesTheSecretAsideOnEveryOff: true}},
	{"answers unlinked with the next action sign_in", Push, offOnlyCase, fixture.Faults{AnswersUnlinkedWithSignIn: true}},
	{"answers unlinked with the next action sign_in", Pull, offOnlyCase, fixture.Faults{AnswersUnlinkedWithSignIn: true}},
	{"deletes the account when its switch goes off", Push, accessCase, fixture.Faults{DeletesTheAccountWhenItsSwitchGoesOff: true}},
	{"deletes the account when its switch goes off", Pull, accessCase, fixture.Faults{DeletesTheAccountWhenItsSwitchGoesOff: true}},
	{"links an account by a record that holds nothing after a lost store", Push, nothingTakenOutCase, fixture.Faults{LinksAnAccountByARecordThatHoldsNothingAfterALostStore: true}},
	{"links an account by a record that holds nothing after a lost store", Pull, nothingTakenOutCase, fixture.Faults{LinksAnAccountByARecordThatHoldsNothingAfterALostStore: true}},
	{"answers unlinked and ends the access of the account", Push, nothingTakenOutCase, fixture.Faults{SwitchesOffTheAccountItAnswersUnlinkedFor: true}},
	{"answers unlinked and ends the access of the account", Pull, nothingTakenOutCase, fixture.Faults{SwitchesOffTheAccountItAnswersUnlinkedFor: true}},
	{"links an account by a record that holds nothing", Push, offOnlyCase, fixture.Faults{LinksAnAccountByARecordThatHoldsNothing: true}},
	{"links an account by a record that holds nothing", Pull, offOnlyCase, fixture.Faults{LinksAnAccountByARecordThatHoldsNothing: true}},
}

// A manifest whose names are each at its length, written in characters of two bytes, is
// taken by both cases of the manifest's names under either transport: the valid
// counterpart of each fault of a name's length.
func TestNamesAtTheirLengthsPassTheCasesOfTheManifestsNames(t *testing.T) {
	cases := map[string]bool{"connector-manifest/announced-manifest-complete": true, "connector-manifest/keys-declare-prefix-holder-and-kind": true}
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			rep := runWith(t, tr, func(id string) bool { return cases[id] }, fixture.Faults{NamesAtTheirLengths: true})
			if len(rep.Results) != len(cases) {
				t.Fatalf("results = %+v", rep.Results)
			}
			for _, r := range rep.Results {
				if r.Outcome != Passed {
					t.Errorf("%s: %s %s", r.ID, r.Outcome, r.Message)
				}
			}
		})
	}
}

// A connector whose limit declares no steps fails no case under either transport: the
// suite reads a manifest whose limit leaves `steps` out as every console reads it, and a
// case that needs a step the manifest does not declare is not failed for it.
func TestALimitWithNoStepsFailsNoCase(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			noSteps := func(o *fixture.Options) {
				o.Manifest = fixture.Manifest()
				for _, k := range o.Manifest.Keys {
					if k.Key == fixture.WorkspaceLimit {
						k.Steps = nil
					}
				}
			}
			rep := runWith(t, tr, func(id string) bool { return !longCases[id] }, fixture.Faults{}, noSteps)
			passed := map[string]bool{}
			for _, r := range rep.Results {
				if r.Outcome == Failed {
					t.Errorf("%s failed: %s", r.ID, r.Message)
				}
				passed[r.ID] = r.Outcome == Passed
			}
			for _, id := range []string{"connector-manifest/announced-manifest-complete", "connector-manifest/keys-declare-prefix-holder-and-kind"} {
				if !passed[id] {
					t.Errorf("%s did not pass", id)
				}
			}
		})
	}
}

// A sender on a five-minute schedule sends a request at 0 seconds, is refused with 413 at
// 1 second, is eligible to send again at 301 seconds and sends it at its next run, 600
// seconds: the cases that wait for a request sent again wait for that, from the refusal,
// and wait for the request they refuse to arrive apart from it.
func checkPatienceOutlastsAFiveMinuteSchedule(t *testing.T) {
	t.Helper()
	const sent, refused, schedule = 0, time.Second, 5 * time.Minute
	eligible := refused + retry.MaxWait
	nextRun := sent + (eligible/schedule+1)*schedule
	if p := (&T{}).patienceForRetry(); refused+p < nextRun {
		t.Fatalf("a case waits %v from the refusal at %v for a request sent again, and a five-minute schedule sends it at %v", p, refused, nextRun)
	}
	if a := (&T{}).patienceForArrival(); a < schedule {
		t.Fatalf("a case waits %v for the request it refuses, and a five-minute schedule may send it %v after the restart", a, schedule)
	}
	if 5*time.Minute+30*time.Second >= retryPatience {
		t.Fatal("the patience for a retry is still the five and a half minutes that counted the first arrival too")
	}
}

// A connector that sends a refused announcement again 20 seconds after each refusal, as
// one on a schedule of its own may, and signs by a clock a minute behind the console's,
// passes the case of a refused announcement: the case waits past a scheduled sender's
// five minutes, and holds each attempt's timestamp to the tolerance and to the time
// since the attempt before it, not to the suite's clock.
func TestARefusalCasePassesASlowSenderWithAClockBehind(t *testing.T) {
	checkPatienceOutlastsAFiveMinuteSchedule(t)
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			rep := runWith(t, tr, func(id string) bool { return id == refusedAnnouncementCase }, fixture.Faults{}, func(o *fixture.Options) {
				o.Skew = -time.Minute
				o.Wait = func(int, time.Duration) time.Duration { return 20 * time.Second }
			})
			if len(rep.Results) != 1 || rep.Results[0].Outcome != Passed {
				t.Fatalf("results = %+v, want the case passed", rep.Results)
			}
		})
	}
}

// A connector whose clock is a minute behind on one attempt and set right on the next,
// which signs every attempt afresh within the tolerance, passes the case of a refused
// announcement: the timestamps of two attempts need not move as the time between them did.
func TestARefusalCasePassesAConnectorWhoseClockIsSetRightBetweenAttempts(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			var signed atomic.Int64
			rep := runWith(t, tr, func(id string) bool { return id == refusedAnnouncementCase }, fixture.Faults{}, func(o *fixture.Options) {
				o.SignClock = func() time.Time {
					if signed.Add(1)%2 == 1 {
						return time.Now().Add(-time.Minute)
					}
					return time.Now()
				}
			})
			if len(rep.Results) != 1 || rep.Results[0].Outcome != Passed {
				t.Fatalf("results = %+v, want the case passed", rep.Results)
			}
		})
	}
}

// breakWords are what the failure of a row of breakRows says, by the row's name, where the
// failure must name the cause.
var breakWords = map[string]string{
	"holds its other requests behind a refused announcement": "answered with HTTP status 400",
}

// A connector that breaks a rule fails the case that checks it, and only that case.
func TestACaseFailsAConnectorThatBreaksItsRule(t *testing.T) {
	only := func(id string) func(string) bool { return func(got string) bool { return got == id } }
	rows := breakRows
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rep := runWith(t, tc.transport, only(tc.id), tc.faults)
			if len(rep.Results) != 1 || rep.Results[0].Outcome != Failed {
				t.Fatalf("results = %+v, want the one case failed", rep.Results)
			}
			if want := breakWords[tc.name]; !strings.Contains(rep.Results[0].Message, want) {
				t.Errorf("the failure says %q, want %q in it", rep.Results[0].Message, want)
			}
			if longCases[tc.id] {
				// Five minutes a run: a correct connector passes it in TestTheProgramExitsZeroAgainstTheReferenceConnector.
				return
			}
			clean := runReference(t, tc.transport, only(tc.id))
			if len(clean.Results) != 1 || clean.Results[0].Outcome != Passed {
				t.Fatalf("a correct connector: %+v", clean.Results)
			}
		})
	}
}

// The conformance program, run against the reference connector under each transport,
// passes every case of the core and exits 0, and its report holds no code, secret or
// private key.
func TestTheProgramExitsZeroAgainstTheReferenceConnector(t *testing.T) {
	t.Parallel()
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			cfg, o, conn := startReference(t, tr, nil, fixture.Faults{})
			reportFile := filepath.Join(t.TempDir(), "report.json")
			args := []string{"-transport", tr, "-public-url", cfg.PublicURL, "-ca-out", cfg.CAOut, "-report", reportFile, "-pair-timeout", "20s"}
			if tr == Push {
				args = append(args, "-address", cfg.Address, "-code", cfg.Code)
			}
			var stdout bytes.Buffer
			o.Stdout = &stdout
			// A run under pull takes about twenty minutes, ten of them in two cases that
			// wait five minutes each, a Retry-After of a day and a 413. The deadline gives
			// a loaded machine ten minutes more.
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
			defer cancel()
			status := runMain(ctx, args, o)
			if status != 0 {
				t.Fatalf("exit status %d:\n%s", status, stdout.String())
			}
			onDisk, err := os.ReadFile(reportFile)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(onDisk, stdout.Bytes()) {
				t.Error("the report on disk is not the report printed")
			}
			var rep Report
			if err := json.Unmarshal(onDisk, &rep); err != nil {
				t.Fatal(err)
			}
			passed := 0
			for _, r := range rep.Results {
				switch r.Outcome {
				case Passed:
					passed++
				case Failed:
					t.Errorf("%s failed: %s", r.ID, r.Message)
				case Skipped:
					// Only a case that is about the other transport, or about a connector that keeps
					// `unlink`, is skipped.
					if !skipIsExpected(r.Message) {
						t.Errorf("%s was skipped: %s", r.ID, r.Message)
					}
				}
			}
			if passed < 20 {
				t.Errorf("only %d cases passed", passed)
			}
			text := strings.ToLower(string(onDisk))
			if spy, ok := o.Stderr.(*codeSpy); ok {
				spy.mu.Lock()
				shown := spy.buf.String()
				spy.mu.Unlock()
				for _, line := range strings.Split(shown, "\n") {
					if pc, err := pairing.ParsePullCode(line); err == nil {
						if strings.Contains(text, strings.ToLower(pc.Secret)) || strings.Contains(text, strings.ToLower(pairing.ShowSecret(pc.Secret))) {
							t.Error("the report holds the pull code's secret")
						}
					}
				}
			}
			for _, code := range conn.Codes() {
				for _, form := range []string{code, strings.ReplaceAll(code, "-", "")} {
					if strings.Contains(text, strings.ToLower(form)) {
						t.Errorf("the report holds the code %q", code)
					}
				}
			}
		})
	}
}

// A full read answered position_lost on a later page twice in a row gives a first page
// three times; the connector, restarted afterwards, stops at once.
func TestAPullConnectorStopsAfterTwoLostPositionsOfAFullRead(t *testing.T) {
	cfg, o, _ := startReference(t, Pull, func(string) bool { return false }, fixture.Faults{})
	reg := NewRegistry()
	err := reg.Add(Case{ID: "protocol-transports/two-lost-positions-then-a-restart", Group: ProtocolTransports, Run: func(t *T) error {
		if err := bookRecipients(t, 3); err != nil {
			return err
		}
		restore := withPageSize(t, 1)
		defer restore()
		var lost int
		t.Console.SetScript(Script{FullReadLost: func(page int, cursor string) bool {
			if cursor != "" && lost < 2 {
				lost++
				return true
			}
			return false
		}})
		n, err := readAgain(t)
		if err != nil {
			return err
		}
		t.Console.Await(t.Ctx, 20*time.Second, func(events []Event) bool {
			return len(eventsOn(events[min(n, len(events)):], v0_1.PathRecords)) >= 7
		})
		if lost != 2 {
			return fmt.Errorf("%d positions were lost, not 2", lost)
		}
		done := make(chan error, 1)
		go func() { done <- t.Driver.Restart(t.Ctx) }()
		select {
		case err := <-done:
			return err
		case <-time.After(15 * time.Second):
			return fmt.Errorf("the connector did not stop")
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	o.Registry = reg
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	rep, err := Run(ctx, cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rep.Results {
		if r.Outcome != Passed {
			t.Errorf("%s: %s %s", r.ID, r.Outcome, r.Message)
		}
	}
}

// The case of the restart during the first read leaves a connector that may still be
// carrying out the records of its read, with no position saved. No case that checks a
// position the connector saved runs after it, so none depends on how fast a connector
// carries out records.
func TestTheRestartDuringTheFirstReadCaseRunsAfterEveryCaseThatChecksASavedPosition(t *testing.T) {
	at := map[string]int{}
	for i, c := range Default.Cases() {
		at[c.ID] = i
	}
	last, ok := at[restartsDuringTheFirstRead]
	if !ok {
		t.Fatalf("%s is no case of the core", restartsDuringTheFirstRead)
	}
	for _, id := range []string{
		"protocol-transports/pull-first-poll-reads-the-first-kept-item",
		keepsItsPosition, skipsNoRefusedItem, holdsNothingForUnknownOp, settlesByALaterItem,
	} {
		i, ok := at[id]
		switch {
		case !ok:
			t.Errorf("%s is no case of the core", id)
		case i > last:
			t.Errorf("%s runs after %s", id, restartsDuringTheFirstRead)
		}
	}
}

// slowRestart is a driver whose author takes a while to restart the connector, as one
// who restarts it by hand does: the process that was running goes on until then.
type slowRestart struct {
	Driver
	delay time.Duration
}

func (d slowRestart) Restart(ctx context.Context) error {
	select {
	case <-time.After(d.delay):
	case <-ctx.Done():
		return ctx.Err()
	}
	return d.Driver.Restart(ctx)
}

// A connector restarted slowly passes the case of the kept position: the process that was
// running before the restart gives up its answer to the second item after six attempts
// and polls past it, and its polls are not the restarted process's.
func TestTheKeptPositionCasePassesAConnectorThatIsRestartedSlowly(t *testing.T) {
	cfg, o, conn := startReference(t, Pull, func(id string) bool { return id == keepsItsPosition }, fixture.Faults{})
	o.Driver = slowRestart{Driver: conn, delay: 30 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	rep, err := Run(ctx, cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != 1 || rep.Results[0].Outcome != Passed {
		t.Fatalf("results = %+v, want the case passed", rep.Results)
	}
}

// A connector restarted slowly passes the case of the first kept item: a poll the process
// that was running had waiting when the case offered the item is held as the later polls
// are, and is not answered with the item.
func TestTheFirstKeptItemCasePassesAConnectorThatIsRestartedSlowly(t *testing.T) {
	const id = "protocol-transports/pull-first-poll-reads-the-first-kept-item"
	cfg, o, conn := startReference(t, Pull, func(c string) bool { return c == id }, fixture.Faults{})
	o.Driver = slowRestart{Driver: conn, delay: 5 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	rep, err := Run(ctx, cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != 1 || rep.Results[0].Outcome != Passed {
		t.Fatalf("results = %+v, want the case passed", rep.Results)
	}
}

// A connector that reads the pages of its full read and the feed on one worker in turn,
// polling the feed once after each page, passes the case of the feed read while the full
// read runs: the console offers the item when the second page is asked for, and the
// connector reads it after that page, before it asks for the last.
func TestTheFeedWhileTheFullReadCasePassesAConnectorOfOneWorker(t *testing.T) {
	const id = "protocol-transports/feed-read-while-the-full-read-runs"
	cfg, o, _ := startReference(t, Pull, func(c string) bool { return c == id }, fixture.Faults{},
		func(fo *fixture.Options) { fo.OneWorker = true })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	rep, err := Run(ctx, cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != 1 || rep.Results[0].Outcome != Passed {
		t.Fatalf("results = %+v, want the case passed", rep.Results)
	}
}

// lateReturn is a driver whose Restart returns a while after the connector was restarted,
// as it does when an author restarts the connector by hand and presses Enter later.
type lateReturn struct {
	Driver
	delay time.Duration
}

func (d lateReturn) Restart(ctx context.Context) error {
	if err := d.Driver.Restart(ctx); err != nil {
		return err
	}
	select {
	case <-time.After(d.delay):
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}

// A connector whose Restart returns 25 seconds after the restart passes the case of the
// kept position: the console stops refusing the answers once the restarted process has
// announced itself, and the connector answers the second item long before Restart returns.
func TestTheKeptPositionCasePassesWhenRestartReturnsLongAfterTheRestart(t *testing.T) {
	cfg, o, conn := startReference(t, Pull, func(id string) bool { return id == keepsItsPosition }, fixture.Faults{})
	o.Driver = lateReturn{Driver: conn, delay: 25 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	rep, err := Run(ctx, cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != 1 || rep.Results[0].Outcome != Passed {
		t.Fatalf("results = %+v, want the case passed", rep.Results)
	}
}

// A connector restarted by hand, slower than the client's timeout, passes the case of the
// restart during the first read: the process that was running before the restart sends its
// request for the second page again after its timeout, and the console holds that request
// as it held the first, so the first read is never finished.
func TestTheRestartDuringTheFirstReadCasePassesAConnectorThatIsRestartedSlowly(t *testing.T) {
	cfg, o, conn := startReference(t, Pull, func(id string) bool { return id == restartsDuringTheFirstRead }, fixture.Faults{})
	o.Driver = slowRestart{Driver: conn, delay: 45 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	rep, err := Run(ctx, cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != 1 || rep.Results[0].Outcome != Passed {
		t.Fatalf("results = %+v, want the case passed", rep.Results)
	}
}

// A connector that refused an item an earlier case offered, and holds its position before
// it, passes the case of the kept position: the case restarts the connector first and
// takes the position it expects from what it served and saw answered.
func TestTheKeptPositionCasePassesAConnectorThatHoldsItsPositionForAnItemAnEarlierCaseLeftUnanswered(t *testing.T) {
	cfg, o, _ := startReference(t, Pull, func(id string) bool { return id == closedList || id == keepsItsPosition }, fixture.Faults{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	rep, err := Run(ctx, cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != 2 {
		t.Fatalf("results = %+v", rep.Results)
	}
	for _, r := range rep.Results {
		if r.Outcome != Passed {
			t.Errorf("%s: %s %s", r.ID, r.Outcome, r.Message)
		}
	}
}

// The reference connector refuses a `pair` whose console_base has the scheme http, through
// the helper, and the code stays live: the case passes it, under push, and is skipped
// under pull.
func TestTheReferenceConnectorRefusesAConsoleBaseThatIsNotHTTPS(t *testing.T) {
	const id = "connector-pairing/console-base-not-https-answered-400-and-code-stays-live"
	rep := runReference(t, Push, func(got string) bool { return got == id })
	if len(rep.Results) != 1 || rep.Results[0].Outcome != Passed {
		t.Fatalf("under push: %+v", rep.Results)
	}
	rep = runReference(t, Pull, func(got string) bool { return got == id })
	if len(rep.Results) != 1 || rep.Results[0].Outcome != Skipped {
		t.Fatalf("under pull: %+v", rep.Results)
	}
}

// The reference connector reads the feed while the console refuses its first full read
// with 503, and reads every page once the console lets the read through.
func TestTheReferenceConnectorPassesTheCaseOfTheFeedReadWhileTheFirstPageIsRefused(t *testing.T) {
	rep := runReference(t, Pull, func(id string) bool { return id == readsTheFeedWhileRefused })
	if len(rep.Results) != 1 || rep.Results[0].Outcome != Passed {
		t.Fatalf("results = %+v, want the case passed", rep.Results)
	}
}

// The reference connector passes the cases of a request sent until it is answered, of the
// feed read while every record is read again, of a code given again after a restart, and of a
// pairing call that got no answer,
// under each transport they are about.
func TestTheReferenceConnectorPassesTheCasesOfARequestSentUntilItIsAnswered(t *testing.T) {
	for _, c := range []struct {
		id         string
		transports []string
	}{
		{keepsAPollsIdentifier, []string{Pull}},
		{keepsAnAnnouncementsIdentifier, []string{Push, Pull}},
		{readsPastEightRefusals, []string{Push, Pull}},
		{readsTheFeedWhileReadingAgain, []string{Pull}},
		{provesACodeUnderItsKey, []string{Pull}},
		{keepsAPairingCallsIdentifier, []string{Pull}},
	} {
		for _, tr := range c.transports {
			t.Run(c.id+" under "+tr, func(t *testing.T) {
				t.Parallel()
				rep := runReference(t, tr, func(id string) bool { return id == c.id })
				if len(rep.Results) != 1 || rep.Results[0].Outcome != Passed {
					t.Fatalf("results = %+v, want the case passed", rep.Results)
				}
			})
		}
	}
}
