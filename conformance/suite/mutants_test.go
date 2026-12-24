// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"reflect"
	"sort"
	"strings"
	"testing"

	"membcons.dev/connector/conformance/fixture"
)

// longCases wait five minutes each, so a run of every mutant leaves them out.
var longCases = map[string]bool{
	"protocol-transports/long-retry-after-counts-as-five-minutes":                true,
	"protocol-transports/announcement-refused-413-sent-again-after-five-minutes": true,
	otherStatusCase: true,
}

// The cases of a request refused with 401: the announcement and a page of the full read
// under either transport, and the feed's poll and answer under pull alone.
const (
	refusedAnnouncementCase = "protocol-transports/announcement-refused-401-sent-again-after-backoff"
	refusedFeedAnswerCase   = "protocol-transports/feed-answer-refused-401-sent-again-after-backoff"
	refusedFeedPollCase     = "protocol-transports/feed-poll-refused-401-sent-again-after-backoff"
	refusedFullReadCase     = "protocol-transports/full-read-page-refused-401-sent-again-after-backoff"
)

// The cases of what a connector does to accounts, records and what it sends.
const (
	givenForgetCase      = "connector-obligations/forget-leaves-an-account-an-operator-gave"
	sharedForgetCase     = "connector-obligations/forget-deletes-nothing-that-others-share"
	heldLinkCase         = "connector-obligations/held-link-comes-before-the-identity"
	addressCase          = "connector-obligations/addresses-are-the-same-whatever-the-case-of-their-ascii-letters"
	changedAddressCase   = "connector-obligations/changed-address-reaches-the-account-the-connection-made"
	signUpCase           = "connector-obligations/no-sign-up-gives-an-account-beside-a-sign-in-switch"
	noticesCase          = "connector-obligations/notices-stop-with-the-switch"
	listsSwitchedOffCase = "connector-obligations/read-back-lists-a-recipient-switched-off"
	longIdentifierCase   = "connector-obligations/identifiers-of-64-characters-are-kept-whole"
	repeatNotCarriedCase = "connector-obligations/repeat-not-carried-out-reads-as-not-applied"
	unknownKeyCase       = "connector-obligations/unknown-key-answered-failed-with-the-others-carried-out"
	otherStatusCase      = "protocol-transports/another-status-is-no-answer-and-sent-again"
	contentTypeCase      = "protocol-transports/content-type-is-application-json"
	consolesOldKeyCase   = "connector-pairing/pairing-again-ends-the-consoles-old-key"
	olderCase            = "connector-obligations/older-record-turns-on-nothing-a-newer-one-turned-off"
)

// mutantRow is a fault and the cases it fails.
type mutantRow struct {
	name   string
	faults fixture.Faults
	// push and pull list the cases it fails under each transport; a list under push alone
	// holds the same under pull unless pull is given.
	push, pull []string
	// groups, when it is given, limits a run of the row to the groups of the cases it
	// lists: the row asserts what the fault fails among them, and a run of the whole suite
	// for each such fault would be long.
	groups bool
	// edit, when it is given, makes the connector the fault is put into another than the
	// reference connector's default.
	edit func(*fixture.Options)
}

// locksByItsMarks makes the reference connector the one that locks by its marks.
func locksByItsMarks(o *fixture.Options) { o.LocksByItsMarks = true }

// failedBy returns the cases the row lists under a transport.
func (r mutantRow) failedBy(transport string) []string {
	if transport == Pull && r.pull != nil {
		return r.pull
	}
	return r.push
}

// keep returns the filter of the row's run under a transport.
func (r mutantRow) keep(transport string) func(id string) bool {
	if !r.groups {
		// The cases of five minutes are run by the tests that name them.
		return func(id string) bool { return !longCases[id] }
	}
	in := map[string]bool{}
	for _, id := range r.push {
		in[strings.SplitN(id, "/", 2)[0]] = true
	}
	for _, id := range r.pull {
		in[strings.SplitN(id, "/", 2)[0]] = true
	}
	return func(id string) bool { return in[strings.SplitN(id, "/", 2)[0]] && !longCases[id] }
}

// Each mutant connector breaks one rule, and the suite fails the cases that rule belongs
// to and no other, with the exchange of each failure in its report. A correct connector
// passes every one of those cases (TestTheProgramExitsZeroAgainstTheReferenceConnector).
var mutantRows = []mutantRow{
	{
		name: "keeps a missing key", faults: fixture.Faults{KeepsMissingKey: true},
		// The case of an administrator's account sends a record that omits the switch, which the
		// connector keeps on, and answers applied with the switch reported held.
		push: []string{
			"connector-obligations/absent-key-reads-as-not-held",
			"connector-obligations/switch-off-leaves-an-administrators-way-in",
		},
	},
	{
		name: "ignores generation order", faults: fixture.Faults{IgnoresGenerationOrder: true},
		push: []string{olderCase, "connector-obligations/stale-answer-names-the-highest-begun"},
	},
	{
		name: "skips a signature check", faults: fixture.Faults{SkipsSignatureCheck: true},
		push: []string{
			"connector-pairing/pairing-again-ends-the-consoles-old-key",
			"connector-pairing/malformed-pair-answered-400-and-code-stays-live",
			"connector-pairing/second-key-pins-neither",
			"connector-pairing/wrong-proof-answered-bare-and-sixth-proof-no-code",
			"protocol-signatures/bad-signature-refused",
			"protocol-signatures/body-changed-after-signing-refused",
			"protocol-signatures/ed25519ph-signature-refused",
			"protocol-signatures/key-replaced-push-connector-answers-503-until-paired-again",
			"protocol-signatures/nine-entries-refused",
			"protocol-signatures/no-entry-refused",
			"protocol-signatures/other-connection-signature-refused",
			"protocol-signatures/signature-over-coded-body-refused",
			"protocol-signatures/unknown-key-refused",
			"protocol-signatures/v1a-entry-alone-refused",
			"protocol-versions/announcement-above-console-version",
		},
		pull: []string{
			"protocol-signatures/bad-signature-refused",
			"protocol-signatures/body-changed-after-signing-refused",
			"protocol-signatures/ed25519ph-signature-refused",
			"protocol-signatures/nine-entries-refused",
			"protocol-signatures/other-connection-signature-refused",
			"protocol-signatures/signature-over-coded-body-refused",
			"protocol-signatures/unknown-key-refused",
			"protocol-signatures/uppercase-connection-identifier-refused",
			"protocol-versions/announcement-above-console-version",
		},
	},
	{
		// A request refused with 401 is sent again as one that got no answer is, signed
		// afresh, so the cases of refusals fail it too.
		name: "retries with stored bytes", faults: fixture.Faults{RetriesWithStoredBytes: true},
		push: []string{
			refusedAnnouncementCase,
			"protocol-transports/bare-503-met-with-own-backoff",
			refusedFullReadCase,
			"protocol-transports/missing-answer-sent-again",
			"protocol-transports/short-retry-after-under-longer-backoff",
			"protocol-transports/short-retry-after-waited",
		},
		pull: []string{
			"connector-pairing/lost-answer-retried-under-the-same-key",
			refusedAnnouncementCase,
			"protocol-transports/bare-503-met-with-own-backoff",
			refusedFeedAnswerCase,
			refusedFeedPollCase,
			refusedFullReadCase,
			"protocol-transports/missing-answer-sent-again",
			"protocol-transports/short-retry-after-under-longer-backoff",
			"protocol-transports/short-retry-after-waited",
		},
	},
	{
		// Under push the connector polls no feed and answers none.
		name: "drops its key on a refusal", faults: fixture.Faults{DropsKeyOnRefusal: true}, groups: true,
		push: []string{refusedAnnouncementCase, refusedFullReadCase},
		pull: []string{refusedAnnouncementCase, refusedFeedAnswerCase, refusedFeedPollCase, keepsAPollsIdentifier, refusedFullReadCase},
	},
	{
		// Under push the connector's requests are its announcement and its full read, so that
		// only a restart shows it signs again under the key.
		name: "keeps a replaced key", faults: fixture.Faults{KeepsAReplacedKey: true}, groups: true,
		push: []string{keyEndedRestartCase, keyEndedPushCallCase},
		pull: []string{
			keyEndedRestartCase, keyEndedFeedCase, keyEndedFullReadCase, keyEndedFeedAnswerCase, keyEndedAnnouncementCase,
		},
	},
	{
		name: "sends a refused request again within a second", faults: fixture.Faults{RetriesARefusalAtOnce: true}, groups: true,
		push: []string{refusedAnnouncementCase, refusedFullReadCase},
		pull: []string{refusedAnnouncementCase, refusedFeedAnswerCase, refusedFeedPollCase, refusedFullReadCase},
	},
	{
		// The wait is half a second after the first refusal and one second after the second,
		// which a constant second keeps; it is two seconds after the third, which it does not.
		name: "waits a second after every refusal", faults: fixture.Faults{WaitsASecondAfterEveryRefusal: true}, groups: true,
		push: []string{refusedAnnouncementCase, refusedFullReadCase},
		pull: []string{refusedAnnouncementCase, refusedFeedAnswerCase, refusedFeedPollCase, refusedFullReadCase},
	},
	{
		// The connector ends the key as a correct one does and sends under it again ten
		// seconds later: after the four seconds key-replaced-shown-and-not-retried watches,
		// and within the window of twenty seconds, which sees it on every path.
		name: "sends under a key that key_replaced ended after a wait", faults: fixture.Faults{SendsUnderAnEndedKeyAfterAWait: true}, groups: true,
		push: []string{keyEndedRestartCase, keyEndedFullReadCase, keyEndedAnnouncementCase},
		pull: []string{
			keyEndedRestartCase, keyEndedFeedCase, keyEndedFullReadCase, keyEndedFeedAnswerCase, keyEndedAnnouncementCase,
		},
	},
	{
		name: "forgets that key_replaced ended its key when it restarts", faults: fixture.Faults{ForgetsAnEndedKeyOnRestart: true}, groups: true,
		push: []string{keyEndedRestartCase},
		pull: []string{keyEndedRestartCase},
	},
	{
		name: "takes a gzipped body past the bound", faults: fixture.Faults{TakesACodedBodyPastTheBound: true}, groups: true,
		push: []string{codedBodyPastBoundCase},
		pull: []string{codedBodyPastBoundCase},
	},
	{
		name: "refuses a gzipped body of exactly 1 MiB", faults: fixture.Faults{RefusesACodedBodyAtTheBound: true}, groups: true,
		push: []string{acceptedSpellingsCase},
		pull: []string{acceptedSpellingsCase},
	},
	{
		// The status of a refusal is the receiver's: under pull the connector refuses no push.
		name: "answers a body past the bound with 400", faults: fixture.Faults{RefusesABodyPastTheBoundWithAnotherStatus: true}, groups: true,
		push: []string{bodyPastBoundCase, codedBodyPastBoundCase},
		pull: []string{},
	},
	{
		name: "answers a body past the bound with 413 and no body", faults: fixture.Faults{RefusesABodyPastTheBoundWithoutAConnectBody: true}, groups: true,
		push: []string{bodyPastBoundCase, codedBodyPastBoundCase},
		pull: []string{},
	},
	{
		name: "proves a new code under the key it had before its current one", faults: fixture.Faults{ReturnsToAnEarlierKey: true}, groups: true,
		push: []string{newKeyCase},
		pull: []string{newKeyCase},
	},
	{
		// The answer to a call is a push connector's; under pull the console is never called.
		name: "answers a call with 401 while its key is ended", faults: fixture.Faults{AnswersACallAfterItsKeyEndedWith401: true}, groups: true,
		push: []string{keyEndedPushCallCase},
		pull: []string{},
	},
	{
		// The answer to a call is a push connector's; under pull the console is never called.
		name: "answers a call whose signature does not verify with 503 while its key is ended", faults: fixture.Faults{ChecksAnEndedKeyBeforeTheSignature: true}, groups: true,
		push: []string{keyEndedPushCallCase},
		pull: []string{},
	},
	{
		// The case is about the feed under pull: a push connector reads none.
		name: "takes a forget its first poll serves for one its read carried out", faults: fixture.Faults{TakesAForgetItsFirstPollGivesForCarriedOut: true}, groups: true,
		push: []string{},
		pull: []string{waitingItemsCase},
	},
	{
		name: "answers applied for half a record", faults: fixture.Faults{AppliesHalfARecord: true},
		// The zero case sends a record whose only entry cannot be carried out. The case of an
		// administrator's account sends one whose entry the connector leaves as the application
		// holds it, and answers applied for it with the switch still reported held.
		push: []string{
			"connector-obligations/unknown-key-answered-failed-with-the-others-carried-out", "connector-obligations/answer-before-any-applied-generation-carries-zero",
			"connector-obligations/failed-entry-leaves-the-others-carried-out",
			"connector-obligations/switch-off-leaves-an-administrators-way-in",
			"protocol-personal-data/failed-carries-no-reason-or-text",
		},
	},
	{
		name: "stops at the first refused entry", faults: fixture.Faults{StopsAtTheFirstRefusal: true},
		push: []string{"connector-obligations/unknown-key-answered-failed-with-the-others-carried-out", "connector-obligations/failed-entry-leaves-the-others-carried-out"},
	},
	{
		name: "answers a repeat from what it stored", faults: fixture.Faults{AnswersARepeatFromItsStore: true},
		push: []string{"connector-obligations/repeat-carried-out-again-restores-the-record"},
	},
	{
		// The read-back after the direct change shows the switch on.
		name: "answers a repeat and reads back from what it stored", faults: fixture.Faults{AnswersARepeatFromItsStore: true, ReadsSwitchesFromItsStore: true},
		push: []string{"connector-obligations/repeat-carried-out-again-restores-the-record"},
	},
	{
		// The driver answers none to switch-off, so that the case runs in the off direction: the
		// secret an administrator set signs in again, and the repeat closes nothing.
		name: "answers a repeat from what it stored and locks by its marks", faults: fixture.Faults{AnswersARepeatFromItsStore: true}, groups: true, edit: locksByItsMarks,
		push: []string{"connector-obligations/repeat-carried-out-again-restores-the-record"},
	},
	{
		// The read-back after the secret was replaced says the switch is off.
		name: "answers a repeat and reads back from what it stored and locks by its marks", faults: fixture.Faults{AnswersARepeatFromItsStore: true, ReadsSwitchesFromItsStore: true}, groups: true, edit: locksByItsMarks,
		push: []string{"connector-obligations/repeat-carried-out-again-restores-the-record"},
	},
	{
		name: "reads off while one of its two marked ways is closed", faults: fixture.Faults{ReadsOffWhileOneOfTwoWaysIsClosed: true}, groups: true, edit: locksByItsMarks,
		push: []string{"connector-obligations/repeat-carried-out-again-restores-the-record"},
	},
	{
		// The reference connector's driver names both of its other ways in.
		name: "leaves one named way in open", faults: fixture.Faults{LeavesOneNamedWayOpen: true}, groups: true,
		push: []string{repeatCase, "connector-obligations/switch-off-ends-the-recipients-access"},
	},
	{
		// After a lost store it finds no such account and answers `unlinked`, so that every case
		// that goes on after a loss with an account it had linked fails.
		name: "keeps a link no operator gave only in its store", faults: fixture.Faults{LosesALinkNoOperatorGave: true}, groups: true,
		push: []string{
			"connector-obligations/forget-applies-the-declared-value-to-an-account-the-connection-made",
			"connector-obligations/forget-gives-back-an-account-the-connection-did-not-make",
			"connector-obligations/link-stays-on-the-account-whatever-its-name",
			"connector-obligations/lost-store-reads-every-record-and-makes-nothing-twice",
			"connector-obligations/switch-off-ends-the-recipients-access",
			"connector-pairing/store-lost-paired-again-same-counts",
		},
		pull: []string{
			"connector-obligations/forget-applies-the-declared-value-to-an-account-the-connection-made",
			"connector-obligations/forget-gives-back-an-account-the-connection-did-not-make",
			"connector-obligations/link-stays-on-the-account-whatever-its-name",
			"connector-obligations/lost-store-reads-every-record-and-makes-nothing-twice",
			"connector-obligations/switch-off-ends-the-recipients-access",
			"connector-pairing/store-lost-paired-again-same-counts",
			"protocol-transports/feed-read-while-the-full-read-runs",
		},
	},
	{
		// The account a stranger renamed to the member's old name is linked and locked in the
		// member's place.
		name: "looks a username up again", faults: fixture.Faults{LooksTheUsernameUpAgain: true}, groups: true,
		push: []string{linkStaysCase},
	},
	{
		name: "reads every limit as 0", faults: fixture.Faults{ReadsEveryLimitAsZero: true}, groups: true,
		// The records of the vectors with a limit above 0 read it as 0, so the reported limit
		// differs, and a recipient given a limit first holds nothing and is not linked. After
		// a lost store, the read-back no longer shows the limit the record gave.
		push: []string{
			"connector-pairing/store-lost-paired-again-same-counts",
			"protocol-specification/limit-entry-decodes",
			"protocol-specification/limit-entry-limit-absent",
			"protocol-specification/limit-entry-limit-negative",
			"protocol-specification/limit-entry-limit-null",
			"protocol-versions/closed-list-values-read-as-unknown",
		},
	},
	{
		name: "reads a limit left out, null or below 0 as no limit", faults: fixture.Faults{ReadsAMissingLimitAsNoLimit: true}, groups: true,
		push: []string{
			"protocol-specification/limit-entry-limit-absent",
			"protocol-specification/limit-entry-limit-negative",
			"protocol-specification/limit-entry-limit-null",
		},
	},
	{
		name: "leaves out the counts that are 0", faults: fixture.Faults{LeavesOutZeroCounts: true}, groups: true,
		push: []string{"protocol-specification/counts-are-strings-of-zero-or-more"},
	},
	{
		name: "reads the generation it began as the one it carried out", faults: fixture.Faults{ReadsAppliedAsBegun: true}, groups: true,
		// The read-back while the refusal holds names the generation of a record that carried
		// out nothing, or not the whole of it, as carried out. The case of an administrator's
		// account reads the item of a record whose answer was failed.
		push: []string{
			"connector-obligations/repeat-not-carried-out-reads-as-not-applied",
			"connector-obligations/answer-before-any-applied-generation-carries-zero",
			"connector-obligations/failed-entry-leaves-the-others-carried-out",
			"connector-obligations/switch-off-leaves-an-administrators-way-in",
		},
	},
	{
		name: "declares names without lifecycle", faults: fixture.Faults{DeclaresNamesWithoutLifecycle: true}, groups: true,
		push: []string{"connector-manifest/declared-classes-carry-their-members"},
	},
	{
		name: "refuses an unknown member whose value is an object or an array", faults: fixture.Faults{RefusesUnknownMembersWithObjectValues: true}, groups: true,
		push: []string{"protocol-versions/unknown-field-discarded"},
	},
	{
		name: "answers a repeated identifier from what it stored", faults: fixture.Faults{AnswersARepeatedIdentifierFromItsStore: true}, groups: true,
		push: []string{"connector-obligations/repeat-carried-out-again-restores-the-record"},
	},
	{
		name: "polls on from the position the feed declared lost", faults: fixture.Faults{KeepsTheLostPosition: true}, groups: true,
		pull: []string{"protocol-transports/feed-unknown-position-reads-again"},
	},
	{
		name: "keeps its position when the feed answers no item", faults: fixture.Faults{KeepsItsPositionOnAnEmptyAnswer: true}, groups: true,
		pull: []string{"protocol-transports/pull-polls-from-the-position-given"},
	},
	{
		// The case is about the feed under pull: a push connector reads none.
		name: "reads no feed between the first page of its full read and the last", faults: fixture.Faults{StopsReadingTheFeedDuringARead: true}, groups: true,
		push: []string{},
		pull: []string{"protocol-transports/feed-read-while-the-full-read-runs", readsTheFeedWhileAnswered400},
	},
	{
		// The case is about the feed under pull: a push connector reads none. The two cases
		// that offer a record while the connector reads every record require its answer too.
		name: "answers no item the feed serves while its full read runs", faults: fixture.Faults{NeverAnswersAnItemServedDuringARead: true}, groups: true,
		push: []string{},
		pull: []string{
			"protocol-transports/feed-read-while-the-full-read-runs",
			readsTheFeedWhileAnswered400,
			readsTheFeedWhileReadingAgain,
			readsTheFeedWhileRefused,
		},
	},
	{
		// The case is about the pairing call of a pull connector: a push connector makes none.
		name: "retries its pairing call with the bytes of the first attempt", faults: fixture.Faults{RetriesItsPairingCallWithStoredBytes: true}, groups: true,
		push: []string{},
		pull: []string{"connector-pairing/lost-answer-retried-under-the-same-key"},
	},
	{
		// The case is about the code a pull console shows: a push connector shows its own.
		name: "proves a code of a malformed secret three seconds late", faults: fixture.Faults{ProvesAMalformedCodeLate: true}, groups: true,
		push: []string{},
		pull: []string{"connector-pairing/short-code-or-u-sends-no-proof"},
	},
	{
		// The case is about the code a push connector shows: a pull connector shows none.
		name: "ends a proved code at the fifth failed proof", faults: fixture.Faults{EndsAProvedCodeAfterFiveFailures: true}, groups: true,
		push: []string{"connector-pairing/repeated-first-call-answered-again"},
		pull: []string{},
	},
	{
		name: "skips the verification of the certificate it is served", faults: fixture.Faults{SkipsCertificateVerification: true}, groups: true,
		push: []string{"connector-pairing/unaccepted-authority-pairs-nothing"},
	},
	{
		name: "echoes a marker", faults: fixture.Faults{EchoesMarker: true},
		push: []string{
			"connector-obligations/reserved-recipient-matches",
			"protocol-personal-data/no-marker-outside-region-data",
		},
	},
	{
		name: "answers the reserved person before reading the record", faults: fixture.Faults{AnswersReservedBeforeReading: true},
		push: []string{"connector-obligations/reserved-recipient-matches"},
	},
	{
		name: "pairs to a console base that is not https", faults: fixture.Faults{PairsToAnyConsoleBase: true}, groups: true,
		// Pinned on the call it refuses, the connector takes the key it proved the code
		// under, which the console never pinned, so the restart that follows answers under
		// a key the console does not hold.
		push: []string{
			"connector-pairing/console-base-not-https-answered-400-and-code-stays-live",
			"connector-pairing/restart-keeps-its-key",
		},
		// The case is about the code a push connector shows, and is skipped under pull.
		pull: []string{},
	},
	{
		name: "makes again after losing its store", faults: fixture.Faults{MakesAgainAfterLostStore: true}, groups: true,
		// The access case loses the connector's store, and the connector then makes again an
		// account for every record that links one, so that the case of an account made by hand,
		// which runs later in the group, finds a second account beside the one it made.
		push: []string{
			"connector-obligations/addresses-are-the-same-whatever-the-case-of-their-ascii-letters",
			"connector-obligations/lost-store-reads-every-record-and-makes-nothing-twice",
			"connector-obligations/off-only-record-links-no-account",
		},
	},
	{
		// A connector with a fault that leaves a way open reads its switch from the entry it
		// keeps, so that the case about a repeat fails it too, in the off direction.
		name: "keeps a marker for a switch that is off", faults: fixture.Faults{KeepsAMarkerForASwitchThatIsOff: true}, groups: true,
		push: []string{"connector-obligations/addresses-are-the-same-whatever-the-case-of-their-ascii-letters", "connector-obligations/held-link-comes-before-the-identity", linkStaysCase, repeatCase, "connector-obligations/switch-off-ends-the-recipients-access"},
	},
	{
		// The copy is gone once the access case loses the connector's store, so the person
		// signs in to neither account of the cases of a forget, the second of which makes the
		// account by hand and links it.
		name: "keeps a copy of the password in its own store when a switch goes off", faults: fixture.Faults{KeepsACopyOfThePasswordInItsStore: true}, groups: true,
		push: []string{
			"connector-obligations/forget-leaves-an-account-an-operator-gave",
			"connector-obligations/forget-gives-back-an-account-the-connection-did-not-make",
			repeatCase, "connector-obligations/switch-off-ends-the-recipients-access",
		},
	},
	{
		// The manifest declares `delete`, so that the account the connection made, which this
		// connector detaches too, is held where a forget deletes it.
		name: "detaches an account it did not make when it forgets", faults: fixture.Faults{DetachesAnAccountItDidNotMakeOnForget: true}, groups: true,
		push: []string{
			"connector-obligations/forget-deletes-nothing-that-others-share", "connector-obligations/forget-leaves-an-account-an-operator-gave",
			"connector-obligations/forget-applies-the-declared-value-to-an-account-the-connection-made",
			"connector-obligations/forget-gives-back-an-account-the-connection-did-not-make",
		},
	},
	{
		// Each case that gets an `unlinked` answer reads it for a next action.
		name: "answers unlinked with the next action sign_in", faults: fixture.Faults{AnswersUnlinkedWithSignIn: true}, groups: true,
		push: []string{
			"connector-obligations/answer-before-any-applied-generation-carries-zero",
			"connector-obligations/nothing-is-linked-without-something-held",
			"connector-obligations/nothing-taken-out-for-lack-of-a-record",
			"connector-obligations/off-only-record-links-no-account",
			"connector-obligations/pending-link-never-lands-after-a-forget",
			"connector-obligations/recipient-with-no-account-is-listed-and-reached-once-one-is-given",
			"connector-obligations/record-without-an-identity-item-links-no-account",
			"connector-obligations/unproved-identity-links-nothing",
		},
	},
	{
		// The connector answers applied to the second record that turns a switch off and ends
		// nothing: the try before the secret is replaced still works.
		name: "answers applied to the second record that turns a switch off and closes nothing", faults: fixture.Faults{ClosesNothingTheSecondTimeASwitchGoesOff: true}, groups: true,
		push: []string{repeatCase, "connector-obligations/switch-off-ends-the-recipients-access"},
	},
	{
		// The connector marks the secret again only when its store says the switch is off
		// already: the switch-off case, whose full read after a lost store carries the record
		// out again with the note gone, marks nothing twice, and only the record that comes
		// twice with the store kept shows it.
		name: "marks a secret again only when its store says the switch is off already", faults: fixture.Faults{MarksAgainWhenItsStoreSaysTheSwitchIsOff: true}, groups: true,
		push: []string{repeatedOffCase},
	},
	{
		// The manifest declares `unlink` and the connector makes an account for a person who
		// has none; every other case has the driver make the account the record links.
		name: "declares unlink and makes an account for a person who has none", faults: fixture.Faults{DeclaresUnlinkAndMakesAccounts: true}, groups: true,
		push: []string{"connector-obligations/connector-that-keeps-unlink-makes-no-account-for-a-person-with-none"},
	},
	{
		name: "lifts the mark when a switch comes back on without copying its note", faults: fixture.Faults{LiftsTheMarkWithoutCopyingItsNote: true}, groups: true,
		push: []string{"connector-obligations/forget-applies-the-declared-value-to-an-account-the-connection-made"},
	},
	{
		name: "counts every account it links again after a lost store as made", faults: fixture.Faults{CountsEveryAccountItLinksAgainAsMade: true}, groups: true,
		push: []string{"connector-obligations/forget-gives-back-an-account-the-connection-did-not-make"},
	},
	{
		name: "notes as made an account whose mark it lifts", faults: fixture.Faults{NotesAsMadeAnAccountWhoseMarkItLifts: true}, groups: true,
		push: []string{"connector-obligations/forget-gives-back-an-account-the-connection-did-not-make"},
	},
	{
		name: "finds the account at a forget by its link and not by its mark", faults: fixture.Faults{FindsTheAccountAtAForgetByItsLinkAndNotByItsMark: true}, groups: true,
		push: []string{"connector-obligations/forget-applies-the-declared-value-to-an-account-the-connection-made", "connector-obligations/forget-gives-back-an-account-the-connection-did-not-make"},
	},
	{
		name: "drops its note of an account it made while its store is kept", faults: fixture.Faults{DropsTheNoteOfAnAccountItMadeWhileItsStoreIsKept: true}, groups: true,
		push: []string{"connector-obligations/forget-deletes-nothing-that-others-share", "connector-obligations/forget-applies-the-declared-value-to-an-account-the-connection-made"},
	},
	{
		// The answer is `unlinked`, as a connector that keeps `unlink` gives, and the account an
		// invitation waits for is held: the count fails it.
		name: "declares unlink, answers unlinked and makes an account for a person who has none", faults: fixture.Faults{MakesAnAccountAndAnswersUnlinked: true}, groups: true,
		push: []string{"connector-obligations/connector-that-keeps-unlink-makes-no-account-for-a-person-with-none"},
	},
	{
		name: "marks a lock without whether it made the account", faults: fixture.Faults{LeavesOutOfTheMarkWhetherItMadeTheAccount: true}, groups: true,
		push: []string{"connector-obligations/forget-applies-the-declared-value-to-an-account-the-connection-made"},
	},
	{
		name: "ignores the timestamp tolerance", faults: fixture.Faults{IgnoresTimestampTolerance: true}, groups: true,
		push: []string{
			"protocol-signatures/future-timestamp-refused",
			"protocol-signatures/old-timestamp-refused",
		},
	},
	{
		name: "accepts a body of another connection", faults: fixture.Faults{AcceptsBodyOfAnotherConnection: true}, groups: true,
		push: []string{"protocol-signatures/other-connection-in-body-refused"},
	},
	{
		// The rule is protocol-versions' as well: the case of the versions sends the same message.
		name: "accepts another major", faults: fixture.Faults{AcceptsAnotherMajor: true}, groups: true,
		push: []string{
			"protocol-signatures/other-major-refused",
			"protocol-versions/other-major-refused",
		},
	},
	{
		name: "accepts an unsafe webhook id", faults: fixture.Faults{AcceptsUnsafeWebhookID: true}, groups: true,
		push: []string{"protocol-signatures/unsafe-webhook-id-refused"},
	},
	{
		// A record without a generation is also one of the spellings the vectors refuse.
		name: "applies a record without a generation", faults: fixture.Faults{AppliesWithoutGeneration: true}, groups: true,
		push: []string{
			"connector-obligations/generation-zero-or-absent-refused",
			"protocol-specification/refused-spellings-apply-nothing",
		},
	},
	{
		// Reading a kind it does not know as `switch` is the rule of closed lists, which
		// protocol-versions checks with the reserved value.
		name: "guesses every kind", faults: fixture.Faults{GuessesEveryKind: true}, groups: true,
		push: []string{
			"protocol-specification/refused-spellings-apply-nothing",
			"protocol-specification/unknown-kinds-apply-nothing",
			"protocol-versions/closed-list-values-read-as-unknown",
		},
	},
	{
		// Under push the case that posts a signed body of each operation to the endpoints of
		// the others posts an apply body to the forget endpoint too, so the rule reaches it;
		// under pull that case offers other operations than an apply in the place of a forget.
		name: "forgets on an apply body", faults: fixture.Faults{ForgetsOnAnApplyBody: true}, groups: true,
		push: []string{
			"connector-obligations/forget-endpoint-refuses-an-apply-body",
			"protocol-signatures/other-operation-refused",
		},
		pull: []string{"connector-obligations/forget-endpoint-refuses-an-apply-body"},
	},
	{
		// Four other cases forget an identifier the connector never held to see what a forget is
		// answered or to read its message, so the rule reaches them.
		name: "refuses a forget of an unknown identifier", faults: fixture.Faults{RefusesForgetOfUnknown: true}, groups: true,
		push: []string{
			"connector-obligations/forget-of-an-unknown-identifier-answers-forgotten",
			"connector-obligations/pending-link-never-lands-after-a-forget",
			"protocol-signatures/answers-name-the-request",
			"protocol-specification/connector-messages-decode",
			"protocol-versions/messages-name-their-version",
		},
	},
	{
		// The case of a record after a forget looks at the read-back too: the identifier must
		// be in no read-back from the forget on.
		name: "lists what it forgot in its read-back", faults: fixture.Faults{ListsForgottenInReadBack: true}, groups: true,
		push: []string{
			"connector-obligations/pending-link-never-lands-after-a-forget",
			"connector-obligations/forget-removes-the-identifier-from-every-read-back",
			"connector-obligations/record-after-a-forget-answers-forgotten-and-creates-nothing",
		},
	},
	{
		name: "forgets an account but not its identifier", faults: fixture.Faults{ForgetsAccountButNotItsIdentifier: true}, groups: true,
		push: []string{"connector-obligations/record-after-a-forget-answers-forgotten-and-creates-nothing"},
	},
	{
		name: "forgets a pending link without its identifier", faults: fixture.Faults{ForgetsPendingLinkWithoutItsIdentifier: true}, groups: true,
		push: []string{"connector-obligations/pending-link-never-lands-after-a-forget"},
	},
	{
		name: "takes out accounts no record covers", faults: fixture.Faults{TakesOutUncoveredAccounts: true}, groups: true,
		// It takes the accounts out as its read begins, so that the application holds none of
		// what the connector made while the first page of the read after a lost store is held,
		// and the account the access case needs once the switch comes back on is gone. The
		// account it would make again for a renamed member is refused under the name the
		// stranger took.
		push: []string{
			"connector-obligations/forget-gives-back-an-account-the-connection-did-not-make",
			"connector-obligations/link-stays-on-the-account-whatever-its-name",
			"connector-obligations/lost-store-reads-every-record-and-makes-nothing-twice",
			"connector-obligations/nothing-taken-out-for-lack-of-a-record",
			"connector-obligations/switch-off-ends-the-recipients-access",
		},
	},
	{
		name: "links one identity twice", faults: fixture.Faults{LinksOneIdentityTwice: true}, groups: true,
		push: []string{"connector-obligations/addresses-are-the-same-whatever-the-case-of-their-ascii-letters", "connector-obligations/changed-address-reaches-the-account-the-connection-made", "connector-obligations/same-identity-for-a-second-recipient-is-linked-elsewhere"},
	},
	{
		// A store shared across connections also lets a key declared on one connection show on
		// another, which key-no-record-listed-is-left-alone checks.
		name: "shares a store across connections", faults: fixture.Faults{SharesStoreAcrossConnections: true}, groups: true,
		push: []string{
			"connector-obligations/key-no-record-listed-is-left-alone",
			"connector-pairing/second-connection-applies-nothing-from-the-first",
		},
	},
	{
		// The case is about the pull code: a push connector pairs by another path.
		name: "pins an answer signed by another key", faults: fixture.Faults{PinsAnswerSignedByAnotherKey: true}, groups: true,
		push: []string{},
		pull: []string{"connector-pairing/proof-under-other-key-pins-nothing"},
	},
	{
		// The case is about the feed's position: a push connector has none.
		name: "counts an item it refused as answered when it saves its feed position", faults: fixture.Faults{CountsEveryItemAnswered: true}, groups: true,
		push: []string{},
		pull: []string{skipsNoRefusedItem},
	},
	{
		// The case is about the feed's position: a push connector has none.
		name: "holds its feed position back for an item whose op is outside the list", faults: fixture.Faults{HoldsForUnknownOp: true}, groups: true,
		push: []string{},
		pull: []string{holdsNothingForUnknownOp},
	},
	{
		// The case is about the feed under pull: a push connector reads none.
		name: "reads the feed only once the first page of its full read has arrived", faults: fixture.Faults{WaitsForTheFirstPageBeforeTheFeed: true}, groups: true,
		push: []string{},
		pull: []string{readsTheFeedWhileRefused},
	},
	{
		// The case is about the feed under pull: a push connector reads none.
		name: "polls from the first page's feed position after its feed was read while the read was refused", faults: fixture.Faults{JumpsToTheFirstPagesFeedPosition: true}, groups: true,
		push: []string{},
		pull: []string{readsTheFeedWhileRefused},
	},
	{
		// The case is about the feed under pull: a push connector reads none.
		name: "stops its feed while a page of its full read is answered 400", faults: fixture.Faults{StopsItsFeedWhileAPageIsAnswered400: true}, groups: true,
		push: []string{},
		pull: []string{readsTheFeedWhileAnswered400},
	},
	{
		// The case is about the feed under pull: a push connector reads none.
		name: "reads no feed while it reads every record again after position_lost", faults: fixture.Faults{ReadsNoFeedWhileItReadsAgain: true}, groups: true,
		push: []string{},
		pull: []string{readsTheFeedWhileReadingAgain},
	},
	{
		// The case is about the feed under pull: a push connector reads none.
		name: "gives up a poll of the feed after one attempt that got no answer", faults: fixture.Faults{GivesUpAFeedPollAfterOneUnansweredAttempt: true}, groups: true,
		push: []string{},
		pull: []string{keepsAPollsIdentifier},
	},
	{
		name: "gives up an announcement after six attempts that got no answer", faults: fixture.Faults{GivesUpAnAnnouncementAfterSixUnansweredAttempts: true}, groups: true,
		push: []string{keepsAnAnnouncementsIdentifier},
	},
	{
		name: "gives up its full read after eight attempts that got no answer", faults: fixture.Faults{GivesUpItsFullReadAfterEightUnansweredAttempts: true}, groups: true,
		push: []string{readsPastEightRefusals},
	},
	{
		// The case is about a pull code, which the console makes: a push connector makes its own.
		name: "proves a code it is given again after a restart under a new key", faults: fixture.Faults{ForgetsTheKeyOfACodeOnRestart: true}, groups: true,
		push: []string{},
		pull: []string{provesACodeUnderItsKey},
	},
	{
		// The case is about a pull code, which the console makes: a push connector makes its own.
		name: "gives up its pairing call after six attempts that got no answer", faults: fixture.Faults{GivesUpItsPairingCallAfterSixUnansweredAttempts: true}, groups: true,
		push: []string{},
		pull: []string{keepsAPairingCallsIdentifier},
	},
	{
		// The case is about the feed's position: a push connector has none.
		name: "settles no item of a record by a later item of the record it answered", faults: fixture.Faults{SettlesNoRecordByALaterItem: true}, groups: true,
		push: []string{},
		pull: []string{settlesByALaterItem},
	},
	{
		// The re-check is the one message sent under an identifier that is not its record's.
		name: "answers the re-check under the record's identifier", faults: fixture.Faults{AnswersTheRecheckUnderTheRecordsIdentifier: true}, groups: true,
		push: []string{recheckCase},
	},
	{
		// A stranger set the username and an unconfirmed address of an account of their own to a
		// member's address, which only the case of an unproved identity does.
		name: "finds an account by its username", faults: fixture.Faults{MatchesTheUsername: true}, groups: true,
		push: []string{unprovedIdentityCase},
	},
	{
		name: "finds an account by an address its holder added without confirming it", faults: fixture.Faults{MatchesAnUnconfirmedAddress: true}, groups: true,
		push: []string{unprovedIdentityCase},
	},
	{
		name: "links one of two accounts it finds", faults: fixture.Faults{LinksOneOfTwoAccounts: true}, groups: true,
		push: []string{unprovedIdentityCase},
	},
	{
		// The member's account, which the driver makes by hand with a proved address, and the
		// stranger's, which holds the address in a field nothing proves, make two; the connector
		// links none and answers `unlinked`, where it must link the member's alone.
		name: "counts an account found by an address nothing proved and links none of two", faults: fixture.Faults{CountsAnUnprovedFieldAndLinksNoneOfTwo: true}, groups: true,
		push: []string{unprovedIdentityCase},
	},
	{
		// Only the case of a record that carries no email sends one.
		name: "answers failed to a record that carries no email", faults: fixture.Faults{AnswersFailedForARecordWithoutEmail: true}, groups: true,
		push: []string{noIdentityItemCase},
	},
	{
		name: "makes an account for a record that carries no email", faults: fixture.Faults{MakesAnAccountForARecordWithoutEmail: true}, groups: true,
		push: []string{noIdentityItemCase},
	},
	{
		// The three faults act on the account the case makes an administrator's alone, so each
		// fails that case and no other.
		name: "ends the way into an administrator's account when a switch goes off", faults: fixture.Faults{LocksAnAdministratorsAccount: true}, groups: true,
		push: []string{administratorCase},
	},
	{
		name: "answers unlinked for an administrator's account", faults: fixture.Faults{AnswersUnlinkedForAnAdministratorsAccount: true}, groups: true,
		push: []string{administratorCase},
	},
	{
		name: "ends the feed client's password of an administrator's account and answers failed", faults: fixture.Faults{EndsTheFeedClientPasswordOfAnAdministratorsAccountAndAnswersFailed: true}, groups: true,
		push: []string{administratorCase},
	},
	{
		name: "leaves an administrator's account alone and answers applied for a switch it holds", faults: fixture.Faults{SkipsTheLockOfAnAdministratorsAccountAndAnswersApplied: true}, groups: true,
		push: []string{administratorCase},
	},
	{
		name: "notes an account an operator gave as made", faults: fixture.Faults{NotesAGivenAccountAsMade: true}, groups: true,
		push: []string{givenForgetCase},
	},
	{
		name: "deletes at a forget under detach what a link opens", faults: fixture.Faults{DeletesWhatALinkOpens: true}, groups: true,
		edit: onForget("detach"),
		push: []string{sharedForgetCase},
	},
	{
		name: "keeps nothing of a recipient with no linked account", faults: fixture.Faults{ForgetsARecipientWithNoAccount: true}, groups: true,
		push: []string{"connector-obligations/recipient-with-no-account-is-listed-and-reached-once-one-is-given", olderCase},
	},
	{
		name: "begins nothing for a recipient with no linked account", faults: fixture.Faults{BeginsNothingForARecipientWithNoAccount: true}, groups: true,
		push: []string{olderCase, "connector-obligations/recipient-with-no-account-is-listed-and-reached-once-one-is-given"},
	},
	{
		name: "deletes at a forget what others share", faults: fixture.Faults{DeletesWhatOthersShare: true}, groups: true,
		push: []string{sharedForgetCase},
	},
	{
		name: "looks up the identity before the link it holds", faults: fixture.Faults{LooksUpTheIdentityBeforeItsLink: true}, groups: true,
		push: []string{heldLinkCase},
	},
	{
		name: "compares whole addresses", faults: fixture.Faults{ComparesWholeAddresses: true}, groups: true,
		push: []string{addressCase},
	},
	{
		name: "takes an accent for nothing in an address", faults: fixture.Faults{FoldsAccents: true}, groups: true,
		push: []string{addressCase},
	},
	{
		name: "writes no changed address to an account it made", faults: fixture.Faults{KeepsTheOldIdentity: true}, groups: true,
		push: []string{changedAddressCase},
	},
	{
		name: "leaves the sign-up form open", faults: fixture.Faults{LeavesSignUpOpen: true}, groups: true,
		push: []string{signUpCase},
	},
	{
		name: "lets notices go on with a switch off", faults: fixture.Faults{LetsNoticesGoOn: true}, groups: true,
		push: []string{noticesCase},
	},
	{
		name: "lists no recipient switched off in its read-back", faults: fixture.Faults{LeavesSwitchedOffOutOfTheReadBack: true}, groups: true,
		push: []string{"connector-obligations/absent-key-reads-as-not-held", "connector-obligations/answer-before-any-applied-generation-carries-zero", "connector-obligations/granted-absent-and-null", "connector-obligations/identifiers-of-64-characters-are-kept-whole", "connector-obligations/reserved-recipient-matches", "connector-obligations/switch-off-ends-use-and-on-restores-it", repeatCase, listsSwitchedOffCase, "connector-obligations/recipient-with-no-account-is-listed-and-reached-once-one-is-given"},
	},
	{
		name: "cuts identifiers to 40 characters", faults: fixture.Faults{CutsIdentifiers: true}, groups: true,
		push: []string{longIdentifierCase},
	},
	{
		name: "reads back as applied a generation it could not carry out again", faults: fixture.Faults{KeepsWhatWasAppliedAfterAFailedRepeat: true}, groups: true,
		push: []string{repeatNotCarriedCase},
	},
	{
		name: "carries out an entry whose key it does not know", faults: fixture.Faults{TakesAnUnknownKey: true}, groups: true,
		push: []string{unknownKeyCase},
	},
	{
		name: "names another content type", faults: fixture.Faults{SaysAnotherContentType: true}, groups: true,
		push: []string{contentTypeCase},
	},
	{
		// The case is about a connection under push, where the console signs what it calls with.
		name: "keeps the console's old key at a pairing again", faults: fixture.Faults{KeepsTheConsolesOldKey: true}, groups: true,
		push: []string{"connector-pairing/second-key-pins-neither", consolesOldKeyCase},
		pull: []string{},
	},
	{
		name: "explains a failure", faults: fixture.Faults{ExplainsFailure: true}, groups: true,
		push: []string{
			"protocol-personal-data/failed-carries-no-reason-or-text",
			"protocol-personal-data/no-free-text-in-any-message",
		},
	},
}

// The rows run in two tests because the build runs the tests named TestEachMutant in a part
// of their own, which all of the rows would hold past its time limit: every third row runs in
// the part of the remaining tests.
func TestEachMutantFailsExactlyTheCasesItBreaks(t *testing.T) {
	eachMutant(t, func(row int) bool { return row%3 != 0 })
}

func TestEveryThirdMutantFailsExactlyTheCasesItBreaks(t *testing.T) {
	// Beside the runs of the whole program, which leave the part's other slots idle.
	t.Parallel()
	eachMutant(t, func(row int) bool { return row%3 == 0 })
}

// eachMutant runs the rows of mutantRows that run selects by their index.
func eachMutant(t *testing.T, run func(row int) bool) {
	for row, tc := range mutantRows {
		if !run(row) {
			continue
		}
		for _, tr := range []string{Push, Pull} {
			want := append([]string(nil), tc.failedBy(tr)...)
			sort.Strings(want)
			t.Run(tc.name+" under "+tr, func(t *testing.T) {
				t.Parallel()
				var edits []func(*fixture.Options)
				if tc.edit != nil {
					edits = append(edits, tc.edit)
				}
				rep := runWith(t, tr, tc.keep(tr), tc.faults, edits...)
				var got []string
				said := map[string]string{}
				for _, r := range rep.Results {
					if r.Outcome != Failed {
						continue
					}
					got = append(got, r.ID)
					said[r.ID] = r.Message
					if r.Message == "" || r.Capability == "" || r.MessageSent == "" {
						t.Errorf("%s: the report does not hold the exchange: %+v", r.ID, r)
					}
				}
				sort.Strings(got)
				if len(got) != 0 || len(want) != 0 {
					if !reflect.DeepEqual(got, want) {
						t.Errorf("failed %v\nwant   %v", got, want)
						for _, id := range got {
							t.Errorf("%s: %s", id, said[id])
						}
					}
				}
				if exit := rep.ExitCode(); (exit == 1) != (len(want) > 0) {
					t.Errorf("exit status %d, with %d cases expected to fail", exit, len(want))
				}
			})
		}
	}
}
