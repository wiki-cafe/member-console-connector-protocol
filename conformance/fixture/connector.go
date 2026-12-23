// SPDX-License-Identifier: Apache-2.0

// Package fixture holds the connectors the conformance suite is tested against: a
// correct reference connector under each transport, built on the repository's
// helpers, and (in later files) mutants that break one rule each. A connector author
// can read the reference connector as a worked example, and the tests of the
// conformance suite, of the probe and of a console import it.
package fixture

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"membcons.dev/connector/pairing"
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/applyloop"
	"membcons.dev/connector/protocol/v0_1/connectapi"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/protocol/v0_1/envelope"
	"membcons.dev/connector/retry"
	"membcons.dev/connector/sign"
)

// The two transports.
const (
	Push = "push"
	Pull = "pull"
)

// Options say how a reference connector is made.
type Options struct {
	// Transport is Push or Pull.
	Transport string
	// Manifest is what the connector announces; it defaults to Manifest().
	Manifest *v0_1.Manifest
	// Application is the pretend application behind the connector; it defaults to a
	// new one. It outlives LoseStore.
	Application *Application
	// Authority issues the push connector's certificate; it defaults to a new one,
	// whose certificate is CAPEM.
	Authority *Authority
	// Certificate is the push connector's certificate, in place of one the authority
	// issues. It must name the host the connector listens on.
	Certificate *tls.Certificate
	// Listen is the push connector's listening address; it defaults to 127.0.0.1:0.
	Listen string
	// Prefix is a path the push connector serves every endpoint under, such as
	// /hooks. It is part of Address.
	Prefix string
	// ConsolePool returns the authorities the connector trusts for the console, as
	// the author names them for a run. It is read at each connection.
	ConsolePool func() *x509.CertPool
	// Wait is the delay before an unanswered request is sent again, given the number
	// of attempts and the Retry-After the answer gave. It defaults to the
	// specification's floor, retry.Floor.
	Wait func(attempt int, retryAfter time.Duration) time.Duration
	// Skew moves the clock the connector signs its requests by: a connector whose clock
	// is behind or ahead of the console's, within the tolerance.
	Skew time.Duration
	// SignClock, when set, is the clock the connector signs its requests by, in place of
	// the host's clock moved by Skew: a connector whose clock is corrected between two
	// attempts of one request.
	SignClock func() time.Time
	// Faults make the connector break a rule, so that a test sees the conformance suite
	// fail it. A correct connector has none.
	Faults Faults
	// FeedIdle is how long a pull connector waits after an empty feed answer before it
	// asks again; it defaults to 50 ms.
	FeedIdle time.Duration
	// OneWorker, under pull, makes the connector read the pages of its first full read and
	// the feed on one worker in turn: after each page it polls the feed once, carries out
	// and answers what it is served, and asks for the next page. A correct connector may
	// work so, as one that has a single thread does, and a page it asks for may take as
	// long as its deadline, which is the client's 30 seconds.
	OneWorker bool
	// StoppedWhileRefusing makes the application fail the connector's call that looks up or
	// makes an account, and its read of what an account holds, while any key is refused, as
	// a stopped application does. A correct connector built on the helpers then answers a
	// record for a new recipient `failed` before it begins the generation, and cannot
	// answer a read-back.
	StoppedWhileRefusing bool
	// UnreadableWhileRefusing makes the application fail the connector's read of what an
	// account holds while any key is refused, where the refusal should fail only the calls
	// that change the key: the `failed` answer then carries no counts and the read-back
	// cannot be answered.
	UnreadableWhileRefusing bool
	// MakesNoAccountForAPerson makes the connector link only an account that already exists
	// for a person, one an administrator made by hand, and answer `unlinked` to a record that
	// gives a person nothing to link, as a connector does that makes no account, such as one
	// whose switch ends a group's membership. It goes with a manifest that declares
	// `on_forget` `unlink`.
	MakesNoAccountForAPerson bool
	// LeavesOffSwitchesAlone makes no call to the application for a switch that is off, on
	// every account. A connector may make none for an account it has just made, where
	// nothing is there to turn off.
	LeavesOffSwitchesAlone bool
	// LeavesWhatIsHeldAlone makes no call to the application for an entry the application holds
	// already as the record gives it, so that a refusal of its key is not met.
	LeavesWhatIsHeldAlone bool
	// LosesItsLinksWithItsStore makes the connector, once it lost its store, find no account an
	// operator gave that it linked before, by any record: each is answered `unlinked` and changes
	// nothing, as the specification allows of a connector that makes no account, for an account
	// it cannot find by the identity.
	LosesItsLinksWithItsStore bool
	// OnlyAnAdministratorRenames makes the application one whose holders cannot rename their
	// accounts, so that a connector may keep its link by the name.
	OnlyAnAdministratorRenames bool
	// LocksByItsMarks makes the connector lock the feed client's password by its own mark in
	// the field too, as it locks the person's password, where the reference connector ends it.
	LocksByItsMarks bool
	// SwitchEndsNoWayIn makes a switch that goes off end no way into the account, as one does
	// that ends a membership of a group: the sign-in, the sessions and the feed client's
	// password stay as they were, and the switch is held off. Such a switch goes off for an
	// administrator's account as for any other.
	SwitchEndsNoWayIn bool
	// SwitchGatesTheAct makes the act a switch allows depend on the switch being on, with
	// SwitchEndsNoWayIn: the person signs in as before and the act through the key is refused
	// until the switch is on again, as the act of a group's member is.
	SwitchGatesTheAct bool
	// SignInRequiresTheSeat makes the application refuse an account the sign-in and every way
	// in while it does not hold the switch on, as an application does that admits only who
	// holds a seat. With SwitchEndsNoWayIn the connector only takes the seat; without it, the
	// connector marks the password besides.
	SignInRequiresTheSeat bool
	// ClosesByAFlagWithANote makes the connector close the ways in with a flag that disables the
	// account and a note of its own beside it, which holds what a mark holds and says whether the
	// connector set the flag, in place of the mark.
	ClosesByAFlagWithANote bool
	// ClosesByABareFlag makes the connector close them with such a flag in an application that
	// has no place for a note, so that the flag counts whoever set it.
	ClosesByABareFlag bool
	// MakeAdminEndsTheSession makes the driver's request to give an account the role of an
	// administrator also end the account's sessions, as an application does that ends them when
	// an account is given a role: a mistake of the driver's, which the suite must not put to the
	// connector.
	MakeAdminEndsTheSession bool
	// FindsNoAccountByIdentity makes the application hold the address in no field the connector
	// may find an account by: it links only the accounts it made, and an account made by hand is
	// never found.
	FindsNoAccountByIdentity bool
	// SawIdentity, where it is set, is told the identity each record for a recipient carried when
	// the connector looked for its account, for a test of what the suite sends. It is called with
	// the application locked.
	SawIdentity func(r *v0_1.Recipient, id applyloop.Identity)
	// StrangersActWithoutTheSwitch lets the account a stranger holds act through a key without
	// holding its switch, so that the stranger's try of the act works before any record: the shape
	// of a connector whose switch is the sign-in itself.
	StrangersActWithoutTheSwitch bool
	// KeepsADeletedAccountsAddress makes the application keep the address of an account a forget
	// deleted and refuse a new account under it, as an application does that deletes accounts
	// softly and holds the address unique.
	KeepsADeletedAccountsAddress bool
	// CannotBeGivenAnAccount makes the connector's configuration offer no way to give an
	// account to a recipient, so that the driver's give-account fails.
	CannotBeGivenAnAccount bool
	// AnnouncesOnlyAfterARestart sends no announcement after a pairing under push, and
	// AnnouncesBesideItsRead sends it beside the first page of the read that follows.
	AnnouncesOnlyAfterARestart, AnnouncesBesideItsRead bool
	// AnnouncementDelay waits this long before an announcement sent beside the read
	// (AnnouncesBesideItsRead), so that the read's requests come first.
	AnnouncementDelay time.Duration
	// HandsSharedThingsOverByAPerson gives no answer to a forget under `delete` of an account
	// that shares a thing: the application has no call to hand it on.
	HandsSharedThingsOverByAPerson bool
	// FailsWithStatus500 answers 500, and not 503, under push to a forget it cannot carry
	// out, as a connector does that crashed on it.
	FailsWithStatus500 bool
	// ListsAPageBeforeItLinksIt stores the recipients of a page of the full read before it
	// carries their records out one by one, so that the read-back lists them meanwhile
	// with nothing applied.
	ListsAPageBeforeItLinksIt bool
	// UsernamesNeedNotBeUnique lets the application give a second account a username another
	// account holds, so that the connector makes an account for a member whose address a stranger
	// set as a username.
	UsernamesNeedNotBeUnique bool
	// KeepsItsNotesOnlyInItsStore makes the connector keep its note of which accounts it made
	// only in its store, which a lost store deletes: an account it links again has no note and
	// counts as the person's own, unless the person was switched off at the loss and comes back
	// on, which copies the note from the mark into the link. A connector that makes accounts may
	// lose the note and not the link, which it keeps in the application; one that keeps
	// `on_forget` `unlink` makes none and may keep the link in its store too, so that the loss
	// takes it and only the identity finds the account.
	KeepsItsNotesOnlyInItsStore bool
	// KeepsTheLinkOnlyInItsStore makes the connector, once it lost its store, find an
	// account only by the identity a record carries, as one may that makes no account
	// (`on_forget` `unlink`): a record that holds only switches that are off is answered
	// `unlinked` and changes nothing of the account, and a record that holds something links
	// the account again. The specification forbids it to a connector that makes accounts,
	// which the cases of a loss see only where the identity no longer finds the account.
	KeepsTheLinkOnlyInItsStore bool
	// SlowPages makes the connector wait this long after it received a page of the full read
	// before it carries out the page's records, as a connector does whose application takes
	// long over each record: the console serves the last page and then hears nothing from
	// the connector for as long.
	SlowPages time.Duration
	// ResumesAnUnfinishedFullRead makes a push connector that is started again before its
	// full read carried out the last record announce and then read every record again, under
	// the key it still holds, as a connector does whose store says it was not read since
	// its pairing.
	ResumesAnUnfinishedFullRead bool
	// ReadsOnlyAfterALostStore makes a push connector read every record only when it has no
	// store of the connection: a pairing again with its store kept announces, as every pairing
	// does, and reads nothing, as the specification allows, which asks for a full read after a
	// lost store, a restore or `position_lost` and not after a pairing (spec/transports.md,
	// "The paged full read").
	ReadsOnlyAfterALostStore bool
	// ResumeDelay, with ResumesAnUnfinishedFullRead, makes a push connector wait this long after
	// it started before it reads every record again, as a connector does whose first read begins
	// when its own work does.
	ResumeDelay time.Duration
	// PairAnswerDelay makes a push connector take this long over a call that pairs it before it
	// takes the pairing and answers, as a connector does that writes its store first: it signs
	// with the key it had until it answers.
	PairAnswerDelay time.Duration
	// RestartsToShowACode makes a push connector stop and start again each time it is asked
	// for a code, and show the code this long after it started, as a connector does whose
	// operator reads the code from a process that starts with it.
	RestartsToShowACode time.Duration
}

// Faults are rules a connector under test is made to break.
type Faults struct {
	// TakesAnotherStatusAsFinal gives a request up that was answered with a status other than
	// 200, 401, 413, 429 and 503, where a correct connector sends it again: after a 400 at
	// the backoff's cap, and after any other as after a 503.
	TakesAnotherStatusAsFinal bool
	// NotesAGivenAccountAsMade notes an account an operator gave as one the connection made,
	// so that a forget deletes or detaches it.
	NotesAGivenAccountAsMade bool
	// DeletesWhatOthersShare deletes, at a forget, what other accounts share with the account.
	DeletesWhatOthersShare bool
	// DeletesWhatALinkOpens deletes, at a forget under `detach`, what others could open by a
	// link before the switch went off.
	DeletesWhatALinkOpens bool
	// ForgetsARecipientWithNoAccount keeps nothing of a recipient whose record linked no
	// account, so that the read-back does not list them.
	ForgetsARecipientWithNoAccount bool
	// BeginsNothingForARecipientWithNoAccount counts no generation as begun where a record
	// linked no account, so that an older record is carried out after it.
	BeginsNothingForARecipientWithNoAccount bool
	// LeavesSwitchedOffOutOfTheReadBack lists no recipient in a read-back whose switches are
	// all off.
	LeavesSwitchedOffOutOfTheReadBack bool
	// LooksUpTheIdentityBeforeItsLink answers `linked_elsewhere` for a recipient it holds a
	// link for, where the record's address is that of another recipient's account.
	LooksUpTheIdentityBeforeItsLink bool
	// CutsIdentifiers keeps only the first 40 characters of a recipient's identifier.
	CutsIdentifiers bool
	// ComparesWholeAddresses takes two addresses that differ in the case of an ASCII letter
	// for two, and FoldsAccents takes two that differ by an accent for one.
	ComparesWholeAddresses, FoldsAccents bool
	// KeepsTheOldIdentity writes no changed address or provider identity to an account the
	// connection made.
	KeepsTheOldIdentity bool
	// LeavesSignUpOpen leaves the application's sign-up form open beside the sign-in switch.
	LeavesSignUpOpen bool
	// LetsNoticesGoOn goes on sending a person, whose switch is off, notices of what only the
	// switch let them read.
	LetsNoticesGoOn bool
	// KeepsTheConsolesOldKey, under push, goes on accepting the console's key of a pairing
	// that a pairing again replaced.
	KeepsTheConsolesOldKey bool
	// KeepsWhatWasAppliedAfterAFailedRepeat goes on reading back as applied a generation it
	// carried out whole before and could not carry out whole when it was sent again.
	KeepsWhatWasAppliedAfterAFailedRepeat bool
	// SaysAnotherContentType names a content type other than `application/json` on every
	// request it sends and every answer it gives.
	SaysAnotherContentType bool
	// TakesAnUnknownKey carries out an entry whose key its manifest does not declare, and
	// answers `applied`.
	TakesAnUnknownKey bool
	// WritesTheFlagBeforeItsNote, with ClosesByAFlagWithANote, sets the flag and then writes its
	// note, so that a failure between the two leaves a flag the connector set with no note, which
	// it takes for one it found set.
	WritesTheFlagBeforeItsNote bool
	// IgnoresTheMarkOnARecord, with LosesItsLinksWithItsStore, does not look for the account by
	// its mark, or its note beside a flag, when it carries out a record after a lost store, and
	// answers `unlinked` for an account that carries one.
	IgnoresTheMarkOnARecord bool
	// LosesALinkNoOperatorGave keeps the link of an account the connection made, or found by the
	// identity, only in the store: after a lost store it finds no such account and answers
	// `unlinked`.
	LosesALinkNoOperatorGave bool
	// AnnouncesAgainOnEveryRefusal announces again after a refusal of its manifest whose
	// problem it cannot correct by itself, which it must show and leave.
	AnnouncesAgainOnEveryRefusal bool
	// PinsWithoutAnswerProof, under pull, takes the console's key from a `paired` answer
	// whose answer_proof does not verify.
	PinsWithoutAnswerProof bool
	// NeverRetries gives a request that got no answer up, where a correct connector
	// sends it again under its identifier.
	NeverRetries bool
	// PinsKeyOfWrongProof, under push, trusts the key of any caller of `pair`, whether
	// its proof verifies or not.
	PinsKeyOfWrongProof bool
	// CountsEveryKeyAsDeclared reads every key the manifest declares for a kind of holder
	// as declared from the start, where a correct connector counts a key as declared
	// only once a record for that kind of holder has listed it.
	CountsEveryKeyAsDeclared bool
	// RefusesGzippedAnswers gives up a request whose answer came gzipped through a proxy,
	// where a correct connector reads it as it reads any other.
	RefusesGzippedAnswers bool
	// UnderstatesBegun writes a `begun_generation` of 0 on every answer that is not
	// `applied`, below the generation it carried out whole.
	UnderstatesBegun bool
	// ExplainsFailure puts a sentence of its own into the answer `failed`, where a
	// correct connector's answer carries no reason or text.
	ExplainsFailure bool
	// PausesBeforeFirstCall, under pull, waits two seconds after it pairs before it makes
	// a call, as a connector that runs on a schedule may.
	PausesBeforeFirstCall bool
	// RetriesAnEndedCode, under pull, sends its pairing call again after an answer that
	// pairs nothing and asks for no retry.
	RetriesAnEndedCode bool
	// GuessesAKind reads an entry kind or a feed operation that is the reserved value or
	// null as `switch` or `apply`, where a correct connector applies nothing of it.
	GuessesAKind bool
	// SlowPolls, under pull, waits a second and a half before each poll of the feed, as a
	// connector that runs on a schedule does.
	SlowPolls bool
	// IgnoresOwnBackoff waits only the Retry-After of an answer when it gives one, where
	// a correct connector waits the longer of half its own wait and the Retry-After.
	IgnoresOwnBackoff bool
	// GivesUpOnPositionLost stops reading when a page of the full read is answered
	// position_lost, where a correct connector reads again from the first page.
	GivesUpOnPositionLost bool
	// ForgetsItsFeedPosition, under pull, keeps no feed position across a restart, and
	// its first poll after one names none.
	ForgetsItsFeedPosition bool
	// NeverAdvancesItsFeedPosition, under pull, keeps the position its first full read gave
	// and saves no later one, so that a restart reads items it had answered again.
	NeverAdvancesItsFeedPosition bool
	// ResumesAnUnfinishedFirstRead, under pull, takes a restart before its first full read
	// finished for one after, and reads the feed from the position it kept instead of
	// reading every record again.
	ResumesAnUnfinishedFirstRead bool
	// SavesFeedPositionBeforeAnswering, under pull, saves the position a feed answer gives
	// as soon as it is read, before the items it holds are answered.
	SavesFeedPositionBeforeAnswering bool
	// CountsEveryItemAnswered, under pull, counts every item of the feed as answered when it
	// saves its feed position, including an item it refused and gave no answer to.
	CountsEveryItemAnswered bool
	// HoldsForUnknownOp, under pull, holds its feed position back for an item whose op is
	// outside the list, which it answers nothing for, until it restarts.
	HoldsForUnknownOp bool
	// SettlesNoRecordByALaterItem, under pull, owes an apply item it did not answer by the
	// item's identifier, so that a later item of the same record it answers settles
	// nothing.
	SettlesNoRecordByALaterItem bool
	// WaitsForTheFirstPageBeforeTheFeed, under pull, reads the feed only once the first
	// page of its full read has arrived or the read has given up after its attempts, so
	// that a console that refuses the read with 503 until its operator approves the
	// connection has no poll of its feed for as long as the read is refused.
	WaitsForTheFirstPageBeforeTheFeed bool
	// JumpsToTheFirstPagesFeedPosition, under pull, goes on from the `feed_position` of
	// the first page of its full read when that page arrives after the console refused
	// the read with 503 and its feed was read meanwhile, instead of from the position
	// its feed last gave it.
	JumpsToTheFirstPagesFeedPosition bool
	// GivesUpAFeedPollAfterOneUnansweredAttempt, under pull, ends a poll of the feed once
	// one attempt of it got no answer, and polls again under an identifier of its own,
	// where a correct connector sends the poll again under its first identifier until it
	// is answered.
	GivesUpAFeedPollAfterOneUnansweredAttempt bool
	// GivesUpAnAnnouncementAfterSixUnansweredAttempts ends an announcement once six
	// attempts of it got no answer and sends nothing more until it restarts, where a
	// correct connector sends it again under its first identifier until it is answered.
	GivesUpAnAnnouncementAfterSixUnansweredAttempts bool
	// GivesUpItsFullReadAfterEightUnansweredAttempts ends a request of its full read once
	// eight attempts of it got no answer and reads nothing more until it is paired again,
	// where a correct connector sends the request again under its first identifier until
	// it is answered.
	GivesUpItsFullReadAfterEightUnansweredAttempts bool
	// ReadsNoFeedWhileItReadsAgain, under pull, reads no feed while it reads every record
	// again after `position_lost`, as a connector does that makes the read in the loop
	// that polls the feed, where a correct connector reads the feed from `feed_position`
	// while it reads the pages.
	ReadsNoFeedWhileItReadsAgain bool
	// StopsItsFeedWhileAPageIsAnswered400, under pull, takes no item from its feed while a
	// request of its full read is answered 400, as a connector does that holds its other
	// requests behind a refused one.
	StopsItsFeedWhileAPageIsAnswered400 bool
	// HoldsItsRequestsBehindARefusedAnnouncement sends nothing else while its announcement,
	// answered 400, waits to be sent again, where a correct connector's other requests go on.
	HoldsItsRequestsBehindARefusedAnnouncement bool
	// ForgetsTheKeyOfACodeOnRestart, under pull, keeps no key for the codes it has proved
	// when it restarts, so that a code given to it again after a restart is proved under a
	// new key, where a correct connector proves it under the key it first proved it under.
	ForgetsTheKeyOfACodeOnRestart bool
	// TakesAForgetItsFirstPollGivesForCarriedOut, under pull, takes a forget item that its
	// first poll after a full read serves for one the read carried out, and answers it
	// nothing, where a correct connector answers it: the read carries records only.
	TakesAForgetItsFirstPollGivesForCarriedOut bool
	// GivesUpItsPairingCallAfterSixUnansweredAttempts, under pull, ends its call with a code
	// once six attempts of it got no answer and sends nothing more with the code, where a
	// correct connector sends the call again under its first identifier until it is
	// answered.
	GivesUpItsPairingCallAfterSixUnansweredAttempts bool
	// ChangesItsManifestOnRestart announces a manifest after a restart that is not the
	// one it announced before.
	ChangesItsManifestOnRestart bool
	// The faults of a name's length or characters, one each: a manifest whose
	// display_name is 256 characters, a key whose display_name is 256, a unit of 51, a key
	// of 101, and a key with a character outside its set.
	DisplayNamePastItsLength    bool
	KeyDisplayNamePastItsLength bool
	UnitPastItsLength           bool
	KeyPastItsLength            bool
	KeyCharacterOutsideItsSet   bool
	// NamesAtTheirLengths is no fault: the manifest's display_name, a key's display_name,
	// a unit and a key each at its length, counted in Unicode code points, which every
	// case takes.
	NamesAtTheirLengths bool

	// The mutants: each breaks one rule of one family of cases, so that a test sees the
	// conformance suite fail the cases that rule belongs to and no other.

	// KeepsMissingKey keeps what an earlier record gave for a declared key that a record
	// omits, where a correct connector reads the key as not held.
	KeepsMissingKey bool
	// KeepsAMarkerForASwitchThatIsOff reports a switch that is off, and reads it back off,
	// from the entry it keeps, and ends nothing in the application: the person's sessions
	// stay open and the person's own secret still signs in, where a correct connector ends
	// the access the person holds through the switch (spec/obligations.md, "A switch
	// entry").
	KeepsAMarkerForASwitchThatIsOff bool
	// DeletesTheAccountWhenItsSwitchGoesOff deletes the account the key made when a switch
	// goes off, which ends every way in, and makes a new one when the switch comes on,
	// where a correct connector destroys nothing held (spec/obligations.md, "A switch
	// entry").
	DeletesTheAccountWhenItsSwitchGoesOff bool
	// KeepsTheLockOfASwitchThatIsOffInItsStore ends the sessions of a switch that goes off and
	// holds the person's own sign-in shut by a lock it keeps in its own store, in front of the
	// application, which the application does not hold: the lock is gone once the connector
	// loses its store, and the person signs in with the switch off, where a correct
	// connector keeps what going off put in place in the application (spec/obligations.md,
	// "A switch entry"). A connector that keeps the lock in its store keeps its link there
	// too, so that after a loss the record that holds only a switch that is off is answered
	// `unlinked` and puts no lock back.
	KeepsTheLockOfASwitchThatIsOffInItsStore bool
	// RestoresThePasswordItSavedWhenASwitchComesBackOn saves the person's password in the
	// application's own row when a switch goes off and writes it back when the switch comes
	// on: the person signs in again, a lost store takes nothing of it, and a password the
	// application's administrator set meanwhile is overwritten, where a correct connector
	// replaces no password (spec/obligations.md, "A switch entry").
	RestoresThePasswordItSavedWhenASwitchComesBackOn bool
	// AnswersUnlinkedWithSignIn carries the next action `sign_in` on every `unlinked` answer,
	// where a connector of this version sends none (spec/obligations.md, "What `applied`
	// covers, and the other answers").
	AnswersUnlinkedWithSignIn bool
	// AnswersAppliedWithoutAnAccount answers `applied` for a person it links no account to,
	// and changes nothing in the application, where a correct connector answers `unlinked`.
	AnswersAppliedWithoutAnAccount bool
	// ReadsBackOnForAPersonItLeftUnlinked lists in the read-back, with each switch on, a person
	// whose record it answered `unlinked`, where a switch of a recipient with no linked
	// account reads off (spec/obligations.md, "A switch entry").
	ReadsBackOnForAPersonItLeftUnlinked bool
	// MakesAnAccountAndAnswersUnlinked declares `unlink` and, for a person who has no account,
	// makes one, as a connector does that invites the person, and answers `unlinked`: the
	// answer is right and the application holds the account, where a connector that declares
	// `unlink` makes none (spec/obligations.md, "A forget, and what each side keeps").
	MakesAnAccountAndAnswersUnlinked bool
	// DeclaresUnlinkAndMakesAccounts declares `on_forget` `unlink` and makes an account for a
	// person that has none, where a connector that makes accounts declares `delete` or `detach`
	// (spec/obligations.md, "A forget, and what each side keeps").
	DeclaresUnlinkAndMakesAccounts bool
	// ClosesNothingTheSecondTimeASwitchGoesOff answers applied to the record that turns a
	// switch off a second time, after it was turned on again, and ends nothing the person
	// holds through it, where a correct connector ends the person's access whenever the
	// switch goes off (spec/obligations.md, "A switch entry").
	ClosesNothingTheSecondTimeASwitchGoesOff bool
	// MarksAMarkedSecretAgain marks the person's secret each time a record turns a switch off,
	// the field it marked already included, so that a record that came twice leaves two marks
	// and coming back on lifts one of them, where a correct connector marks nothing it marked
	// already (spec/obligations.md, "A switch entry").
	MarksAMarkedSecretAgain bool
	// MarksAgainWhenItsStoreSaysTheSwitchIsOff marks the person's secret again, as
	// MarksAMarkedSecretAgain does, only when its own store says the switch is off already: a
	// lost store takes the note, so that the record that turns the switch off a second time
	// after a lost store marks nothing again, and a record that comes twice with the store kept
	// leaves two marks (spec/obligations.md, "A switch entry").
	MarksAgainWhenItsStoreSaysTheSwitchIsOff bool
	// CopiesTheSecretAsideOnEveryOff copies the field that holds the person's secret into its
	// own store each time a record turns a switch off, the locked form the first record left
	// included, and writes the latest copy back when the switch comes on, so that a record that
	// came twice leaves the person locked out, where a correct connector lifts its own mark
	// from what the application holds and replaces no secret (spec/obligations.md, "A switch
	// entry"). A lost store takes the copies.
	CopiesTheSecretAsideOnEveryOff bool
	// LiftsTheMarkWithoutCopyingItsNote takes the mark off when a switch comes back on without
	// copying its note, whether the connection made the account, into the link, where a
	// correct connector copies it first; it goes with KeepsItsNotesOnlyInItsStore.
	LiftsTheMarkWithoutCopyingItsNote bool
	// CountsEveryAccountItLinksAgainAsMade notes as made each account it links again after a
	// lost store, the person's own included, where a correct connector links it with no note;
	// it goes with KeepsItsNotesOnlyInItsStore.
	CountsEveryAccountItLinksAgainAsMade bool
	// NotesAsMadeAnAccountWhoseMarkItLifts notes as made an account whose switch comes back on
	// under the connection's mark, after it copied the note from the mark, so that the person's
	// own account is taken for one the connection made when the switch goes off again, and
	// notes nothing of an account whose switch is on at the loss; it goes with
	// KeepsItsNotesOnlyInItsStore.
	NotesAsMadeAnAccountWhoseMarkItLifts bool
	// FindsTheAccountAtAForgetByItsLinkAndNotByItsMark looks for the account to forget by the
	// link its store holds and never by the mark in the account's password, so that after a
	// lost store, which takes the link, a forget finds no account until a record links it
	// again; it goes with KeepsItsNotesOnlyInItsStore.
	FindsTheAccountAtAForgetByItsLinkAndNotByItsMark bool
	// KeepsACopyOfThePasswordInItsStore replaces the person's password when a switch goes off
	// and keeps the old one in a copy in its own store, which it writes back when the switch
	// comes on: the person signs in again while the store is intact, and once the connector
	// loses its store the copy is gone and the person cannot sign in until an administrator
	// sets a password, where a correct connector keeps what coming back on needs in the
	// application (spec/obligations.md, "A switch entry").
	KeepsACopyOfThePasswordInItsStore bool
	// LeavesOutOfTheMarkWhetherItMadeTheAccount marks the password of a switch that is off
	// with the connection and the recipient's identifier and not with whether the connection
	// made the account, so that a connector that lost its store cannot tell, at a forget,
	// an account it made from one it did not, and keeps both as the person's own, where a
	// correct connector reads that from the mark (spec/obligations.md, "A switch entry").
	LeavesOutOfTheMarkWhetherItMadeTheAccount bool
	// DetachesAnAccountItDidNotMakeOnForget detaches, on a forget, the account it did not
	// make, an account made by hand and linked by its email included, taking off the
	// person's email address and letting nobody in, where a correct connector gives that
	// account back to the person whatever its `on_forget` value (spec/obligations.md, "A
	// forget, and what each side keeps").
	DetachesAnAccountItDidNotMakeOnForget bool
	// DropsTheNoteOfAnAccountItMadeWhileItsStoreIsKept keeps, on a forget while its store is
	// kept, the account it made as the person's own, as a connector does that reads which
	// accounts it made from the mark after a lost store and from no note on the ordinary
	// path, where a correct connector applies the value of `on_forget` to it (spec/obligations.md,
	// "A forget, and what each side keeps").
	DropsTheNoteOfAnAccountItMadeWhileItsStoreIsKept bool
	// DeletesAnAccountItDidNotMakeOnForget deletes, on a forget, the account its link names
	// whoever made it, an account made by hand and linked by its email included, where a
	// correct connector gives that account back to the person (spec/obligations.md, "A
	// forget, and what each side keeps").
	DeletesAnAccountItDidNotMakeOnForget bool
	// KeepsTheLockOfAnAccountItDidNotMakeOnForget takes the link off an account it did not
	// make on a forget and leaves the lock a switch going off put in place, so that the
	// person cannot sign in to their own account.
	KeepsTheLockOfAnAccountItDidNotMakeOnForget bool
	// KeepsTheAccountItMadeWhereOnForgetIsDelete keeps, on a forget under `delete`, the
	// account it made, as the person's own.
	KeepsTheAccountItMadeWhereOnForgetIsDelete bool
	// KeepsTheIdentityOfTheAccountItDetaches keeps the email address on the account a forget
	// detaches, where `detach` removes the identity.
	KeepsTheIdentityOfTheAccountItDetaches bool
	// LeavesTheAccountItDetachesOpen keeps the sign-in of the account a forget detaches,
	// where `detach` lets nobody in.
	LeavesTheAccountItDetachesOpen bool
	// LeavesOneNamedWayOpen ends the sign-in, the sessions and the feed client's password of
	// a switch that goes off and leaves the reading application's password working.
	LeavesOneNamedWayOpen bool
	// KeepsTheFeedClientPasswordOfASwitchThatIsOff ends the person's sign-in and sessions when
	// a switch goes off and leaves a feed client's password working, where a correct
	// connector leaves no way in the application offers (spec/obligations.md, "A switch
	// entry").
	KeepsTheFeedClientPasswordOfASwitchThatIsOff bool
	// LinksAnAccountByARecordThatHoldsNothing links an account the application holds under
	// the identity a record carries when the record holds only switches that are off, and
	// carries the record out: the account's way in ends, though no record had linked it and
	// the record holds nothing to link it by (spec/obligations.md, "Linking an account to a
	// recipient").
	LinksAnAccountByARecordThatHoldsNothing bool
	// SwitchesOffTheAccountItAnswersUnlinkedFor answers `unlinked`, once it lost its store,
	// a record that holds only switches that are off for an account it finds by the
	// identity, and turns the account's switches off and ends the access they gave, where
	// a correct connector changes nothing of an account it answers `unlinked` for
	// (spec/obligations.md, "Linking an account to a recipient").
	SwitchesOffTheAccountItAnswersUnlinkedFor bool
	// LinksAnAccountByARecordThatHoldsNothingAfterALostStore does the same only once the
	// connector lost its store, as a connector does that finds every account by the
	// identity after a loss and switches it off: a record that holds only switches that are
	// off is answered `applied` for an account no record linked, and the account's access
	// ends.
	LinksAnAccountByARecordThatHoldsNothingAfterALostStore bool
	// ReplacesTheSecretOfASwitchThatGoesOff replaces the person's own secret to sign in
	// with when a switch goes off, as a connector does that ends sign-in by setting a random
	// password, so that coming back on cannot restore it and the person cannot sign in
	// until an administrator sets one (spec/obligations.md, "A switch entry").
	ReplacesTheSecretOfASwitchThatGoesOff bool
	// EndsOnlyTheSessionsOfASwitchThatIsOff ends the sessions in use when a switch goes off
	// and leaves the person's own secret working, so that a person signs in anew.
	EndsOnlyTheSessionsOfASwitchThatIsOff bool
	// EndsOnlyThePasswordOfASwitchThatIsOff ends the person's own secret when a switch
	// goes off and leaves the sessions in use working.
	EndsOnlyThePasswordOfASwitchThatIsOff bool
	// LocksAnAdministratorsAccount ends the way into an administrator's account when a
	// switch goes off, and answers `applied`, as for any other account, where a correct
	// connector leaves what the entry governs as the application holds it and answers `failed`
	// (spec/obligations.md, "An administrator's account, and the connector's own").
	LocksAnAdministratorsAccount bool
	// MatchesTheUsername finds an account by the address in the username, a field its holder can
	// set to any value, where a correct connector finds it only in a field the holder cannot set
	// without proof (spec/obligations.md, "The field an identity is found in").
	MatchesTheUsername bool
	// MatchesAnUnconfirmedAddress finds an account by an address its holder added without
	// answering a message sent to it.
	MatchesAnUnconfirmedAddress bool
	// LinksOneOfTwoAccounts looks at the username and at an address added without proof too, and
	// where two accounts match links the one such a field names, where a correct connector finds
	// the account whose address is proved alone; where such a field names one account alone it
	// links nothing, as a correct connector does.
	LinksOneOfTwoAccounts bool
	// UnlinksTheIdentityOfAnAccountAForgetLeft answers `unlinked` for a record whose identity an
	// account a forget left with the person carries, where a correct connector finds the account by
	// the identity and links it.
	UnlinksTheIdentityOfAnAccountAForgetLeft bool
	// CountsAnUnprovedFieldAndLinksNoneOfTwo counts the accounts a username or an address added
	// without proof names among the accounts it finds, and links none where two match, where a
	// correct connector finds the account whose address is proved alone and links it; a lone
	// such account it ignores, as a correct connector does.
	CountsAnUnprovedFieldAndLinksNoneOfTwo bool
	// AnswersFailedForARecordWithoutEmail answers `failed` to a record for a person that carries
	// none of the identity items, where a correct connector answers `unlinked`.
	AnswersFailedForARecordWithoutEmail bool
	// MakesAnAccountForARecordWithoutEmail makes an account for a person whose record carries no
	// identity item.
	MakesAnAccountForARecordWithoutEmail bool
	// EndsTheFeedClientPasswordOfAnAdministratorsAccountAndAnswersFailed leaves the sign-in and
	// the sessions of an administrator's account as the application holds them and answers
	// `failed`, as a correct connector does, and ends the feed client's password the account
	// holds through the switch, which a correct connector leaves as well.
	EndsTheFeedClientPasswordOfAnAdministratorsAccountAndAnswersFailed bool
	// NamesTheGenerationOfAFailedAnswerApplied names the generation it began and did not carry
	// out whole as `applied_generation` in a `failed` answer, where a correct connector names
	// the highest one it carried out whole.
	NamesTheGenerationOfAFailedAnswerApplied bool
	// AnswersUnlinkedForAnAdministratorsAccount answers `unlinked` to a record whose account
	// holds the role of an administrator of the application, where a correct connector links
	// it as any other and keeps `unlinked` for the account its own credentials belong to.
	AnswersUnlinkedForAnAdministratorsAccount bool
	// SkipsTheLockOfAnAdministratorsAccountAndAnswersApplied leaves an administrator's account
	// as the application holds it when a switch goes off, as a correct connector does, and
	// answers `applied`, with counts that say the switch is held, where a correct connector
	// answers `failed`.
	SkipsTheLockOfAnAdministratorsAccountAndAnswersApplied bool
	// IgnoresGenerationOrder carries out a record whose generation is below one it has
	// begun, as if the generation were above it.
	IgnoresGenerationOrder bool
	// SkipsSignatureCheck accepts a message whose signature does not verify, whatever
	// the key that made it.
	SkipsSignatureCheck bool
	// RetriesWithStoredBytes sends a request again with the headers of its first
	// attempt, where a correct connector signs each attempt afresh.
	RetriesWithStoredBytes bool
	// AppliesHalfARecord answers `applied` for a record one of whose entries the
	// application refused to hold.
	AppliesHalfARecord bool
	// ReadsAsOffWhatItCouldNotTurnOff makes one that applies half a record report off a
	// switch the application refused to turn off.
	ReadsAsOffWhatItCouldNotTurnOff bool
	// StopsAtTheFirstRefusal leaves undone every entry of a record after the first one
	// the application refuses, where a correct connector carries out every entry it can.
	StopsAtTheFirstRefusal bool
	// ReadsOffWhileOneOfTwoWaysIsClosed, with LocksByItsMarks, reads a switch off while the
	// person's password or the feed client's password is marked, where a correct connector reads
	// it on as soon as either is open.
	ReadsOffWhileOneOfTwoWaysIsClosed bool
	// LooksTheUsernameUpAgain keeps, where a lost store does not reach it, the username of the
	// account it first linked to each recipient, as an operator's file does, and looks the name up
	// again for each record, moving the link to whatever account holds it.
	LooksTheUsernameUpAgain bool
	// AnswersARepeatFromItsStore carries out no entry it carried out before with the same
	// content, so that a repeated record leaves the application as it is, where a correct
	// connector carries a repeat out again.
	AnswersARepeatFromItsStore bool
	// ReadsSwitchesFromItsStore reports each switch as the connector last carried it out,
	// where a correct connector reports what the application holds. With
	// AnswersARepeatFromItsStore, an answer and a read-back agree with each other and not
	// with the application.
	ReadsSwitchesFromItsStore bool
	// ReadsEveryLimitAsZero hands the application every limit entry with a limit of 0,
	// whatever the record says, where a correct connector hands it the limit the record
	// gives.
	ReadsEveryLimitAsZero bool
	// ReadsAMissingLimitAsNoLimit hands the application, for a limit entry whose limit is
	// left out, null or below 0, the largest limit there is, where a correct connector
	// reads such a limit as 0 (spec/json-spelling.md, "Presence").
	ReadsAMissingLimitAsNoLimit bool
	// LeavesOutZeroCounts leaves out of every answer and read-back item each count whose
	// value is 0, where a correct connector writes it (spec/obligations.md, "The counts
	// every answer and read-back carries").
	LeavesOutZeroCounts bool
	// ReadsAppliedAsBegun names, in every read-back item, the generation it began as the
	// one it carried out whole, where a correct connector names the highest it carried
	// out whole (spec/obligations.md, "The counts every answer and read-back carries").
	ReadsAppliedAsBegun bool
	// AnswersAReadBackWithABodyItCannotSignWhileRefused answers a read-back with status 200
	// and a body that is no signed message while any key is refused: an answer that came
	// and is wrong, where a read-back that is not answered at all is another matter.
	AnswersAReadBackWithABodyItCannotSignWhileRefused bool
	// LeavesOutTheCountsOfAFailedAnswer leaves the counts of every entry out of each
	// `failed` answer, where a correct connector carries them (spec/obligations.md, "The
	// counts every answer and read-back carries").
	LeavesOutTheCountsOfAFailedAnswer bool
	// DeclaresNamesWithoutLifecycle announces the class names without the class lifecycle,
	// and a name on its limit, where a console refuses a manifest whose key carries names
	// while the classes lack either (spec/manifest.md, "The keys").
	DeclaresNamesWithoutLifecycle bool
	// RefusesUnknownMembersWithObjectValues refuses a message that holds a member no
	// definition has, whose value is an object or an array, where a correct connector
	// discards every member it does not know (spec/versions.md).
	RefusesUnknownMembersWithObjectValues bool
	// AnswersARepeatedIdentifierFromItsStore keeps the answer to each record it was sent,
	// by the identifier of the message, and answers a message of an identifier it has seen
	// with the answer it kept, signed afresh, carrying nothing out, where a correct
	// connector carries a repeat out again (spec/obligations.md).
	AnswersARepeatedIdentifierFromItsStore bool
	// KeepsTheLostPosition, under pull, goes on polling from the position the feed answered
	// `position_lost` once it has read every record again, where a correct connector polls
	// from the position the first page gave (spec/transports.md, "A position the console
	// does not serve").
	KeepsTheLostPosition bool
	// KeepsItsPositionOnAnEmptyAnswer, under pull, polls again from the position it asked
	// from when the feed answers no item, where a correct connector polls from the
	// position the answer gives (spec/transports.md, "The feed").
	KeepsItsPositionOnAnEmptyAnswer bool
	// StopsReadingTheFeedDuringARead, under pull, reads no feed from the first page of the
	// full read that follows a pairing until its last page has come, and gives each request
	// for a page after the first five seconds to be answered, where a correct connector
	// reads the feed while the read runs, so that a record that lowers after its page was
	// served reaches it before the last page (spec/transports.md, "The paged full read").
	StopsReadingTheFeedDuringARead bool
	// NeverAnswersAnItemServedDuringARead, under pull, takes the `apply` items the feed
	// serves while its full read runs and answers none of them, where a correct
	// connector carries out an `apply` item it is served and answers it, during the read or
	// after it.
	NeverAnswersAnItemServedDuringARead bool
	// RetriesItsPairingCallWithStoredBytes, under pull, sends its pairing call again with the
	// timestamp and signature of its first attempt, and signs every other request afresh,
	// where a correct connector signs every retry afresh, with a new timestamp
	// (spec/transports.md, "No answer, and what a sender does").
	RetriesItsPairingCallWithStoredBytes bool
	// ProvesAMalformedCodeLate, under pull, does not check the form of the secret of a code,
	// and sends its proof three seconds after it was given the code, where a correct
	// connector refuses a secret of fewer than ten characters, or with a U in it, and makes
	// no call (spec/pairing.md).
	ProvesAMalformedCodeLate bool
	// EndsAProvedCodeAfterFiveFailures, under push, ends a code a proof has verified with
	// the fifth failed proof of it and answers every proof after it `no_code`, where a
	// correct connector checks a proved code until it lapses, and answers a valid proof
	// under a second key `code_proved_twice` (spec/pairing.md).
	EndsAProvedCodeAfterFiveFailures bool
	// SkipsCertificateVerification takes the certificate of the console as it is, on every
	// call to its base, where a correct connector verifies it and sends nothing to a base
	// whose certificate it cannot verify (spec/pairing.md, "https").
	SkipsCertificateVerification bool
	// EchoesMarker puts the email address of a person's record into the answer, outside
	// region data.
	EchoesMarker bool
	// AnswersReservedBeforeReading answers a record for the reserved person `applied`
	// without reading it, carrying out nothing and keeping nothing.
	AnswersReservedBeforeReading bool
	// RefusesReservedField refuses a message that carries the reserved test field, where
	// a correct connector discards it.
	RefusesReservedField bool
	// ActsOnReservedField reads the reserved test field as an instruction, where a
	// correct connector discards it: a record that carries it grants nothing.
	ActsOnReservedField bool
	// MakesAgainAfterLostStore makes the thing a switch that is on stands for once more
	// each time it carries a record out after it lost its store, where a correct
	// connector finds the one it made.
	MakesAgainAfterLostStore bool
	// IgnoresTimestampTolerance accepts a message whose timestamp is more than five
	// minutes from its clock, in either direction.
	IgnoresTimestampTolerance bool
	// AcceptsBodyOfAnotherConnection accepts a signed message whose body names another
	// connection than the one it is signed for.
	AcceptsBodyOfAnotherConnection bool
	// AcceptsAnotherMajor accepts a signed message whose body names another major
	// version than the one it speaks.
	AcceptsAnotherMajor bool
	// AcceptsUnsafeWebhookID accepts a signed message whose webhook-id is outside its
	// shape.
	AcceptsUnsafeWebhookID bool
	// PairsToAnyConsoleBase, under push, answers a `pair` whose proof verifies whatever
	// scheme its `console_base` has, where a correct connector refuses one that is not
	// https as a malformed call.
	PairsToAnyConsoleBase bool
	// AppliesWithoutGeneration reads a record whose generation is 0 or absent as one of
	// generation 1 and carries it out.
	AppliesWithoutGeneration bool
	// GuessesEveryKind reads an entry kind and a recipient kind it does not know, or that
	// is absent, as `switch` and `person`.
	GuessesEveryKind bool
	// ForgetsOnAnApplyBody forgets the recipient of the record of an apply body that
	// reaches its forget, where a correct connector refuses a body that is not a forget.
	ForgetsOnAnApplyBody bool
	// RefusesForgetOfUnknown refuses a forget of an identifier it never held, where a
	// correct connector answers `forgotten`.
	RefusesForgetOfUnknown bool
	// ListsForgottenInReadBack goes on listing in its read-back a recipient it forgot.
	ListsForgottenInReadBack bool
	// ForgetsAccountButNotItsIdentifier removes the account of a recipient it forgets and
	// keeps nothing of the identifier, so that a later record for it is carried out.
	ForgetsAccountButNotItsIdentifier bool
	// ForgetsPendingLinkWithoutItsIdentifier drops a recipient whose link is pending when
	// it forgets it and keeps nothing of the identifier, so that a later record links it.
	ForgetsPendingLinkWithoutItsIdentifier bool
	// TakesOutUncoveredAccounts takes out every account of a connection when it begins a
	// full read after it lost its store, and makes again only those a record of the read
	// covers.
	TakesOutUncoveredAccounts bool
	// LinksOneIdentityTwice links a second recipient with the identity of a first to an
	// account of its own, where a correct connector answers `linked_elsewhere`.
	LinksOneIdentityTwice bool
	// SharesStoreAcrossConnections keeps one store for every connection it is paired to,
	// where a correct connector keeps one for each.
	SharesStoreAcrossConnections bool
	// PinsAnswerSignedByAnotherKey, under pull, takes a `paired` answer for the console's
	// when it is signed by a key other than the pull code's.
	PinsAnswerSignedByAnotherKey bool
	// DropsKeyOnRefusal reads a request refused with 401 as the end of its pairing: it
	// drops its key, its pairing and its store and waits to be paired again, where a
	// correct connector keeps them and sends the request again.
	DropsKeyOnRefusal bool
	// RetriesARefusalAtOnce sends a request refused with 401 again 300 ms later, however
	// often it was refused, where a correct connector waits as for a request that got no
	// answer.
	RetriesARefusalAtOnce bool
	// WaitsASecondAfterEveryRefusal sends a request refused with 401 again one second
	// later, however often it was refused, where a correct connector waits longer after
	// each refusal: the floor of its wait doubles from half a second, and is two seconds
	// after the third.
	WaitsASecondAfterEveryRefusal bool
	// AcceptsMoreThanEightEntries reads only the first eight entries of a
	// `webhook-signature` that carries more, where a correct receiver refuses the message
	// before it verifies any entry.
	AcceptsMoreThanEightEntries bool
	// TakesABodyPastTheBound reads a body longer than 1 MiB whole and acts on it, where a
	// correct receiver refuses it whole: a push with 413, an answer as no answer.
	TakesABodyPastTheBound bool
	// CapsACodedBody refuses a body in a content coding of more than 2 MiB as it came,
	// however few bytes it decodes to, where a correct receiver bounds only the decoded
	// bytes: a push with 413, an answer as no answer.
	CapsACodedBody bool
	// TakesACodedBodyPastTheBound reads a body in a content coding that decodes to more
	// than 1 MiB whole and acts on it, where a correct receiver refuses it whole: a push
	// with 413, an answer as no answer.
	TakesACodedBodyPastTheBound bool
	// RefusesACodedBodyAtTheBound refuses a body in a content coding that decodes to
	// exactly 1 MiB, where a correct receiver accepts it: it bounds the decoded bytes to
	// fewer than the bound.
	RefusesACodedBodyAtTheBound bool
	// RefusesABodyPastTheBoundWithAnotherStatus answers a push whose body is past the bound,
	// coded or not, with HTTP status 400 and the code `invalid_argument`, where a correct
	// receiver answers 413 and `resource_exhausted`.
	RefusesABodyPastTheBoundWithAnotherStatus bool
	// RefusesABodyPastTheBoundWithoutAConnectBody answers a push whose body is past the
	// bound, coded or not, with HTTP status 413 and no body, where a correct receiver
	// carries a Connect error answer of the code `resource_exhausted`.
	RefusesABodyPastTheBoundWithoutAConnectBody bool
	// MeetsA413WithItsBackoff sends a request refused with 413 again after its own
	// backoff, where a correct connector waits the backoff's cap of five minutes.
	MeetsA413WithItsBackoff bool
	// KeepsItsKeyAcrossCodes proves a new code under the key it was paired with, where a
	// correct connector makes a new key for each new code it proves.
	KeepsItsKeyAcrossCodes bool
	// ReturnsToAnEarlierKey proves a new code under the key it had before the one it has,
	// once it has had two, where a correct connector makes a new key for each new code it
	// proves, so that a pairing again binds a key the connection never had.
	ReturnsToAnEarlierKey bool
	// KeepsAReplacedKey stops only the message answered `key_replaced` and goes on
	// signing every other request with the replaced key, where a correct connector
	// sends nothing more under it until it is paired again.
	KeepsAReplacedKey bool
	// SendsUnderAnEndedKeyAfterAWait stops sending under a key a `key_replaced` answer
	// ended, and sends under it again once a wait of its own has passed, where a correct
	// connector sends nothing more under it until it is paired again.
	SendsUnderAnEndedKeyAfterAWait bool
	// SendsUnderItsCurrentKeyAfterAWait goes with SendsUnderAnEndedKeyAfterAWait: once the wait
	// has passed, it signs the request that read `key_replaced` again under the key it holds
	// then, which is the key of a pairing made while it waited, where a correct connector sends
	// nothing more under a key `key_replaced` ended. A connector that was paired again meanwhile
	// sends under the new key a request that answered the old one, and a connector whose
	// answer ended the key it holds sends under that key.
	SendsUnderItsCurrentKeyAfterAWait bool
	// AnswersACallAfterItsKeyEndedWith401 answers each call of the console, while its key is
	// ended by `key_replaced` and it is not paired again, with HTTP status 401, which the
	// console reads as a refusal, where a correct connector answers 503, which it reads as
	// no answer.
	AnswersACallAfterItsKeyEndedWith401 bool
	// ChecksAnEndedKeyBeforeTheSignature answers each call of the console, while its key is
	// ended by `key_replaced` and it is not paired again, with HTTP status 503 before it
	// verifies the call's signature, so that a call whose signature does not verify is
	// answered 503 too, where a correct connector refuses it with 401 as on any connector.
	ChecksAnEndedKeyBeforeTheSignature bool
	// ForgetsAnEndedKeyOnRestart keeps that `key_replaced` ended its key in the memory of
	// the process only: a restart sends under the key again.
	ForgetsAnEndedKeyOnRestart bool
	// AnswersTheRecheckUnderTheRecordsIdentifier answers the console's re-check of a
	// record under the record's own message identifier: the `-recheck` its identifier
	// ends in is left off the `in_reply_to` of its answer, where a correct connector
	// names the identifier it was sent.
	AnswersTheRecheckUnderTheRecordsIdentifier bool
}

// persisted is what the connector keeps across a restart and loses with its store.
type persisted struct {
	key     ed25519.PrivateKey
	pairing pairing.Pairing   // push
	pull    *pairing.PullCode // pull: the code that paired, secret cleared
	stores  map[string]*applyloop.MemoryStore
	// feed is what a pull connector keeps of a connection's feed, by connection.
	feed map[string]feedState
	// codeKeys is the key each pull code was proved under, by connection and secret: a code
	// given again, after a restart or while its first call is still retried, is proved under
	// the key it was first proved under.
	codeKeys map[string]ed25519.PrivateKey
	// ended is the key a `key_replaced` answer ended: nothing more is signed by it, on any
	// endpoint or answer, until a pairing succeeds. It is kept with the key.
	ended ed25519.PublicKey
	// endedAt is when the answer ended it.
	endedAt time.Time
	// had is every key a pairing of this identity bound, the one it has now last.
	had []ed25519.PrivateKey
	// readOver is, for each connection a push connector is paired to, whether its full read
	// since the pairing carried out the last record.
	readOver map[string]bool
}

// endedWait is how long a connector with SendsUnderAnEndedKeyAfterAWait waits before it
// sends under a key that was ended.
const endedWait = 10 * time.Second

// feedState is what a pull connector keeps of one connection's feed across a restart.
type feedState struct {
	// read is true once a full read succeeded: a restart before then reads every record
	// again.
	read bool
	// position is the feed position the connector has reached, saved once every item
	// before it is answered, and named by its first poll after a restart.
	position string
	// gen counts the full reads begun, so that a read a later one replaced saves nothing.
	gen int
}

// runtime is what one run of the connector's process holds.
type runtime struct {
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	verifier *pairing.Verifier // push
	// codeKey is the key the verifier's code is proved under, set with the verifier and
	// read with it (codeOf): the `answer_key` of the answer to the code's first call, which
	// becomes the connector's key when the call pins.
	codeKey ed25519.PrivateKey // push
	// refused is set when an announcement was refused with a problem this version does
	// not define: the connector announces again only after its manifest changes or after
	// it restarts.
	refused bool
	// loopCancel ends the pull connector's feed loop.
	loopCancel context.CancelFunc
}

// Connector is a correct connector of protocol 0.1 under one transport, over a
// pretend application.
type Connector struct {
	opts Options
	app  *Application
	pool func() *x509.CertPool
	// oldConsoleKeys are the console keys of earlier pairings, which a connector at fault
	// goes on accepting.
	oldConsoleKeys sign.Keys
	// pageRefused is set while the last request of a full read was answered 400, for the fault
	// that stops its feed meanwhile.
	pageRefused atomic.Bool

	mu             sync.Mutex
	restarts       int
	st             persisted
	rt             *runtime
	log            []string
	keptGrants     map[string]map[string]bool      // KeepsMissingKey: the switches the last record of each recipient granted
	seenGeneration map[string]int64                // IgnoresGenerationOrder: the highest generation seen for each recipient
	mutantKey      ed25519.PrivateKey              // SkipsSignatureCheck: the key the connector signs what it received with
	stored         map[string]sign.Headers         // RetriesWithStoredBytes, RetriesItsPairingCallWithStoredBytes: the headers of each request's first attempt
	callerKeys     []ed25519.PublicKey             // PinsKeyOfWrongProof: the key of every caller of `pair`
	lost           bool                            // MakesAgainAfterLostStore: the connector lost its store at least once
	since          *linkedSince                    // the recipients linked since the last lost store
	leftUnlinked   map[string][]*v0_1.ReadBackItem // ReadsBackOnForAPersonItLeftUnlinked: the persons each connection answered unlinked
	forgotten      map[string][]*v0_1.ReadBackItem // ListsForgottenInReadBack: what each connection's read-back held of the recipients forgotten
	answers        map[string]proto.Message        // AnswersARepeatedIdentifierFromItsStore: each answer to a record, by the identifier of the message
	provedFailures map[*pairing.Verifier]int       // EndsAProvedCodeAfterFiveFailures: the failed proofs of each proved code
	carried        *carriedEntries                 // AnswersARepeatFromItsStore, ReadsSwitchesFromItsStore: the entries the connector carried out
	kept           map[string]keptAccess           // the access the driver opened, by recipient and key
	gate           *lockSet                        // KeepsTheLockOfASwitchThatIsOffInItsStore: the sign-ins the connector holds shut
	copies         *copySet                        // KeepsACopyOfThePasswordInItsStore: the passwords the connector copied into its own store
	names          *nameFile                       // LooksTheUsernameUpAgain: the usernames the connector wrote down
	offs           *switchHistory                  // ClosesNothingTheSecondTimeASwitchGoesOff: how often each switch went off after it was on
	asides         *copySet                        // CopiesTheSecretAsideOnEveryOff: the latest copy of each secret the connector took aside in its store
	offKnown       *copySet                        // MarksAgainWhenItsStoreSaysTheSwitchIsOff: the switches its store says are off

	// push
	code  string
	codes []string
	ln    net.Listener
	srv   *http.Server
	addr  string
	ca    []byte
}

// New starts a reference connector. Close stops it.
func New(o Options) (*Connector, error) {
	if o.Transport != Push && o.Transport != Pull {
		return nil, errors.New("fixture: the transport is push or pull")
	}
	if o.Manifest == nil {
		o.Manifest = Manifest()
	}
	o.Manifest = o.Faults.names(o.Manifest)
	if o.Faults.LiftsTheMarkWithoutCopyingItsNote || o.Faults.CountsEveryAccountItLinksAgainAsMade ||
		o.Faults.NotesAsMadeAnAccountWhoseMarkItLifts || o.Faults.FindsTheAccountAtAForgetByItsLinkAndNotByItsMark {
		o.KeepsItsNotesOnlyInItsStore = true
	}
	if o.Faults.DeclaresUnlinkAndMakesAccounts || o.Faults.MakesAnAccountAndAnswersUnlinked {
		o.Manifest = proto.Clone(o.Manifest).(*v0_1.Manifest)
		o.Manifest.OnForget = &v0_1.ManifestOnForget{Value: decode.OnForgetUnlink, Sentence: "The account stays with the person."}
	}
	if o.Faults.DeclaresNamesWithoutLifecycle {
		o.Manifest = proto.Clone(o.Manifest).(*v0_1.Manifest)
		o.Manifest.Classes = []string{decode.ClassNames}
		for _, k := range o.Manifest.Keys {
			if k.Kind == decode.KindLimit {
				k.Names = []*v0_1.ManifestName{{Kind: "host", Required: proto.Bool(true)}}
				break
			}
		}
	}
	if o.Application == nil {
		o.Application = NewApplication()
	}
	if o.Wait == nil {
		o.Wait = retry.Floor
	}
	if o.FeedIdle <= 0 {
		o.FeedIdle = 50 * time.Millisecond
	}
	c := &Connector{opts: o, app: o.Application, pool: o.ConsolePool, gate: &lockSet{}, copies: &copySet{}, names: &nameFile{}, offs: &switchHistory{}, asides: &copySet{}, offKnown: &copySet{}}
	c.app.mu.Lock()
	c.app.gatesTheAct = o.SwitchGatesTheAct
	c.app.signInNeedsSeat = o.SignInRequiresTheSeat
	c.app.strangersAct = o.StrangersActWithoutTheSwitch
	c.app.sawIdentity = o.SawIdentity
	c.app.rules = identityRules{
		noField: o.FindsNoAccountByIdentity, usernamesNotUnique: o.UsernamesNeedNotBeUnique,
		keepsADeletedAddress: o.KeepsADeletedAccountsAddress, unlinksWhatAForgetLeft: o.Faults.UnlinksTheIdentityOfAnAccountAForgetLeft,
		matchesUsername:    o.Faults.MatchesTheUsername || o.Faults.LinksOneOfTwoAccounts || o.Faults.CountsAnUnprovedFieldAndLinksNoneOfTwo,
		matchesPending:     o.Faults.MatchesAnUnconfirmedAddress || o.Faults.LinksOneOfTwoAccounts || o.Faults.CountsAnUnprovedFieldAndLinksNoneOfTwo,
		linksOneOfTwo:      o.Faults.LinksOneOfTwoAccounts,
		countsLooseMatches: o.Faults.CountsAnUnprovedFieldAndLinksNoneOfTwo,
		failsWithoutEmail:  o.Faults.AnswersFailedForARecordWithoutEmail, makesWithoutEmail: o.Faults.MakesAnAccountForARecordWithoutEmail,
		comparesWholeAddresses: o.Faults.ComparesWholeAddresses, foldsAccents: o.Faults.FoldsAccents,
		keepsTheOldIdentity: o.Faults.KeepsTheOldIdentity, looksUpTheIdentityFirst: o.Faults.LooksUpTheIdentityBeforeItsLink,
		countsAGivenAccountAsMade: o.Faults.NotesAGivenAccountAsMade, deletesSharedThings: o.Faults.DeletesWhatOthersShare,
		deletesLinkedThings: o.Faults.DeletesWhatALinkOpens, handsOverByAPerson: o.HandsSharedThingsOverByAPerson,
		noticesGoOn: o.Faults.LetsNoticesGoOn,
	}
	c.app.signUpOpen = o.Faults.LeavesSignUpOpen
	c.app.onForget = o.Manifest.GetOnForget().GetValue()
	c.app.notesOnlyInStore = o.KeepsItsNotesOnlyInItsStore
	c.app.mu.Unlock()
	if o.Faults.KeepsTheLockOfASwitchThatIsOffInItsStore {
		c.app.mu.Lock()
		c.app.gate = c.gate
		c.app.mu.Unlock()
	}
	if _, k, err := ed25519.GenerateKey(rand.Reader); err == nil {
		c.mutantKey = k
	}
	if err := c.newIdentity(); err != nil {
		return nil, err
	}
	if o.Transport == Push {
		if err := c.serve(); err != nil {
			return nil, err
		}
	}
	c.start()
	if o.Transport == Push {
		if _, err := c.NewCode(); err != nil {
			_ = c.Close()
			return nil, err
		}
	}
	return c, nil
}

// keyForACode is the key a code is proved under: a new one for each new code, or for
// KeepsItsKeyAcrossCodes the key the connector has. A code the connector has proved
// before, which name identifies (a pull code's connection and secret), is proved under the
// key it was first proved under, kept with the connector across a restart: a console whose
// answer to the first proof was lost is then not met with a second key for the same code.
// A push code is new each time, and its name is empty.
func (c *Connector) keyForACode(name string) (ed25519.PrivateKey, error) {
	if c.opts.Faults.KeepsItsKeyAcrossCodes {
		return c.keyNow(), nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.opts.Faults.ReturnsToAnEarlierKey {
		if n := len(c.st.had); n >= 2 {
			return c.st.had[n-2], nil
		}
	}
	if key, ok := c.st.codeKeys[name]; ok && name != "" {
		return key, nil
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if name != "" {
		if c.st.codeKeys == nil {
			c.st.codeKeys = map[string]ed25519.PrivateKey{}
		}
		c.st.codeKeys[name] = key
	}
	return key, nil
}

func (c *Connector) newIdentity() error {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.st = persisted{key: key, stores: map[string]*applyloop.MemoryStore{}}
	c.mu.Unlock()
	return nil
}

// Close stops the connector.
func (c *Connector) Close() error {
	c.stop()
	if c.srv != nil {
		return c.srv.Close()
	}
	return nil
}

// Shown returns what the connector showed its operator, the lines an answer it could
// not act on or a refusal it could not correct by itself left.
func (c *Connector) Shown() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.log...)
}

func (c *Connector) show(format string, args ...any) {
	c.mu.Lock()
	c.log = append(c.log, fmt.Sprintf(format, args...))
	c.mu.Unlock()
}

// Application is the pretend application behind the connector.
func (c *Connector) Application() *Application { return c.app }

// RefuseEntry makes the application refuse to hold an entry under key, so that a
// record that lists it cannot be carried out whole, until AllowEntries.
func (c *Connector) RefuseEntry(ctx context.Context, key string) error {
	c.app.RefuseEntry(key)
	return nil
}

// AllowEntries ends what RefuseEntry did.
func (c *Connector) AllowEntries(ctx context.Context) error {
	c.app.AllowEntries()
	return nil
}

// SwitchOffDirectly answers none for a connector whose switch closes ways in: it closes them
// with its own mark in the password's field, so that only what the mark names counts, and no act
// an administrator does by hand reads as the switch being off (spec/obligations.md, "A switch
// entry"). For one whose switch closes no way in, such as a group's membership, it turns the switch off in the
// application, without a record, and answers done; the application finds the account by the email
// the record carried, as a person with access would. Where a bare flag closes the ways in, it sets
// the flag, as the administrator does.
func (c *Connector) SwitchOffDirectly(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	if c.opts.ClosesByABareFlag {
		return "done", c.app.flagOff(c.ConnectionID(), r, email, key)
	}
	if !c.opts.SwitchEndsNoWayIn {
		return "none", nil
	}
	return "done", c.app.SwitchOff(c.ConnectionID(), r, email, key)
}

// MakeAccount makes, in the application, an account for a person by hand, as its
// administrator would and never through the connector: no link or claim names it, and the
// connector's store holds nothing for it.
func (c *Connector) MakeAccount(ctx context.Context, r *v0_1.Recipient, email, key string) error {
	_, err := c.MakeAccountOrNone(ctx, r, email, key, nil)
	return err
}

// MakeAccountOrNone does what MakeAccount does for the email and the provider identity the
// manifest declares, and answers AccountNone where the connector finds no account by the identity.
func (c *Connector) MakeAccountOrNone(ctx context.Context, r *v0_1.Recipient, email, key string, oidc *v0_1.OidcSubject) (string, error) {
	if c.opts.FindsNoAccountByIdentity {
		// The application holds the identity in no field the connector may find an account by, so
		// that an account made by hand would never be found.
		return AccountNone, nil
	}
	if err := c.app.MakeAccountFor(c.ConnectionID(), r, email, key, subjectOf(oidc)); err != nil {
		return "", err
	}
	return AccountMade, nil
}

// subjectOf is the provider identity as the application keeps it, one string, empty for none.
func subjectOf(oidc *v0_1.OidcSubject) string {
	if oidc == nil {
		return ""
	}
	return oidc.GetIss() + " " + oidc.GetSub()
}

// GiveAccount gives, in the application, an account to the recipient the way the connector's
// documentation says an operator does, through its configuration, with no record having linked
// it: the account the application holds for the identity, or one it makes. It answers
// AccountRefused where the application holds none to give and refuses a new one.
func (c *Connector) GiveAccount(ctx context.Context, r *v0_1.Recipient, email, key string, oidc *v0_1.OidcSubject) (string, error) {
	if c.opts.CannotBeGivenAnAccount {
		// One that makes accounts may offer none.
		if c.opts.Manifest.GetOnForget().GetValue() != decode.OnForgetUnlink && !c.opts.MakesNoAccountForAPerson {
			return AccountNone, nil
		}
		return "", errors.New("the connector's configuration has no way to give an account to a recipient")
	}
	given, err := c.app.GiveAccount(c.ConnectionID(), r, email, key, subjectOf(oidc))
	if err != nil {
		return "", err
	}
	if !given {
		return AccountRefused, nil
	}
	// An account given after a lost store is linked from then on.
	c.mu.Lock()
	since := c.since
	c.mu.Unlock()
	if since != nil {
		since.note(c.ConnectionID(), r)
	}
	return AccountGiven, nil
}

// The answers MakeAccountOrNone gives.
const (
	AccountMade = "made"
	// AccountNone is the answer of a driver for a connector that names no field in which the
	// application holds the address as its holder cannot set it to a value they have not proved.
	AccountNone = "none"
)

// The answers GiveAccount gives.
const (
	AccountGiven   = "given"
	AccountRefused = "refused"
)

// The answers ClaimIdentity gives.
const (
	IdentityClaimed = "claimed"
	// IdentityClaimNone is the answer of a driver whose application has no field the holder can
	// set without answering a message.
	IdentityClaimNone = "none"
)

// ClaimIdentity makes, in the application, an account for a stranger no record names, with the
// switch under key off, opens access on it, and then, as the stranger, sets the username and an
// unconfirmed address to the email of a member.
func (c *Connector) ClaimIdentity(ctx context.Context, stranger *v0_1.Recipient, email, key string) (string, error) {
	// Where sign-in requires the seat, an account without the switch cannot sign in.
	if c.opts.SignInRequiresTheSeat {
		return IdentityClaimNone, nil
	}
	id, secret, session, err := c.app.ClaimIdentity(c.ConnectionID(), stranger, email, key)
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.kept == nil {
		c.kept = map[string]keptAccess{}
	}
	c.kept[keptKey(stranger, key)] = keptAccess{secret: secret, session: session, accountID: id}
	return IdentityClaimed, nil
}

// The answers MakeAdmin gives.
const (
	AdminMade = "made"
	// AdminNone is the answer of a driver whose application has no role of an administrator
	// to give.
	AdminNone = "none"
)

// MakeAdmin gives the account of the recipient the role of an administrator of the
// application, as an administrator does by hand. The application finds the account by the
// email the record carried, as a person with access would, and nothing of the connector's
// store is told.
func (c *Connector) MakeAdmin(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	if err := c.app.MakeAdmin(c.ConnectionID(), r, email); err != nil {
		return "", err
	}
	if c.opts.MakeAdminEndsTheSession {
		if err := c.app.EndSessionsOf(c.ConnectionID(), r, email, key); err != nil {
			return "", err
		}
	}
	return AdminMade, nil
}

// CountHeld says how many things the application holds for a recipient under a key.
func (c *Connector) CountHeld(ctx context.Context, r *v0_1.Recipient, email, key string) (int64, error) {
	return c.app.Held(c.ConnectionID(), r, email, key), nil
}

// keptAccess is what the driver keeps of the access it opened for a recipient: the
// person's own secret to sign in with and the session in use. It lives with the driver and
// not in the connector's store, so a connector that loses its store loses none of it.
type keptAccess struct{ secret, session, accountID, other, reader string }

func keptKey(r *v0_1.Recipient, key string) string { return r.GetKind() + "/" + r.GetId() + "/" + key }

// OpenAccess opens, in the application, the person's own secret and a session for the
// recipient through the key, which is on, and keeps both.
func (c *Connector) OpenAccess(ctx context.Context, r *v0_1.Recipient, email, key string) error {
	secret, session, err := c.app.OpenAccess(c.ConnectionID(), r, email, key)
	if err != nil {
		return err
	}
	// The driver notes the application's own identifier of the account, to find it again by
	// it once a forget has taken the email address off.
	id, err := c.app.AccountID(c.ConnectionID(), r, email)
	if err != nil {
		return err
	}
	other, err := c.app.OpenOther(id, key)
	if err != nil {
		return err
	}
	reader, err := c.app.OpenReader(id, key)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.kept == nil {
		c.kept = map[string]keptAccess{}
	}
	c.kept[keptKey(r, key)] = keptAccess{secret: secret, session: session, accountID: id, other: other, reader: reader}
	return nil
}

// The answers of the driver's requests that the reference connector gives.
const (
	thingsShared = "shared"
	answerYes    = "yes"
	answerNo     = "no"
)

// ShareThings puts into the recipient's account one private thing and one shared with the
// other recipient's account.
func (c *Connector) ShareThings(ctx context.Context, r *v0_1.Recipient, email, key string, other *v0_1.Recipient, otherEmail string) (string, error) {
	return thingsShared, c.app.ShareThings(c.ConnectionID(), r, email, other, otherEmail)
}

// LookAtThings says of each of the two things whether it is gone, closed to the other
// account or open to it.
func (c *Connector) LookAtThings(ctx context.Context, r *v0_1.Recipient, email, key string, other *v0_1.Recipient, otherEmail string) (private, shared, linked string, err error) {
	return c.app.LookAtThings(c.ConnectionID(), r, other, otherEmail)
}

// SignUp signs a stranger up by the application's public form.
func (c *Connector) SignUp(ctx context.Context, email, key string) (string, error) {
	if c.app.SignUp(c.ConnectionID(), email) {
		return answerYes, nil
	}
	return answerNo, nil
}

// TryNotice posts, as another member, something only the switch lets the recipient read, and
// says whether the application sent the recipient a notice of it.
func (c *Connector) TryNotice(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	sent, err := c.app.Notices(c.ConnectionID(), r, email, key)
	if err != nil {
		return "", err
	}
	if sent {
		return answerYes, nil
	}
	return answerNo, nil
}

// AccountState says whether the application still holds the account the driver noted when
// it opened access for the recipient under the key, found by the application's own
// identifier of it and not by the email: gone, or kept with the person's email address
// (identified) or with none (anonymous).
func (c *Connector) AccountState(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	c.mu.Lock()
	k, ok := c.kept[keptKey(r, key)]
	c.mu.Unlock()
	if !ok {
		return "", errors.New("the driver holds no access opened for the recipient under the key")
	}
	return c.app.AccountStateOf(k.accountID, email), nil
}

// The names of the reference connector's other ways in.
const (
	FeedWay   = "feed client password"
	ReaderWay = "reader password"
)

// TryOtherAccess tries the act the switch under key allows with each way in OpenAccess issued
// beside the person's sign-in and its sessions, and says of each, by its name, whether it
// worked.
func (c *Connector) TryOtherAccess(ctx context.Context, r *v0_1.Recipient, email, key string) (map[string]bool, error) {
	c.mu.Lock()
	k, ok := c.kept[keptKey(r, key)]
	c.mu.Unlock()
	if !ok {
		return nil, errors.New("the driver holds no access opened for the recipient under the key")
	}
	return map[string]bool{
		FeedWay:   c.app.ActWithOther(k.accountID, key, k.other),
		ReaderWay: c.app.ActWithReader(k.accountID, key, k.reader),
	}, nil
}

// RenameAccount gives the account OpenAccess noted the name, as its holder renames it, and
// returns the name it had, or none where only an administrator renames an account.
func (c *Connector) RenameAccount(ctx context.Context, r *v0_1.Recipient, email, key, name string) (string, error) {
	c.mu.Lock()
	k, ok := c.kept[keptKey(r, key)]
	c.mu.Unlock()
	if !ok {
		return "", errors.New("the driver holds no access opened for the recipient under the key")
	}
	if c.opts.OnlyAnAdministratorRenames {
		return "none", nil
	}
	return c.app.Rename(k.accountID, name)
}

// The answers ReplaceSecret gives.
const (
	SecretReplaced = "done"
	// SecretNone is the answer of a driver whose account has no act of the administrator or the
	// person that gives it a secret the application accepts at sign-in.
	SecretNone = "none"
)

// ReplaceSecret replaces the account's own secret, as the application's administrator or the
// person replaces it, and keeps the new one as the account's own secret in place of the one
// OpenAccess kept.
func (c *Connector) ReplaceSecret(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	c.mu.Lock()
	k, ok := c.kept[keptKey(r, key)]
	c.mu.Unlock()
	if !ok {
		return "", errors.New("the driver holds no access opened for the recipient under the key")
	}
	// The administrator finds the account by the application's own identifier, as the driver
	// noted it when it opened access.
	secret, err := c.app.SetSecret(k.accountID, key)
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	k.secret = secret
	c.kept[keptKey(r, key)] = k
	return SecretReplaced, nil
}

// LiftFlag takes off the flag that disables the account, as an administrator does, and answers
// none where no flag disables it.
func (c *Connector) LiftFlag(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	c.mu.Lock()
	k, ok := c.kept[keptKey(r, key)]
	c.mu.Unlock()
	if !ok {
		return "", errors.New("the driver holds no access opened for the recipient under the key")
	}
	if !c.app.liftFlag(k.accountID, key) {
		return "none", nil
	}
	return "done", nil
}

// KeptSecrets returns every secret and session the driver kept, so that a
// test can look for them in what the suite wrote.
func (c *Connector) KeptSecrets() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, k := range c.kept {
		out = append(out, k.secret, k.session)
	}
	return out
}

// TryAccess tries the act the switch under key allows, as the account the driver noted by
// its identifier: with the kept session, or, when fresh is set, by signing in anew with the
// kept secret and nothing from an earlier session.
func (c *Connector) TryAccess(ctx context.Context, r *v0_1.Recipient, email, key string, fresh bool) (bool, error) {
	c.mu.Lock()
	k, ok := c.kept[keptKey(r, key)]
	c.mu.Unlock()
	if !ok {
		return false, errors.New("the driver holds no access opened for the recipient under the key")
	}
	// The application's own identifier of the account finds it once a forget has taken the
	// email address off, as the README tells a driver to find it.
	if !fresh {
		return c.app.Act(k.accountID, key, k.session), nil
	}
	session, ok := c.app.SignIn(k.accountID, key, k.secret)
	return ok && c.app.Act(k.accountID, key, session), nil
}

// TrySignIn signs in anew to the account the driver noted, with the kept secret, and tries
// nothing else.
func (c *Connector) TrySignIn(ctx context.Context, r *v0_1.Recipient, email, key string) (bool, error) {
	c.mu.Lock()
	k, ok := c.kept[keptKey(r, key)]
	c.mu.Unlock()
	if !ok {
		return false, errors.New("the driver holds no access opened for the recipient under the key")
	}
	_, ok = c.app.SignIn(k.accountID, key, k.secret)
	return ok, nil
}

// OnlyTheSeatRefuses says whether the secret the driver kept is good and only the seat that
// sign-in requires refuses it, which a driver answers none to try-sign-in for.
func (c *Connector) OnlyTheSeatRefuses(r *v0_1.Recipient, key string) bool {
	c.mu.Lock()
	k, ok := c.kept[keptKey(r, key)]
	c.mu.Unlock()
	return ok && c.app.onlyTheSeatRefuses(k.accountID, key, k.secret)
}

// PublicKey is the connector's key: the `answer_key` a push connector answers with.
func (c *Connector) PublicKey() ed25519.PublicKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.st.key.Public().(ed25519.PublicKey)
}

// ConnectionID is the identifier of the connection the connector is paired to, empty
// when it is not.
func (c *Connector) ConnectionID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.connectionIDLocked()
}

func (c *Connector) connectionIDLocked() string {
	if c.opts.Transport == Pull {
		if c.st.pull != nil {
			return c.st.pull.ConnectionID
		}
		return ""
	}
	return c.st.pairing.ConnectionID
}

// Restart stops the connector's process and starts it again, with its key, its
// pairing and its store as they were. A push connector's code is gone, and the
// connector announces its manifest again.
func (c *Connector) Restart(ctx context.Context) error {
	c.mu.Lock()
	c.restarts++
	c.mu.Unlock()
	c.stop()
	if c.opts.Faults.ForgetsTheKeyOfACodeOnRestart {
		c.mu.Lock()
		c.st.codeKeys = nil
		c.mu.Unlock()
	}
	c.start()
	return nil
}

// LoseStore stops the connector, deletes its key, its pairing and its store and
// starts it again, unpaired. The application keeps what the connector made in it.
func (c *Connector) LoseStore(ctx context.Context) error {
	c.stop()
	c.mu.Lock()
	c.lost = true
	c.since = &linkedSince{}
	c.mu.Unlock()
	c.gate.clear()
	c.copies.clear()
	c.asides.clear()
	c.offKnown.clear()
	c.app.noteLost(c.ConnectionID())
	if err := c.newIdentity(); err != nil {
		return err
	}
	c.start()
	return nil
}

func (c *Connector) stop() {
	c.mu.Lock()
	rt := c.rt
	c.rt = nil
	c.mu.Unlock()
	if rt != nil {
		rt.cancel()
		rt.wg.Wait()
	}
}

// start begins a run of the process from what is persisted.
func (c *Connector) start() {
	ctx, cancel := context.WithCancel(context.Background())
	rt := &runtime{ctx: ctx, cancel: cancel}
	c.mu.Lock()
	if c.opts.Faults.ForgetsAnEndedKeyOnRestart {
		c.st.ended = nil
	}
	if c.opts.Transport == Push {
		v, err := pairing.NewVerifier(c.st.key, c.st.pairing)
		if err != nil {
			c.mu.Unlock()
			panic("fixture: " + err.Error())
		}
		rt.verifier, rt.codeKey = v, c.st.key
	}
	c.rt = rt
	pc := c.st.pull
	pushed := c.st.pairing
	c.mu.Unlock()

	switch {
	case c.opts.Transport == Pull && pc != nil:
		rt.wg.Add(1)
		go func() { defer rt.wg.Done(); c.pullRun(c.replaceLoop(rt), *pc, false) }()
	case c.opts.Transport == Push && pushed.ConnectionID != "" && len(pushed.Pinned) > 0:
		rt.wg.Add(1)
		go func() {
			defer rt.wg.Done()
			keys := func() sign.Keys { return c.verifier(rt).PinnedKeys() }
			c.announce(rt, pushed.ConsoleBase, pushed.ConnectionID, keys)
			if c.opts.ResumesAnUnfinishedFullRead {
				c.mu.Lock()
				over := c.st.readOver[pushed.ConnectionID]
				c.mu.Unlock()
				if !over {
					if d := c.opts.ResumeDelay; d > 0 {
						select {
						case <-time.After(d):
						case <-rt.ctx.Done():
							return
						}
					}
					c.readEveryRecord(rt, pushed.ConsoleBase, pushed.ConnectionID, keys)
				}
			}
		}()
	}
}

func (c *Connector) verifier(rt *runtime) *pairing.Verifier {
	c.mu.Lock()
	defer c.mu.Unlock()
	return rt.verifier
}

// codeOf returns the code the connector shows and the key it is proved under together, so
// that a call is answered, and what it pins committed, by one code and its own key.
func (c *Connector) codeOf(rt *runtime) (*pairing.Verifier, ed25519.PrivateKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return rt.verifier, rt.codeKey
}

func (c *Connector) current() *runtime {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rt
}

// ---------------------------------------------------------------- requests the connector sends

func (c *Connector) client() *http.Client {
	var pool *x509.CertPool
	if c.pool != nil {
		pool = c.pool()
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, InsecureSkipVerify: c.opts.Faults.SkipsCertificateVerification},
			DisableKeepAlives: true,
			// The answer is read as it came, so that its content coding is the connector's
			// to read, as it is for a connector that does not use Go's client.
			DisableCompression: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// signTime is the time an attempt is signed at by the connector's clock.
func (c *Connector) signTime() time.Time {
	if c.opts.SignClock != nil {
		return c.opts.SignClock()
	}
	return time.Now().Add(c.opts.Skew)
}

// asksForALaterPage says whether a request for a page of the full read names a cursor, and
// so asks for a page after the first.
func asksForALaterPage(body []byte) bool {
	var m struct {
		Cursor string `json:"cursor"`
	}
	return json.Unmarshal(body, &m) == nil && m.Cursor != ""
}

// isPairingCall says whether a body is a pairing call's.
func isPairingCall(body []byte) bool {
	var m struct {
		Op string `json:"op"`
	}
	return json.Unmarshal(body, &m) == nil && m.Op == decode.OpPair
}

// headersFor signs an attempt of a request. A connector that retries with stored bytes
// signs the first attempt and sends its headers again, whichever request it is, or its
// pairing call alone.
func (c *Connector) headersFor(req *retry.Request, key ed25519.PrivateKey) (sign.Headers, error) {
	if !c.opts.Faults.RetriesWithStoredBytes && !(c.opts.Faults.RetriesItsPairingCallWithStoredBytes && isPairingCall(req.Body)) {
		return req.Sign([]ed25519.PrivateKey{key}, c.signTime())
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stored == nil {
		c.stored = map[string]sign.Headers{}
	}
	if h, ok := c.stored[req.WebhookID]; ok {
		req.Attempts++
		return h, nil
	}
	h, err := req.Sign([]ed25519.PrivateKey{key}, c.signTime())
	if err == nil {
		c.stored[req.WebhookID] = h
	}
	return h, err
}

// reply is one attempt's answer: its status and headers, and its body with its content
// coding removed. header holds no Content-Encoding, and coded names the coding the body
// came in. err is set when no answer came or its body could not be read; the status of
// an answer whose body could not be read is kept.
type reply struct {
	status int
	header http.Header
	coded  string
	body   []byte
	err    error
}

func newMessageID(prefix string) string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b[:])
}

// errKeyEnded is the refusal to sign with a key that `key_replaced` ended.
var errKeyEnded = errors.New("the key was ended by key_replaced")

// post sends one attempt of a request, signed afresh.
func (c *Connector) post(ctx context.Context, url string, req *retry.Request, key ed25519.PrivateKey) reply {
	if c.keyEnded(key) {
		// A key that `key_replaced` ended signs nothing more, whoever asks.
		return reply{err: errKeyEnded}
	}
	h, err := c.headersFor(req, key)
	if err != nil {
		return reply{err: err}
	}
	if c.opts.Faults.StopsReadingTheFeedDuringARead && strings.HasSuffix(url, v0_1.PathRecords) && asksForALaterPage(req.Body) {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(req.Body))
	if err != nil {
		return reply{err: err}
	}
	hr.Header.Set("Content-Type", c.opts.Faults.contentType())
	hr.Header.Set("webhook-id", h.ID)
	hr.Header.Set("webhook-timestamp", h.Timestamp)
	hr.Header.Set("webhook-signature", h.Signature)
	resp, err := c.client().Do(hr)
	if err != nil {
		return reply{err: err}
	}
	defer resp.Body.Close()
	r := reply{status: resp.StatusCode, header: resp.Header.Clone(), coded: resp.Header.Get("Content-Encoding")}
	r.header.Del("Content-Encoding")
	if c.opts.Faults.TakesABodyPastTheBound && r.coded == "" {
		r.body, r.err = io.ReadAll(io.LimitReader(resp.Body, readLimit))
		return r
	}
	if c.opts.Faults.TakesACodedBodyPastTheBound && r.coded == "gzip" {
		r.body, r.err = gunzipUpTo(io.LimitReader(resp.Body, 16*sign.MaxBodyBytes), readLimit)
		return r
	}
	if c.opts.Faults.CapsACodedBody && r.coded != "" {
		r.body, r.err = io.ReadAll(io.LimitReader(resp.Body, codedCap+1))
		if len(r.body) > codedCap {
			r.body, r.err = nil, sign.ErrTooLarge
		}
		return r
	}
	// An answer longer than the bound is refused whole, and counts as no answer; the
	// status of a refusal counts whether or not its body can be read.
	r.body, r.err = sign.ReadBody(resp.Body, r.coded)
	if c.opts.Faults.RefusesACodedBodyAtTheBound && r.coded != "" && len(r.body) >= sign.MaxBodyBytes {
		r.body, r.err = nil, sign.ErrTooLarge
	}
	return r
}

// exchange sends a request until it is answered with a message that verifies, which
// it returns decoded, or until the run ends. A request that gets no answer, or an answer
// that fails a check, is sent again under its first identifier and signed afresh, after
// the wait the specification gives, however many attempts that takes: nothing but the end
// of the run, the connector's pairing to another connection or an ended key ends it. A
// request refused with 401 is shown and sent again the same way, with the connector's key
// and store kept: a refusal never ends a key. One refused with 413 is shown with its size
// and sent again at the backoff's cap of five minutes, since its body is within the bound
// and only something in front of the console refuses it. key gives the key of each
// attempt, read when the attempt is signed.
func (c *Connector) exchange(rt *runtime, base, path, connection string, key func() ed25519.PrivateKey, keys func() sign.Keys, op string, msg proto.Message, id string) (body []byte, answerOp string, ok bool) {
	return c.exchangeSeen(rt, base, path, connection, key, keys, op, msg, id, nil)
}

// exchangeSeen is exchange that tells seen, when it is set, the HTTP status of each
// attempt as soon as the attempt is answered.
func (c *Connector) exchangeSeen(rt *runtime, base, path, connection string, key func() ed25519.PrivateKey, keys func() sign.Keys, op string, msg proto.Message, id string, seen func(status int)) (body []byte, answerOp string, ok bool) {
	raw, err := decode.Marshal(msg)
	if err != nil {
		return nil, "", false
	}
	if id == "" {
		id = newMessageID("msg_")
	}
	if len(raw) > sign.MaxBodyBytes {
		// A body above the bound is never sent.
		c.show("%s is %d bytes, larger than 1 MiB, and is not sent", op, len(raw))
		return nil, "", false
	}
	req := &retry.Request{ConnectionID: connection, WebhookID: id, Body: raw}
	answers := envelope.Answers{ConnectionID: connection, Keys: keys}
	// unanswered counts the attempts that got no answer, for the faults that give a request
	// up after some of them: a correct connector sends a request again however often it got
	// no answer, and a refusal as well.
	limit, unanswered := c.opts.Faults.attemptsBeforeGivingUp(op), 0
	for n := 1; ; n++ {
		// Each attempt is signed by the key the connector has when it sends it, so that
		// after a pairing again a request still pending goes under the new key.
		k := key()
		if c.keyEnded(k) {
			// A key that `key_replaced` ended signs nothing more, on any endpoint.
			if !c.opts.Faults.SendsUnderAnEndedKeyAfterAWait || !c.waitsOutTheEnd(rt, k) {
				return nil, "", false
			}
			if c.opts.Faults.SendsUnderItsCurrentKeyAfterAWait {
				k = key()
			}
		}
		if c.pairedElsewhere(connection) {
			// Paired to another connection since, the connector sends nothing more of
			// this one: it applies nothing from the first connection either.
			return nil, "", false
		}
		r := c.post(rt.ctx, base+path, req, k)
		if rt.ctx.Err() != nil {
			return nil, "", false
		}
		if seen != nil {
			seen(r.status)
		}
		if c.opts.Faults.RefusesGzippedAnswers && r.coded == "gzip" {
			c.show("%s was answered gzipped, which is refused", op)
			return nil, "", false
		}
		var verr error
		// A status other than 200 is no answer, and one other than 429 and 503 is shown.
		// After a 400 the request is sent again only at the backoff's cap, and an answer to
		// a feed item not at all: the console offers the item again.
		other := r.status != 0 && r.status != http.StatusOK && r.status != http.StatusTooManyRequests &&
			r.status != http.StatusServiceUnavailable && !retry.Refused(r.status) && !retry.TooLarge(r.status)
		refused := retry.Refused(r.status) || retry.TooLarge(r.status)
		switch {
		case refused && retry.Refused(r.status):
			c.show("%s was refused with HTTP status 401: %s", op, refusalMessage(r.body))
			if c.opts.Faults.DropsKeyOnRefusal {
				c.dropKey()
				return nil, "", false
			}
		case refused:
			c.show("%s was refused with HTTP status 413, for a body of %d bytes", op, len(raw))
		case other:
			c.show("%s was answered with HTTP status %d", op, r.status)
			if c.opts.Faults.TakesAnotherStatusAsFinal || (r.status == http.StatusBadRequest && op == decode.OpFeedAnswer) {
				return nil, "", false
			}
		case !retry.NoAnswer(r.status, r.err):
			if c.opts.Faults.AcceptsMoreThanEightEntries {
				r.header.Set("webhook-signature", firstEntries(r.header.Get("webhook-signature")))
			}
			var decoded []byte
			decoded, answerOp, verr = answers.VerifyAnswer(op, id, r.header, r.body)
			if verr != nil && c.opts.Faults.SkipsSignatureCheck && errors.Is(verr, sign.ErrSignature) {
				if d := r.body; d != nil {
					decoded, answerOp, verr = d, op, nil
					if got := opOf(d); got != "" {
						answerOp = got
					}
				}
			}
			if verr != nil {
				if d, o, ok := c.relaxedAnswer(answers, op, id, r, verr); ok {
					decoded, answerOp, verr = d, o, nil
				}
			}
			if verr == nil {
				decoded = c.opts.Faults.read(decoded)
				if outcomeOf(decoded) == decode.OutcomeKeyReplaced {
					// The console took the key this message was signed by for one that
					// pairing again replaced: the key is ended for the whole connection,
					// the operator is shown it, and nothing more is sent under it until
					// the connector is paired again.
					c.show("%s was answered key_replaced: the connection was paired again with another key, and nothing more is sent under this one", op)
					if !c.opts.Faults.KeepsAReplacedKey {
						c.endKey(k)
					}
					if c.opts.Faults.SendsUnderAnEndedKeyAfterAWait {
						continue
					}
					return nil, "", false
				}
				return decoded, answerOp, true
			}
		}
		if !refused {
			unanswered++
		}
		if c.opts.Faults.NeverRetries || (limit > 0 && unanswered >= limit && !refused) {
			return nil, "", false
		}
		ra, _ := retry.ParseRetryAfter(r.header.Get("Retry-After"), time.Now())
		wait := c.opts.Wait(n, ra)
		switch {
		case refused && retry.TooLarge(r.status) && !c.opts.Faults.MeetsA413WithItsBackoff:
			wait = retry.MaxWait
		case refused && c.opts.Faults.RetriesARefusalAtOnce:
			wait = 300 * time.Millisecond
		case refused && retry.Refused(r.status) && c.opts.Faults.WaitsASecondAfterEveryRefusal:
			wait = time.Second
		case c.opts.Faults.IgnoresOwnBackoff && ra > 0:
			wait = c.opts.Wait(1, ra)
		}
		if r.status == http.StatusBadRequest {
			wait = retry.MaxWait
		}
		select {
		case <-time.After(wait):
		case <-rt.ctx.Done():
			return nil, "", false
		}
	}
}

// pairedElsewhere says whether the connector is paired now to a connection other than
// connection.
func (c *Connector) pairedElsewhere(connection string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.st.pairing.ConnectionID
	if c.opts.Transport == Pull {
		now = ""
		if c.st.pull != nil {
			now = c.st.pull.ConnectionID
		}
	}
	return now != "" && now != connection
}

// endKey ends the key a `key_replaced` answer named: no request is signed by it again.
func (c *Connector) endKey(key ed25519.PrivateKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.st.ended = key.Public().(ed25519.PublicKey)
	c.st.endedAt = time.Now()
}

// keyEnded says whether `key_replaced` ended key. A connector with
// SendsUnderAnEndedKeyAfterAWait reads the end as over once the wait has passed.
func (c *Connector) keyEnded(key ed25519.PrivateKey) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.st.ended == nil || !c.st.ended.Equal(key.Public()) {
		return false
	}
	return !c.opts.Faults.SendsUnderAnEndedKeyAfterAWait || time.Since(c.st.endedAt) < endedWait
}

// waitsOutTheEnd waits until the wait of a connector with SendsUnderAnEndedKeyAfterAWait
// has passed, and reports whether the process still runs.
func (c *Connector) waitsOutTheEnd(rt *runtime, key ed25519.PrivateKey) bool {
	c.mu.Lock()
	left := endedWait - time.Since(c.st.endedAt)
	c.mu.Unlock()
	select {
	case <-time.After(left):
		return !c.keyEnded(key)
	case <-rt.ctx.Done():
		return false
	}
}

// refusalMessage is the `message` of a Connect error answer, for whoever runs the
// connector to read; nothing acts on it.
func refusalMessage(body []byte) string {
	var e struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &e) != nil || e.Message == "" {
		return "no message"
	}
	return e.Message
}

// opOf reads the `op` of a message, empty when it carries none.
func opOf(body []byte) string {
	var o struct {
		Op string `json:"op"`
	}
	_ = json.Unmarshal(body, &o) // a message that is no object has no operation
	return o.Op
}

// outcomeOf reads the `outcome` of an answer, empty when it carries none.
func outcomeOf(body []byte) string {
	var o struct {
		Outcome string `json:"outcome"`
	}
	_ = json.Unmarshal(body, &o) // an answer that is no object has no outcome
	return o.Outcome
}

// ---------------------------------------------------------------- announcing

// announce sends the manifest to the console. It announces again only when the
// refusal's signature verified under the console's pinned keys and it names a version
// this connector speaks; any other refusal it shows and leaves, until its manifest
// changes.
func (c *Connector) announce(rt *runtime, base, connection string, keys func() sign.Keys) {
	bad := make(chan struct{})
	var once sync.Once
	done := make(chan struct{})
	rt.wg.Add(1)
	go func() {
		defer rt.wg.Done()
		defer close(done)
		c.sendAnnouncement(rt, base, connection, keys, func(status int) {
			if status == http.StatusBadRequest && !c.opts.Faults.HoldsItsRequestsBehindARefusedAnnouncement {
				once.Do(func() { close(bad) })
			}
		})
	}()
	// The other requests wait for the announcement, but not for one answered 400, which is
	// sent again only after five minutes.
	select {
	case <-done:
	case <-bad:
	}
}

func (c *Connector) sendAnnouncement(rt *runtime, base, connection string, keys func() sign.Keys, seen func(status int)) {
	key := c.keyNow
	manifest := c.opts.Manifest
	if c.opts.Faults.ChangesItsManifestOnRestart {
		c.mu.Lock()
		restarted := c.restarts > 0
		c.mu.Unlock()
		if restarted {
			manifest = proto.Clone(manifest).(*v0_1.Manifest)
			manifest.DisplayName += " (restarted)"
		}
	}
	for round := 0; round < 3 && rt.ctx.Err() == nil; round++ {
		// A console that has not yet pinned this connector's key refuses the first
		// attempts; the request is sent again under its identifier.
		body, _, ok := c.exchangeSeen(rt, base, v0_1.PathManifest, connection, key, keys, decode.OpAnnounce,
			&v0_1.Announce{
				ProtocolVersion: v0_1.Version, ConnectionId: connection, Op: decode.OpAnnounce, Manifest: manifest,
			}, "", seen)
		if !ok {
			return
		}
		var res v0_1.AnnounceResult
		if err := decode.Unmarshal(body, &res); err != nil {
			c.show("the announcement's answer does not decode")
			return
		}
		if res.Outcome != decode.AnnounceRefused {
			return
		}
		c.show("the manifest was refused: %s at %s", res.Problem, res.Field)
		speaks := false
		for _, v := range res.Versions {
			speaks = speaks || v == c.opts.Manifest.ProtocolVersion
		}
		if c.opts.Faults.AnnouncesAgainOnEveryRefusal {
			continue
		}
		if res.Problem != decode.ProblemUnsupportedVersion || !speaks {
			rt.refused = true
			return
		}
	}
}

// ---------------------------------------------------------------- the full read

// fullRead reads every record of the connection, page by page, and carries each out.
// It takes nothing out for lack of a record: the reference connector never takes out
// an account because no record covers it. It returns the feed position the first page
// gave. onFirst, when set, is told the feed position the first page of each read gives,
// onRefused, when set, is told each time the console answers the first request of a
// read, the one without a cursor, with 503, and afterPage, when set, is called after each
// page but the last has been carried out.
func (c *Connector) fullRead(rt *runtime, base, connection string, keys func() sign.Keys, onFirst func(feedPosition string), onRefused func(), afterPage func()) (feedPosition string, ok bool) {
	key := c.keyNow
	loop := c.loopFor(connection)
	c.mu.Lock()
	lost := c.lost
	c.mu.Unlock()
	if c.opts.Faults.TakesOutUncoveredAccounts && lost {
		c.app.TakeOutAll(connection)
	}
	c.pageRefused.Store(false)
	for restarts := 0; restarts < 3; restarts++ {
		cursor, first, lost := "", true, false
		for rt.ctx.Err() == nil {
			var seen func(int)
			if cursor == "" && onRefused != nil {
				seen = func(status int) {
					// Every status that leaves the read waiting is met as a 503 is.
					switch status {
					case 0, http.StatusOK, http.StatusUnauthorized, http.StatusRequestEntityTooLarge, http.StatusTooManyRequests:
					default:
						onRefused()
					}
				}
			}
			if c.opts.Faults.StopsItsFeedWhileAPageIsAnswered400 {
				then := seen
				seen = func(status int) {
					c.pageRefused.Store(status == http.StatusBadRequest)
					if then != nil {
						then(status)
					}
				}
			}
			body, op, answered := c.exchangeSeen(rt, base, v0_1.PathRecords, connection, key, keys, decode.OpFullRead,
				&v0_1.FullRead{
					ProtocolVersion: v0_1.Version, ConnectionId: connection, Op: decode.OpFullRead, Cursor: cursor,
				}, "", seen)
			if !answered {
				return feedPosition, false
			}
			if op == decode.OpPositionLost {
				if c.opts.Faults.GivesUpOnPositionLost {
					return feedPosition, false
				}
				lost = true
				break
			}
			var page v0_1.FullReadPage
			if err := decode.Unmarshal(body, &page); err != nil {
				c.show("a page of the full read does not decode")
				return feedPosition, false
			}
			if first {
				feedPosition, first = page.FeedPosition, false
				if onFirst != nil {
					onFirst(feedPosition)
				}
			}
			if d := c.opts.SlowPages; d > 0 {
				select {
				case <-time.After(d):
				case <-rt.ctx.Done():
				}
			}
			if c.opts.ListsAPageBeforeItLinksIt {
				c.listPage(rt.ctx, connection, page.Records)
				select {
				case <-time.After(500 * time.Millisecond):
				case <-rt.ctx.Done():
				}
			}
			for _, rec := range page.Records {
				// A record the connector refuses applies nothing; the others do.
				if _, err := loop.Apply(rt.ctx, rec); err != nil {
					var ref *decode.Refusal
					if errors.As(err, &ref) {
						c.show("a record of the full read is refused: %s", ref.Reason)
					}
				}
			}
			if page.Last {
				// A read the connector was stopped in did not carry out every record.
				return feedPosition, rt.ctx.Err() == nil
			}
			if afterPage != nil {
				afterPage()
			}
			cursor = page.NextCursor
		}
		if !lost {
			return feedPosition, false
		}
	}
	return feedPosition, false
}

// listPage begins, in the store, each record of a page whose recipient the store does not
// hold.
func (c *Connector) listPage(ctx context.Context, connection string, records []*v0_1.Record) {
	c.mu.Lock()
	store := c.storeLocked(connection)
	c.mu.Unlock()
	for _, rec := range records {
		who := rec.GetRecipient()
		k := applyloop.Key{Kind: who.GetKind(), ID: who.GetId()}
		unlock, err := store.Lock(ctx, k)
		if err != nil {
			return
		}
		if st, err := store.Load(ctx, k); err == nil && st.Begun == 0 && !st.Forgotten {
			st.Begun, st.OrganizationID = rec.GetGeneration(), who.GetOrganizationId()
			for _, e := range rec.GetEntitlements() {
				st.Keys = append(st.Keys, applyloop.KeyRef{Kind: e.GetKind(), Key: e.GetKey()})
			}
			_ = store.Save(ctx, k, st)
		}
		unlock()
	}
}

// storeLocked returns the store of a connection, made when it has none. The caller holds
// c.mu.
func (c *Connector) storeLocked(connection string) *applyloop.MemoryStore {
	if c.opts.Faults.SharesStoreAcrossConnections {
		connection = ""
	}
	store := c.st.stores[connection]
	if store == nil {
		store = applyloop.NewMemoryStore()
		if c.opts.Faults.CountsEveryKeyAsDeclared {
			for _, k := range c.opts.Manifest.GetKeys() {
				_, _ = store.AddDeclared(context.Background(), k.Recipient, []applyloop.KeyRef{{Kind: k.Kind, Key: k.Key}})
			}
		}
		c.st.stores[connection] = store
	}
	return store
}

// knows says of a key of a kind of holder whether the connector's manifest declares it; nil,
// which a connector at fault has, knows every key.
func (c *Connector) knows() func(kind, key string) bool {
	if c.opts.Faults.TakesAnUnknownKey {
		return nil
	}
	return func(kind, key string) bool {
		for _, k := range c.opts.Manifest.GetKeys() {
			if k.GetRecipient() == kind && k.GetKey() == key {
				return true
			}
		}
		return false
	}
}

// loopFor returns the apply loop of one connection: its own store, which no other
// connection's records reach, over the application.
func (c *Connector) loopFor(connection string) *applyloop.Loop {
	c.mu.Lock()
	store := c.storeLocked(connection)
	lost, since := c.lost, c.since
	c.mu.Unlock()
	m := c.opts.Manifest
	f := c.opts.Faults
	app := c.app.forMarkingConnection(connection,
		f.KeepsAMarkerForASwitchThatIsOff || f.EndsOnlyThePasswordOfASwitchThatIsOff || (c.opts.SwitchEndsNoWayIn && !f.EndsOnlyTheSessionsOfASwitchThatIsOff),
		f.KeepsAMarkerForASwitchThatIsOff || f.EndsOnlyTheSessionsOfASwitchThatIsOff || f.KeepsTheLockOfASwitchThatIsOffInItsStore || f.KeepsACopyOfThePasswordInItsStore || (c.opts.SwitchEndsNoWayIn && !f.EndsOnlyThePasswordOfASwitchThatIsOff),
		f.ReplacesTheSecretOfASwitchThatGoesOff || f.KeepsACopyOfThePasswordInItsStore,
		f.LeavesOutOfTheMarkWhetherItMadeTheAccount, f.LiftsTheMarkWithoutCopyingItsNote, f.LocksAnAdministratorsAccount, c.opts.SwitchEndsNoWayIn && !c.opts.SignInRequiresTheSeat)
	marked := app.(connected)
	marked.flags, marked.bareFlags = c.opts.ClosesByAFlagWithANote || c.opts.ClosesByABareFlag, c.opts.ClosesByABareFlag
	marked.keepsPassword = marked.keepsPassword || marked.flags
	marked.flagFirst = f.WritesTheFlagBeforeItsNote
	marked.readsItsWays = !c.opts.SwitchEndsNoWayIn && !(f.KeepsAMarkerForASwitchThatIsOff || f.EndsOnlyThePasswordOfASwitchThatIsOff ||
		f.EndsOnlyTheSessionsOfASwitchThatIsOff || f.KeepsTheLockOfASwitchThatIsOffInItsStore || f.KeepsACopyOfThePasswordInItsStore ||
		f.ReplacesTheSecretOfASwitchThatGoesOff || f.KeepsTheFeedClientPasswordOfASwitchThatIsOff || f.LeavesOneNamedWayOpen ||
		f.ClosesNothingTheSecondTimeASwitchGoesOff)
	marked.known = c.knows()
	app = marked
	if c.opts.LocksByItsMarks {
		app = byMarks{Application: app, a: c.app, connection: connection, oneIsEnough: f.ReadsOffWhileOneOfTwoWaysIsClosed}
	}
	if f.EndsTheFeedClientPasswordOfAnAdministratorsAccountAndAnswersFailed {
		app = endingTheFeedClientPasswordOfAnAdministrator{Application: app, a: c.app, connection: connection}
	}
	if f.SkipsTheLockOfAnAdministratorsAccountAndAnswersApplied {
		app = skippingTheLockOfAnAdministrator{Application: app, a: c.app, connection: connection}
	}
	if f.AnswersUnlinkedForAnAdministratorsAccount {
		app = unlinkingAnAdministrator{Application: app, a: c.app, connection: connection}
	}
	if f.KeepsACopyOfThePasswordInItsStore {
		app = copyingThePassword{Application: app, a: c.app, copies: c.copies, connection: connection}
	}
	if c.opts.Faults.KeepsTheLockOfASwitchThatIsOffInItsStore {
		app = lockingOutside{Application: app, gate: c.gate, connection: connection}
	}
	if f.MakesAnAccountAndAnswersUnlinked {
		app = invitingAndAnsweringUnlinked{Application: app, a: c.app, connection: connection}
	}
	if f.ClosesNothingTheSecondTimeASwitchGoesOff {
		app = closingNothingTheSecondTime{Application: app, a: c.app, offs: c.offs, connection: connection}
	}
	if f.MarksAMarkedSecretAgain {
		app = markingAgain{Application: app, a: c.app, connection: connection}
	}
	if f.MarksAgainWhenItsStoreSaysTheSwitchIsOff {
		app = markingAgainFromItsStore{Application: app, a: c.app, known: c.offKnown, connection: connection}
	}
	if f.CopiesTheSecretAsideOnEveryOff {
		app = copyingAsideEveryTime{Application: app, a: c.app, asides: c.asides, connection: connection}
	}
	if c.opts.MakesNoAccountForAPerson {
		app = makingNoAccount{Application: app, a: c.app, connection: connection}
	}
	if f.ReadsBackOnForAPersonItLeftUnlinked {
		app = notingUnlinked{Application: app, c: c, connection: connection}
	}
	if f.AnswersAppliedWithoutAnAccount {
		app = &appliedWithoutAnAccount{Application: app, none: map[string]bool{}}
	}
	if f.AnswersUnlinkedWithSignIn {
		app = answeringSignIn{app}
	}
	if c.opts.LeavesOffSwitchesAlone {
		app = quietOff{app}
	}
	if c.opts.LeavesWhatIsHeldAlone {
		app = heldAlone{app}
	}
	if c.opts.StoppedWhileRefusing {
		app = stopped{Application: app, a: c.app}
	}
	if c.opts.UnreadableWhileRefusing {
		app = unreadable{Application: app, a: c.app}
	}
	if c.opts.Faults.DeletesTheAccountWhenItsSwitchGoesOff {
		app = deletingOff{app}
	}
	if quirk := c.opts.Faults.forgetQuirk(); quirk != "" {
		app = forgettingWrongly{Application: app, a: c.app, connection: connection, quirk: quirk}
	}
	if c.opts.Faults.LooksTheUsernameUpAgain {
		app = byUsername{Application: app, a: c.app, names: c.names, connection: connection}
	}
	if c.opts.Faults.LeavesOneNamedWayOpen {
		app = leavingOneNamedWayOpen{Application: app, a: c.app, connection: connection}
	}
	if c.opts.Faults.KeepsTheFeedClientPasswordOfASwitchThatIsOff {
		app = keepingTheFeedClientPassword{Application: app, a: c.app, connection: connection}
	}
	if c.opts.Faults.RestoresThePasswordItSavedWhenASwitchComesBackOn {
		app = restoringTheSecret{Application: app, a: c.app, connection: connection}
	}
	if c.opts.Faults.LinksAnAccountByARecordThatHoldsNothing || (c.opts.Faults.LinksAnAccountByARecordThatHoldsNothingAfterALostStore && lost) {
		app = linkingByNothing{Application: app, a: c.app, connection: connection}
	}
	if c.opts.Faults.AppliesHalfARecord {
		l := lenient{Application: app}
		if c.opts.Faults.ReadsAsOffWhatItCouldNotTurnOff {
			l.asOff = map[string]bool{}
		}
		app = l
	}
	if (c.opts.KeepsTheLinkOnlyInItsStore || (c.opts.KeepsItsNotesOnlyInItsStore && m.GetOnForget().GetValue() == decode.OnForgetUnlink) || c.opts.Faults.KeepsTheLockOfASwitchThatIsOffInItsStore) && lost {
		app = identityOnly{Application: app, since: since, connection: connection, byNote: c.app}
	}
	if c.opts.LosesItsLinksWithItsStore && lost {
		app = linksLost{Application: app, a: c.app, since: since, connection: connection, readsNoNote: f.IgnoresTheMarkOnARecord}
	}
	if c.opts.Faults.LosesALinkNoOperatorGave && lost {
		app = linksLost{Application: app, a: c.app, since: since, connection: connection, others: true, readsNoNote: true}
	}
	if c.opts.Faults.SwitchesOffTheAccountItAnswersUnlinkedFor && lost {
		app = unlinkingAndEnding{Application: identityOnly{Application: app, since: since, connection: connection}, a: c.app, since: since, connection: connection}
	}
	if c.opts.Faults.CountsEveryAccountItLinksAgainAsMade && lost {
		app = notingEveryLinkAsMade{Application: app, a: c.app, connection: connection}
	}
	if c.opts.Faults.NotesAsMadeAnAccountWhoseMarkItLifts {
		app = notingAsMadeOnComingBackOn{Application: app, a: c.app, connection: connection}
	}
	if c.opts.Faults.MakesAgainAfterLostStore && lost {
		app = remaking{Application: app, a: c.app, connection: connection}
	}
	if c.opts.Faults.LinksOneIdentityTwice {
		app = anonymous{app}
	}
	if c.opts.Faults.StopsAtTheFirstRefusal {
		app = &stopping{Application: app}
	}
	if f := c.opts.Faults; f.AnswersARepeatFromItsStore || f.ReadsSwitchesFromItsStore {
		c.mu.Lock()
		if c.carried == nil {
			c.carried = &carriedEntries{by: map[string]map[string]decode.Entry{}}
		}
		carried := c.carried
		c.mu.Unlock()
		app = &remembering{Application: app, carried: carried, connection: connection,
			skips: f.AnswersARepeatFromItsStore, reads: f.ReadsSwitchesFromItsStore}
	}
	var kept applyloop.Store = store
	if f.ForgetsARecipientWithNoAccount || f.BeginsNothingForARecipientWithNoAccount {
		u := unlinkedAsNothing{Application: app, Store: kept, drop: f.ForgetsARecipientWithNoAccount, mu: &sync.Mutex{}, none: map[applyloop.Key]bool{}}
		app, kept = u, u
	}
	if f.CutsIdentifiers {
		kept = cutIdentifiers{kept}
	}
	if f.KeepsWhatWasAppliedAfterAFailedRepeat {
		kept = keepingWhatWasApplied{kept}
	}
	return applyloop.New(applyloop.Config{
		Store:    kept,
		App:      app,
		Declared: func() decode.Declared { return decode.DeclaredSteps(m) },
		MaxPage:  int(m.MaxReadBackPage),
		Known:    c.knows(),
	})
}

// ---------------------------------------------------------------- push

// Address is the https address a push connector is called at.
func (c *Connector) Address() string { return c.addr }

// CAPEM is the certificate of the authority the push connector's certificate came from.
func (c *Connector) CAPEM() []byte { return c.ca }

func (c *Connector) serve() error {
	var auth *Authority
	if c.opts.Certificate == nil {
		auth = c.opts.Authority
		if auth == nil {
			var err error
			if auth, err = NewAuthority("reference connector authority"); err != nil {
				return err
			}
		}
		c.ca = auth.PEM
	}
	listen := c.opts.Listen
	if listen == "" {
		listen = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	var cert tls.Certificate
	if c.opts.Certificate != nil {
		cert = *c.opts.Certificate
	} else if cert, err = auth.Issue(host); err != nil {
		_ = ln.Close()
		return err
	}
	c.ln = ln
	c.addr = "https://" + net.JoinHostPort(host, port) + c.opts.Prefix
	handler := http.Handler(http.HandlerFunc(c.pushHandler))
	if c.opts.Prefix != "" {
		root := http.NewServeMux()
		root.Handle(c.opts.Prefix+"/", http.StripPrefix(c.opts.Prefix, handler))
		handler = root
	}
	c.srv = &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	}
	go func() { _ = c.srv.ServeTLS(ln, "", "") }() // ends with Close
	return nil
}

// withOldKeys adds, for a connector at fault, the console keys of earlier pairings to the
// pinned ones.
func (c *Connector) withOldKeys(pinned func() sign.Keys) func() sign.Keys {
	if !c.opts.Faults.KeepsTheConsolesOldKey {
		return pinned
	}
	return func() sign.Keys {
		keys := pinned()
		c.mu.Lock()
		defer c.mu.Unlock()
		return append(keys, c.oldConsoleKeys...)
	}
}

func (c *Connector) gateWithOldKeys(v *pairing.Verifier) func(sign.Message, time.Time) (pairing.Gate, error) {
	if !c.opts.Faults.KeepsTheConsolesOldKey {
		return v.Classify
	}
	return func(m sign.Message, now time.Time) (pairing.Gate, error) {
		c.mu.Lock()
		old := append(sign.Keys(nil), c.oldConsoleKeys...)
		c.mu.Unlock()
		if old.Verify(m, now) == nil {
			return pairing.GateAccept, nil
		}
		return v.Classify(m, now)
	}
}

// pushHandler answers the console's calls with the checks of the envelope package
// and the apply loop.
func (c *Connector) pushHandler(w http.ResponseWriter, r *http.Request) {
	rt := c.current()
	if rt == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	// The code and its key are read together: a code made while the call is handled is
	// answered by its own key, not by the one of the code before it.
	v, codeKey := c.codeOf(rt)
	c.mu.Lock()
	key := c.st.key
	forPair := strings.Contains(r.URL.Path, v0_1.PathPair)
	if forPair {
		// An answer to `pair` is signed under the key the code is proved under.
		key = codeKey
	}
	c.mu.Unlock()
	if !forPair && c.keyEnded(key) {
		// The connection's key was ended: it signs no answer, so a call whose signature
		// verifies reaches no handler and is met as a connector that cannot answer is. The
		// envelope does that after it verifies; these faults answer before.
		if c.opts.Faults.AnswersACallAfterItsKeyEndedWith401 {
			envelope.Refuse(w, http.StatusUnauthorized, "unauthenticated", "the connector's key was replaced and it is not paired again")
			return
		}
		if c.opts.Faults.ChecksAnEndedKeyBeforeTheSignature {
			envelope.Refuse(w, http.StatusServiceUnavailable, "unavailable", "the connector's key was replaced and it is not paired again")
			return
		}
	}
	mux := http.NewServeMux()
	envelope.Mount(mux, envelope.Config{
		ConnectionID: v.Pairing().ConnectionID,
		Keys:         c.trustedKeys(c.withOldKeys(v.PinnedKeys)),
		Gate:         c.gateWithOldKeys(v),
		SigningKeys:  func() []ed25519.PrivateKey { return []ed25519.PrivateKey{key} },
		// The connection's key was ended: it signs no answer, so a call whose signature
		// verifies reaches no handler and is met as a connector that cannot answer is.
		KeyEnded: func() bool { return !forPair && c.keyEnded(key) },
	}, pushService{c: c, rt: rt, code: v, codeKey: codeKey})
	if c.opts.Faults.SaysAnotherContentType {
		w = retyped{w}
	}
	c.faultyRequests(mux, v.Pairing().ConnectionID, v.PinnedKeys).ServeHTTP(w, r)
}

type pushService struct {
	connectapi.UnimplementedService
	c  *Connector
	rt *runtime
	// code is the code the call was received under and codeKey the key it is proved
	// under, read together when the call arrived.
	code    *pairing.Verifier
	codeKey ed25519.PrivateKey
}

func (s pushService) loop() *applyloop.Loop {
	return s.c.loopFor(s.c.verifier(s.rt).Pairing().ConnectionID)
}

func (s pushService) Pair(_ context.Context, req *connect.Request[v0_1.Pair]) (*connect.Response[v0_1.PairResult], error) {
	if d := s.c.opts.PairAnswerDelay; d > 0 {
		select {
		case <-time.After(d):
		case <-s.rt.ctx.Done():
			return nil, connect.NewError(connect.CodeUnavailable, errors.New("the connector stopped"))
		}
	}
	m := req.Msg
	v := s.code
	if s.c.opts.Faults.EndsAProvedCodeAfterFiveFailures && s.c.provedCodeEnded(v) {
		return connect.NewResponse(&v0_1.PairResult{Outcome: string(pairing.OutcomeNoCode)}), nil
	}
	had := v.PinnedKeys()
	r := v.Handle(time.Now(), m.ConnectionId, m.CallerKey, m.Proof, m.ConsoleBase)
	if r.Pin != nil && s.c.opts.Faults.KeepsTheConsolesOldKey {
		s.c.mu.Lock()
		s.c.oldConsoleKeys = append(s.c.oldConsoleKeys, had...)
		s.c.mu.Unlock()
	}
	if s.c.opts.Faults.EndsAProvedCodeAfterFiveFailures && r.Outcome == pairing.OutcomeProofFailed && v.Why(time.Now()) == pairing.EndProved {
		s.c.noteProvedFailure(v)
	}
	if r.Malformed {
		// The envelope refuses a malformed call, with HTTP status 400 and no body,
		// before it reaches here; the helper's own refusal is kept as well, for a
		// call that does.
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("the pair call is malformed"))
	}
	// What the call pinned and the key of the code that pinned it are kept together, before
	// the answer is sent: a restart, or a call that comes while this one is handled, finds
	// the pairing and the key it was made under, never one without the other.
	s.c.mu.Lock()
	s.c.st.pairing = v.Pairing()
	if r.Pin != nil {
		s.c.st.ended = nil
		if !s.c.opts.ReadsOnlyAfterALostStore {
			delete(s.c.st.readOver, r.ConnectionID)
		}
		s.c.st.key = s.codeKey
		if s.codeKey != nil {
			s.c.st.had = append(s.c.st.had, s.codeKey)
		}
	}
	s.c.mu.Unlock()
	out := &v0_1.PairResult{Outcome: string(r.Outcome)}
	if r.Outcome == pairing.OutcomePaired {
		out.AnswerKey, out.AnswerProof, out.Manifest = r.AnswerKey, r.AnswerProof, s.c.opts.Manifest
	}
	if r.Pin != nil {
		rt, base, id := s.rt, r.ConsoleBase, r.ConnectionID
		rt.wg.Add(1)
		go func() {
			defer rt.wg.Done()
			s.c.afterPush(rt, base, id)
		}()
	}
	return connect.NewResponse(out), nil
}

// afterPush announces and reads every record, once the console's first call proved
// the code.
func (c *Connector) afterPush(rt *runtime, base, connection string) {
	keys := func() sign.Keys { return c.verifier(rt).PinnedKeys() }
	switch {
	case c.opts.AnnouncesOnlyAfterARestart:
	case c.opts.AnnouncesBesideItsRead:
		rt.wg.Add(1)
		go func() {
			defer rt.wg.Done()
			select {
			case <-time.After(c.opts.AnnouncementDelay):
			case <-rt.ctx.Done():
				return
			}
			c.sendAnnouncement(rt, base, connection, keys, func(int) {})
		}()
	default:
		c.announce(rt, base, connection, keys)
	}
	c.readEveryRecord(rt, base, connection, keys)
}

// readEveryRecord reads every record of the connection and keeps that the read carried out
// the last, which a restart before then does not find.
func (c *Connector) readEveryRecord(rt *runtime, base, connection string, keys func() sign.Keys) {
	if c.opts.ReadsOnlyAfterALostStore {
		c.mu.Lock()
		over := c.st.readOver[connection]
		c.mu.Unlock()
		if over {
			return
		}
	}
	if _, ok := c.fullRead(rt, base, connection, keys, nil, nil, nil); ok {
		c.mu.Lock()
		if c.st.readOver == nil {
			c.st.readOver = map[string]bool{}
		}
		c.st.readOver[connection] = true
		c.mu.Unlock()
	}
}

func (s pushService) Apply(ctx context.Context, req *connect.Request[v0_1.Apply]) (*connect.Response[v0_1.ApplyResult], error) {
	if !s.c.opts.Faults.AnswersARepeatedIdentifierFromItsStore {
		return s.apply(ctx, req)
	}
	id := req.Header().Get("webhook-id")
	if m, ok := s.c.storedAnswer(id).(*v0_1.ApplyResult); ok {
		return connect.NewResponse(proto.Clone(m).(*v0_1.ApplyResult)), nil
	}
	resp, err := s.apply(ctx, req)
	if err == nil {
		s.c.storeAnswer(id, resp.Msg)
	}
	return resp, err
}

func (s pushService) apply(ctx context.Context, req *connect.Request[v0_1.Apply]) (*connect.Response[v0_1.ApplyResult], error) {
	if !s.c.opts.Faults.touchesApply() {
		return s.loop().Service().Apply(ctx, req)
	}
	connection := s.c.verifier(s.rt).Pairing().ConnectionID
	// The envelope names the request's identifier in the answer it sends.
	req.Header().Set("webhook-id", s.c.opts.Faults.replyID(req.Header().Get("webhook-id")))
	seen, _ := ctx.Value(reservedSeen{}).(bool)
	a, err := s.c.applyRecord(ctx, connection, s.loop(), req.Msg.GetRecord(), seen)
	if err != nil {
		return nil, applyError(err)
	}
	return connect.NewResponse(applyAnswer(a)), nil
}

func (s pushService) ReadBack(ctx context.Context, req *connect.Request[v0_1.ReadBack]) (*connect.Response[v0_1.ReadBackResult], error) {
	if f := s.c.opts.Faults; !f.ListsForgottenInReadBack && !f.LeavesOutZeroCounts && !f.ReadsAppliedAsBegun && !f.LeavesSwitchedOffOutOfTheReadBack && !f.ReadsBackOnForAPersonItLeftUnlinked {
		return s.loop().Service().ReadBack(ctx, req)
	}
	connection := s.c.verifier(s.rt).Pairing().ConnectionID
	inReplyTo := req.Header().Get("webhook-id")
	items, next, err := s.c.readBack(ctx, connection, s.loop(), req.Msg.GetCursor(), int(req.Msg.GetLimit()), func(items []*v0_1.ReadBackItem, next string) proto.Message {
		return &v0_1.ReadBackResult{
			ProtocolVersion: v0_1.Version, ConnectionId: connection, Op: decode.OpReadBackResult,
			InReplyTo: inReplyTo, NextCursor: next, Items: items,
		}
	})
	if err != nil {
		return nil, applyError(err)
	}
	return connect.NewResponse(&v0_1.ReadBackResult{Items: items, NextCursor: next}), nil
}

func (s pushService) Forget(ctx context.Context, req *connect.Request[v0_1.Forget]) (*connect.Response[v0_1.ForgetResult], error) {
	if s.c.opts.FailsWithStatus500 {
		res, err := s.loop().Service().Forget(ctx, req)
		if err != nil {
			err = connect.NewError(connect.CodeInternal, errors.New("the forget failed"))
		}
		return res, err
	}
	if !s.c.opts.Faults.touchesForget() {
		return s.loop().Service().Forget(ctx, req)
	}
	connection := s.c.verifier(s.rt).Pairing().ConnectionID
	if err := s.c.forget(ctx, connection, s.loop(), req.Msg.GetRecipient()); err != nil {
		return nil, applyError(err)
	}
	return connect.NewResponse(&v0_1.ForgetResult{Outcome: decode.OutcomeForgotten}), nil
}

// NewCode makes the connector show a code, in place of any it showed before, and
// returns its secret as two groups of five. A connector of a real application shows
// a code on its operator's request; this one lets a test ask for as many as it needs.
func (c *Connector) NewCode() (string, error) {
	if c.opts.Transport != Push {
		return "", errors.New("fixture: a pull connector shows no code")
	}
	if d := c.opts.RestartsToShowACode; d > 0 {
		if err := c.Restart(context.Background()); err != nil {
			return "", err
		}
		time.Sleep(d)
	}
	rt := c.current()
	if rt == nil {
		return "", errors.New("fixture: the connector is stopped")
	}
	// A new code is proved under a new key, kept across every retry of the code's call.
	key, err := c.keyForACode("")
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	v, err := pairing.NewVerifier(key, c.st.pairing)
	c.mu.Unlock()
	if err != nil {
		return "", err
	}
	shown, err := v.NewCode(time.Now(), "")
	if err != nil {
		return "", err
	}
	// The new verifier takes over from the old one: the code it shows is the only live
	// one, as an operator's new code ends the old.
	c.mu.Lock()
	rt.verifier, rt.codeKey = v, key
	c.code = shown
	c.codes = append(c.codes, shown)
	c.mu.Unlock()
	return shown, nil
}

// Code is the code the push connector shows now, as two groups of five.
func (c *Connector) Code() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.code
}

// Codes are every code the push connector showed, in order.
func (c *Connector) Codes() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.codes...)
}

// CodeReader returns a reader that yields a new code, one line at a time, each time
// it is read. Giving it to the conformance suite as its standard input answers each
// request for a further code.
func (c *Connector) CodeReader() io.Reader { return codeReader{c: c} }

type codeReader struct{ c *Connector }

func (r codeReader) Read(p []byte) (int, error) {
	code, err := r.c.NewCode()
	if err != nil {
		return 0, err
	}
	return copy(p, code+"\n"), nil
}
