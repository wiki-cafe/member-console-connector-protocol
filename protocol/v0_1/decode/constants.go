// SPDX-License-Identifier: Apache-2.0

package decode

// The values of every closed list of protocol 0.1, as constants. Every field whose
// values come from a list is a string, so these are the only typing a Go author
// gets, and Lists below is checked against the definitions by a test. A value
// outside a list, an absent, empty or `null` one included, is one the receiver does
// not know (Meaning).

// The operation names, the `op` of every message. A request names the first of each
// pair and its answer the second; `OpPositionLost` is the feed's answer that the
// connector's position is gone.
const (
	OpPair           = "pair"
	OpPairResult     = "pair_result"
	OpAnnounce       = "announce"
	OpAnnounceResult = "announce_result"
	OpApply          = "apply"
	OpApplyResult    = "apply_result"
	OpReadBack       = "read_back"
	OpReadBackResult = "read_back_result"
	OpForget         = "forget"
	OpForgetResult   = "forget_result"
	OpFeed           = "feed"
	OpFeedItems      = "feed_items"
	OpPositionLost   = "position_lost"
	OpFeedAnswer     = "feed_answer"
	OpFeedAnswerRes  = "feed_answer_result"
	OpFullRead       = "full_read"
	OpFullReadPage   = "full_read_page"
)

// The recipient kinds.
const (
	RecipientPerson    = "person"
	RecipientWorkspace = "workspace"
)

// The entry kinds, and the kind of a manifest key.
const (
	KindSwitch = "switch"
	KindLimit  = "limit"
)

// The words of `over_limit`.
const (
	OverLimitKeep = "keep"
	OverLimitStep = "step"
)

// The outcomes of a `pair_result`.
const (
	PairPaired          = "paired"
	PairProofFailed     = "proof_failed"
	PairNoCode          = "no_code"
	PairCodeProvedTwice = "code_proved_twice"
	PairRefused         = "refused"
)

// The outcomes of an `announce_result`.
const (
	AnnounceStaged    = "staged"
	AnnounceUnchanged = "unchanged"
	AnnounceRefused   = "refused"
)

// The outcomes of an answer to a push, a read-back, a forget or a feed item.
const (
	OutcomeApplied         = "applied"
	OutcomeFailed          = "failed"
	OutcomeUnlinked        = "unlinked"
	OutcomeLinkedElsewhere = "linked_elsewhere"
	OutcomeStale           = "stale"
	OutcomeConflict        = "conflict"
	OutcomeForgotten       = "forgotten"
	OutcomeKeyReplaced     = "key_replaced"
	OutcomeCodeProvedTwice = "code_proved_twice"
)

// The classes of a refused manifest, the `problem` of an answer.
const (
	ProblemUnsupportedVersion = "unsupported_version"
	ProblemUnknownField       = "unknown_field"
	ProblemUnknownValue       = "unknown_value"
	ProblemMissing            = "missing"
	ProblemNotAllowed         = "not_allowed"
	ProblemDuplicate          = "duplicate"
	ProblemInvalidValue       = "invalid_value"
)

// NextActionSignIn is the one `next_action`.
const NextActionSignIn = "sign_in"

// The values of a manifest's lists.
const (
	ClassReports     = "reports"
	ClassLifecycle   = "lifecycle"
	ClassUsage       = "usage"
	ClassNames       = "names"
	ClassRegions     = "regions"
	ClassSignOn      = "sign_on"
	ClassObserveOnly = "observe_only"
	ClassAdoption    = "adoption"
	ClassExport      = "export"

	IdentityEmail       = "email"
	IdentityOidcSubject = "oidc_subject"

	OperationCreate    = "create"
	OperationSetStatus = "set_status"
	OperationDelete    = "delete"

	EnforcedByConsole     = "console"
	EnforcedByApplication = "application"

	OrderLeastRecentlyUsed = "least_recently_used"
	OrderNewest            = "newest"
	OrderOldest            = "oldest"
	OrderEverything        = "everything"

	DoesRestrict = "restrict"
	DoesReclaim  = "reclaim"

	OnForgetDelete = "delete"
	OnForgetDetach = "detach"
	OnForgetUnlink = "unlink"

	NameHost   = "host"
	NameDomain = "domain"
)

// Lists holds each closed list of the version by a name of its own. A test
// compares it with the lists the definitions carry, so a list that gains or loses a
// value breaks the build of a helper that does not follow.
var Lists = map[string][]string{
	"op": {
		OpPair, OpPairResult, OpAnnounce, OpAnnounceResult, OpApply, OpApplyResult,
		OpReadBack, OpReadBackResult, OpForget, OpForgetResult, OpFeed, OpFeedItems,
		OpPositionLost, OpFeedAnswer, OpFeedAnswerRes, OpFullRead, OpFullReadPage,
	},
	"feed_item_op":     {OpApply, OpReadBack, OpForget},
	"recipient_kind":   {RecipientPerson, RecipientWorkspace},
	"kind":             {KindSwitch, KindLimit},
	"over_limit":       {OverLimitKeep, OverLimitStep},
	"pair_outcome":     {PairPaired, PairProofFailed, PairNoCode, PairCodeProvedTwice, PairRefused},
	"announce_outcome": {AnnounceStaged, AnnounceUnchanged, AnnounceRefused},
	"outcome": {
		OutcomeApplied, OutcomeFailed, OutcomeUnlinked, OutcomeLinkedElsewhere, OutcomeStale,
		OutcomeConflict, OutcomeForgotten, OutcomeKeyReplaced, OutcomeCodeProvedTwice,
	},
	"key_replaced_outcome": {OutcomeKeyReplaced},
	"problem": {
		ProblemUnsupportedVersion, ProblemUnknownField, ProblemUnknownValue, ProblemMissing,
		ProblemNotAllowed, ProblemDuplicate, ProblemInvalidValue,
	},
	"next_action": {NextActionSignIn},
	"classes": {
		ClassReports, ClassLifecycle, ClassUsage, ClassNames, ClassRegions, ClassSignOn,
		ClassObserveOnly, ClassAdoption, ClassExport,
	},
	"identity":    {IdentityEmail, IdentityOidcSubject},
	"operations":  {OperationCreate, OperationSetStatus, OperationDelete},
	"enforced_by": {EnforcedByConsole, EnforcedByApplication},
	"order":       {OrderLeastRecentlyUsed, OrderNewest, OrderOldest, OrderEverything},
	"does":        {DoesRestrict, DoesReclaim},
	"on_forget":   {OnForgetDelete, OnForgetDetach, OnForgetUnlink},
	"names_kind":  {NameHost, NameDomain},
}
