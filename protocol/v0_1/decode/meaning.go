// SPDX-License-Identifier: Apache-2.0

package decode

import (
	"membcons.dev/connector/pairing"
	v0_1 "membcons.dev/connector/protocol/v0_1"
)

// MeaningRow is one row of the table of what a value a receiver does not act on
// means: an absent, empty or `null` value, and a value outside its list.
type MeaningRow struct {
	Where   string
	Meaning string
}

// Meaning is the table of spec/versions.md in code order. Each row has a reader
// below, and no closed list gives an absent, empty or `null` value any other
// meaning.
var Meaning = []MeaningRow{
	{"a manifest", "the console refuses it"},
	{"over_limit", "keep; a step id its key did not declare means no step"},
	{"a recipient kind or an entry kind", "the connector applies nothing of that record and answers with an error"},
	{"an acquire's answer", "a refusal"},
	{"a connector's answer to a push or a lifecycle request", "not done, retried and shown"},
	{"a next action", "none"},
	{"the problem of a refused manifest", "a refusal the connector cannot correct by itself: it shows problem and field, and announces again only after its manifest changes or after it restarts"},
	{"the outcome of a pair_result", "not paired: pin nothing, show it, and make no further call with that code"},
	{"a report of whether the console is the only way in", "not known"},
	{"region data", "the element's declared fallback or nothing"},
}

// ReadOverLimit reads the word of a limit entry: `step` is the only word that names
// a step, and every other value, an absent, empty or `null` one and a word the
// receiver does not know included, reads as `keep`.
func ReadOverLimit(word string) string {
	if word == OverLimitStep {
		return OverLimitStep
	}
	return OverLimitKeep
}

// ReadNextAction reads the `next_action` of an apply answer whose outcome is
// `unlinked`: `sign_in`, or "" for none. A value outside the list, the reserved one
// included, means none.
func ReadNextAction(s string) string {
	if s == NextActionSignIn {
		return NextActionSignIn
	}
	return ""
}

// ReadOutcome reads the outcome of a connector's answer to a push or a lifecycle
// request. known is false for an absent, empty or `null` outcome and for one
// outside the list, which the console reads as not done: the push is sent again
// and the lag is shown.
func ReadOutcome(s string) (outcome string, known bool) {
	for _, o := range Lists["outcome"] {
		if s == o {
			return s, true
		}
	}
	return "", false
}

// PairReading is what the side that called `pair` does with a `pair_result`.
type PairReading struct {
	Outcome pairing.Outcome
	// Paired says only that the outcome is `paired`. A key is pinned only when the
	// answer is also signed by the key the code gave and its answer_proof verifies
	// (pairing.Puller).
	Paired bool
	// Show is true for every outcome but `paired`.
	Show bool
	// PinNothing and NoFurtherCalls are true for an outcome that is not `paired`
	// and is not `refused`; `refused` is met by calling again under the same key and
	// proof once the manifest changes.
	PinNothing     bool
	NoFurtherCalls bool
}

// ReadPairResult reads a `pair_result`: an outcome the version does not define, an
// absent one and `null` mean not paired. The receiver pins nothing, shows the
// answer, and makes no further call with that code.
func ReadPairResult(r *v0_1.PairResult) PairReading {
	var s *string
	if o := r.GetOutcome(); o != "" {
		s = &o
	}
	out := pairing.ReadOutcome(s)
	read := PairReading{Outcome: out, Paired: out == pairing.OutcomePaired}
	if read.Paired {
		return read
	}
	read.Show = true
	read.PinNothing = true
	read.NoFurtherCalls = out != pairing.OutcomeRefused
	return read
}

// Action is what a connector does after a refused manifest.
type Action int

const (
	// ShowAndWaitForChange: show `problem` and `field` and announce again only after
	// the manifest changes.
	ShowAndWaitForChange Action = iota
	// AnnounceInLowerVersion: announce again in one of the versions the refusal
	// names, under the keys already pinned. Taken only from a refusal whose signature
	// the connector verified.
	AnnounceInLowerVersion
)

// ManifestRefusal is a refusal of a manifest as a connector reads it.
type ManifestRefusal struct {
	// Problem and Field are shown as they came.
	Problem, Field string
	// Known is false for a class the version does not define.
	Known    bool
	Versions []string
	Action   Action
}

// ReadManifestRefusal reads the problem and field of a refused `announce_result` or
// `pair_result`. A class the version does not define is a refusal the connector
// cannot correct by itself, and so is every class but `unsupported_version`.
func ReadManifestRefusal(problem, field string, versions []string) ManifestRefusal {
	out := ManifestRefusal{Problem: problem, Field: field, Versions: versions}
	for _, p := range Lists["problem"] {
		if problem == p {
			out.Known = true
		}
	}
	if problem == ProblemUnsupportedVersion && len(versions) > 0 {
		out.Action = AnnounceInLowerVersion
	}
	return out
}
