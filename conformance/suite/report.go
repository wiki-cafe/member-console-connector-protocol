// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

// Outcome is the result of one case.
type Outcome string

// The outcomes of a case.
const (
	Passed  Outcome = "passed"
	Failed  Outcome = "failed"
	Skipped Outcome = "skipped"
	// NotRun is a case the run did not take to its end, because a signal, or an end of
	// standard input under a request to the author, stopped the run before the case began
	// or while it ran. It says nothing of the connector.
	NotRun Outcome = "not_run"
)

// Core is the result of the core in a report.
type Core string

// The results of the core.
const (
	// CorePassed means every case ran and none failed, and pairing succeeded.
	CorePassed Core = "passed"
	// CoreFailed means a case or pairing failed, whether or not the run ended early.
	CoreFailed Core = "failed"
	// CoreIncomplete means the run stopped before every case ran, or has not ended,
	// and no case had failed.
	CoreIncomplete Core = "incomplete"
)

// The program's exit statuses for a run that began and whose report was written. The
// status 2, for a run that could not begin or whose report could not be written, is
// not a result of the core.
const (
	ExitPassed     = 0
	ExitFailed     = 1
	ExitIncomplete = 3
)

// ExitCode is the exit status of a run whose core is c; a core that is neither passed
// nor failed counts as incomplete, so that no unknown value exits 0.
func (c Core) ExitCode() int {
	switch c {
	case CorePassed:
		return ExitPassed
	case CoreFailed:
		return ExitFailed
	}
	return ExitIncomplete
}

// Result is one case's line of the report.
type Result struct {
	ID      string  `json:"id"`
	Outcome Outcome `json:"outcome"`
	// Capability is the capability whose rule a failed case broke.
	Capability string `json:"capability,omitempty"`
	// Message says why the case failed, why it was not run, or why it was skipped when it does not apply to
	// the run; a case skipped for a class the manifest does not declare names it in Class
	// and carries no message, unless the console holds no manifest, when the message says so.
	Message string `json:"message,omitempty"`
	// Note is set on a case that passed, in the suite's own words but for the names a driver gives
	// the other ways in: it names what was left out and why, which direction the case about a
	// repeat ran and which ways in were tried. It changes neither the outcome nor the core's
	// result.
	Note string `json:"note,omitempty"`
	// MessageSent and AnswerReceived are the exchange of a failed case, as bytes sent
	// and received.
	MessageSent    string `json:"message_sent,omitempty"`
	AnswerReceived string `json:"answer_received,omitempty"`
	// Class names the optional class a skipped case needs.
	Class string `json:"class,omitempty"`
}

// Report is the JSON a run prints and, with --report, writes. It carries neither
// the pairing code nor a private key.
type Report struct {
	// Release is the conformance suite's release.
	Release string `json:"release"`
	// ProtocolVersion is the version the suite ran.
	ProtocolVersion string `json:"protocol_version"`
	// ConnectorVersion is the protocol version the connector's manifest announced, empty
	// when it announced none. The protocol carries no version of the connector's own
	// software, so a report has none to name.
	ConnectorVersion string `json:"connector_version,omitempty"`
	Transport        string `json:"transport"`
	// Core is the core's result. It is incomplete until the last case ends, whatever has
	// failed by then, so that a reader of the file written while the run goes on does not
	// take the run for over, and a file left by a run that was killed claims no result.
	Core Core `json:"core"`
	// EndedAt is when the run ended, in RFC 3339 and UTC; it is empty in a file written
	// before the run ends.
	EndedAt string `json:"ended_at,omitempty"`
	// Revision is the revision the suite was built from and RevisionModified whether its
	// tree held changes, both set only when Release is "development" and the build
	// recorded them.
	Revision         string `json:"revision,omitempty"`
	RevisionModified *bool  `json:"revision_modified,omitempty"`
	// Pairing is present only when the run could not pair, so that a run which
	// registers no case that needs a paired connector still fails.
	Pairing *Result  `json:"pairing,omitempty"`
	Results []Result `json:"results"`

	// ended is set once the run has gone through every case of its registry, whether or
	// not a signal stopped it on the way; a report that was not given the end of its
	// run is incomplete.
	ended bool
	// running is set on the report a run hands out before it has ended.
	running bool
}

// Verdict is the core's result, from which the report's Core and the exit status both
// come. It is incomplete while the run goes on. Once it has ended it is failed when pairing or a case failed, even in a run that stopped early.
// Otherwise it is passed only when the run went through every case, none was left not
// run, and at least one case ran, a case that skipped itself counting as run; any other
// report is incomplete.
func (r Report) Verdict() Core {
	if r.running {
		return CoreIncomplete
	}
	if r.Pairing != nil && r.Pairing.Outcome == Failed {
		return CoreFailed
	}
	ran := 0
	complete := r.ended
	for _, c := range r.Results {
		switch c.Outcome {
		case Failed:
			return CoreFailed
		case Passed, Skipped:
			ran++
		default:
			complete = false
		}
	}
	if !complete || ran == 0 {
		return CoreIncomplete
	}
	return CorePassed
}

// ExitCode is the program's exit status for the report: 0 for passed, 1 for failed and
// 3 for incomplete.
func (r Report) ExitCode() int { return r.Verdict().ExitCode() }

// Redact replaces every occurrence of each secret in the report's text with a
// marker, whatever the letter case. A run passes the code the connector showed, in
// each form it was shown or entered, and the suite's private key.
func (r *Report) Redact(secrets ...string) {
	var held []string
	for _, s := range secrets {
		if s = strings.TrimSpace(s); s != "" {
			held = append(held, s)
		}
	}
	if len(held) == 0 {
		return
	}
	// The longest form first, so a form that holds another is cut whole.
	sort.Slice(held, func(i, j int) bool { return len(held[i]) > len(held[j]) })
	live := make([]string, len(held))
	for i, s := range held {
		live[i] = regexp.QuoteMeta(s)
	}
	re := regexp.MustCompile("(?i)" + strings.Join(live, "|"))
	cut := func(s string) string { return re.ReplaceAllString(s, "[redacted]") }
	for i := range r.Results {
		r.Results[i] = redactResult(r.Results[i], cut)
	}
	if r.Pairing != nil {
		p := redactResult(*r.Pairing, cut)
		r.Pairing = &p
	}
	r.ConnectorVersion = cut(r.ConnectorVersion)
}

func redactResult(c Result, cut func(string) string) Result {
	c.Message = cut(c.Message)
	c.Note = cut(c.Note)
	c.MessageSent = cut(c.MessageSent)
	c.AnswerReceived = cut(c.AnswerReceived)
	return c
}

// JSON writes the report with two-space indentation and a final newline, with Core
// as Verdict gives it.
func (r Report) JSON() ([]byte, error) {
	r.Core = r.Verdict()
	if r.Results == nil {
		r.Results = []Result{}
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
