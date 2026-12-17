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
)

// Result is one case's line of the report.
type Result struct {
	ID      string  `json:"id"`
	Outcome Outcome `json:"outcome"`
	// Capability is the capability whose rule a failed case broke.
	Capability string `json:"capability,omitempty"`
	// Message says why the case failed, or why it was skipped when it does not apply to
	// the run; a case skipped for a class the manifest does not declare names it in Class
	// and carries no message, unless the console holds no manifest, when the message says so.
	Message string `json:"message,omitempty"`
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
	// ConnectorVersion is the version the connector announced, empty when it
	// announced none.
	ConnectorVersion string `json:"connector_version,omitempty"`
	Transport        string `json:"transport"`
	// Pairing is present only when the run could not pair, so that a run which
	// registers no case that needs a paired connector still fails.
	Pairing *Result  `json:"pairing,omitempty"`
	Results []Result `json:"results"`
}

// ExitCode is 0 when every case passed or was skipped and pairing did not fail, and
// 1 otherwise.
func (r Report) ExitCode() int {
	if r.Pairing != nil && r.Pairing.Outcome == Failed {
		return 1
	}
	for _, c := range r.Results {
		if c.Outcome == Failed {
			return 1
		}
	}
	return 0
}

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
	c.MessageSent = cut(c.MessageSent)
	c.AnswerReceived = cut(c.AnswerReceived)
	return c
}

// JSON writes the report with two-space indentation and a final newline.
func (r Report) JSON() ([]byte, error) {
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
