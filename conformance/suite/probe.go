// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/reserved"
)

// Wire carries a console's messages to one connector and brings its answers back. The
// conformance suite's own console is one (NewConsoleWire); a console that runs the
// probe supplies its own, which signs, delivers and verifies as it does for every
// message it sends.
type Wire interface {
	// Transport is Push or Pull.
	Transport() string
	// Send gives the connector a message of the console and returns what came back. A
	// connector that gave no answer is an answer with Answered false, not an error: an
	// error means the message could not be delivered at all.
	Send(ctx context.Context, m WireMessage) (WireAnswer, error)
}

// WireMessage is one message of the console to the connector.
type WireMessage struct {
	// Case is the identifier of the case that sends it. Under pull a console records the
	// run and the case that name the feed item it makes of the message.
	Case string
	// Op is the message's operation, ID its message identifier, and Body the message as
	// a push carries it. Under pull the console makes a feed item of it with PullItem.
	Op, ID string
	Body   []byte
	// Wait is how long to wait for a pull connector's answer.
	Wait time.Duration
	// Generation is the generation of the record an `apply` carries, and 0 for every
	// other message. The suite sets it for each message it sends, so a transport that
	// keeps the highest generation it sent, a run that stops midway included, reads
	// it here and does not parse the body.
	Generation int64
}

// WireAnswer is the connector's answer to a message.
type WireAnswer struct {
	Answered bool
	// Status is the HTTP status under push, and 200 under pull when an answer came.
	Status int
	// Body is the answer as the console received it: under push the answer the
	// signature of which verified, with its content coding removed, and under pull the
	// answer the connector posted for the item.
	Body []byte
}

// PullItem makes the feed item that carries a message under pull, and the version the
// item's answer is read under when it is not the console's own.
func PullItem(op, id string, body []byte) (item json.RawMessage, version string, err error) {
	return pullItem(op, id, body)
}

// consoleWire is the suite's console as a Wire.
type consoleWire struct {
	c    *Console
	p    *Pusher
	kind string
}

// NewConsoleWire returns a Wire over the console of a run: under push it posts to the
// connector through p, under pull it offers the message on the console's feed.
func NewConsoleWire(c *Console, p *Pusher, transport string) Wire {
	return consoleWire{c: c, p: p, kind: transport}
}

func (w consoleWire) Transport() string { return w.kind }

func (w consoleWire) Send(ctx context.Context, m WireMessage) (WireAnswer, error) {
	t := &T{Ctx: ctx, Console: w.c, Push: w.p, Config: Config{Transport: w.kind}}
	var rep *Reply
	var err error
	if w.kind == Push {
		rep, err = t.sendPush(m.Op, m.ID, m.Body)
	} else {
		rep, err = t.sendPull(m.Op, m.ID, m.Body, m.Wait)
	}
	if rep == nil {
		return WireAnswer{}, err
	}
	var f *Failure
	if err != nil && !errors.As(err, &f) {
		return WireAnswer{}, err
	}
	// A failure of a check of an answer is an answer that does not count.
	return WireAnswer{Answered: rep.Answered && err == nil, Status: rep.Status, Body: rep.Raw}, nil
}

// The identifiers and values the specification reserves for tests (spec/reservations.md).
const (
	reservedPerson       = reserved.PersonID
	reservedWorkspace    = reserved.WorkspaceID
	reservedOrganization = reserved.OrganizationID

	reservedEmail   = reserved.PersonEmail
	reservedIssuer  = reserved.OIDCIssuer
	reservedSubject = reserved.OIDCSubject
)

// probeRun is what a probe run holds: where the messages go, and the generations it has
// sent.
type probeRun struct {
	wire Wire

	mu sync.Mutex
	// base is added to the generation each case writes; it is the highest generation sent
	// before the case began.
	base int64
	// highest is the highest generation sent so far.
	highest int64
	// problems are the rules of the probe the run itself broke.
	problems []string
}

func (p *probeRun) recipient(kind string) *v0_1.Recipient {
	if kind == decode.RecipientWorkspace {
		return &v0_1.Recipient{Kind: kind, Id: reservedWorkspace, OrganizationId: reservedOrganization}
	}
	return &v0_1.Recipient{Kind: kind, Id: reservedPerson}
}

// shape makes a case's record the probe's own: its generation above every generation an
// earlier case or run sent, and, for the reserved person, the reserved identity values
// of the items the manifest declares.
func (p *probeRun) shape(m *v0_1.Manifest, rec *v0_1.Record) *v0_1.Record {
	p.mu.Lock()
	if rec.Generation > 0 {
		rec.Generation += p.base
	}
	p.mu.Unlock()
	if rec.GetRecipient().GetKind() == decode.RecipientPerson {
		// A manifest that declares no identity item gets a record with none.
		_ = identityRecord(m, rec, reservedEmail, reservedIssuer, reservedSubject)
	}
	return rec
}

// reservedRecipient says whether a recipient is one the specification reserves.
func reservedRecipient(kind, id string) bool {
	return (kind == decode.RecipientPerson && id == reservedPerson) ||
		(kind == decode.RecipientWorkspace && id == reservedWorkspace)
}

func (t *T) sendProbe(id, op string, body []byte, wait time.Duration) (*Reply, error) {
	p := t.probe
	body, err := reserved.WithField(body)
	if err != nil {
		return nil, err
	}
	if op == decode.OpApply || op == decode.OpForget {
		kind, rid := recipientOfMessage(body)
		if !reservedRecipient(kind, rid) {
			msg := fmt.Sprintf("the probe was about to send a message naming the %s %q, which the specification does not reserve for tests", kind, rid)
			p.mu.Lock()
			p.problems = append(p.problems, msg)
			p.mu.Unlock()
			return nil, errors.New(msg)
		}
	}
	var generation int64
	if op == decode.OpApply {
		generation = generationOf(body)
		p.mu.Lock()
		p.highest = max(p.highest, generation)
		p.mu.Unlock()
	}
	ans, err := p.wire.Send(t.Ctx, WireMessage{Case: t.ID, Op: op, ID: id, Body: body, Wait: wait, Generation: generation})
	rep := &Reply{Status: ans.Status, Exchange: Exchange{Sent: body, Received: ans.Body}}
	if err != nil {
		return rep, t.fail(rep, "the connector could not be reached: %v", err)
	}
	if !ans.Answered {
		return rep, nil
	}
	rep.Answered, rep.Raw = true, ans.Body
	if p.wire.Transport() == Push {
		rep.Op = op
		return rep, t.fillPush(rep, op, ans.Body)
	}
	var a v0_1.FeedAnswer
	if err := decode.Unmarshal(ans.Body, &a); err != nil {
		return rep, t.fail(rep, "the answer does not decode: %v", err)
	}
	rep.Op = decode.OpFeedAnswer
	rep.Outcome, rep.NextAction, rep.Recipient = a.Outcome, a.NextAction, a.Recipient
	rep.AppliedGeneration, rep.BegunGeneration, rep.AppliedContentHash = a.AppliedGeneration, a.BegunGeneration, a.AppliedContentHash
	rep.Entitlements, rep.Items, rep.NextCursor = a.Entitlements, a.Items, a.NextCursor
	return rep, nil
}

// recipientOfMessage reads the recipient an `apply` or a `forget` names.
func recipientOfMessage(body []byte) (kind, id string) {
	var m struct {
		Record struct {
			Recipient struct {
				Kind string `json:"kind"`
				ID   string `json:"id"`
			} `json:"recipient"`
		} `json:"record"`
		Direct struct {
			Kind string `json:"kind"`
			ID   string `json:"id"`
		} `json:"recipient"`
	}
	if json.Unmarshal(body, &m) != nil {
		return "", ""
	}
	if m.Record.Recipient.ID != "" || m.Record.Recipient.Kind != "" {
		return m.Record.Recipient.Kind, m.Record.Recipient.ID
	}
	return m.Direct.Kind, m.Direct.ID
}

// generationOf reads the generation of the record of an `apply`.
func generationOf(body []byte) int64 {
	var m struct {
		Record struct {
			Generation json.RawMessage `json:"generation"`
		} `json:"record"`
	}
	if json.Unmarshal(body, &m) != nil {
		return 0
	}
	s := strings.Trim(string(m.Record.Generation), `"`)
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

// ProbeOptions say what a probe run needs besides the wire and the manifest.
type ProbeOptions struct {
	// ConnectionID is the connection's identifier, which every message names.
	ConnectionID string
	// Highest is the highest generation any earlier run sent the reserved recipients on
	// the connection, 0 for a connection no probe has run on. The run sends above it.
	Highest int64
}

// ProbeResult is what a probe run found.
type ProbeResult struct {
	// Outcome is Passed when no case failed or ended in any way but passed or skipped, and
	// Failed otherwise; it is never not_run.
	Outcome Outcome
	// Run lists the identifiers of the cases run, Failed those that failed, and Skipped
	// those that had nothing to check on this manifest.
	Run, Failed, Skipped []string
	// Results holds each case's result with, for a failure, the exchange.
	Results []Result
	// HighestGeneration is the highest generation the run sent, or Highest when it sent
	// none.
	HighestGeneration int64
	// ProtocolVersion is the version the run spoke.
	ProtocolVersion string
}

// RunProbe runs the console's probe against one connection whose approved manifest is
// m: the cases of the core marked as the probe's, under their identifiers and code, to
// the reserved recipients only.
func RunProbe(ctx context.Context, w Wire, m *v0_1.Manifest, o ProbeOptions) (ProbeResult, error) {
	res := ProbeResult{HighestGeneration: o.Highest}
	if w == nil || m == nil {
		return res, errors.New("the probe needs a wire and an approved manifest")
	}
	if w.Transport() != Push && w.Transport() != Pull {
		return res, fmt.Errorf("the wire's transport is %q, not %q or %q", w.Transport(), Push, Pull)
	}
	if o.ConnectionID == "" || o.Highest < 0 {
		return res, errors.New("the probe needs the connection's identifier and a highest generation of 0 or more")
	}
	spoken, err := spokenVersion(m.ProtocolVersion)
	if err != nil {
		return res, err
	}
	res.ProtocolVersion = spoken
	p := &probeRun{wire: w, base: o.Highest, highest: o.Highest}
	t := &T{
		Ctx: ctx, Config: Config{Transport: w.Transport()}, probe: p,
		Console: &Console{ID: o.ConnectionID, manifest: m, book: map[string]*v0_1.Record{}, wake: make(chan struct{}), PageSize: 200},
	}
	unfinished := false
	for _, c := range Default.Probe() {
		r := runCase(t, c, pairingState{ok: true})
		p.mu.Lock()
		p.base = p.highest
		p.mu.Unlock()
		res.Results = append(res.Results, r)
		switch r.Outcome {
		case Passed:
			res.Run = append(res.Run, c.ID)
		case Failed:
			res.Run = append(res.Run, c.ID)
			res.Failed = append(res.Failed, c.ID)
		case Skipped:
			res.Skipped = append(res.Skipped, c.ID)
		default:
			// runCase never returns not_run, which only Run gives a case a signal
			// stopped; any outcome but the three above is a case that did not finish,
			// and the probe does not pass over it.
			unfinished = true
		}
	}
	p.mu.Lock()
	res.HighestGeneration = p.highest
	problems := p.problems
	p.mu.Unlock()
	res.Outcome = Passed
	if len(res.Failed) > 0 || len(problems) > 0 || unfinished {
		res.Outcome = Failed
	}
	if len(problems) > 0 {
		return res, errors.New(strings.Join(problems, "; "))
	}
	return res, nil
}

// spokenVersion is the version a connection speaks: the lower of the manifest's and the
// console's, within one major (spec/versions.md). This build speaks protocol 0.1.
func spokenVersion(manifest string) (string, error) {
	parse := func(v string) (major, minor int, err error) {
		a, b, ok := strings.Cut(v, ".")
		if !ok {
			return 0, 0, fmt.Errorf("%q is not <major>.<minor>", v)
		}
		if major, err = strconv.Atoi(a); err == nil {
			minor, err = strconv.Atoi(b)
		}
		return major, minor, err
	}
	mj, mn, err := parse(manifest)
	if err != nil {
		return "", fmt.Errorf("the manifest's version: %w", err)
	}
	cj, cn, _ := parse(v0_1.Version)
	if mj != cj {
		return "", fmt.Errorf("the manifest is written in version %s, and this probe speaks %s", manifest, v0_1.Version)
	}
	if mn < cn {
		return "", fmt.Errorf("the manifest is written in version %s, an earlier minor than %s, which this probe does not speak", manifest, v0_1.Version)
	}
	return v0_1.Version, nil
}
