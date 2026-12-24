// SPDX-License-Identifier: Apache-2.0

// Package apply carries out the console's records through the connector's own code. It
// is the repository's apply loop (applyloop) over two things the sidecar supplies: the
// generation store, which is the sidecar's file (package store), and an application
// that is a set of `POST`s to the connector's code at `/records`, `/counts` and
// `/forget`. The loop decides everything the specification leaves to a connector:
// which record is stale, which recipient is forgotten, which is reserved for tests and
// carried out in the store, and when a generation counts as carried out whole. The code
// behind the local interface decides only how a recipient's record is carried out in
// its application.
//
// A record is given to the connector's code whole, once, in one `POST` to
// `/records`: the recipient, the identity items the approved manifest declares, the
// generation, and every entry of the record followed by an entry that is off, or a limit
// of 0 with no step, for each key a record for that kind of holder listed before and
// this one does not. The code answers with an outcome and, for each entry, the counts it
// knows. Each count is passed on as the code gave it, and one it left out is left out.
package apply

import (
	"context"
	"errors"
	"maps"
	"slices"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/applyloop"
	"membcons.dev/connector/protocol/v0_1/connectapi"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sidecar/internal/connector"
	"membcons.dev/connector/sidecar/internal/eventlog"
)

// Config is what an Applier is made of.
type Config struct {
	// Ledger is the generation store of the connection the records belong to.
	Ledger applyloop.Store
	// Connector calls the connector's own code.
	Connector *connector.Client
	// Log is the sidecar's log, and ConnectionID the identifier it names in a line.
	Log          *eventlog.Logger
	ConnectionID string
	// Manifest returns the manifest the sidecar announces, whose file may be changed
	// and not yet approved: the steps a limit entry may name when none is approved yet
	// and the size of a read-back page.
	Manifest func() *v0_1.Manifest
	// Approved returns the steps of the manifest the console approved, which a record
	// names while the file is staged or refused; nil before the console approved any.
	// A step it declares is read as it declares it, and the file's steps are read
	// beside them.
	Approved func() decode.Declared
	// Stopping ends when the sidecar stops, which ends the calls that post a record; nil
	// ends none.
	Stopping context.Context
}

// known says whether the manifest the connector's code is written for declares a key of a
// kind of holder. The code answers a record that lists another key `failed`, and a key it
// does not know is not counted as declared, so that the sidecar does not go on posting it
// as off with every later record of the kind.
func (cfg Config) known(kind, key string) bool {
	keys := map[string]bool{}
	for _, k := range cfg.Manifest().GetKeys() {
		keys[k.GetKey()] = true
		if k.GetRecipient() == kind && k.GetKey() == key {
			return true
		}
	}
	// While the file is not known to be the approved manifest, a record may list a key the
	// file dropped, and that key is declared.
	if cfg.Approved == nil {
		return false
	}
	approved := cfg.Approved()
	return len(approved) != len(keys) || slices.ContainsFunc(slices.Collect(maps.Keys(approved)), func(k string) bool { return !keys[k] })
}

// declared is the steps a record may name: the file's, with the approved manifest's
// read as it declares them.
func (cfg Config) declared() decode.Declared {
	d := decode.DeclaredSteps(cfg.Manifest())
	if cfg.Approved == nil {
		return d
	}
	for key, steps := range cfg.Approved() {
		if d[key] == nil {
			d[key] = map[string]string{}
		}
		maps.Copy(d[key], steps)
	}
	return d
}

// Applier carries out one connection's records.
type Applier struct {
	cfg  Config
	loop *applyloop.Loop
}

// New returns an Applier.
func New(cfg Config) *Applier {
	// The sidecar's one client serves whichever connection it is paired to, so each Applier
	// calls through a copy that names its own.
	client := *cfg.Connector
	client.ConnectionID = cfg.ConnectionID
	cfg.Connector = &client
	a := &Applier{cfg: cfg}
	m := cfg.Manifest()
	a.loop = applyloop.New(applyloop.Config{
		Store:    cfg.Ledger,
		App:      &application{cfg: cfg},
		Declared: cfg.declared,
		Known:    cfg.known,
		MaxPage:  int(m.GetMaxReadBackPage()),
	})
	return a
}

// Loop is the apply loop, for the read-back and the forget.
func (a *Applier) Loop() *applyloop.Loop { return a.loop }

// call is what an apply in progress carries to the application: the record as it came
// and, once the connector's code has answered, its answer.
type call struct {
	rec    *v0_1.Record
	answer *v0_1.ApplyResult
	// pushed is set for a record the console pushed.
	pushed bool
}

type callKey struct{}

func withCall(ctx context.Context, rec *v0_1.Record) context.Context {
	return context.WithValue(ctx, callKey{}, &call{rec: rec})
}

func callOf(ctx context.Context) *call {
	c, _ := ctx.Value(callKey{}).(*call)
	return c
}

// Apply carries out a record and answers it. A record the connector refuses comes back
// as a *decode.Refusal and nothing is carried out.
func (a *Applier) Apply(ctx context.Context, rec *v0_1.Record) (applyloop.Answer, error) {
	ans, err := a.loop.Apply(withCall(ctx, rec), rec)
	a.cfg.Log.Event(a.cfg.ConnectionID, decode.OpApply, outcomeOf(ans.Outcome, err), rec.GetGeneration())
	return ans, err
}

// ReadBack answers one page of the read-back and logs it. The page is sized as the
// answer it travels in, which answer builds; a nil answer sizes it as the longest.
func (a *Applier) ReadBack(ctx context.Context, cursor string, limit int, answer applyloop.PageAnswer) ([]*v0_1.ReadBackItem, string, error) {
	var (
		items []*v0_1.ReadBackItem
		next  string
		err   error
	)
	if answer == nil {
		items, next, err = a.loop.ReadBack(ctx, cursor, limit)
	} else {
		items, next, err = a.loop.ReadBackIn(ctx, cursor, limit, answer)
	}
	a.cfg.Log.Event(a.cfg.ConnectionID, decode.OpReadBack, outcomeOf("answered", err), 0)
	return items, next, err
}

// Forget has the connector's code forget a recipient and logs it.
func (a *Applier) Forget(ctx context.Context, r *v0_1.Recipient) error {
	err := a.loop.Forget(ctx, r)
	a.cfg.Log.Event(a.cfg.ConnectionID, decode.OpForget, outcomeOf(decode.OutcomeForgotten, err), 0)
	return err
}

// outcomeOf is the outcome a log line names: the answer's, or `refused` for a record or
// request the sidecar refused, or `error` for one it could not carry out.
func outcomeOf(outcome string, err error) string {
	var ref *decode.Refusal
	switch {
	case err == nil:
		return outcome
	case errors.As(err, &ref):
		return "refused"
	}
	return "error"
}

// Service returns the procedures of a push connector the Applier answers: apply, the
// read-back and forget.
func (a *Applier) Service() connectapi.Service { return service{Service: a.loop.Service(), a: a} }

// service gives the loop's apply the record, so that the application can post it
// whole.
type service struct {
	connectapi.Service
	a *Applier
}

func (s service) Apply(ctx context.Context, req *connect.Request[v0_1.Apply]) (*connect.Response[v0_1.ApplyResult], error) {
	ctx = withCall(ctx, req.Msg.GetRecord())
	callOf(ctx).pushed = true
	res, err := s.Service.Apply(ctx, req)
	outcome := ""
	if err == nil {
		outcome = res.Msg.GetOutcome()
	}
	s.a.cfg.Log.Event(s.a.cfg.ConnectionID, decode.OpApply, outcomeOf(outcome, err), req.Msg.GetRecord().GetGeneration())
	return res, err
}

func (s service) ReadBack(ctx context.Context, req *connect.Request[v0_1.ReadBack]) (*connect.Response[v0_1.ReadBackResult], error) {
	res, err := s.Service.ReadBack(ctx, req)
	s.a.cfg.Log.Event(s.a.cfg.ConnectionID, decode.OpReadBack, outcomeOf("answered", err), 0)
	return res, err
}

func (s service) Forget(ctx context.Context, req *connect.Request[v0_1.Forget]) (*connect.Response[v0_1.ForgetResult], error) {
	res, err := s.Service.Forget(ctx, req)
	outcome := ""
	if err == nil {
		outcome = res.Msg.GetOutcome()
	}
	s.a.cfg.Log.Event(s.a.cfg.ConnectionID, decode.OpForget, outcomeOf(outcome, err), 0)
	return res, err
}

// application is the connector's code, seen by the loop.
type application struct{ cfg Config }

var _ applyloop.Application = (*application)(nil)

// Link posts the record to the connector's code and keeps its answer for Carry and
// Read. An answer `unlinked` or `linked_elsewhere` is what the loop answers the
// console; `applied` and `failed` are both a recipient the code may change, and the
// loop begins the generation and decides what the answer is from what Carry and Read
// give it. A request that was sent counts as handed to the code, whatever came back: a
// code that did the work and then answered an error, an unreadable body, an outcome it
// may not give or nothing within the time out may have carried the record out, so the
// loop begins the generation and answers `failed`, and an older generation that arrives
// next is `stale`.
func (a *application) Link(ctx context.Context, r *v0_1.Recipient, _ applyloop.Identity, entries []decode.Entry) (applyloop.LinkResult, error) {
	c := callOf(ctx)
	if c == nil {
		return applyloop.LinkResult{}, errors.New("apply: no record is being carried out")
	}
	post, err := a.post(ctx, r, c.rec, entries)
	if err != nil {
		return applyloop.LinkResult{}, err
	}
	var answer v0_1.ApplyResult
	// A call does not end with ctx, which a console that hangs up ends, and so does a read
	// of the records that another one replaces: the code may have the record and not yet
	// have begun it, and the recipient stays locked until the code has answered or the
	// client's time is up, so that no newer record and no forget is posted before it. Only
	// the sidecar's own stop ends it. A read that has ended already posts nothing more.
	if !c.pushed && ctx.Err() != nil {
		return applyloop.LinkResult{Link: applyloop.Linked}, nil
	}
	posting, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	if a.cfg.Stopping != nil {
		defer context.AfterFunc(a.cfg.Stopping, cancel)()
	}
	if err := a.cfg.Connector.Post(posting, "/records", post, &answer); err != nil {
		return applyloop.LinkResult{Link: applyloop.Linked}, nil
	}
	c.answer = &answer
	switch answer.GetOutcome() {
	case decode.OutcomeApplied, decode.OutcomeFailed:
		return applyloop.LinkResult{Link: applyloop.Linked}, nil
	case decode.OutcomeUnlinked:
		return applyloop.LinkResult{Link: applyloop.Unlinked, NextAction: answer.GetNextAction()}, nil
	case decode.OutcomeLinkedElsewhere:
		return applyloop.LinkResult{Link: applyloop.LinkedElsewhere}, nil
	}
	// An outcome the code may not give: nothing of the answer is believed.
	c.answer = nil
	return applyloop.LinkResult{Link: applyloop.Linked}, nil
}

// post builds what the connector's code is given: the record's recipient, the identity
// items it carries, generation and entries, with a listed entry for each declared key the record
// omits, and none of the envelope's fields and none of the console's content hash.
func (a *application) post(ctx context.Context, r *v0_1.Recipient, rec *v0_1.Record, entries []decode.Entry) (*v0_1.Record, error) {
	declared, err := a.cfg.Ledger.AddDeclared(ctx, r.GetKind(), nil)
	if err != nil {
		return nil, err
	}
	out := &v0_1.Record{
		Recipient:  proto.Clone(r).(*v0_1.Recipient),
		Generation: rec.GetGeneration(),
	}
	listed := map[string]bool{}
	for _, e := range entries {
		out.Entitlements = append(out.Entitlements, entryOf(e))
		listed[e.Key] = true
	}
	for _, k := range declared {
		if listed[k.Key] {
			continue
		}
		out.Entitlements = append(out.Entitlements, off(k))
	}
	if r.GetKind() == decode.RecipientPerson {
		// The console sends the identity items its approved manifest declares and no
		// others; the file, which may be changed and not approved, is not asked.
		out.Email = rec.GetEmail()
		out.OidcSubject = cloneOidc(rec.GetOidcSubject())
	}
	return out, nil
}

func cloneOidc(o *v0_1.OidcSubject) *v0_1.OidcSubject {
	if o == nil {
		return nil
	}
	return proto.Clone(o).(*v0_1.OidcSubject)
}

// entryOf is an entry as the connector's code is given it: read as the specification
// says (spec/limit-entry.md), so that a limit that was absent or below 0 is a limit of 0
// with no step, a switch carries `granted` either way, and a step is named only when it
// applies. The code reads no rule of the wire.
func entryOf(e decode.Entry) *v0_1.Entry {
	if e.Kind == decode.KindSwitch {
		g := e.Granted
		return &v0_1.Entry{Kind: e.Kind, Key: e.Key, Granted: &g}
	}
	limit := e.Limit
	out := &v0_1.Entry{Kind: e.Kind, Key: e.Key, Limit: &limit, OverLimit: decode.OverLimitKeep}
	if e.Step != "" {
		out.OverLimit, out.Step = decode.OverLimitStep, e.Step
		if e.DeleteAfter > 0 {
			out.DeleteAfter = durationpb.New(e.DeleteAfter)
		}
	}
	for _, c := range e.Coming {
		cs := &v0_1.ComingStep{Id: c.ID}
		if !c.StartsAt.IsZero() {
			cs.StartsAt = timestamppb.New(c.StartsAt)
		}
		out.ComingSteps = append(out.ComingSteps, cs)
	}
	return out
}

// off is the entry a key a record omitted is carried out as: a switch that is off, or a
// limit of 0 with no step.
func off(k applyloop.KeyRef) *v0_1.Entry {
	if k.Kind == decode.KindSwitch {
		g := false
		return &v0_1.Entry{Kind: k.Kind, Key: k.Key, Granted: &g}
	}
	l := int64(0)
	return &v0_1.Entry{Kind: k.Kind, Key: k.Key, Limit: &l, OverLimit: decode.OverLimitKeep}
}

// Carry reports what the connector's code moved for the entry. The code carried the
// whole record out in Link; an answer `failed` is an entry not carried out, so that the
// loop answers the record `failed` and keeps the generation as begun, not applied.
func (a *application) Carry(ctx context.Context, _ *v0_1.Recipient, e decode.Entry) (int64, error) {
	c := callOf(ctx)
	if c == nil || c.answer == nil || c.answer.GetOutcome() != decode.OutcomeApplied {
		return 0, errors.New("the connector's code did not carry the record out")
	}
	for _, re := range c.answer.GetEntitlements() {
		if re.GetKey() == e.Key {
			return re.GetMoved(), nil
		}
	}
	return 0, nil
}

// Read reports the counts of each key in the order of keys. While a record is carried
// out they are the ones the connector's code answered it with; otherwise they come from
// the code, by a `POST` to `/counts`. A count the code did not give is left out.
func (a *application) Read(ctx context.Context, r *v0_1.Recipient, keys []applyloop.KeyRef) ([]applyloop.EntryCounts, error) {
	var reported []*v0_1.ReportedEntry
	if c := callOf(ctx); c != nil {
		// Carry checks the outcome for each entry; a record with none is checked here.
		if len(keys) == 0 && c.answer.GetOutcome() != decode.OutcomeApplied {
			return nil, errors.New("the connector's code did not carry the record out")
		}
		reported = c.answer.GetEntitlements()
	} else {
		in := &v0_1.ReadBackItem{Recipient: r}
		for _, k := range keys {
			in.Entitlements = append(in.Entitlements, &v0_1.ReportedEntry{Key: k.Key})
		}
		var out v0_1.ReadBackItem
		if err := a.cfg.Connector.Post(ctx, "/counts", in, &out); err != nil {
			return nil, err
		}
		reported = out.GetEntitlements()
	}
	by := map[string]*v0_1.ReportedEntry{}
	for _, e := range reported {
		by[e.GetKey()] = e
	}
	counts := make([]applyloop.EntryCounts, len(keys))
	for i, k := range keys {
		counts[i] = applyloop.EntryCounts{Key: k.Key, Kind: k.Kind, Reported: shaped(k, by[k.Key])}
	}
	return counts, nil
}

// shaped keeps of a reported entry what its kind carries: `granted` for a switch, and for
// a limit the limit and the four counts, `moved` included. It returns an entry with no
// count for a key the code did not report.
func shaped(k applyloop.KeyRef, e *v0_1.ReportedEntry) *v0_1.ReportedEntry {
	out := &v0_1.ReportedEntry{Key: k.Key}
	if e == nil {
		return out
	}
	if k.Kind == decode.KindSwitch {
		out.Granted = e.Granted
		return out
	}
	out.Limit, out.Held, out.Restricted, out.Locked, out.BeforeDelete, out.Moved = e.Limit, e.Held, e.Restricted, e.Locked, e.BeforeDelete, e.Moved
	return out
}

// Forget asks the connector's code to forget the recipient, and returns nil only when
// it answered that it finished.
func (a *application) Forget(ctx context.Context, r *v0_1.Recipient) error {
	var out v0_1.ForgetResult
	if err := a.cfg.Connector.Post(ctx, "/forget", &v0_1.Forget{Recipient: r}, &out); err != nil {
		return err
	}
	if out.GetOutcome() != decode.OutcomeForgotten {
		return errors.New("the connector's code has not finished the forget")
	}
	return nil
}
