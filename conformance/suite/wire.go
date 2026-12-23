// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/protocol/v0_1/envelope"
	"membcons.dev/connector/reserved"
)

// ErrNotApplicable is returned, wrapped with its reason, by a case that has nothing to
// check on this run: a case about a kind of key the manifest declares none of, or about
// the other transport. The case is reported skipped.
var ErrNotApplicable = errors.New("not applicable")

// Driver is what the suite asks of the connector's author beyond the protocol: a
// pull connector is given a code, and a connector is restarted, or restarted with
// its store and key deleted. Every method returns once the connector has been asked,
// not when it has finished; the suite watches what the connector then does. With no
// Driver given the suite names the case and what to do on standard error, and waits
// for a line on standard input.
type Driver interface {
	// GivePullCode gives a pull connector the code its console shows. It returns an
	// error when the connector refuses the code before it makes any call, and one when it
	// cannot give the code. Only an error with a method CodeRefused() bool that says true
	// is read as the connector's refusal; every other error is the driver's own failure.
	GivePullCode(ctx context.Context, code string) error
	// Restart stops the connector's process and starts it again with its key, its
	// pairing and its store as they were.
	Restart(ctx context.Context) error
	// LoseStore stops the connector, deletes its key, its pairing and its store, and
	// starts it again, unpaired, with everything the application holds as it was.
	LoseStore(ctx context.Context) error
}

// stdinDriver asks the author, on the prompt, and waits for a line on in.
type stdinDriver struct {
	in     *bufio.Reader
	out    io.Writer
	caseID string
	// ended is the run's note of standard input ending; it is nil outside a run.
	ended *inputEnd
}

// inputEnd stops a run whose standard input ends while the author is asked for something: no
// answer can come, so that a case that went on would be judged by what nobody did.
type inputEnd struct {
	// stop ends the run's context.
	stop context.CancelCauseFunc
	// out takes the sentence that says why the run stops.
	out io.Writer

	mu sync.Mutex
	// asked is the last request shown, without its values' explanations.
	asked string
	err   *inputEndedError
}

// inputEndedError is what standard input ended under.
type inputEndedError struct{ caseID, asked string }

func (e *inputEndedError) Error() string {
	return fmt.Sprintf("the run stopped at %s, which asked the author to %s: standard input has ended, and --driver PROGRAM answers such requests unattended", e.caseID, e.asked)
}

// note keeps what a prompt asks for. A prompt that asks again for a word names no request.
func (s *inputEnd) note(prompt string) {
	_, asked, ok := strings.Cut(prompt, " needs you to ")
	if !ok {
		return
	}
	for _, end := range []string{"\n", " (", ". ", ", then press Enter"} {
		asked, _, _ = strings.Cut(asked, end)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked = asked
}

// stopped is the error of a run that standard input has ended, or nil.
func (s *inputEnd) stopped() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err == nil {
		return nil
	}
	return s.err
}

// end stops the run at the case, which asked for asked, or for the last request noted when
// asked is empty, and says so once.
func (s *inputEnd) end(caseID, asked string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err == nil {
		if asked == "" {
			asked = s.asked
		}
		at := "the case " + caseID
		if caseID == "pairing" {
			at = "pairing"
		}
		s.err = &inputEndedError{caseID: at, asked: asked}
		if s.out != nil {
			fmt.Fprintf(s.out, "membcons-conformance: %v\n", s.err)
		}
		s.stop(s.err)
	}
	return s.err
}

// NewStdinDriver returns the Driver that asks the author on out, as the program does when it is
// given no driver program, and reads the author's answers from in, for a test that checks the
// requests the author is shown.
func NewStdinDriver(in io.Reader, out io.Writer, caseID string) Driver {
	return stdinDriver{in: bufio.NewReader(in), out: out, caseID: caseID}
}

func (d stdinDriver) ask(ctx context.Context, what string) error {
	_, err := d.askLine(ctx, fmt.Sprintf("membcons-conformance: the case %s needs you to %s, then press Enter:\n", d.caseID, what))
	return err
}

// askLine prints the prompt and waits for a line on in, which it returns. A line that
// begins with `refused` or `skip` is an error.
func (d stdinDriver) askLine(ctx context.Context, prompt string) (string, error) {
	return d.readLine(ctx, prompt, true)
}

// readLine is askLine; special says whether a line that begins with `refused` is an error,
// as it is for a request for a code. A line that begins with `skip` is an error whatever
// special says, and an answer that is a word of its own, as yes and no are, keeps
// `refused` for itself.
func (d stdinDriver) readLine(ctx context.Context, prompt string, special bool) (string, error) {
	if d.ended != nil {
		if err := d.ended.stopped(); err != nil {
			return "", err
		}
		d.ended.note(prompt)
	}
	if d.in == nil {
		return "", errors.New("no answer can be read: standard input is closed")
	}
	if d.out != nil {
		fmt.Fprint(d.out, prompt)
	}
	type reading struct {
		line string
		err  error
	}
	got := make(chan reading, 1)
	go func() {
		line, err := d.in.ReadString('\n')
		got <- reading{line, err}
	}()
	var r reading
	select {
	case r = <-got:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	line, err := strings.TrimSpace(r.line), r.err
	if errors.Is(err, io.EOF) {
		if line == "" {
			if d.ended != nil {
				return "", d.ended.end(d.caseID, "")
			}
			return "", errors.New("no answer can be read: standard input has ended")
		}
		// A last line with no newline is an answer like any other.
		err = nil
	}
	if special && err == nil && strings.HasPrefix(line, "refused") {
		err = &RefusedCodeError{}
	}
	if err == nil && strings.HasPrefix(line, "skip") {
		err = errors.New("the author skipped what the case asked")
	}
	return line, err
}

func (d stdinDriver) GivePullCode(ctx context.Context, code string) error {
	return d.ask(ctx, "give the connector this code (if it refuses the code, say so by typing a line that starts with refused)\n"+code+"\nand")
}

func (d stdinDriver) Restart(ctx context.Context) error {
	return d.ask(ctx, "restart the connector, keeping its key and its store")
}

func (d stdinDriver) LoseStore(ctx context.Context) error {
	return d.ask(ctx, "restart the connector with its key, its pairing and its store deleted, leaving the application as it is")
}

// isCodeRefusal says whether a driver's error says that the connector refused the code.
func isCodeRefusal(err error) bool {
	var r interface{ CodeRefused() bool }
	return errors.As(err, &r) && r.CodeRefused()
}

// RefusedCodeError is the error a driver returns from GivePullCode when the connector
// refused the code before it made any call, as a driver program says with exit status 4.
type RefusedCodeError struct {
	// Reason is what the connector said, nil where the driver was told nothing more.
	Reason error
}

func (e *RefusedCodeError) Error() string {
	if e.Reason == nil {
		return "the connector refused the code"
	}
	return "the connector refused the code: " + e.Reason.Error()
}

// Unwrap returns the reason.
func (e *RefusedCodeError) Unwrap() error { return e.Reason }

// CodeRefused says that the connector refused the code.
func (e *RefusedCodeError) CodeRefused() bool { return true }

// giveCode gives a pull connector the code, and words a failure as the connector's refusal
// only where the driver says it was one. which, when it is not empty, says which code.
func (t *T) giveCode(code, which string) error {
	err := t.Driver.GivePullCode(t.Ctx, code)
	switch {
	case err == nil:
		return nil
	case isCodeRefusal(err):
		return fmt.Errorf("the connector refused the code%s: %w", which, err)
	}
	return notGiven(which, err)
}

// notGiven is the failure of a driver that did not give the connector a code.
func notGiven(which string, err error) error {
	return fmt.Errorf("the driver did not give the connector the code%s: %w", which, err)
}

// Reply is what a connector answered to one message of the console.
type Reply struct {
	// Answered is true when an answer that is a message came; a push connector's
	// refusal and a pull connector's silence leave it false.
	Answered bool
	// Status is the HTTP status under push, and 200 under pull when an answer came.
	Status int
	// Raw is the answer's body as the connector wrote it, any content coding removed.
	Raw []byte
	// Op is the answer's `op`.
	Op                 string
	Outcome            string
	NextAction         string
	Recipient          *v0_1.Recipient
	AppliedGeneration  int64
	BegunGeneration    int64
	AppliedContentHash string
	Entitlements       []*v0_1.ReportedEntry
	Items              []*v0_1.ReadBackItem
	NextCursor         string
	// Exchange is the message sent and the answer received.
	Exchange Exchange
	// Under pull, where no answer came: unfetched is set when the item was put into no answer
	// to a poll, and refusedAnswer is the status with which the console refused an answer to it.
	unfetched     bool
	refusedAnswer int
}

func newID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("suite: no randomness: " + err.Error())
	}
	return "msg_" + base64.RawURLEncoding.EncodeToString(b[:])
}

func (t *T) fail(rep *Reply, format string, args ...any) error {
	f := &Failure{Message: fmt.Sprintf(format, args...)}
	if rep != nil {
		f.Sent, f.Received = rep.Exchange.Sent, rep.Exchange.Received
	}
	return f
}

// noAnswer is the failure of a message of the console that came back with no answer: what was
// asked, what came back and the bound that passed. A pull connector's answer has no HTTP
// status of its own, so that a silence is named by how long the suite waited, and by whether
// the connector fetched the item and whether the console refused what it answered.
func (t *T) noAnswer(rep *Reply, asked string, wait time.Duration) error {
	switch {
	case rep == nil:
	// 400, 401 and 413 are answers: the request was refused.
	case rep.Status == http.StatusBadRequest || rep.Status == http.StatusUnauthorized || rep.Status == http.StatusRequestEntityTooLarge:
		return t.fail(rep, "the connector refused %s with HTTP status %d", asked, rep.Status)
	case rep.Status != 0 && rep.Status != http.StatusOK:
		return t.fail(rep, "the connector answered with HTTP status %d, which is no answer, to %s", rep.Status, asked)
	case rep.refusedAnswer != 0:
		return t.fail(rep, "the console refused the connector's answer to %s with HTTP status %d, and no other came within %v", asked, rep.refusedAnswer, wait)
	case rep.unfetched:
		return t.fail(rep, "the connector did not fetch from the feed, within %v, the item that carries %s", wait, asked)
	}
	return t.fail(rep, "the connector gave no answer within %v to %s", wait, asked)
}

// patience is how long a case waits for a pull connector's answer to an item it
// expects to be answered, and refusing is how long for one it expects to be refused.
const (
	patience = 15 * time.Second
	refusing = 300 * time.Millisecond
)

// Send delivers a message of the console to the connector as its body is given and
// returns the answer. Under push the body is posted to the operation's path, signed
// as it stands; under pull it is offered as a feed item made of the body's members,
// which the console serves in the bytes given, and the answer is the one the
// connector posts for the item. wait is how long to wait for a pull answer.
func (t *T) Send(op string, body []byte, wait time.Duration) (*Reply, error) {
	return t.SendID(newID(), op, body, wait)
}

// SendID is Send under a message identifier given, which a record's push carries
// whatever the transport.
func (t *T) SendID(id, op string, body []byte, wait time.Duration) (*Reply, error) {
	if t.probe != nil {
		return t.sendProbe(id, op, body, wait)
	}
	if t.Config.Transport == Push {
		return t.sendPush(op, id, body)
	}
	return t.sendPull(op, id, body, wait)
}

var paths = map[string]string{
	decode.OpApply:    v0_1.PathApply,
	decode.OpReadBack: v0_1.PathReadBack,
	decode.OpForget:   v0_1.PathForget,
}

func (t *T) sendPush(op, id string, body []byte) (*Reply, error) {
	// reached is set once a connection to the connector stands, so that a timeout before it
	// is not read as the connector's silence.
	var reached atomic.Bool
	ctx := httptrace.WithClientTrace(t.Ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { reached.Store(true) }})
	resp, err := t.Push.SendRaw(ctx, paths[op], id, body)
	rep := &Reply{Status: resp.Status, Exchange: resp.Exchange}
	if err != nil {
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() && reached.Load() {
			return rep, t.fail(rep, "the connector gave no answer within %v to the %s call: %v", t.Push.client.Timeout, op, err)
		}
		return rep, t.fail(rep, "the connector could not be reached: %v", err)
	}
	if resp.Status != http.StatusOK {
		return rep, nil
	}
	answers := envelope.Answers{ConnectionID: t.Console.ConnectionID(), Keys: t.Console.connectorKeys}
	decoded, answerOp, err := answers.VerifyAnswer(op, id, resp.Header, resp.Body)
	if err != nil {
		return rep, t.fail(rep, "the answer to %s fails a check of every answer: %v", op, err)
	}
	rep.Answered, rep.Raw, rep.Op = true, decoded, answerOp
	rep.Exchange.Received = decoded
	if err := t.fillPush(rep, op, decoded); err != nil {
		return rep, err
	}
	return rep, nil
}

// fillPush reads a push answer's members into the reply.
func (t *T) fillPush(rep *Reply, op string, decoded []byte) error {
	switch op {
	case decode.OpApply:
		var a v0_1.ApplyResult
		if err := decode.Unmarshal(decoded, &a); err != nil {
			return t.fail(rep, "the apply answer does not decode: %v", err)
		}
		rep.Outcome, rep.NextAction, rep.Recipient = a.Outcome, a.NextAction, a.Recipient
		rep.AppliedGeneration, rep.BegunGeneration, rep.AppliedContentHash = a.AppliedGeneration, a.BegunGeneration, a.AppliedContentHash
		rep.Entitlements = a.Entitlements
	case decode.OpReadBack:
		var a v0_1.ReadBackResult
		if err := decode.Unmarshal(decoded, &a); err != nil {
			return t.fail(rep, "the read-back answer does not decode: %v", err)
		}
		rep.Outcome, rep.Items, rep.NextCursor = a.Outcome, a.Items, a.NextCursor
	case decode.OpForget:
		var a v0_1.ForgetResult
		if err := decode.Unmarshal(decoded, &a); err != nil {
			return t.fail(rep, "the forget answer does not decode: %v", err)
		}
		rep.Outcome = a.Outcome
	}
	return nil
}

// pullItem makes the feed item that carries a message's body under pull: the members
// of the operation's message, as the console serves them, and the version of the
// answer when it is not the console's own.
func pullItem(op, id string, body []byte) (raw json.RawMessage, version string, err error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return nil, "", fmt.Errorf("the message to send is not JSON: %v", err)
	}
	item := map[string]json.RawMessage{}
	item["id"], _ = json.Marshal(id)
	item["op"], _ = json.Marshal(op)
	var order = []string{"id", "op"}
	for _, name := range []string{"record", "cursor", "limit", "recipient", reserved.FieldName} {
		if v, ok := top[name]; ok {
			item[name] = v
			order = append(order, name)
		}
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, name := range order {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(name)
		b.Write(k)
		b.WriteByte(':')
		b.Write(item[name])
	}
	b.WriteByte('}')
	if r, ok := top["protocol_version"]; ok {
		_ = json.Unmarshal(r, &version)
	}
	if version == v0_1.Version {
		version = ""
	}
	return json.RawMessage(b.String()), version, nil
}

func (t *T) sendPull(op, id string, body []byte, wait time.Duration) (*Reply, error) {
	raw, version, err := pullItem(op, id, body)
	if err != nil {
		return nil, t.fail(nil, "%v", err)
	}
	return t.offerPull(id, op, raw, version, wait)
}

// offerPull offers a feed item as it is written and waits for the connector's answer.
func (t *T) offerPull(id, op string, raw json.RawMessage, version string, wait time.Duration) (*Reply, error) {
	offer := t.Console.Offer
	if wait <= refusing {
		offer = t.Console.OfferUnreadable
	}
	reply := offer(&v0_1.FeedItem{Id: id, Op: op}, raw, version)
	rep := &Reply{Exchange: Exchange{Sent: []byte(raw)}}
	if wait <= refusing {
		// The case expects the connector to answer nothing, which means a refusal only
		// when the connector has read the item: it polled again after it was served.
		// A connector may wait longer after each answer it cannot read, and need not
		// shorten that wait after one it can: it may be in such a wait when the item is
		// offered, and begins another once it was served it.
		arrival := max(patience, 2*t.patienceForArrival())
		read := t.Console.Await(t.Ctx, arrival, func([]Event) bool { return len(reply) > 0 || t.Console.PolledAfterServing(id) })
		if !read {
			t.Console.Withdraw(id)
			return rep, t.fail(rep, "the connector did not poll the feed again within %v of being offered the item, so what it does with the item is not seen", arrival)
		}
	}
	select {
	case r := <-reply:
		a := r.Answer
		rep.Answered, rep.Status, rep.Raw, rep.Op = true, http.StatusOK, r.Raw, decode.OpFeedAnswer
		rep.Exchange.Received = r.Raw
		rep.Outcome, rep.NextAction, rep.Recipient = a.Outcome, a.NextAction, a.Recipient
		rep.AppliedGeneration, rep.BegunGeneration, rep.AppliedContentHash = a.AppliedGeneration, a.BegunGeneration, a.AppliedContentHash
		rep.Entitlements, rep.Items, rep.NextCursor = a.Entitlements, a.Items, a.NextCursor
	case <-time.After(wait):
		rep.unfetched, rep.refusedAnswer = t.Console.ServedAt(id).IsZero(), t.Console.RefusedAnswer(id)
		t.Console.Withdraw(id)
	case <-t.Ctx.Done():
		t.Console.Withdraw(id)
	}
	return rep, nil
}

// ApplyBody is an `apply` message carrying rec, as the console writes it.
func (t *T) ApplyBody(rec *v0_1.Record) ([]byte, error) {
	if err := t.undeclaredIdentity(rec); err != nil {
		return nil, err
	}
	if rec.GetRecipient().GetKind() == decode.RecipientPerson {
		t.Console.NoteRecordIdentity(rec.GetRecipient().GetId(), rec.GetEmail(), rec.GetOidcSubject())
	}
	if err := t.accountBeforeFirstRecord(rec); err != nil {
		return nil, err
	}
	return decode.Marshal(&v0_1.Apply{
		ProtocolVersion: v0_1.Version, ConnectionId: t.Console.ConnectionID(), Op: decode.OpApply, Record: rec,
	})
}

// undeclaredIdentity refuses a record for a person that carries an identity item the manifest does
// not declare: a console sends the items the connector declared and no other, so that a case that
// sends another is a defect of the suite, not of the connector.
func (t *T) undeclaredIdentity(rec *v0_1.Record) error {
	m := t.Console.Manifest()
	if t.probe != nil || m == nil || rec.GetRecipient().GetKind() != decode.RecipientPerson {
		return nil
	}
	for _, item := range []struct {
		name    string
		carried bool
	}{{decode.IdentityEmail, rec.GetEmail() != ""}, {decode.IdentityOidcSubject, rec.GetOidcSubject() != nil}} {
		if item.carried && !slices.Contains(m.GetIdentity(), item.name) {
			return fmt.Errorf("the suite's record for the person %s carries the identity item %s, which the manifest does not declare: this is a defect of the suite, which sends the items the manifest declares and no other", rec.GetRecipient().GetId(), item.name)
		}
	}
	return nil
}

// Apply delivers a record. A record the connector applied whole is kept in what the
// full read serves.
func (t *T) Apply(rec *v0_1.Record) (*Reply, error) {
	return t.ApplyUnder(newID(), rec)
}

// ApplyUnder is Apply under the message identifier given: a console sends a record again
// under the identifier of the first attempt (spec/transports.md, "A push carries one
// whole record").
func (t *T) ApplyUnder(id string, rec *v0_1.Record) (*Reply, error) {
	body, err := t.ApplyBody(rec)
	if err != nil {
		return nil, err
	}
	rep, err := t.SendID(id, decode.OpApply, body, patience)
	if err != nil {
		return rep, err
	}
	if !rep.Answered {
		return rep, t.noAnswer(rep, "a record", patience)
	}
	t.Console.Book(rec)
	return rep, nil
}

// ReadBack asks for one page of the read-back. A limit of 0 is not written, so the
// request carries none; the console's ordinary read-back asks with
// t.Console.ReadBackLimit().
func (t *T) ReadBack(cursor string, limit int) (*Reply, error) {
	body, err := decode.Marshal(&v0_1.ReadBack{
		ProtocolVersion: v0_1.Version, ConnectionId: t.Console.ConnectionID(), Op: decode.OpReadBack,
		Cursor: cursor, Limit: int32(limit),
	})
	if err != nil {
		return nil, err
	}
	rep, err := t.Send(decode.OpReadBack, body, patience)
	if err == nil && !rep.Answered {
		asked := "a read-back page"
		if limit > 0 {
			asked = fmt.Sprintf("a read-back page of up to %d recipients", limit)
		}
		err = t.noAnswer(rep, asked, patience)
	}
	return rep, err
}

// ReadBackAll reads every page of the read-back and returns the items by recipient
// ("kind/id") and the pages' replies.
func (t *T) ReadBackAll() (map[string]*v0_1.ReadBackItem, []*Reply, error) {
	items, pages, _, err := t.readBackPages()
	return items, pages, err
}

// readBackPages reads every page as ReadBackAll does, and returns the reply of the page
// that failed, when one did.
func (t *T) readBackPages() (map[string]*v0_1.ReadBackItem, []*Reply, *Reply, error) {
	items := map[string]*v0_1.ReadBackItem{}
	var pages []*Reply
	cursor := ""
	for n := 0; n < 1000; n++ {
		rep, err := t.ReadBack(cursor, t.Console.ReadBackLimit())
		if err != nil {
			return nil, pages, rep, err
		}
		pages = append(pages, rep)
		for _, it := range rep.Items {
			items[bookKey(it.GetRecipient())] = it
		}
		if rep.NextCursor == "" {
			return items, pages, nil, nil
		}
		cursor = rep.NextCursor
	}
	return nil, pages, nil, errors.New("the read-back does not end")
}

// unanswered says whether a reply is no answer at all: the connector could not be reached
// or the request timed out, or it answered with an HTTP 5xx status. An answer that came
// and is wrong, by a signature that does not verify, a body that does not decode or a
// protocol error, is an answer.
func unanswered(rep *Reply) bool {
	return rep != nil && !rep.Answered && (rep.Status == 0 || rep.Status >= http.StatusInternalServerError)
}

// Forget delivers a forget request.
func (t *T) Forget(r *v0_1.Recipient) (*Reply, error) {
	body, err := decode.Marshal(&v0_1.Forget{
		ProtocolVersion: v0_1.Version, ConnectionId: t.Console.ConnectionID(), Op: decode.OpForget, Recipient: r,
	})
	if err != nil {
		return nil, err
	}
	rep, err := t.Send(decode.OpForget, body, patience)
	if err == nil && !rep.Answered {
		err = t.noAnswer(rep, "a forget", patience)
	}
	return rep, err
}
