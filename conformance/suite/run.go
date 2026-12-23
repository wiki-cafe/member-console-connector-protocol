// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"runtime/debug"
	"strings"
	"time"

	"membcons.dev/connector/pairing"
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/retry"
)

// Failure is the error a case returns to report a failure with its exchange.
type Failure struct {
	Message  string
	Sent     []byte
	Received []byte
}

func (f *Failure) Error() string { return f.Message }

// T is what a case runs with.
type T struct {
	// Ctx ends when the run does.
	Ctx context.Context
	// ID is the case's identifier.
	ID string
	// Config is the run's command line.
	Config Config
	// Console is the console the suite plays.
	Console *Console
	// Push sends to the connector; it is nil under pull.
	Push *Pusher
	// Codes holds the push code and reads further ones; it is nil under pull.
	Codes *Codes
	// Driver does what a case asks of the connector's author beyond the protocol.
	Driver Driver

	last *Exchange
	// drive makes the driver of a case that no Driver was given for.
	drive func(caseID string) Driver
	// probe is set when the case runs as the console's probe: the messages go through
	// the probe's wire, to the reserved recipients.
	probe *probeRun
	// retryPatience is Options.retryPatience.
	retryPatience time.Duration
	// keyAnswered, when a test set it, is told which answer the key-ended cases gave and how
	// many requests to its path they let through before it.
	keyAnswered func(ans keyAnswer, letThrough int)
	// caseNotes takes what a case that passes still tells the author, such as a round it left
	// out, in the suite's own words; it is the case's Result.Note and may be nil.
	caseNotes *[]string
}

// note adds to the note of a case that passes what it left out and why, so that a round a
// case left out because the driver said it does not apply is not silent. The words are the
// suite's own: nothing the driver printed goes into them.
func (t *T) note(format string, args ...any) {
	if t.caseNotes != nil {
		*t.caseNotes = append(*t.caseNotes, fmt.Sprintf(format, args...))
	}
}

// patienceForRetry is how long the case waits for a request it refused to come again,
// from the time the connector's wait before it began.
func (t *T) patienceForRetry() time.Duration {
	if t.retryPatience > 0 {
		return t.retryPatience
	}
	return retryPatience
}

// patienceForArrival is how long the case waits for the request it means to refuse to
// reach the console at all, which a connector on a schedule sends at its next run.
func (t *T) patienceForArrival() time.Duration {
	if t.retryPatience > 0 {
		return t.retryPatience
	}
	return arrivalPatience
}

// Record notes the exchange a failure of this case reports.
func (t *T) Record(sent, received []byte) { t.last = &Exchange{Sent: sent, Received: received} }

// Declares reports whether the announced manifest declares an optional class.
func (t *T) Declares(class string) bool {
	m := t.Console.Manifest()
	if m == nil {
		return false
	}
	return contains(m.Classes, class)
}

// Options are what a run needs besides its command line. Every member may be left
// empty.
type Options struct {
	// Registry holds the cases; it defaults to Default.
	Registry *Registry
	Stdin    io.Reader
	// Driver does what a case asks of the connector's author beyond the protocol:
	// give a pull connector a code, restart it, restart it with its store deleted. It
	// defaults to asking the author on Stderr and reading Stdin.
	Driver Driver
	// Stdout takes the report, and Stderr what the author reads while the run goes:
	// the authority's certificate, the pull code, a case's request for a code.
	Stdout, Stderr io.Writer
	// Listener serves the console in place of the --listen address.
	Listener net.Listener
	Now      func() time.Time
	// Progress takes a snapshot of the report, redacted as the final report is, when the
	// run begins and after every case. An error from the first call ends the run before
	// it pairs, and an error from a later one is written to Stderr and does not stop the
	// run, since the report the run returns is written last. It may be nil.
	Progress func(Report) error

	// retryPatience is how long a case waits for a request it refused to be sent again;
	// a test of the suite shortens it. It defaults to retryPatience.
	retryPatience time.Duration
	// keyAnswered is T.keyAnswered, for a test of the suite.
	keyAnswered func(ans keyAnswer, letThrough int)
}

// scheduleRun is the longest the cases allow between the runs of a connector that sends
// on a schedule of its own.
const scheduleRun = 5 * time.Minute

// retryPatience is how long a case waits for a refused request to come again by default,
// counted from the refusal: the five minutes a sender waits at most before it may send
// again, the first run of a five-minute schedule after that, and 30 seconds. A connector
// that sends a refused request at 301 seconds is eligible then and sends it at its next
// run, 600 seconds.
const retryPatience = retry.MaxWait + scheduleRun + 30*time.Second

// arrivalPatience is how long a case waits for the request it means to refuse to arrive:
// one run of a five-minute schedule and 30 seconds. It is waited for apart from the
// request's retries.
const arrivalPatience = scheduleRun + 30*time.Second

// pairing is what the run found out about pairing before any case.
type pairingState struct {
	ok       bool
	err      error
	exchange Exchange
}

// Run plays the console toward one connector: it serves the console, pairs, runs
// each group of the registry in order, and returns the report. A case that fails
// does not stop its group or a later one. Once ctx is cancelled, or standard input ends
// under a request to the author, no further case begins:
// the case in flight, whatever it returned, and every later case are reported not_run,
// and pairing that ctx cut short is not reported failed. An error is returned only when
// the run could not begin.
func Run(ctx context.Context, cfg Config, o Options) (Report, error) {
	if err := cfg.Normalise(); err != nil {
		return Report{}, err
	}
	if o.Registry == nil {
		o.Registry = Default
	}
	if o.Stderr == nil {
		o.Stderr = io.Discard
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	var kit *Kit
	if cfg.CADir != "" {
		var err error
		if kit, err = OpenKit(cfg.CADir, cfg.SystemRoots, o.Now()); err != nil {
			return Report{}, fmt.Errorf("--ca-dir: %w", err)
		}
	}
	co := ConsoleOptions{
		Transport: cfg.Transport, PublicURL: cfg.PublicURL, Listener: o.Listener,
		Listen: cfg.Listen, Now: o.Now(), Clock: o.Now,
	}
	if kit != nil {
		co.Authority = kit.Authority
	}
	console, err := NewConsole(co)
	if err != nil {
		return Report{}, err
	}
	defer func() { _ = console.Close() }() // the run is over; nothing waits on the answer
	if err := announceAuthority(console, kit, cfg, o.Stderr); err != nil {
		return Report{}, err
	}

	var in *bufio.Reader
	var cmdDriver *commandDriver
	if cfg.Driver != "" {
		// Every request goes to the program, and standard input is not read.
		cmdDriver = newCommandDriver(cfg.Driver, cfg.DriverTimeout)
	} else if o.Stdin != nil {
		in = bufio.NewReader(o.Stdin)
	}
	// Standard input that ends under a request stops the run as a signal does.
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	ended := &inputEnd{stop: stop, out: o.Stderr}
	t := &T{Ctx: ctx, Config: cfg, Console: console, Driver: o.Driver, retryPatience: o.retryPatience, keyAnswered: o.keyAnswered}
	t.drive = func(caseID string) Driver { return stdinDriver{in: in, out: o.Stderr, caseID: caseID, ended: ended} }
	if cmdDriver != nil {
		t.Driver = nil
		t.drive = func(caseID string) Driver { return cmdDriver.forCase(caseID) }
	}
	var secrets func() []string
	rep := Report{Release: Release, ProtocolVersion: v0_1.Version, Transport: cfg.Transport}
	rep.Revision, rep.RevisionModified = buildRevision(Release)
	// snapshot is the report as it stands, redacted: the secrets are those held now, so a
	// code shown for a later case is cut from the results of the cases before it too.
	snapshot := func() Report {
		r := rep
		r.Results = append([]Result(nil), rep.Results...)
		if m := console.Manifest(); m != nil {
			r.ConnectorVersion = m.ProtocolVersion
		}
		var held []string
		if secrets != nil {
			held = secrets()
		}
		held = append(held, keyForms(console.PrivateKey())...)
		for _, k := range console.RetiredKeys() {
			held = append(held, keyForms(k)...)
		}
		r.Redact(held...)
		r.running = !rep.ended
		r.Core = r.Verdict()
		return r
	}
	if o.Progress != nil {
		if err := o.Progress(snapshot()); err != nil {
			return Report{}, fmt.Errorf("--report: %w", err)
		}
	}
	var ps pairingState
	switch cfg.Transport {
	case Push:
		var codeIn io.Reader
		if in != nil {
			codeIn = in
		}
		codes, err := NewCodes(cfg.Code, codeIn, o.Stderr)
		if err != nil {
			return Report{}, fmt.Errorf("--code: %w", err)
		}
		if cmdDriver != nil {
			codes.show = func(ctx context.Context, caseID string) (string, error) {
				return cmdDriver.forCase(caseID).ShowCode(ctx)
			}
		}
		pusher, err := NewPusher(console, cfg.Address, o.Now)
		if err != nil {
			return Report{}, err
		}
		codes.ended = ended
		t.Push, t.Codes = pusher, codes
		ps = pairPush(ctx, console, pusher, codes)
		secrets = codes.Secrets
	case Pull:
		if cmdDriver != nil {
			// The code is given to the driver program on its standard input and shown
			// nowhere.
			if err := cmdDriver.forCase("pairing").GivePullCode(ctx, console.PullCode()); err != nil {
				if isCodeRefusal(err) {
					ps = pairingState{err: fmt.Errorf("the connector refused the pull code: %w", err)}
				} else {
					ps = pairingState{err: notGiven("", err)}
				}
			} else {
				ps = waitPull(ctx, console, cfg.PairTimeout)
			}
		} else {
			fmt.Fprintf(o.Stderr, "membcons-conformance: the pull code, for the connector's author to give it:\n%s\n", console.PullCode())
			ps = waitPull(ctx, console, cfg.PairTimeout)
		}
		secrets = func() []string {
			s := console.PullSecret()
			return append(console.Secrets(), s, pairing.ShowSecret(s), console.PullCode())
		}
	}

	if !ps.ok && ctx.Err() == nil {
		// Pairing is reported whatever the registry holds, so a connector that never
		// answered does not pass a run in which no case needs it.
		msg := "pairing did not succeed"
		if ps.err != nil {
			msg += ": " + ps.err.Error()
		}
		rep.Pairing = &Result{
			ID: "pairing", Outcome: Failed, Capability: string(ConnectorPairing),
			Message: msg, MessageSent: string(ps.exchange.Sent), AnswerReceived: string(ps.exchange.Received),
		}
		fmt.Fprintf(o.Stderr, "membcons-conformance: %s\n", msg)
	}
	end := func() {
		rep.ended = true
		rep.EndedAt = o.Now().UTC().Format(time.RFC3339)
	}
	warned := false
	cases := o.Registry.Cases()
	saidWhy := false
	for i, c := range cases {
		var res Result
		if ctx.Err() == nil {
			res = runCase(t, c, ps)
		}
		if ctx.Err() == nil {
			// The run goes on: res is the case's own.
		} else if why := ended.stopped(); why != nil && !saidWhy {
			// The case the run stopped at, or the first one where it stopped at pairing.
			saidWhy = true
			res = Result{ID: c.ID, Outcome: NotRun, Message: why.Error()}
		} else if res.ID == "" {
			res = Result{ID: c.ID, Outcome: NotRun, Message: "the run was stopped before the case began"}
		} else {
			// A case that returns once the run was stopped may have failed for that
			// reason alone, so it says nothing of the connector.
			res = Result{ID: c.ID, Outcome: NotRun, Message: "the run was stopped while the case ran"}
		}
		rep.Results = append(rep.Results, res)
		last := i == len(cases)-1
		if last {
			end()
		}
		// After a stop, the cases left are reported at once, and the file is written
		// again when the last of them is.
		if o.Progress != nil && (res.Outcome != NotRun || last) {
			if err := o.Progress(snapshot()); err != nil && !warned {
				warned = true
				fmt.Fprintf(o.Stderr, "membcons-conformance: --report: %v; the report is written again when the run ends\n", err)
			}
		}
	}
	if !rep.ended {
		end()
	}
	return snapshot(), nil
}

// buildRevision is the revision the suite was built from and whether its tree held
// changes, for a release that is "development"; a released suite is named by its release
// alone. The revision is the commit the build recorded (`vcs.revision`, written by `go build`
// in a checkout). Where the build recorded none, as `go run` and `go test` do not, and the
// main module's version is a pseudo-version, as `go install module@commit` leaves it, the
// revision is the twelve digits of the commit the pseudo-version names, and the tree held
// changes only when the version says `+dirty`. A build that recorded neither names none.
func buildRevision(release string) (string, *bool) {
	if release != "development" {
		return "", nil
	}
	info, ok := readBuildInfo()
	if !ok {
		return "", nil
	}
	var rev string
	var modified *bool
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			m := s.Value == "true"
			modified = &m
		}
	}
	if rev == "" {
		if r, dirty, ok := pseudoVersionRevision(info.Main.Version); ok {
			rev, modified = r, &dirty
		}
	}
	if rev == "" {
		return "", nil
	}
	return rev, modified
}

// pseudoVersion matches the end of a pseudo-version (golang.org/ref/mod, "Pseudo-versions"):
// a 14-digit UTC time, the first twelve digits of the commit's hash, and the build suffixes
// that follow, such as `+incompatible` and `+dirty`.
var pseudoVersion = regexp.MustCompile(`[-.][0-9]{14}-([0-9a-f]{12})((?:\+[A-Za-z]+)*)$`)

// pseudoVersionRevision reads the commit a pseudo-version names, and whether it says the
// tree held changes.
func pseudoVersionRevision(version string) (rev string, dirty, ok bool) {
	m := pseudoVersion.FindStringSubmatch(version)
	if m == nil {
		return "", false, false
	}
	return m[1], strings.Contains(m[2], "+dirty"), true
}

// readBuildInfo is debug.ReadBuildInfo; a test replaces it.
var readBuildInfo = debug.ReadBuildInfo

func announceAuthority(c *Console, kit *Kit, cfg Config, w io.Writer) error {
	if kit != nil {
		kit.Announce(w)
	} else {
		fmt.Fprintf(w, "membcons-conformance: trust this authority for this run alone:\n%s", c.Trusted.PEM)
	}
	if cfg.CAOut != "" {
		if err := os.WriteFile(cfg.CAOut, c.Trusted.PEM, 0o644); err != nil {
			return fmt.Errorf("--ca-out: %w", err)
		}
	}
	return nil
}

func pairPush(ctx context.Context, c *Console, p *Pusher, codes *Codes) pairingState {
	secret, err := codes.Live(ctx, "pairing")
	if err != nil {
		return pairingState{err: err}
	}
	res, err := p.Pair(ctx, secret)
	switch res.Status {
	case 0, http.StatusBadRequest, http.StatusTooManyRequests, http.StatusServiceUnavailable:
		// No answer came, or the call was refused at no cost (400) or deferred (429,
		// 503): the code is not spent.
	default:
		// The call was answered, with an outcome the suite knows or not: a proof
		// verified under it, the connector ended it, or the answer means not paired
		// and no further call is made with that code.
		codes.Ended()
	}
	return pairingState{ok: err == nil && res.Paired, err: err, exchange: res.Exchange}
}

func waitPull(ctx context.Context, c *Console, timeout time.Duration) pairingState {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := c.WaitPaired(ctx); err != nil {
		return pairingState{err: fmt.Errorf("no connector paired: %w", err)}
	}
	// A pull connector reads every record before it reads the feed, so a case that
	// offers an item at once would find the feed not yet read. The suite waits for the
	// first poll, for a few seconds, and goes on without one.
	c.Await(ctx, 5*time.Second, func(events []Event) bool {
		for _, e := range events {
			if strings.HasSuffix(e.Path, v0_1.PathFeed) {
				return true
			}
		}
		return false
	})
	return pairingState{ok: true}
}

// runCase takes one case: skipped for a class the manifest did not declare, failed
// when it needs a paired connector and pairing did not succeed, otherwise run. A
// panic is a failure of the case.
func runCase(t *T, c Case, ps pairingState) (res Result) {
	res = Result{ID: c.ID}
	if !c.NoPairing && !ps.ok {
		res.Outcome, res.Capability = Failed, string(c.Group)
		res.Message = "the case could not start because pairing did not succeed"
		if ps.err != nil {
			res.Message += ": " + ps.err.Error()
		}
		res.MessageSent, res.AnswerReceived = string(ps.exchange.Sent), string(ps.exchange.Received)
		return res
	}
	if c.Class != "" && !t.Declares(c.Class) {
		res.Outcome, res.Class = Skipped, c.Class
		// A manifest the console lost to a connection no connector announced on hides every
		// class: say so, so that the skip is not read as a connector that declares none.
		if cause := t.Console.NoManifestCause(); cause != "" {
			res.Message = "the console holds no manifest, because " + cause
		}
		return res
	}
	ct := *t
	ct.ID, ct.last = c.ID, nil
	var notes []string
	ct.caseNotes = &notes
	if ct.Driver == nil {
		if ct.drive != nil {
			ct.Driver = ct.drive(c.ID)
		} else {
			ct.Driver = stdinDriver{caseID: c.ID}
		}
	}
	awaitQuietBetweenCases(&ct)
	var err error
	func() {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("the case panicked: %v", r)
			}
		}()
		err = c.Run(&ct)
	}()
	if err == nil {
		res.Outcome = Passed
		res.Note = strings.Join(notes, " ")
		return res
	}
	if errors.Is(err, ErrNotApplicable) {
		res.Outcome, res.Message = Skipped, err.Error()
		return res
	}
	res.Outcome, res.Capability, res.Message = Failed, string(c.Group), err.Error()
	var f *Failure
	switch {
	case errors.As(err, &f):
		res.MessageSent, res.AnswerReceived = string(f.Sent), string(f.Received)
	case ct.last != nil:
		res.MessageSent, res.AnswerReceived = string(ct.last.Sent), string(ct.last.Received)
	}
	return res
}

// quietWithin and quietFor are how long the run waits for the connector to have nothing in
// flight before a case, and how long the console must have seen nothing begin or end.
const (
	quietWithin = 30 * time.Second
	quietFor    = 500 * time.Millisecond
)

// awaitQuietBetweenCases waits, before a case begins, until the connector's requests but its
// poll of the feed have ended and none began or ended for half a second. Cases count the
// requests a connector sends after they begin, and a request left over from the case before,
// from pairing or from a pairing again (a page of a read still being fetched, an announcement
// sent again, a refused request sent again after its wait) would be counted as the case's own
// and fail a connector that keeps its rule. The poll of the feed is left out: it is held open
// and never ends. A connector that does not go quiet within 30 seconds is not failed here:
// the case runs and judges what it sees, so that a connector that keeps sending cannot fail a
// case that does not concern it. The probe has no connector requests to wait for: its console
// holds none, and its wire answers each message before the next is sent.
func awaitQuietBetweenCases(t *T) {
	if t.probe != nil {
		return
	}
	t.Console.AwaitQuiet(t.Ctx, quietWithin, quietFor, v0_1.PathFeed)
}

// keyForms are the spellings a private key could appear in.
func keyForms(k ed25519.PrivateKey) []string {
	return []string{
		base64.RawURLEncoding.EncodeToString(k), base64.StdEncoding.EncodeToString(k),
		base64.RawURLEncoding.EncodeToString(k.Seed()), base64.StdEncoding.EncodeToString(k.Seed()),
		hex.EncodeToString(k), hex.EncodeToString(k.Seed()),
	}
}
