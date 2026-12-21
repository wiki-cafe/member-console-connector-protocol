// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"membcons.dev/connector/protocol/v0_1"
)

// The exit statuses of a driver program, besides 0 for done.
const (
	// driverCannot says the program cannot do what was asked: the case fails, and says so.
	driverCannot = 3
	// driverRefused says, to give-code alone, that the connector refused the code before it
	// made any call.
	driverRefused = 4
	// driverUnknown says the program does not know the request.
	driverUnknown = 64
)

// The sizes a driver program's output is held to: the tail of its standard error that a
// failure reports, and the most the suite reads of standard output, which holds one line.
const (
	driverStderrKept = 2048
	// driverStderrScrubbed is how much of the end of standard error is held to have the
	// secrets taken out of it before the tail is cut.
	driverStderrScrubbed = 16384
	driverStdoutMax      = 4096
	// driverWaitDelay is how long the suite waits for a program's output to close once the
	// program has exited or been killed. A program that started the connector and left it
	// holding the pipes would otherwise keep the suite waiting for as long as the connector
	// runs.
	driverWaitDelay = 2 * time.Second
)

// DefaultDriverTimeout is how long a request to the driver program may take unless
// --driver-timeout says otherwise.
const DefaultDriverTimeout = 5 * time.Minute

// commandDriver sends each request to a program, run once per request without a shell:
//
//	program VERB [-- VALUE...]
//
// The verbs are restart, lose-store, give-code, show-code, refuse-entry, allow-entries,
// switch-off, make-account, count-held, open-access, try-access, try-sign-in,
// try-other-access, replace-secret, make-admin and account-state. A code goes to the program on its
// standard input, one line,
// and never in its arguments, which other processes can read. The program exits 0 when
// it did what was asked, 3 when it cannot, 4 when the connector refused the code (give-code
// alone) and 64 when it does not know the verb; any other status is a failure of the
// request. MEMBCONS_CASE in its environment names the case that asks.
type commandDriver struct {
	program string
	timeout time.Duration
	caseID  string
	// secrets collects every code given to the program, so that its standard error leaves
	// them out of a failure's message. It is shared by the drivers of all cases.
	secrets *driverSecrets
}

type driverSecrets struct {
	mu   sync.Mutex
	held []string
}

func (s *driverSecrets) add(forms ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range forms {
		if f = strings.TrimSpace(f); f != "" {
			s.held = append(s.held, f)
		}
	}
}

// cut replaces every held form in text with a marker, whatever the letter case.
func (s *driverSecrets) cut(text string) string {
	s.mu.Lock()
	held := append([]string(nil), s.held...)
	s.mu.Unlock()
	if len(held) == 0 {
		return text
	}
	quoted := make([]string, len(held))
	for i, h := range held {
		quoted[i] = regexp.QuoteMeta(h)
	}
	return regexp.MustCompile("(?i)"+strings.Join(quoted, "|")).ReplaceAllString(text, "[redacted]")
}

// newCommandDriver returns the driver of a run; forCase gives each case its own.
func newCommandDriver(program string, timeout time.Duration) *commandDriver {
	if timeout <= 0 {
		timeout = DefaultDriverTimeout
	}
	return &commandDriver{program: program, timeout: timeout, secrets: &driverSecrets{}}
}

func (d *commandDriver) forCase(id string) *commandDriver {
	c := *d
	c.caseID = id
	return &c
}

// tailWriter keeps the end of what is written to it, with the secrets left out. It holds
// the last driverStderrScrubbed bytes, which is far more than the tail it reports, and
// scrubs those before it cuts the tail: a code that straddles the cut is whole in what is
// scrubbed, and no part of it is left in the tail.
type tailWriter struct {
	max   int
	buf   []byte
	cut   bool
	scrub func(string) string
}

func (w *tailWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	if keep := driverStderrScrubbed; len(w.buf) > 2*keep {
		w.buf = append([]byte(nil), w.buf[len(w.buf)-keep:]...)
		w.cut = true
	}
	return len(p), nil
}

func (w *tailWriter) String() string {
	b := w.buf
	cut := w.cut
	if len(b) > driverStderrScrubbed {
		b, cut = b[len(b)-driverStderrScrubbed:], true
	}
	s := strings.ToValidUTF8(string(b), "")
	if w.scrub != nil {
		s = w.scrub(s)
	}
	s = strings.TrimSpace(s)
	if len(s) > w.max {
		s, cut = s[len(s)-w.max:], true
		// The cut fell inside a line: that line is dropped, so that what is left starts at a
		// line's beginning.
		if i := strings.IndexByte(s, '\n'); i >= 0 {
			s = s[i+1:]
		}
		s = strings.ToValidUTF8(s, "")
	}
	if cut {
		s = "..." + s
	}
	return s
}

// headWriter keeps the first max bytes written to it and counts the rest as too much.
type headWriter struct {
	max  int
	buf  bytes.Buffer
	over bool
}

func (w *headWriter) Write(p []byte) (int, error) {
	if room := w.max - w.buf.Len(); len(p) > room {
		w.buf.Write(p[:max(room, 0)])
		w.over = true
	} else {
		w.buf.Write(p)
	}
	return len(p), nil
}

// call runs the program for one request and returns what it printed on standard output.
// stdin is the program's standard input, which is empty for every verb but give-code.
func (d *commandDriver) call(ctx context.Context, stdin, verb string, values ...string) (string, error) {
	// Only show-code, count-held, try-access, try-sign-in, try-other-access, replace-secret,
	// make-admin and account-state, eight verbs, print anything the suite reads; for every other verb
	// standard output goes to the null device, so that a program that prints, and a connector
	// it started that still holds the output, cost nothing.
	reads := verb == "show-code" || verb == "count-held" || verb == "try-access" || verb == "try-other-access" || verb == "try-sign-in" || verb == "replace-secret" || verb == "make-admin" || verb == "account-state"
	argv := []string{verb}
	if len(values) > 0 {
		argv = append(argv, "--")
		argv = append(argv, values...)
	}
	rctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	cmd := exec.CommandContext(rctx, d.program, argv...)
	cmd.Env = append(os.Environ(), "MEMBCONS_CASE="+d.caseID)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	stdout, stderr := &headWriter{max: driverStdoutMax}, &tailWriter{max: driverStderrKept, scrub: d.secrets.cut}
	if reads {
		cmd.Stdout = stdout
	}
	cmd.Stderr = stderr
	cmd.WaitDelay = driverWaitDelay
	err := cmd.Run()

	fail := func(msg string) *driverFailure {
		if s := stderr.String(); s != "" {
			msg += "; it wrote on standard error:\n" + s
		}
		return &driverFailure{msg: d.secrets.cut(msg)}
	}
	say := func(format string, args ...any) *driverFailure {
		return fail("the driver program " + fmt.Sprintf(format, args...))
	}
	if err != nil && ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil && rctx.Err() != nil {
		// A program that returned in time is not reported as killed, however long its
		// request took to be read.
		return "", say("did not return from %q within %v and was killed; what it had started may still be running", verb, d.timeout)
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.Is(err, exec.ErrWaitDelay):
		// The program exited 0 and left a process holding its output, as a program does
		// that starts the connector without redirecting the connector's output. What the
		// program wrote before then is what it said.
	case errors.As(err, &exit):
		code := exit.ExitCode()
		switch {
		case code == driverCannot:
			f := say("cannot do what %q asks (exit status %d)", verb, code)
			f.cannot = true
			return "", f
		case code == driverRefused && verb == "give-code":
			// The case's own words say that the connector refused the code.
			f := say("exited %d on %q", code, verb)
			f.refused = true
			return "", f
		case code == driverUnknown:
			f := say("does not know the request %q (exit status %d)", verb, code)
			f.unknown = true
			return "", f
		case code < 0:
			return "", say("was ended by a signal on %q: %v", verb, exit)
		default:
			return "", say("failed on %q: exit status %d", verb, code)
		}
	default:
		return "", say("could not be run: %v", err)
	}
	if reads && stdout.over {
		return "", say("wrote more than %d bytes on standard output for %q", driverStdoutMax, verb)
	}
	return stdout.buf.String(), nil
}

// driverFailure is a request the program did not carry out. cannot is set for its exit
// status 3, refused for 4 on give-code and unknown for 64.
type driverFailure struct {
	msg                      string
	cannot, refused, unknown bool
}

func (f *driverFailure) Error() string { return f.msg }

// cannotRun words a failure that says the driver cannot do what was asked as a case that
// could not be run, as the answer `skip` on standard input is.
func cannotRun(err error) error {
	var f *driverFailure
	if errors.As(err, &f) && f.cannot {
		return fmt.Errorf("the case could not be run: %w", err)
	}
	return err
}

func (d *commandDriver) Restart(ctx context.Context) error {
	_, err := d.call(ctx, "", "restart")
	return cannotRun(err)
}

func (d *commandDriver) LoseStore(ctx context.Context) error {
	_, err := d.call(ctx, "", "lose-store")
	return cannotRun(err)
}

// GivePullCode gives the program the code on its standard input.
func (d *commandDriver) GivePullCode(ctx context.Context, code string) error {
	// The code goes as one line: a line break at its end is the line's own, which the
	// connector's author's program reads away, and one inside it cannot be given.
	code = strings.TrimRight(code, "\r\n")
	if strings.ContainsAny(code, "\r\n") {
		return errors.New("the code holds a line break and cannot be given on one line")
	}
	d.secrets.add(code, strings.Join(strings.Fields(code), ""))
	// The members of the code's fragment, the secret among them, in the spellings it is
	// shown and entered in.
	for _, part := range strings.FieldsFunc(code, func(r rune) bool { return r == '#' || r == '&' || r == '?' }) {
		if i := strings.Index(part, "="); i >= 0 {
			v := part[i+1:]
			d.secrets.add(v, strings.ReplaceAll(v, "-", ""))
		}
	}
	_, err := d.call(ctx, code+"\n", "give-code")
	return cannotRun(err)
}

// ShowCode asks the program for the code a push connector shows now.
func (d *commandDriver) ShowCode(ctx context.Context) (string, error) {
	out, err := d.call(ctx, "", "show-code")
	if err != nil {
		return "", cannotRun(err)
	}
	line := strings.TrimSpace(out)
	if line == "" || strings.ContainsAny(line, "\r\n") {
		return "", errors.New("the driver program printed no single line for show-code, which asks for the code the connector shows now")
	}
	// The code is secret as every code the suite gives is: what the program writes on
	// standard error later leaves it out.
	d.secrets.add(line, strings.ReplaceAll(line, "-", ""))
	return line, nil
}

func (d *commandDriver) RefuseEntry(ctx context.Context, key string) error {
	_, err := d.call(ctx, "", "refuse-entry", key)
	return cannotRun(err)
}

func (d *commandDriver) AllowEntries(ctx context.Context) error {
	_, err := d.call(ctx, "", "allow-entries")
	return cannotRun(err)
}

func (d *commandDriver) SwitchOffDirectly(ctx context.Context, r *v0_1.Recipient, email, key string) error {
	_, err := d.call(ctx, "", "switch-off", r.GetKind(), r.GetId(), email, key)
	return cannotRun(err)
}

func (d *commandDriver) MakeAccount(ctx context.Context, r *v0_1.Recipient, email, key string) error {
	_, err := d.call(ctx, "", "make-account", r.GetKind(), r.GetId(), email, key)
	return cannotRun(err)
}

func (d *commandDriver) CountHeld(ctx context.Context, r *v0_1.Recipient, email, key string) (int64, error) {
	out, err := d.call(ctx, "", "count-held", r.GetKind(), r.GetId(), email, key)
	if err != nil {
		return 0, cannotRun(err)
	}
	line := strings.TrimSuffix(strings.TrimSuffix(out, "\n"), "\r")
	n, perr := strconv.ParseUint(line, 10, 63)
	if perr != nil || line == "" || strings.TrimLeft(line, "0123456789") != "" {
		shown := line
		if len(shown) > 80 {
			shown = shown[:80] + "..."
		}
		return 0, errors.New(d.secrets.cut(fmt.Sprintf("the case could not be run: the driver program printed %q for count-held, which asks for one line holding a whole number", shown)))
	}
	return int64(n), nil
}

// TrySignIn asks the program to sign in anew with the secret it kept and nothing else, and
// reads one line, yes or no. A program that does not know the request, which exits 64, offers
// no such check, and the case then tries a fresh sign-in through TryAccess.
func (d *commandDriver) TrySignIn(ctx context.Context, r *v0_1.Recipient, email, key string) (bool, error) {
	out, err := d.call(ctx, "", "try-sign-in", r.GetKind(), r.GetId(), email, key)
	if err != nil {
		var f *driverFailure
		if errors.As(err, &f) && f.unknown {
			return false, fmt.Errorf("%w: %w", ErrNoSignInCheck, err)
		}
		return false, cannotRun(err)
	}
	switch strings.TrimSuffix(strings.TrimSuffix(out, "\n"), "\r") {
	case "yes":
		return true, nil
	case "no":
		return false, nil
	}
	// What the program printed instead may be the secret it kept, so the report says how much
	// it printed and not what.
	lines := strings.Count(out, "\n")
	if out != "" && !strings.HasSuffix(out, "\n") {
		lines++
	}
	return false, fmt.Errorf("the case could not be run: the driver program printed %d bytes on %d lines for try-sign-in, which asks for one line, yes or no", len(out), lines)
}

// TryOtherAccess asks the program to try the act the key allows with the other way in it
// kept, and reads one line: yes, no or none.
func (d *commandDriver) TryOtherAccess(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	out, err := d.call(ctx, "", "try-other-access", r.GetKind(), r.GetId(), email, key)
	if err != nil {
		return "", cannotRun(err)
	}
	switch got := strings.TrimSuffix(strings.TrimSuffix(out, "\n"), "\r"); got {
	case OtherWorked, OtherRefused, OtherNone:
		return got, nil
	}
	// What the program printed instead may be the credential it kept, so the report says how
	// much it printed and not what.
	lines := strings.Count(out, "\n")
	if out != "" && !strings.HasSuffix(out, "\n") {
		lines++
	}
	return "", fmt.Errorf("the case could not be run: the driver program printed %d bytes on %d lines for try-other-access, which asks for one line, yes, no or none", len(out), lines)
}

// AccountState asks the program what the application holds of the account it noted, and
// reads one line: gone, identified or anonymous.
func (d *commandDriver) AccountState(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	out, err := d.call(ctx, "", "account-state", r.GetKind(), r.GetId(), email, key)
	if err != nil {
		return "", cannotRun(err)
	}
	switch got := strings.TrimSuffix(strings.TrimSuffix(out, "\n"), "\r"); got {
	case AccountGone, AccountIdentified, AccountAnonymous:
		return got, nil
	}
	shown := strings.TrimSpace(out)
	if len(shown) > 80 {
		shown = shown[:80] + "..."
	}
	return "", errors.New(d.secrets.cut(fmt.Sprintf("the case could not be run: the driver program printed %q for account-state, which asks for one line, gone, identified or anonymous", shown)))
}

// ReplaceSecret asks the program to replace the account's own secret as the application's
// administrator or the person replaces it and keep the new one, and reads one line: done, or
// none when no act of the administrator or the person gives the account a secret the
// application accepts at sign-in.
func (d *commandDriver) ReplaceSecret(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	out, err := d.call(ctx, "", "replace-secret", r.GetKind(), r.GetId(), email, key)
	if err != nil {
		return "", cannotRun(err)
	}
	switch got := strings.TrimSuffix(strings.TrimSuffix(out, "\n"), "\r"); got {
	case SecretReplaced, SecretNone:
		return got, nil
	}
	// What the program printed instead may be the secret it set, so the report says how much
	// it printed and not what.
	lines := strings.Count(out, "\n")
	if out != "" && !strings.HasSuffix(out, "\n") {
		lines++
	}
	return "", fmt.Errorf("the case could not be run: the driver program printed %d bytes on %d lines for replace-secret, which asks for one line, done or none", len(out), lines)
}

// MakeAdmin asks the program to give the account the role of an administrator of the
// application, and reads one line: made, or none when the application has no such role or the
// recipient's account cannot hold it.
func (d *commandDriver) MakeAdmin(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	out, err := d.call(ctx, "", "make-admin", r.GetKind(), r.GetId(), email, key)
	if err != nil {
		return "", cannotRun(err)
	}
	switch got := strings.TrimSuffix(strings.TrimSuffix(out, "\n"), "\r"); got {
	case AdminMade, AdminNone:
		return got, nil
	}
	shown := strings.TrimSpace(out)
	if len(shown) > 80 {
		shown = shown[:80] + "..."
	}
	return "", errors.New(d.secrets.cut(fmt.Sprintf("the case could not be run: the driver program printed %q for make-admin, which asks for one line, made or none", shown)))
}

func (d *commandDriver) OpenAccess(ctx context.Context, r *v0_1.Recipient, email, key string) error {
	_, err := d.call(ctx, "", "open-access", r.GetKind(), r.GetId(), email, key)
	return cannotRun(err)
}

// TryAccess asks the program to try the act the key allows, with the credential it kept
// (mode kept) or by a fresh sign-in with the secret it kept (mode fresh), and reads one
// line, yes or no.
func (d *commandDriver) TryAccess(ctx context.Context, r *v0_1.Recipient, email, key string, fresh bool) (bool, error) {
	mode := "kept"
	if fresh {
		mode = "fresh"
	}
	out, err := d.call(ctx, "", "try-access", r.GetKind(), r.GetId(), email, key, mode)
	if err != nil {
		return false, cannotRun(err)
	}
	switch strings.TrimSuffix(strings.TrimSuffix(out, "\n"), "\r") {
	case "yes":
		return true, nil
	case "no":
		return false, nil
	}
	// What the program printed instead may be the credential it kept, so the report says
	// how much it printed and not what.
	lines := strings.Count(out, "\n")
	if out != "" && !strings.HasSuffix(out, "\n") {
		lines++
	}
	return false, fmt.Errorf("the case could not be run: the driver program printed %d bytes on %d lines for try-access, which asks for one line, yes or no", len(out), lines)
}
