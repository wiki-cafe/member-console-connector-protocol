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
	"slices"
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
// try-other-access, replace-secret, lift-flag, make-admin, claim-identity, give-account, account-state,
// rename-account, share-things, look-at-things, sign-up and try-notice. A code goes to the program on its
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

// noneScanner reads the lines of what make-account printed, however much, and keeps only whether
// the last one that is not empty is exactly none: the output may hold a secret, and an old program may print more
// than any limit.
type noneScanner struct {
	line     []byte
	overlong bool
	none     bool
}

func (w *noneScanner) Write(p []byte) (int, error) {
	for _, b := range p {
		if b == '\n' {
			w.end()
			continue
		}
		if len(w.line) < 5 {
			w.line = append(w.line, b)
		} else {
			w.overlong = true
		}
	}
	return len(p), nil
}

// end closes the line being read: the last line that is not empty says whether the program printed
// none.
func (w *noneScanner) end() {
	text := strings.TrimSuffix(string(w.line), "\r")
	if w.overlong || text != "" {
		w.none = !w.overlong && text == AccountNone
	}
	w.line, w.overlong = w.line[:0], false
}

// call runs the program for one request and returns what it printed on standard output.
// stdin is the program's standard input, which is empty for every verb but give-code.
func (d *commandDriver) call(ctx context.Context, stdin, verb string, values ...string) (string, error) {
	// Only show-code, switch-off, count-held, try-access, try-sign-in, try-other-access,
	// replace-secret, lift-flag, make-admin, claim-identity, make-account, give-account,
	// account-state, rename-account, share-things, look-at-things, sign-up and try-notice,
	// eighteen verbs, print anything the suite reads; for every other verb
	// standard output goes to the null device, so that a program that prints, and a connector
	// it started that still holds the output, cost nothing.
	reads := verb == "show-code" || verb == "count-held" || verb == "try-access" || verb == "try-other-access" || verb == "try-sign-in" || verb == "replace-secret" || verb == "lift-flag" || verb == "make-admin" || verb == "claim-identity" || verb == "make-account" || verb == "give-account" || verb == "account-state" || verb == "switch-off" || verb == "rename-account" ||
		verb == "share-things" || verb == "look-at-things" || verb == "sign-up" || verb == "try-notice"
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
	scan := &noneScanner{}
	// make-account and switch-off are read only for a last line of none, however much they print.
	noneOnly := verb == "make-account" || verb == "switch-off"
	if noneOnly {
		cmd.Stdout = scan
	} else if reads {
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
	if noneOnly {
		if len(scan.line) > 0 {
			scan.end()
		}
		if scan.none {
			return AccountNone, nil
		}
		return "", nil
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

// CodeRefused says that give-code exited 4: the connector refused the code.
func (f *driverFailure) CodeRefused() bool { return f.refused }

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

// SwitchOffDirectly asks the program to turn the switch off in the application and reads
// what it printed: a last non-empty line that is exactly none says no act an administrator could
// do by hand reads as the switch being off; anything else, nothing included, says it is off.
func (d *commandDriver) SwitchOffDirectly(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	out, err := d.callAbout(ctx, "switch-off", r, email, key)
	if err != nil {
		return "", cannotRun(err)
	}
	if out == SwitchOffNone {
		return SwitchOffNone, nil
	}
	return SwitchedOff, nil
}

func (d *commandDriver) MakeAccount(ctx context.Context, r *v0_1.Recipient, email, key string) error {
	_, err := d.MakeAccountOrNone(ctx, r, email, key, nil)
	return err
}

// callAbout runs the program for a request about a recipient: the kind, the identifier, the email
// address, the key and what follows them, and then, for a person whose record carries a provider
// identity, the issuer and the subject, so that a program finds the account by them where the
// manifest declares oidc_subject and the email is empty.
func (d *commandDriver) callAbout(ctx context.Context, verb string, r *v0_1.Recipient, email, key string, tail ...string) (string, error) {
	values := append([]string{r.GetKind(), r.GetId(), email, key}, tail...)
	if o := ctxOIDC(ctx); o != nil && r.GetKind() == "person" {
		values = append(values, o.GetIss(), o.GetSub())
	}
	return d.call(ctx, "", verb, values...)
}

// identityValues are the values of make-account and give-account after the recipient: the email,
// the key, and where the manifest declares `oidc_subject` the issuer and the subject, so that a
// driver written for the email alone sees four.
func identityValues(r *v0_1.Recipient, email, key string, oidc *v0_1.OidcSubject) []string {
	v := []string{r.GetKind(), r.GetId(), email, key}
	if oidc != nil {
		v = append(v, oidc.GetIss(), oidc.GetSub())
	}
	return v
}

// MakeAccountOrNone asks the program to make the account by hand and reads what it printed: a
// last non-empty line that is exactly none says the connector's documentation names no field the application
// holds the identity in as its holder cannot set it; anything else, nothing included and however
// much, says the account is made.
func (d *commandDriver) MakeAccountOrNone(ctx context.Context, r *v0_1.Recipient, email, key string, oidc *v0_1.OidcSubject) (string, error) {
	out, err := d.call(ctx, "", "make-account", identityValues(r, email, key, oidc)...)
	if err != nil {
		return "", cannotRun(err)
	}
	if out == AccountNone {
		return AccountNone, nil
	}
	return AccountMade, nil
}

// GiveAccount asks the program to give an account to the recipient as the connector's
// documentation says an operator gives one, and reads one line, given, refused or none.
func (d *commandDriver) GiveAccount(ctx context.Context, r *v0_1.Recipient, email, key string, oidc *v0_1.OidcSubject) (string, error) {
	out, err := d.call(ctx, "", "give-account", identityValues(r, email, key, oidc)...)
	if err != nil {
		return "", cannotRun(err)
	}
	switch strings.TrimSuffix(strings.TrimSuffix(out, "\n"), "\r") {
	case AccountGiven:
		return AccountGiven, nil
	case AccountRefused:
		return AccountRefused, nil
	case AccountNone:
		return AccountNone, nil
	}
	lines := strings.Count(out, "\n")
	if out != "" && !strings.HasSuffix(out, "\n") {
		lines++
	}
	return "", fmt.Errorf("the case could not be run: the driver program printed %d bytes on %d lines for give-account, which asks for one line, given, refused or none", len(out), lines)
}

// ClaimIdentity asks the program to claim the address of a member as a stranger, and reads one
// line: claimed, or none where the application has no field the holder can set without answering
// a message.
func (d *commandDriver) ClaimIdentity(ctx context.Context, stranger *v0_1.Recipient, email, key string) (string, error) {
	out, err := d.call(ctx, "", "claim-identity", stranger.GetKind(), stranger.GetId(), email, key)
	if err != nil {
		return "", cannotRun(err)
	}
	switch got := strings.TrimSuffix(strings.TrimSuffix(out, "\n"), "\r"); got {
	case IdentityClaimed, IdentityClaimNone:
		return got, nil
	}
	// What the program printed instead may be a secret, so the report says how much it printed and
	// not what.
	lines := strings.Count(out, "\n")
	if out != "" && !strings.HasSuffix(out, "\n") {
		lines++
	}
	return "", fmt.Errorf("the case could not be run: the driver program printed %d bytes on %d lines for claim-identity, which asks for one line, claimed or none", len(out), lines)
}

func (d *commandDriver) CountHeld(ctx context.Context, r *v0_1.Recipient, email, key string) (int64, error) {
	out, err := d.callAbout(ctx, "count-held", r, email, key)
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
// reads one line, yes, no or none, the last where only a seat or role the switch gives refuses
// the person. A program that does not know the request, which exits 64, offers
// no such check, and the case then tries a fresh sign-in through TryAccess.
func (d *commandDriver) TrySignIn(ctx context.Context, r *v0_1.Recipient, email, key string) (bool, error) {
	out, err := d.callAbout(ctx, "try-sign-in", r, email, key)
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
	case "none":
		return false, ErrSignInNeedsTheSwitch
	}
	// What the program printed instead may be the secret it kept, so the report says how much
	// it printed and not what.
	lines := strings.Count(out, "\n")
	if out != "" && !strings.HasSuffix(out, "\n") {
		lines++
	}
	return false, fmt.Errorf("the case could not be run: the driver program printed %d bytes on %d lines for try-sign-in, which asks for one line, yes, no or none", len(out), lines)
}

// LiftFlag asks the program to take off the flag that disables the account, and reads one line,
// done or none. A program that does not know the request, which exits 64, leaves it out.
func (d *commandDriver) LiftFlag(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	out, err := d.callAbout(ctx, "lift-flag", r, email, key)
	if err != nil {
		var f *driverFailure
		if errors.As(err, &f) && f.unknown {
			return "", fmt.Errorf("%w: %w", ErrNoFlagLift, err)
		}
		return "", cannotRun(err)
	}
	switch got := strings.TrimSuffix(strings.TrimSuffix(out, "\n"), "\r"); got {
	case FlagLifted, FlagNone:
		return got, nil
	}
	lines := strings.Count(out, "\n")
	if out != "" && !strings.HasSuffix(out, "\n") {
		lines++
	}
	return "", fmt.Errorf("the case could not be run: the driver program printed %d bytes on %d lines for lift-flag, which asks for one line, done or none", len(out), lines)
}

// TryOtherAccess asks the program to try the act the key allows with each other way in it kept,
// and reads yes, no or none on one line, or one line for each way with its name and yes or no.
func (d *commandDriver) TryOtherAccess(ctx context.Context, r *v0_1.Recipient, email, key string) (map[string]bool, error) {
	out, err := d.callAbout(ctx, "try-other-access", r, email, key)
	if err != nil {
		return nil, cannotRun(err)
	}
	text := strings.TrimSuffix(strings.ReplaceAll(out, "\r\n", "\n"), "\n")
	if ways, ok := parseOtherWays(strings.Split(text, "\n")); ok {
		return ways, nil
	}
	// What the program printed instead may be the credential it kept, so the report says how
	// much it printed and not what.
	lines := strings.Count(out, "\n")
	if out != "" && !strings.HasSuffix(out, "\n") {
		lines++
	}
	return nil, fmt.Errorf("the case could not be run: the driver program printed %d bytes on %d lines for try-other-access, which asks for yes, no or none on one line, or one line for each way in with its name and yes or no", len(out), lines)
}

// AccountState asks the program what the application holds of the account it noted, and
// reads one line: gone, identified or anonymous.
func (d *commandDriver) AccountState(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	out, err := d.callAbout(ctx, "account-state", r, email, key)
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

// RenameAccount asks the program to rename the account it noted and reads one line: the name
// the account had, or none.
func (d *commandDriver) RenameAccount(ctx context.Context, r *v0_1.Recipient, email, key, name string) (string, error) {
	out, err := d.callAbout(ctx, "rename-account", r, email, key, name)
	if err != nil {
		return "", cannotRun(err)
	}
	was := strings.TrimSuffix(strings.TrimSuffix(out, "\n"), "\r")
	if was != "" && !strings.ContainsAny(was, "\r\n") {
		return was, nil
	}
	lines := strings.Count(out, "\n")
	if out != "" && !strings.HasSuffix(out, "\n") {
		lines++
	}
	return "", fmt.Errorf("the case could not be run: the driver program printed %d bytes on %d lines for rename-account, which asks for one line, the name the account had before or none", len(out), lines)
}

// ReplaceSecret asks the program to replace the account's own secret as the application's
// administrator or the person replaces it and keep the new one, and reads one line: done, or
// none when no act of the administrator or the person gives the account a secret the
// application accepts at sign-in.
func (d *commandDriver) ReplaceSecret(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	out, err := d.callAbout(ctx, "replace-secret", r, email, key)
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
	out, err := d.callAbout(ctx, "make-admin", r, email, key)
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
	_, err := d.callAbout(ctx, "open-access", r, email, key)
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
	out, err := d.callAbout(ctx, "try-access", r, email, key, mode)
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

// ShareThings asks the program to put a private thing and a shared one into an account, and
// reads one line, shared or none.
func (d *commandDriver) ShareThings(ctx context.Context, r *v0_1.Recipient, email, key string, other *v0_1.Recipient, otherEmail string) (string, error) {
	out, err := d.callAbout(ctx, "share-things", r, email, key, other.GetId(), otherEmail)
	if err != nil {
		return "", cannotRun(err)
	}
	return oneOf("share-things", out, ThingsShared, ThingsNone)
}

// LookAtThings asks the program to look at the two things and reads three lines, `private`, `shared` and
// `shared`, each followed by gone, closed or open.
func (d *commandDriver) LookAtThings(ctx context.Context, r *v0_1.Recipient, email, key string, other *v0_1.Recipient, otherEmail string) (string, string, string, error) {
	out, err := d.callAbout(ctx, "look-at-things", r, email, key, other.GetId(), otherEmail)
	if err != nil {
		return "", "", "", cannotRun(err)
	}
	lines := strings.Split(strings.TrimRight(strings.ReplaceAll(out, "\r\n", "\n"), "\n"), "\n")
	if len(lines) == 3 {
		private, okPrivate := strings.CutPrefix(lines[0], "private ")
		shared, okShared := strings.CutPrefix(lines[1], "shared ")
		linked, okLinked := strings.CutPrefix(lines[2], "linked ")
		states := []string{ThingGone, ThingClosed, ThingOpen}
		if okPrivate && okShared && okLinked && slices.Contains(states, private) && slices.Contains(states, shared) &&
			(linked == AnswerNone || slices.Contains(states, linked)) {
			return private, shared, linked, nil
		}
	}
	return "", "", "", fmt.Errorf("the case could not be run: the driver program printed %d bytes for look-at-things, which asks for three lines, private, shared and linked, each followed by gone, closed or open, and linked by none where there is no such link", len(out))
}

// SignUp asks the program to sign up as a stranger, and reads one line: yes, no or none.
func (d *commandDriver) SignUp(ctx context.Context, email, key string) (string, error) {
	out, err := d.call(ctx, "", "sign-up", email, key)
	if err != nil {
		return "", cannotRun(err)
	}
	return oneOf("sign-up", out, AnswerYes, AnswerNo, AnswerNone)
}

// TryNotice asks the program whether the application sends a notice, and reads one line: yes,
// no or none.
func (d *commandDriver) TryNotice(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	out, err := d.callAbout(ctx, "try-notice", r, email, key)
	if err != nil {
		return "", cannotRun(err)
	}
	return oneOf("try-notice", out, AnswerYes, AnswerNo, AnswerNone)
}

// oneOf reads the one line a verb asks for. What the program printed instead may be a secret,
// so the failure says how much it printed and not what.
func oneOf(verb, out string, words ...string) (string, error) {
	got := strings.TrimSuffix(strings.TrimSuffix(out, "\n"), "\r")
	if slices.Contains(words, got) {
		return got, nil
	}
	return "", fmt.Errorf("the case could not be run: the driver program printed %d bytes for %s, which asks for one line, %s", len(out), verb, strings.Join(words, " or "))
}
