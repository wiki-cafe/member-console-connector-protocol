// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"membcons.dev/connector/protocol/v0_1"
)

// recorder is a driver program that writes what it was given to files beside it and then
// does what the files `exit`, `out` and `err` say: it prints out on standard output, err
// on standard error and exits with the status.
const recorder = `#!/bin/sh
d=$(dirname "$0")
verb=$1
{ echo "case=$MEMBCONS_CASE"; for a in "$@"; do echo "arg=$a"; done; } > "$d/argv-$verb"
cat > "$d/stdin-$verb"
[ -f "$d/out" ] && cat "$d/out"
[ -f "$d/err" ] && cat "$d/err" >&2
exit $(cat "$d/exit" 2>/dev/null || echo 0)
`

func needSh(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the driver scripts are POSIX sh")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
}

// script writes a driver program into a new directory and returns its path.
func script(t *testing.T, body string) (dir, path string) {
	t.Helper()
	needSh(t)
	dir = t.TempDir()
	path = filepath.Join(dir, "driver.sh")
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, path
}

func put(t *testing.T, dir, name, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("the driver left no %s: %v", name, err)
	}
	return string(b)
}

func recorded(t *testing.T) (*commandDriver, string) {
	dir, path := script(t, recorder)
	d := newCommandDriver(path, 20*time.Second).forCase("some-group/some-case")
	return d, dir
}

// Each request is one run of the program without a shell: the verb, then `--` and the
// values when there are any, each value as its own argument and an empty one kept; the
// case's identifier is in the environment; standard input is empty but for a code.
func TestEachRequestIsOneRunOfTheProgramWithItsVerbAndValues(t *testing.T) {
	ctx := context.Background()
	r := &v0_1.Recipient{Kind: "person", Id: "a person"}
	const code = "https://localhost:8443/console#k=SECRETSECRET"
	for _, tc := range []struct {
		verb string
		run  func(d *commandDriver) error
		args string
		in   string
	}{
		{"restart", func(d *commandDriver) error { return d.Restart(ctx) }, "arg=restart\n", ""},
		{"lose-store", func(d *commandDriver) error { return d.LoseStore(ctx) }, "arg=lose-store\n", ""},
		{"give-code", func(d *commandDriver) error { return d.GivePullCode(ctx, code) }, "arg=give-code\n", code + "\n"},
		{"refuse-entry", func(d *commandDriver) error { return d.RefuseEntry(ctx, "app_sites") }, "arg=refuse-entry\narg=--\narg=app_sites\n", ""},
		{"allow-entries", func(d *commandDriver) error { return d.AllowEntries(ctx) }, "arg=allow-entries\n", ""},
		{"switch-off", func(d *commandDriver) error { _, err := d.SwitchOffDirectly(ctx, r, "", "app_editing"); return err },
			"arg=switch-off\narg=--\narg=person\narg=a person\narg=\narg=app_editing\n", ""},
		{"make-account", func(d *commandDriver) error {
			return d.MakeAccount(ctx, r, "p@x.invalid", "app_editing")
		},
			"arg=make-account\narg=--\narg=person\narg=a person\narg=p@x.invalid\narg=app_editing\n", ""},
		{"open-access", func(d *commandDriver) error { return d.OpenAccess(ctx, r, "p@x.invalid", "app_editing") },
			"arg=open-access\narg=--\narg=person\narg=a person\narg=p@x.invalid\narg=app_editing\n", ""},
	} {
		t.Run(tc.verb, func(t *testing.T) {
			d, dir := recorded(t)
			if err := tc.run(d); err != nil {
				t.Fatal(err)
			}
			if got, want := read(t, dir, "argv-"+tc.verb), "case=some-group/some-case\n"+tc.args; got != want {
				t.Errorf("the program was run with\n%s\nwant\n%s", got, want)
			}
			if got := read(t, dir, "stdin-"+tc.verb); got != tc.in {
				t.Errorf("standard input was %q, want %q", got, tc.in)
			}
		})
	}
	t.Run("give-account", func(t *testing.T) {
		d, dir := recorded(t)
		put(t, dir, "out", "given\n")
		if got, err := d.GiveAccount(ctx, r, "p@x.invalid", "app_editing", nil); err != nil || got != AccountGiven {
			t.Fatal(got, err)
		}
		if got, want := read(t, dir, "argv-give-account"), "case=some-group/some-case\narg=give-account\narg=--\narg=person\narg=a person\narg=p@x.invalid\narg=app_editing\n"; got != want {
			t.Errorf("the program was run with\n%s\nwant\n%s", got, want)
		}
	})
	// A manifest that declares oidc_subject adds the issuer and the subject to make-account and
	// give-account after the key, and one that does not leaves the four values as they were.
	for _, verb := range []string{"make-account", "give-account"} {
		t.Run(verb+" with a provider identity", func(t *testing.T) {
			d, dir := recorded(t)
			put(t, dir, "out", "given\n")
			oidc := &v0_1.OidcSubject{Iss: "https://idp.example", Sub: "s-1"}
			var err error
			if verb == "make-account" {
				_, err = d.MakeAccountOrNone(ctx, r, "", "app_editing", oidc)
			} else {
				_, err = d.GiveAccount(ctx, r, "", "app_editing", oidc)
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, want := read(t, dir, "argv-"+verb), "case=some-group/some-case\narg="+verb+"\narg=--\narg=person\narg=a person\narg=\narg=app_editing\narg=https://idp.example\narg=s-1\n"; got != want {
				t.Errorf("the program was run with\n%s\nwant\n%s", got, want)
			}
		})
	}
	t.Run("count-held", func(t *testing.T) {
		d, dir := recorded(t)
		put(t, dir, "out", "2\n")
		n, err := d.CountHeld(ctx, r, "p@x.invalid", "app_editing")
		if err != nil || n != 2 {
			t.Fatalf("CountHeld = %d, %v", n, err)
		}
		if got, want := read(t, dir, "argv-count-held"), "case=some-group/some-case\narg=count-held\narg=--\narg=person\narg=a person\narg=p@x.invalid\narg=app_editing\n"; got != want {
			t.Errorf("the program was run with\n%s\nwant\n%s", got, want)
		}
	})
	for _, tc := range []struct {
		fresh bool
		mode  string
		out   string
		want  bool
	}{{false, "kept", "yes\n", true}, {true, "fresh", "no\n", false}} {
		t.Run("try-access "+tc.mode, func(t *testing.T) {
			d, dir := recorded(t)
			put(t, dir, "out", tc.out)
			got, err := d.TryAccess(ctx, r, "p@x.invalid", "app_editing", tc.fresh)
			if err != nil || got != tc.want {
				t.Fatalf("TryAccess = %v, %v", got, err)
			}
			if got, want := read(t, dir, "argv-try-access"), "case=some-group/some-case\narg=try-access\narg=--\narg=person\narg=a person\narg=p@x.invalid\narg=app_editing\narg="+tc.mode+"\n"; got != want {
				t.Errorf("the program was run with\n%s\nwant\n%s", got, want)
			}
		})
	}
	t.Run("try-access prints something else", func(t *testing.T) {
		for _, out := range []string{"", "maybe\n", "yes\nno\n", "YES\n", "1\n"} {
			d, dir := recorded(t)
			put(t, dir, "out", out)
			_, err := d.TryAccess(ctx, r, "e", "k", false)
			if err == nil || !strings.Contains(err.Error(), "could not be run") || errors.Is(err, ErrNotApplicable) {
				t.Errorf("%q: TryAccess = %v", out, err)
			}
		}
	})
	// What the program printed may be the credential it kept: the report holds how much it
	// printed and never what.
	t.Run("try-access shows none of what it printed", func(t *testing.T) {
		d, dir := recorded(t)
		put(t, dir, "out", "session-4f9ac0e1d2b3\nsecret-77aa\n")
		_, err := d.TryAccess(ctx, r, "e", "k", false)
		if err == nil || strings.Contains(err.Error(), "session-") || strings.Contains(err.Error(), "secret-") || strings.Contains(err.Error(), "4f9ac0e1") {
			t.Fatalf("TryAccess = %v", err)
		}
		if !strings.Contains(err.Error(), "printed 33 bytes on 2 lines") {
			t.Errorf("the failure does not say how much was printed: %v", err)
		}
	})
	t.Run("show-code", func(t *testing.T) {
		d, dir := recorded(t)
		put(t, dir, "out", "AB0CD-1GHJK\n")
		got, err := d.ShowCode(ctx)
		if err != nil || got != "AB0CD-1GHJK" {
			t.Fatalf("ShowCode = %q, %v", got, err)
		}
		if got, want := read(t, dir, "argv-show-code"), "case=some-group/some-case\narg=show-code\n"; got != want {
			t.Errorf("the program was run with\n%s\nwant\n%s", got, want)
		}
	})
}

// The program's exit status says what happened: 3 is that it cannot, which fails the case
// as a line that starts with skip does; 4 is a refused code, for give-code alone; 64 is a
// verb it does not know, which the failure names; anything else fails the case, with the
// program's standard error in it.
func TestTheProgramsExitStatusSaysWhatHappened(t *testing.T) {
	ctx := context.Background()
	r := &v0_1.Recipient{Kind: "person", Id: "p"}
	requests := map[string]func(d *commandDriver) error{
		"restart":       func(d *commandDriver) error { return d.Restart(ctx) },
		"lose-store":    func(d *commandDriver) error { return d.LoseStore(ctx) },
		"give-code":     func(d *commandDriver) error { return d.GivePullCode(ctx, "https://h#k=AB0CD1GHJK") },
		"refuse-entry":  func(d *commandDriver) error { return d.RefuseEntry(ctx, "k") },
		"allow-entries": func(d *commandDriver) error { return d.AllowEntries(ctx) },
		"switch-off":    func(d *commandDriver) error { _, err := d.SwitchOffDirectly(ctx, r, "e", "k"); return err },
		"make-account":  func(d *commandDriver) error { return d.MakeAccount(ctx, r, "e", "k") },
		"give-account":  func(d *commandDriver) error { _, err := d.GiveAccount(ctx, r, "e", "k", nil); return err },
		"count-held":    func(d *commandDriver) error { _, err := d.CountHeld(ctx, r, "e", "k"); return err },
		"open-access":   func(d *commandDriver) error { return d.OpenAccess(ctx, r, "e", "k") },
		"try-access":    func(d *commandDriver) error { _, err := d.TryAccess(ctx, r, "e", "k", true); return err },
		"try-sign-in":   func(d *commandDriver) error { _, err := d.TrySignIn(ctx, r, "e", "k"); return err },
		"show-code":     func(d *commandDriver) error { _, err := d.ShowCode(ctx); return err },
	}
	for verb, run := range requests {
		t.Run(verb, func(t *testing.T) {
			d, dir := recorded(t)
			put(t, dir, "out", map[bool]string{true: "yes\n", false: "1\n"}[verb == "try-access" || verb == "try-sign-in"])
			if verb == "give-account" {
				put(t, dir, "out", "given\n")
			}
			if err := run(d); err != nil {
				t.Fatalf("exit 0: %v", err)
			}

			put(t, dir, "exit", "3")
			put(t, dir, "err", "no way to do that here\n")
			err := run(d)
			if err == nil || !strings.Contains(err.Error(), "cannot do what") || !strings.Contains(err.Error(), "no way to do that here") {
				t.Errorf("exit 3: %v", err)
			}
			if err == nil || !strings.HasPrefix(err.Error(), "the case could not be run") {
				t.Errorf("exit 3 is not worded as a case that could not be run: %v", err)
			}
			if errors.Is(err, ErrNotApplicable) {
				t.Errorf("exit 3 skips the case: %v", err)
			}

			put(t, dir, "exit", "4")
			err = run(d)
			var df *driverFailure
			isRefusal := errors.As(err, &df) && df.refused
			if verb == "give-code" {
				// The case's own words say the connector refused the code; the driver's say
				// what the program did.
				if err == nil || !isRefusal || !strings.Contains(err.Error(), "exited 4") || strings.Contains(err.Error(), "refused") {
					t.Errorf("exit 4 of give-code: %v", err)
				}
			} else if err == nil || isRefusal {
				t.Errorf("exit 4 of %s: %v", verb, err)
			}

			put(t, dir, "exit", "64")
			if err := run(d); err == nil || !strings.Contains(err.Error(), `"`+verb+`"`) || !strings.Contains(err.Error(), "does not know") {
				t.Errorf("exit 64 does not name the verb: %v", err)
			}

			put(t, dir, "exit", "9")
			if err := run(d); err == nil || !strings.Contains(err.Error(), "exit status 9") || !strings.Contains(err.Error(), "no way to do that here") {
				t.Errorf("exit 9: %v", err)
			}
		})
	}
}

// The count is one line that holds a whole number of 0 or more, and nothing else.
func TestACountThatIsNotOneWholeNumberFailsTheCase(t *testing.T) {
	r := &v0_1.Recipient{Kind: "person", Id: "p"}
	for _, tc := range []struct {
		out  string
		want int64
		ok   bool
	}{
		{"0\n", 0, true}, {"12\n", 12, true}, {"3", 3, true}, {"3\r\n", 3, true}, {"007\n", 7, true},
		{"", 0, false}, {"\n", 0, false}, {"two\n", 0, false}, {"-1\n", 0, false}, {"+1\n", 0, false}, {"1.5\n", 0, false},
		{"1 2\n", 0, false}, {" 1\n", 0, false}, {"1\n2\n", 0, false}, {"1\n\n", 0, false},
		{"99999999999999999999\n", 0, false}, {"3 things\n", 0, false},
	} {
		d, dir := recorded(t)
		put(t, dir, "out", tc.out)
		got, err := d.CountHeld(context.Background(), r, "e", "k")
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("%q: %d, %v", tc.out, got, err)
		}
		if err != nil && (errors.Is(err, ErrNotApplicable) || !strings.HasPrefix(err.Error(), "the case could not be run")) {
			t.Errorf("%q: %v", tc.out, err)
		}
	}
}

// replace-secret answers done or none, on one line; anything else may be the secret it set and
// is left out of the failure.
func TestAReplaceSecretThatPrintsNeitherDoneNorNoneFailsTheCase(t *testing.T) {
	r := &v0_1.Recipient{Kind: "person", Id: "p"}
	for _, tc := range []struct {
		out  string
		want string
		ok   bool
	}{
		{"done\n", SecretReplaced, true}, {"none\n", SecretNone, true}, {"done", SecretReplaced, true}, {"none\r\n", SecretNone, true},
		{"", "", false}, {"\n", "", false}, {"set\n", "", false}, {"hunter2\n", "", false}, {"done\nnone\n", "", false},
	} {
		d, dir := recorded(t)
		put(t, dir, "out", tc.out)
		got, err := d.ReplaceSecret(context.Background(), r, "e", "k")
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("%q: %q, %v", tc.out, got, err)
		}
		if err != nil && (errors.Is(err, ErrNotApplicable) || !strings.HasPrefix(err.Error(), "the case could not be run") || strings.Contains(err.Error(), "hunter2")) {
			t.Errorf("%q: %v", tc.out, err)
		}
	}
}

// make-admin answers made or none, on one line; anything else is left out of the failure, and a
// program that does not know the verb fails the case, naming it, and never leaves it out.
func TestAMakeAdminThatPrintsNeitherMadeNorNoneFailsTheCase(t *testing.T) {
	r := &v0_1.Recipient{Kind: "person", Id: "p"}
	for _, tc := range []struct {
		out  string
		want string
		ok   bool
	}{
		{"made\n", AdminMade, true}, {"none\n", AdminNone, true}, {"made", AdminMade, true}, {"none\r\n", AdminNone, true},
		{"", "", false}, {"\n", "", false}, {"yes\n", "", false}, {"hunter2\n", "", false}, {"made\nnone\n", "", false},
	} {
		d, dir := recorded(t)
		put(t, dir, "out", tc.out)
		got, err := d.MakeAdmin(context.Background(), r, "e", "k")
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("%q: %q, %v", tc.out, got, err)
		}
		if err != nil && (errors.Is(err, ErrNotApplicable) || !strings.HasPrefix(err.Error(), "the case could not be run")) {
			t.Errorf("%q: %v", tc.out, err)
		}
	}
	d, dir := recorded(t)
	put(t, dir, "out", "made\n")
	if _, err := d.MakeAdmin(context.Background(), &v0_1.Recipient{Kind: "person", Id: "a person"}, "p@x.invalid", "app_editing"); err != nil {
		t.Fatal(err)
	}
	if got, want := read(t, dir, "argv-make-admin"), "case=some-group/some-case\narg=make-admin\narg=--\narg=person\narg=a person\narg=p@x.invalid\narg=app_editing\n"; got != want {
		t.Errorf("the program was run with\n%s\nwant\n%s", got, want)
	}
	d, dir = recorded(t)
	put(t, dir, "exit", "64")
	if _, err := d.MakeAdmin(context.Background(), r, "e", "k"); err == nil || errors.Is(err, ErrNotApplicable) || !strings.Contains(err.Error(), "make-admin") {
		t.Errorf("a program that does not know make-admin: %v", err)
	}
}

// claim-identity answers claimed or none on one line, and make-account reads none only from a
// line that is exactly none: nothing, made or anything else says the account is made. Anything
// else claim-identity prints may be a secret and is left out of the failure.
func TestClaimIdentityFailsOnAnyOutputButClaimedOrNoneAndMakeAccountReadsNoneFromALineAlone(t *testing.T) {
	r := &v0_1.Recipient{Kind: "person", Id: "p"}
	for _, tc := range []struct {
		out  string
		want string
		ok   bool
	}{
		{"claimed\n", IdentityClaimed, true}, {"none\n", IdentityClaimNone, true}, {"none", IdentityClaimNone, true},
		{"", "", false}, {"yes\n", "", false}, {"hunter2\n", "", false}, {"claimed\nnone\n", "", false},
	} {
		d, dir := recorded(t)
		put(t, dir, "out", tc.out)
		got, err := d.ClaimIdentity(context.Background(), r, "e", "k")
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("claim-identity %q: %q, %v", tc.out, got, err)
		}
		if err != nil && (errors.Is(err, ErrNotApplicable) || strings.Contains(err.Error(), "hunter2")) {
			t.Errorf("claim-identity %q: %v", tc.out, err)
		}
	}
	for _, tc := range []struct {
		out  string
		want string
		ok   bool
	}{
		{"", AccountMade, true}, {"made\n", AccountMade, true}, {"none\n", AccountNone, true}, {"none", AccountNone, true}, {"\n", AccountMade, true},
		{"done\n", AccountMade, true}, {"hunter2\n", AccountMade, true}, {"log\nnone\n", AccountNone, true}, {"none\nlog\n", AccountMade, true}, {"none\n\n\n", AccountNone, true},
		{"nonesuch\n", AccountMade, true}, {"none\r\n", AccountNone, true},
		// An old program that prints more than any limit is not failed for it.
		{strings.Repeat("a log line of the program\n", 1000), AccountMade, true},
		{strings.Repeat("a log line of the program\n", 1000) + "none\n", AccountNone, true},
	} {
		d, dir := recorded(t)
		put(t, dir, "out", tc.out)
		got, err := d.MakeAccountOrNone(context.Background(), r, "e", "k", nil)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("make-account %q: %q, %v", tc.out, got, err)
		}
		if err != nil && (errors.Is(err, ErrNotApplicable) || strings.Contains(err.Error(), "hunter2")) {
			t.Errorf("make-account %q: %v", tc.out, err)
		}
	}
}

// give-account answers given or refused on one line; anything else may be a secret and is left out
// of the failure.
func TestAGiveAccountThatPrintsNothingButGivenRefusedOrNoneFailsTheCase(t *testing.T) {
	r := &v0_1.Recipient{Kind: "person", Id: "p"}
	for _, tc := range []struct {
		out  string
		want string
		ok   bool
	}{{"given\n", AccountGiven, true}, {"given", AccountGiven, true}, {"refused\n", AccountRefused, true}, {"", "", false}, {"none\n", AccountNone, true}, {"hunter2\n", "", false}, {"given\ngiven\n", "", false}} {
		d, dir := recorded(t)
		put(t, dir, "out", tc.out)
		got, err := d.GiveAccount(context.Background(), r, "e", "k", nil)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("give-account %q: %q, %v", tc.out, got, err)
		}
		if err != nil && (errors.Is(err, ErrNotApplicable) || strings.Contains(err.Error(), "hunter2")) {
			t.Errorf("give-account %q: %v", tc.out, err)
		}
	}
}

// try-sign-in answers yes or no on one line, and a program that does not know it, which exits
// 64, offers no check of the sign-in alone: the driver says so with ErrNoSignInCheck and the
// case uses a fresh try of the act. Anything else printed may be the secret and is left out of
// the failure.
func TestATrySignInThatPrintsNeitherYesNorNoFailsTheCaseAndOneThatIsUnknownIsLeftOut(t *testing.T) {
	ctx := context.Background()
	r := &v0_1.Recipient{Kind: "person", Id: "p"}
	for _, tc := range []struct {
		out  string
		want bool
		ok   bool
	}{{"yes\n", true, true}, {"no\n", false, true}, {"no", false, true}, {"", false, false}, {"maybe\n", false, false}, {"hunter2\n", false, false}, {"yes\nno\n", false, false}} {
		d, dir := recorded(t)
		put(t, dir, "out", tc.out)
		got, err := d.TrySignIn(ctx, r, "e", "k")
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("%q: %v, %v", tc.out, got, err)
		}
		if err != nil && (errors.Is(err, ErrNoSignInCheck) || strings.Contains(err.Error(), "hunter2") || !strings.HasPrefix(err.Error(), "the case could not be run")) {
			t.Errorf("%q: %v", tc.out, err)
		}
	}
	d, dir := recorded(t)
	put(t, dir, "out", "none\n")
	if _, err := d.TrySignIn(ctx, r, "e", "k"); !errors.Is(err, ErrSignInNeedsTheSwitch) {
		t.Errorf("none: %v", err)
	}
	d, dir = recorded(t)
	put(t, dir, "exit", "64")
	if _, err := d.TrySignIn(ctx, r, "e", "k"); !errors.Is(err, ErrNoSignInCheck) {
		t.Errorf("a program that does not know try-sign-in: %v", err)
	}
	put(t, dir, "exit", "3")
	if _, err := d.TrySignIn(ctx, r, "e", "k"); err == nil || errors.Is(err, ErrNoSignInCheck) || !strings.HasPrefix(err.Error(), "the case could not be run") {
		t.Errorf("a program that cannot sign in: %v", err)
	}
}

// A show-code that prints no line, or several, is no code.
func TestACodeThatIsNotOneLineFailsTheCase(t *testing.T) {
	for _, out := range []string{"", "\n", "AB0CD-1GHJK\nAB0CD-1GHJK\n"} {
		d, dir := recorded(t)
		put(t, dir, "out", out)
		if code, err := d.ShowCode(context.Background()); err == nil {
			t.Errorf("%q: got the code %q", out, code)
		}
	}
}

// A program that does not return is killed at the limit, and the failure says so; a
// program that left a process behind holding its output returns at once when it exits,
// within the time the suite allows for the output to close.
func TestAProgramThatDoesNotReturnIsKilled(t *testing.T) {
	for name, body := range map[string]string{
		"a program that sleeps":                         "#!/bin/sh\nexec sleep 60\n",
		"a program that sleeps with a child holding it": "#!/bin/sh\nsleep 60\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, path := script(t, body)
			d := newCommandDriver(path, 400*time.Millisecond).forCase("g/c")
			start := time.Now()
			err := d.Restart(context.Background())
			if err == nil || !strings.Contains(err.Error(), "did not return") || !strings.Contains(err.Error(), "killed") {
				t.Errorf("Restart = %v", err)
			}
			if took := time.Since(start); took > driverWaitDelay+10*time.Second {
				t.Errorf("returned after %v", took)
			}
		})
	}
}

func TestAProgramThatLeavesAChildHoldingItsOutputDoesNotHangTheSuite(t *testing.T) {
	// The child is the connector the program started and did not detach.
	_, path := script(t, "#!/bin/sh\nsleep 20 &\necho 4\nexit 0\n")
	d := newCommandDriver(path, time.Minute).forCase("g/c")
	start := time.Now()
	n, err := d.CountHeld(context.Background(), &v0_1.Recipient{Kind: "person", Id: "p"}, "e", "k")
	if err != nil || n != 4 {
		t.Fatalf("CountHeld = %d, %v", n, err)
	}
	if took := time.Since(start); took > driverWaitDelay+5*time.Second {
		t.Errorf("returned after %v, with the output held for %v at most", took, driverWaitDelay)
	}
	if err := d.Restart(context.Background()); err != nil {
		t.Errorf("a program that exited 0 and left a child failed: %v", err)
	}
}

// A program that is not there, or not executable, fails the request and says so.
func TestAProgramThatCannotBeRunFailsTheRequest(t *testing.T) {
	d := newCommandDriver(filepath.Join(t.TempDir(), "none"), time.Second).forCase("g/c")
	if err := d.Restart(context.Background()); err == nil || !strings.Contains(err.Error(), "could not be run") {
		t.Errorf("Restart = %v", err)
	}
}

// A run that ends takes the program with it.
func TestAnEndedRunDoesNotWaitForTheProgram(t *testing.T) {
	_, path := script(t, "#!/bin/sh\nexec sleep 60\n")
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(200 * time.Millisecond); cancel() }()
	d := newCommandDriver(path, time.Minute).forCase("g/c")
	start := time.Now()
	if err := d.Restart(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("Restart = %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Error("the run waited for the program")
	}
}

// A code given to the program is in its standard input and in no argument, and the
// program's standard error, which a failure reports, leaves it out in every form it was
// given.
func TestACodeGivenToTheProgramIsNeverInAnArgumentOrAFailure(t *testing.T) {
	const secret = "AB0CD1GHJK"
	code := "https://localhost:8443/console#k=" + secret + "&x=1"
	dir, path := script(t, recorder)
	d := newCommandDriver(path, 20*time.Second).forCase("g/c")
	put(t, dir, "exit", "1")
	// The program echoes the code, in the cases of a careless one.
	put(t, dir, "err", "could not use "+code+" nor "+strings.ToLower(secret)+" nor "+secret+"\n")
	err := d.GivePullCode(context.Background(), code)
	if err == nil {
		t.Fatal("no failure")
	}
	if strings.Contains(strings.ToLower(err.Error()), strings.ToLower(secret)) {
		t.Errorf("the failure holds the code: %v", err)
	}
	if !strings.Contains(err.Error(), "[redacted]") || !strings.Contains(err.Error(), "could not use") {
		t.Errorf("the failure: %v", err)
	}
	if strings.Contains(read(t, dir, "argv-give-code"), secret) {
		t.Error("the code is in the program's arguments")
	}
	if got := read(t, dir, "stdin-give-code"); got != code+"\n" {
		t.Errorf("standard input was %q", got)
	}
}

// A long standard error is cut to its end, which the program wrote last.
func TestTheProgramsStandardErrorIsCutToItsEnd(t *testing.T) {
	_, path := script(t, "#!/bin/sh\ni=0\nwhile [ $i -lt 3000 ]; do echo \"line $i of a long complaint\" >&2; i=$((i+1)); done\nexit 1\n")
	d := newCommandDriver(path, time.Minute).forCase("g/c")
	err := d.Restart(context.Background())
	if err == nil || !strings.Contains(err.Error(), "line 2999 of a long complaint") || strings.Contains(err.Error(), "line 10 of") {
		t.Fatalf("Restart = %v", err)
	}
	if len(err.Error()) > 4*driverStderrKept {
		t.Errorf("the failure is %d bytes", len(err.Error()))
	}
}

// The program that --driver names must exist and be executable.
func TestADriverThatIsNotThereIsRefusedBeforeTheRun(t *testing.T) {
	_, err := ParseArgs([]string{"--transport", "pull", "--public-url", "https://localhost:8443", "--per-run-authority", "--driver", filepath.Join(t.TempDir(), "none")}, os.Stderr)
	if err == nil || !strings.Contains(err.Error(), "--driver") {
		t.Errorf("ParseArgs = %v", err)
	}
	_, path := script(t, "#!/bin/sh\n")
	cfg, err := ParseArgs([]string{"--transport", "pull", "--public-url", "https://localhost:8443", "--per-run-authority", "--driver", path, "--driver-timeout", "7s"}, os.Stderr)
	if err != nil || cfg.Driver != path || cfg.DriverTimeout != 7*time.Second {
		t.Errorf("ParseArgs = %+v, %v", cfg, err)
	}
	cfg, err = ParseArgs([]string{"--transport", "pull", "--public-url", "https://localhost:8443", "--per-run-authority", "--driver", path}, os.Stderr)
	if err != nil || cfg.DriverTimeout != DefaultDriverTimeout {
		t.Errorf("ParseArgs = %+v, %v", cfg, err)
	}
}

// lift-flag reads done or none, and a program that does not know it leaves it out.
func TestLiftFlagReadsDoneOrNoneAndOneThatIsUnknownIsLeftOut(t *testing.T) {
	ctx := context.Background()
	r := &v0_1.Recipient{Kind: "person", Id: "p"}
	for _, tc := range []struct {
		out, want string
	}{{"done\n", FlagLifted}, {"none\n", FlagNone}, {"", ""}, {"hunter2\n", ""}} {
		d, dir := recorded(t)
		put(t, dir, "out", tc.out)
		got, err := d.LiftFlag(ctx, r, "e", "k")
		if got != tc.want || (err == nil) != (tc.want != "") || (err != nil && strings.Contains(err.Error(), "hunter2")) {
			t.Errorf("%q: %q, %v", tc.out, got, err)
		}
	}
	d, dir := recorded(t)
	put(t, dir, "exit", "64")
	if _, err := d.LiftFlag(ctx, r, "e", "k"); !errors.Is(err, ErrNoFlagLift) {
		t.Errorf("a program that does not know lift-flag: %v", err)
	}
}

// The template is a driver that does nothing: each of its verbs but the optional try-sign-in and lift-flag
// says it is not written and exits 3, and a verb it does not know exits 64.
func TestTheTemplateDriverExitsThreeForEveryVerbAndSixtyFourForOthers(t *testing.T) {
	needSh(t)
	path, err := filepath.Abs(filepath.Join("..", "driver", "driver.sh"))
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&0o111 == 0 {
		t.Errorf("%s is not executable", path)
	}
	run := func(args ...string) (int, string) {
		cmd := exec.Command(path, args...)
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode(), string(out)
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0, string(out)
	}
	for _, args := range [][]string{
		{"restart"}, {"lose-store"}, {"give-code"}, {"show-code"}, {"allow-entries"},
		{"refuse-entry", "--", "app_sites"},
		{"switch-off", "--", "person", "p1", "p1@example.invalid", "app_editing"},
		{"make-account", "--", "person", "p1", "p1@example.invalid", "app_editing"},
		{"give-account", "--", "person", "p1", "p1@example.invalid", "app_editing"},
		{"count-held", "--", "person", "p1", "p1@example.invalid", "app_editing"},
		{"open-access", "--", "person", "p1", "p1@example.invalid", "app_editing"},
		{"make-admin", "--", "person", "p1", "p1@example.invalid", "app_editing"},
		{"claim-identity", "--", "person", "p1", "p1@example.invalid", "app_editing"},
		{"rename-account", "--", "person", "p1", "p1@example.invalid", "app_editing", "mc1"},
		{"share-things", "--", "person", "p1", "p1@example.invalid", "app_editing", "p2", "p2@example.invalid"},
		{"look-at-things", "--", "person", "p1", "p1@example.invalid", "app_editing", "p2", "p2@example.invalid"},
		{"sign-up", "--", "s@example.invalid", "app_editing"},
		{"try-notice", "--", "person", "p1", "p1@example.invalid", "app_editing"},
		{"try-access", "--", "person", "p1", "p1@example.invalid", "app_editing", "kept"},
		{"try-access", "--", "workspace", "w1", "", "app_hosting", "fresh"},
		{"switch-off", "--", "workspace", "w1", "", "app_hosting"},
	} {
		if code, out := run(args...); code != 3 || !strings.Contains(out, "not written") {
			t.Errorf("%v: exit %d, %q", args, code, out)
		}
	}
	// try-sign-in is optional, and the template leaves it out: exit 64 makes the suite ask
	// try-access with a fresh sign-in.
	if code, _ := run("try-sign-in", "--", "person", "p1", "p1@example.invalid", "app_editing"); code != 64 {
		t.Errorf("try-sign-in: exit %d, want 64", code)
	}
	if code, _ := run("lift-flag", "--", "person", "p1", "p1@example.invalid", "app_editing"); code != 64 {
		t.Errorf("lift-flag: exit %d, want 64", code)
	}
	if code, out := run("no-such-verb"); code != 64 || !strings.Contains(out, "no-such-verb") {
		t.Errorf("an unknown verb: exit %d, %q", code, out)
	}
	if code, _ := run(); code != 64 {
		t.Errorf("no verb: exit %d", code)
	}
}

// The template's verbs are the ones the suite sends: a template that lacked one would
// answer it 64, and fail every case that needs it for the wrong reason.
func TestTheTemplateNamesEveryVerbTheSuiteSends(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "driver", "driver.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"restart", "lose-store", "give-code", "show-code", "refuse-entry", "allow-entries", "switch-off", "make-account", "give-account", "count-held", "open-access", "try-access", "try-sign-in", "try-other-access", "replace-secret", "lift-flag", "make-admin", "claim-identity", "account-state", "rename-account", "share-things", "look-at-things", "sign-up", "try-notice"} {
		if !strings.Contains(string(raw), "\n"+verb+")\n") {
			t.Errorf("the template has no branch for %s", verb)
		}
	}
}

// A code entered with a line break at its end is given as the one line it is.
func TestACodeWithATrailingLineBreakIsGivenAsOneLine(t *testing.T) {
	d, dir := recorded(t)
	if err := d.GivePullCode(context.Background(), "https://h#k=AB&s=0CD1G-HJK2\n"); err != nil {
		t.Fatal(err)
	}
	if got := read(t, dir, "stdin-give-code"); got != "https://h#k=AB&s=0CD1G-HJK2\n" {
		t.Errorf("standard input was %q", got)
	}
	if err := d.GivePullCode(context.Background(), "https://h#k=AB\n&s=0CD1G-HJK2"); err == nil {
		t.Error("a code with a line break inside was given")
	}
}

// A code that straddles the cut of a long standard error leaves no part of itself in what
// the failure reports.
func TestACodeAcrossTheCutOfStandardErrorIsLeftOut(t *testing.T) {
	const secret = "AB0CD1GHJK"
	code := "https://localhost:8443/console#k=KEYKEYKEY&s=" + secret
	for _, after := range []int{driverStderrKept - 6, driverStderrKept - 1, driverStderrKept + 3, 3} {
		dir, path := script(t, recorder)
		d := newCommandDriver(path, 20*time.Second).forCase("g/c")
		put(t, dir, "exit", "1")
		var b strings.Builder
		for i := 0; i < 400; i++ {
			b.WriteString("a line of the program's complaint, number " + strings.Repeat("x", 20) + "\n")
		}
		b.WriteString(strings.Repeat("y", 40) + secret + strings.Repeat("z", after) + "\n")
		put(t, dir, "err", b.String())
		err := d.GivePullCode(context.Background(), code)
		if err == nil {
			t.Fatal("no failure")
		}
		low := strings.ToLower(err.Error())
		for _, piece := range []string{"ab0c", "d1gh", "ghjk", "hjk", "0cd1"} {
			if strings.Contains(low, piece) {
				t.Errorf("%d bytes after the code: the failure holds %q of the code:\n%.300s", after, piece, err)
			}
		}
		if len(err.Error()) > 4*driverStderrKept {
			t.Errorf("the failure is %d bytes", len(err.Error()))
		}
	}
}

// Standard output is read for show-code, count-held and try-access alone, and held to 4096
// bytes there: any other verb may print as much as it likes.
func TestStandardOutputIsReadForThreeVerbsAlone(t *testing.T) {
	ctx := context.Background()
	big := strings.Repeat("x", 20000) + "\n"
	d, dir := recorded(t)
	put(t, dir, "out", big)
	if err := d.Restart(ctx); err != nil {
		t.Errorf("Restart with a long standard output: %v", err)
	}
	if err := d.RefuseEntry(ctx, "k"); err != nil {
		t.Errorf("RefuseEntry with a long standard output: %v", err)
	}
	if _, err := d.ShowCode(ctx); err == nil || !strings.Contains(err.Error(), "more than 4096 bytes") {
		t.Errorf("ShowCode = %v", err)
	}
	if _, err := d.CountHeld(ctx, &v0_1.Recipient{Kind: "person", Id: "p"}, "e", "k"); err == nil || !strings.Contains(err.Error(), "more than 4096 bytes") {
		t.Errorf("CountHeld = %v", err)
	}
	if err := d.OpenAccess(ctx, &v0_1.Recipient{Kind: "person", Id: "p"}, "e", "k"); err != nil {
		t.Errorf("OpenAccess with a long standard output: %v", err)
	}
	if _, err := d.TryAccess(ctx, &v0_1.Recipient{Kind: "person", Id: "p"}, "e", "k", false); err == nil || !strings.Contains(err.Error(), "more than 4096 bytes") {
		t.Errorf("TryAccess = %v", err)
	}
}

// The code a push connector shows is secret like every code the suite gives.
func TestACodeShownByTheProgramIsLeftOutOfALaterFailure(t *testing.T) {
	d, dir := recorded(t)
	put(t, dir, "out", "AB0CD-1GHJK\n")
	if _, err := d.ShowCode(context.Background()); err != nil {
		t.Fatal(err)
	}
	put(t, dir, "exit", "1")
	put(t, dir, "err", "the code ab0cd1ghjk and AB0CD-1GHJK failed\n")
	err := d.Restart(context.Background())
	if err == nil || strings.Contains(strings.ToLower(err.Error()), "1ghjk") || !strings.Contains(err.Error(), "[redacted]") {
		t.Errorf("Restart = %v", err)
	}
}

// A request about a person whose record carries a provider identity gets the issuer and the subject
// after its values, the mode of try-access included, so that a program finds the account by them
// where the email is empty; one about a person whose record carries none, or about a workspace, gets
// no more than it did.
func TestEveryRequestAboutAPersonCarriesTheProviderIdentityAfterItsValues(t *testing.T) {
	person := &v0_1.Recipient{Kind: "person", Id: "p"}
	workspace := &v0_1.Recipient{Kind: "workspace", Id: "w"}
	oidc := &v0_1.OidcSubject{Iss: "https://idp.example", Sub: "s-1"}
	withOIDC := WithIdentity(context.Background(), "", oidc)
	for verb, run := range map[string]func(ctx context.Context, d *commandDriver, r *v0_1.Recipient) error{
		"switch-off": func(ctx context.Context, d *commandDriver, r *v0_1.Recipient) error {
			_, err := d.SwitchOffDirectly(ctx, r, "", "k")
			return err
		},
		"count-held": func(ctx context.Context, d *commandDriver, r *v0_1.Recipient) error {
			_, err := d.CountHeld(ctx, r, "", "k")
			return err
		},
		"open-access": func(ctx context.Context, d *commandDriver, r *v0_1.Recipient) error {
			return d.OpenAccess(ctx, r, "", "k")
		},
		"make-admin": func(ctx context.Context, d *commandDriver, r *v0_1.Recipient) error {
			_, err := d.MakeAdmin(ctx, r, "", "k")
			return err
		},
		"replace-secret": func(ctx context.Context, d *commandDriver, r *v0_1.Recipient) error {
			_, err := d.ReplaceSecret(ctx, r, "", "k")
			return err
		},
		"account-state": func(ctx context.Context, d *commandDriver, r *v0_1.Recipient) error {
			_, err := d.AccountState(ctx, r, "", "k")
			return err
		},
		"try-sign-in": func(ctx context.Context, d *commandDriver, r *v0_1.Recipient) error {
			_, err := d.TrySignIn(ctx, r, "", "k")
			return err
		},
		"lift-flag": func(ctx context.Context, d *commandDriver, r *v0_1.Recipient) error {
			_, err := d.LiftFlag(ctx, r, "", "k")
			return err
		},
		"try-other-access": func(ctx context.Context, d *commandDriver, r *v0_1.Recipient) error {
			_, err := d.TryOtherAccess(ctx, r, "", "k")
			return err
		},
		"try-access": func(ctx context.Context, d *commandDriver, r *v0_1.Recipient) error {
			_, err := d.TryAccess(ctx, r, "", "k", true)
			return err
		},
	} {
		t.Run(verb, func(t *testing.T) {
			outputs := map[string]string{"count-held": "1\n", "try-sign-in": "yes\n", "try-access": "yes\n", "try-other-access": "none\n", "replace-secret": "none\n", "lift-flag": "none\n", "make-admin": "none\n", "account-state": "gone\n"}
			tail := map[string]string{"try-access": "arg=fresh\n"}[verb]
			base := "arg=" + verb + "\narg=--\narg=person\narg=p\narg=\narg=k\n" + tail
			d, dir := recorded(t)
			put(t, dir, "out", outputs[verb])
			if err := run(withOIDC, d, person); err != nil {
				t.Fatal(err)
			}
			if got, want := read(t, dir, "argv-"+verb), "case=some-group/some-case\n"+base+"arg=https://idp.example\narg=s-1\n"; got != want {
				t.Errorf("a person with a provider identity: the program was run with\n%s\nwant\n%s", got, want)
			}
			if err := run(context.Background(), d, person); err != nil {
				t.Fatal(err)
			}
			if got, want := read(t, dir, "argv-"+verb), "case=some-group/some-case\n"+base; got != want {
				t.Errorf("a person with none: the program was run with\n%s\nwant\n%s", got, want)
			}
			if err := run(withOIDC, d, workspace); err != nil {
				t.Fatal(err)
			}
			if got := read(t, dir, "argv-"+verb); strings.Contains(got, "idp.example") {
				t.Errorf("a workspace was given a provider identity: %s", got)
			}
		})
	}
}

// rename-account takes the new name after the key, before the provider identity, and reads one
// line: the name the account had, or none.
func TestRenameAccountReadsTheNameTheAccountHad(t *testing.T) {
	person := &v0_1.Recipient{Kind: "person", Id: "p"}
	d, dir := recorded(t)
	put(t, dir, "out", "old name\n")
	ctx := WithIdentity(context.Background(), "", &v0_1.OidcSubject{Iss: "https://idp.example", Sub: "s-1"})
	was, err := d.RenameAccount(ctx, person, "", "k", "mc1")
	if err != nil || was != "old name" {
		t.Fatalf("%q, %v", was, err)
	}
	if got, want := read(t, dir, "argv-rename-account"), "case=some-group/some-case\narg=rename-account\narg=--\narg=person\narg=p\narg=\narg=k\narg=mc1\narg=https://idp.example\narg=s-1\n"; got != want {
		t.Errorf("the program was run with\n%s\nwant\n%s", got, want)
	}
	for _, out := range []string{"", "\n", "a\nb\n"} {
		put(t, dir, "out", out)
		if _, err := d.RenameAccount(ctx, person, "", "k", "mc1"); err == nil {
			t.Errorf("%q was read as a name", out)
		}
	}
}
