// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"membcons.dev/connector/conformance/fixture"
	"membcons.dev/connector/pairing"
	"membcons.dev/connector/protocol/v0_1"
)

// The tests of --driver run the program against the reference connector with a driver
// that is a script of sh. The script runs the test binary again, which asks a control
// server of the test to do what each request says to the reference connector, so that the
// reference connector's in-process driver is reached from outside the process, as a
// connector's author's own driver reaches the application.

// helperDriverEnv names, in the environment of the test binary run as a driver, the
// control server's address.
const helperDriverEnv = "MEMBCONS_TEST_DRIVER_URL"

type controlRequest struct {
	Verb   string   `json:"verb"`
	Case   string   `json:"case"`
	Values []string `json:"values"`
	Stdin  string   `json:"stdin"`
}

type controlAnswer struct {
	Out  string `json:"out"`
	Err  string `json:"err"`
	Exit int    `json:"exit"`
}

// helperDriver and controlled are a test double: they answer from the reference connector's
// memory, in its own process, which checks nothing about a real application. They are not a
// driver to copy; the template is conformance/driver/driver.sh.
//
// helperDriver is the driver program: it turns its arguments and standard input into a
// request to the control server, and prints and exits as the answer says.
func helperDriver(url string) int {
	args := os.Args[1:]
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "no verb")
		return 64
	}
	req := controlRequest{Verb: args[0], Case: os.Getenv("MEMBCONS_CASE")}
	if len(args) > 1 {
		if args[1] != "--" {
			fmt.Fprintln(os.Stderr, "the values do not follow --")
			return 64
		}
		req.Values = args[2:]
	}
	in, _ := io.ReadAll(os.Stdin)
	req.Stdin = string(in)
	body, _ := json.Marshal(req)
	resp, err := http.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer resp.Body.Close()
	var ans controlAnswer
	if err := json.NewDecoder(resp.Body).Decode(&ans); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Fprint(os.Stdout, ans.Out)
	fmt.Fprint(os.Stderr, ans.Err)
	return ans.Exit
}

// controlled serves what the driver program asks of the reference connector, and keeps
// what it was asked.
type controlled struct {
	conn *fixture.Connector
	mu   sync.Mutex
	asks []controlRequest
}

func (c *controlled) calls(verb string) []controlRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []controlRequest
	for _, a := range c.asks {
		if a.Verb == verb {
			out = append(out, a)
		}
	}
	return out
}

func (c *controlled) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req controlRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	c.mu.Lock()
	c.asks = append(c.asks, req)
	c.mu.Unlock()
	ctx := r.Context()
	ans := controlAnswer{}
	var err error
	v := req.Values
	switch req.Verb {
	case "restart":
		err = c.conn.Restart(ctx)
	case "lose-store":
		err = c.conn.LoseStore(ctx)
	case "give-code":
		if err = c.conn.GivePullCode(ctx, strings.TrimSpace(req.Stdin)); err != nil {
			ans.Exit = driverRefused
		}
	case "show-code":
		var code string
		if code, err = c.conn.NewCode(); err == nil {
			ans.Out = code + "\n"
		}
	case "refuse-entry":
		err = c.conn.RefuseEntry(ctx, v[0])
	case "allow-entries":
		err = c.conn.AllowEntries(ctx)
	case "switch-off":
		var said string
		if said, err = c.conn.SwitchOffDirectly(ctx, &v0_1.Recipient{Kind: v[0], Id: v[1]}, v[2], v[3]); err == nil && said == SwitchOffNone {
			ans.Out = said + "\n"
		}
	case "make-account":
		var got string
		if got, err = c.conn.MakeAccountOrNone(ctx, &v0_1.Recipient{Kind: v[0], Id: v[1]}, v[2], v[3], oidcOf(v)); err == nil && got == AccountNone {
			ans.Out = got + "\n"
		}
	case "give-account":
		var got string
		if got, err = c.conn.GiveAccount(ctx, &v0_1.Recipient{Kind: v[0], Id: v[1]}, v[2], v[3], oidcOf(v)); err == nil {
			ans.Out = got + "\n"
		}
	case "rename-account":
		var was string
		if was, err = c.conn.RenameAccount(ctx, &v0_1.Recipient{Kind: v[0], Id: v[1]}, v[2], v[3], v[4]); err == nil {
			ans.Out = was + "\n"
		}
	case "claim-identity":
		var got string
		if got, err = c.conn.ClaimIdentity(ctx, &v0_1.Recipient{Kind: v[0], Id: v[1]}, v[2], v[3]); err == nil {
			ans.Out = got + "\n"
		}
	case "count-held":
		var n int64
		if n, err = c.conn.CountHeld(ctx, &v0_1.Recipient{Kind: v[0], Id: v[1]}, v[2], v[3]); err == nil {
			ans.Out = strconv.FormatInt(n, 10) + "\n"
		}
	case "try-sign-in":
		var worked bool
		if worked, err = c.conn.TrySignIn(ctx, &v0_1.Recipient{Kind: v[0], Id: v[1]}, v[2], v[3]); err == nil {
			ans.Out = map[bool]string{true: "yes\n", false: "no\n"}[worked]
		}
	case "try-other-access":
		var ways map[string]bool
		if ways, err = c.conn.TryOtherAccess(ctx, &v0_1.Recipient{Kind: v[0], Id: v[1]}, v[2], v[3]); err == nil {
			for _, name := range wayNames(ways) {
				ans.Out += name + " " + map[bool]string{true: "yes", false: "no"}[ways[name]] + "\n"
			}
		}
	case "account-state":
		var state string
		if state, err = c.conn.AccountState(ctx, &v0_1.Recipient{Kind: v[0], Id: v[1]}, v[2], v[3]); err == nil {
			ans.Out = state + "\n"
		}
	case "replace-secret":
		var got string
		if got, err = c.conn.ReplaceSecret(ctx, &v0_1.Recipient{Kind: v[0], Id: v[1]}, v[2], v[3]); err == nil {
			ans.Out = got + "\n"
		}
	case "make-admin":
		var got string
		if got, err = c.conn.MakeAdmin(ctx, &v0_1.Recipient{Kind: v[0], Id: v[1]}, v[2], v[3]); err == nil {
			ans.Out = got + "\n"
		}
	case "share-things", "look-at-things":
		r, other := &v0_1.Recipient{Kind: v[0], Id: v[1]}, &v0_1.Recipient{Kind: v[0], Id: v[4]}
		if req.Verb == "share-things" {
			var got string
			if got, err = c.conn.ShareThings(ctx, r, v[2], v[3], other, v[5]); err == nil {
				ans.Out = got + "\n"
			}
			break
		}
		var private, shared, linked string
		if private, shared, linked, err = c.conn.LookAtThings(ctx, r, v[2], v[3], other, v[5]); err == nil {
			ans.Out = "private " + private + "\nshared " + shared + "\nlinked " + linked + "\n"
		}
	case "sign-up":
		var got string
		if got, err = c.conn.SignUp(ctx, v[0], v[1]); err == nil {
			ans.Out = got + "\n"
		}
	case "try-notice":
		var got string
		if got, err = c.conn.TryNotice(ctx, &v0_1.Recipient{Kind: v[0], Id: v[1]}, v[2], v[3]); err == nil {
			ans.Out = got + "\n"
		}
	case "open-access":
		err = c.conn.OpenAccess(ctx, &v0_1.Recipient{Kind: v[0], Id: v[1]}, v[2], v[3])
	case "try-access":
		var worked bool
		if worked, err = c.conn.TryAccess(ctx, &v0_1.Recipient{Kind: v[0], Id: v[1]}, v[2], v[3], v[4] == "fresh"); err == nil {
			ans.Out = map[bool]string{true: "yes\n", false: "no\n"}[worked]
		}
	default:
		ans.Exit = driverUnknown
	}
	if err != nil {
		ans.Err = err.Error()
		if ans.Exit == 0 {
			ans.Exit = 1
		}
	}
	_ = json.NewEncoder(w).Encode(ans)
}

// A driver script that calls the control server through the test binary.
func helperScript(t *testing.T, url string) string {
	t.Helper()
	needSh(t)
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "driver.sh")
	body := fmt.Sprintf("#!/bin/sh\nexec env %s='%s' '%s' \"$@\"\n", helperDriverEnv, url, bin)
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

var driverCases = map[string]bool{
	"connector-pairing/restart-keeps-its-key":                            true,
	"connector-obligations/repeat-carried-out-again-restores-the-record": true,
	"connector-obligations/failed-entry-leaves-the-others-carried-out":   true,
	"connector-obligations/switch-off-ends-the-recipients-access":        true,
	administratorCase: true,
	repeatedOffCase:   true,
	"connector-obligations/off-only-record-links-no-account":                      true,
	"connector-obligations/lost-store-reads-every-record-and-makes-nothing-twice": true,
	forgetMadeCase:     true,
	forgetHandmadeCase: true,
	linkStaysCase:      true,
}

// The program, run with --driver, sends every request to the program and reads no
// standard input, under each transport: the cases that need a restart, a lost store, a
// count, a direct change, a refusal and a code pass, and no code is in the report or on
// standard error.
func TestTheProgramSendsEveryRequestToTheDriver(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			cfg, o, conn := startReference(t, tr, func(id string) bool { return driverCases[id] }, fixture.Faults{})
			ctl := &controlled{conn: conn}
			srv := httptest.NewServer(ctl)
			t.Cleanup(srv.Close)
			reportFile := filepath.Join(t.TempDir(), "report.json")
			args := []string{"-transport", tr, "-public-url", cfg.PublicURL, "-per-run-authority", "-ca-out", cfg.CAOut, "-report", reportFile,
				"-pair-timeout", "20s", "-driver", helperScript(t, srv.URL), "-driver-timeout", "2m"}
			if tr == Push {
				args = append(args, "-address", cfg.Address, "-code", cfg.Code)
			}
			var stdout, stderr bytes.Buffer
			o.Stdout, o.Stderr, o.Driver = &stdout, &stderr, nil
			o.Stdin = failingReader{t}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			if status := runMain(ctx, args, o); status != 0 {
				t.Fatalf("exit status %d:\n%s\n%s", status, stdout.String(), stderr.String())
			}
			var rep Report
			if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
				t.Fatal(err)
			}
			if len(rep.Results) != len(driverCases) {
				t.Errorf("%d cases ran, want %d", len(rep.Results), len(driverCases))
			}
			for _, r := range rep.Results {
				if r.Outcome != Passed {
					t.Errorf("%s: %s %s", r.ID, r.Outcome, r.Message)
				}
			}
			// Each kind of request reached the program, as its case.
			caseOf := func(verb string) string {
				calls := ctl.calls(verb)
				if len(calls) == 0 {
					t.Errorf("the driver was never sent %s", verb)
					return ""
				}
				return calls[0].Case
			}
			if got := caseOf("restart"); got != "connector-pairing/restart-keeps-its-key" {
				t.Errorf("restart came for %q", got)
			}
			if got := caseOf("lose-store"); !strings.HasPrefix(got, "connector-obligations/") {
				t.Errorf("lose-store came for %q", got)
			}
			if got := caseOf("switch-off"); got != "connector-obligations/repeat-carried-out-again-restores-the-record" {
				t.Errorf("switch-off came for %q", got)
			}
			caseOf("refuse-entry")
			caseOf("allow-entries")
			const accessCase = "connector-obligations/switch-off-ends-the-recipients-access"
			if got := caseOf("open-access"); got != accessCase {
				t.Errorf("open-access came for %q", got)
			}
			if got := caseOf("try-access"); got != accessCase {
				t.Errorf("try-access came for %q", got)
			}
			// For each of the two kinds of recipient that hold a switch: one open, then the kept
			// credential and a fresh sign-in tried twice, while the switch is on and once it is off.
			// The access case tries twice more for each of the two kinds, by a fresh sign-in after
			// the connector lost its store with the switch off and after the switch came back on,
			// and once after the second record that turns the switch off, before the secret is
			// replaced, and once after the switch came back on a second time. The case of an account
			// made by hand opens access once, and tries it twice before the first record and twice
			// after each of the two records that hold only a switch that is off.
			const offOnlyCase = "connector-obligations/off-only-record-links-no-account"
			// The case of a renamed account makes a stranger's account by hand in each of its two
			// rounds, and is the first to ask.
			if got := caseOf("make-account"); got != linkStaysCase {
				t.Errorf("make-account came for %q", got)
			}
			if n := len(ctl.calls("rename-account")); n != 4 {
				t.Errorf("rename-account was sent %d times, want a member's and a stranger's account in each of two rounds", n)
			}
			// The case of a record that turns a switch off twice opens access once for each of the two
			// kinds of recipient, and tries the recipient's own sign-in alone twice for each.
			// The case of an administrator's account opens access once for each of the two kinds of
			// recipient, and tries the kept credential and a fresh sign-in before the role is given,
			// after it, after each of the two records that take the switch off, which are answered
			// failed, and a fresh sign-in once after each of the two records that turn it on again.
			// The case of a renamed account opens access for a member and a stranger in each round, and
			// tries both ways for each before and after the names change, and both once the member's
			// switch is off.
			// The case of a repeat runs in the off direction against the reference connector: it opens
			// access once, tries a fresh sign-in four times and replaces the secret once.
			if n := len(ctl.calls("open-access")); n != 18 {
				t.Errorf("open-access was sent %d times, want 18", n)
			}
			tries := ctl.calls("try-access")
			if len(tries) != 73 {
				t.Errorf("try-access was sent %d times, want 73", len(tries))
			}
			if got := caseOf("make-admin"); got != administratorCase {
				t.Errorf("make-admin came for %q", got)
			}
			if n := len(ctl.calls("make-admin")); n != 2 {
				t.Errorf("make-admin was sent %d times, want 2", n)
			}
			if got := caseOf("replace-secret"); got != accessCase {
				t.Errorf("replace-secret came for %q", got)
			}
			// The case of the account the connection made opens access for two people, one forgotten
			// after the connector lost its store and one while it keeps it, and the case of the
			// account made by hand opens it once; each account is asked about once.
			// The access case tries the other way in three times for each of the two kinds of
			// recipient: while the switch is on, after the record that turns it off and after the
			// connector lost its store.
			// The case of an administrator's account tries it four times for each of the two kinds: while
			// the switch is on, after the role is given and after each of the two records that take the
			// switch off.
			if n := len(ctl.calls("try-other-access")); n != 14 {
				t.Errorf("try-other-access was sent %d times, want 14", n)
			}
			if n := len(ctl.calls("account-state")); n != 6 {
				t.Errorf("account-state was sent %d times, want 6", n)
			}
			// The case of the account made by hand tries the person's own sign-in alone, once, and
			// the case of a record that turns a switch off twice does for each of the two kinds of
			// recipient, a workspace's account included, before the switch goes off and after it
			// comes back on.
			if n := len(ctl.calls("try-sign-in")); n != 7 {
				t.Errorf("try-sign-in was sent %d times, want 7", n)
			}
			if n := len(ctl.calls("replace-secret")); n != 3 {
				t.Errorf("replace-secret was sent %d times, want 3", n)
			}
			for _, c := range tries {
				if len(c.Values) != 5 || (c.Values[4] != "kept" && c.Values[4] != "fresh") {
					t.Errorf("try-access was sent %q", c.Values)
				}
			}
			counts := ctl.calls("count-held")
			const lostStoreCase = "connector-obligations/lost-store-reads-every-record-and-makes-nothing-twice"
			byCase := map[string]int{}
			for _, c := range counts {
				byCase[c.Case]++
			}
			if byCase[lostStoreCase] < 4 {
				t.Errorf("the lost-store case counted %d times: before the loss, while the read was held, and after it, for two recipients each", byCase[lostStoreCase])
			}
			// The access case counts the tested key once with the switch on and once after it
			// went off, for each of the two kinds of recipient.
			if byCase[accessCase] != 6 {
				t.Errorf("the access case counted %d times, want 6", byCase[accessCase])
			}
			// The case of an account made by hand counts before the records, after each of the two
			// that hold only a switch that is off, and after the record that turns the switch on.
			// The case of an administrator's account counts before the role is given and after each of
			// the two records that take the switch off, for each of the two kinds of recipient.
			if byCase[administratorCase] != 6 {
				t.Errorf("the case of an administrator's account counted %d times, want 6", byCase[administratorCase])
			}
			if byCase[offOnlyCase] != 4 {
				t.Errorf("the case of an account made by hand counted %d times, want 4", byCase[offOnlyCase])
			}
			for _, c := range counts {
				if len(c.Values) != 4 || c.Values[3] == "" {
					t.Errorf("count-held was sent %q", c.Values)
				}
			}
			var shown []string
			if tr == Push {
				if got := caseOf("show-code"); !strings.HasPrefix(got, "connector-obligations/") {
					t.Errorf("show-code came for %q", got)
				}
				for _, code := range conn.Codes() {
					shown = append(shown, code, strings.ReplaceAll(code, "-", ""))
				}
			} else {
				gives := ctl.calls("give-code")
				if len(gives) < 2 || gives[0].Case != "pairing" {
					t.Fatalf("give-code was sent %d times, the first for %q", len(gives), caseOf("give-code"))
				}
				for _, g := range gives {
					pc, err := pairing.ParsePullCode(strings.TrimSpace(g.Stdin))
					if err != nil {
						t.Fatalf("a code given to the driver: %v", err)
					}
					shown = append(shown, pc.Secret, pairing.ShowSecret(pc.Secret))
				}
			}
			text := strings.ToLower(stdout.String() + stderr.String())
			for _, form := range shown {
				if strings.Contains(text, strings.ToLower(form)) {
					t.Errorf("the report or standard error holds the code %q", form)
				}
			}
			kept := conn.KeptSecrets()
			if len(kept) != 36 {
				t.Errorf("the driver kept %d credentials, want a secret and a session for each of eighteen recipients", len(kept))
			}
			for _, secret := range kept {
				if strings.Contains(text, strings.ToLower(secret)) {
					t.Errorf("the report or standard error holds a credential the driver kept (%q)", secret)
				}
			}
			if strings.Contains(stderr.String(), "#k=") {
				t.Errorf("standard error shows a pull code:\n%s", stderr.String())
			}
		})
	}
}

// failingReader fails a test that reads it: a run with --driver reads no standard input.
type failingReader struct{ t *testing.T }

func (r failingReader) Read([]byte) (int, error) {
	r.t.Error("the run read standard input with --driver")
	return 0, io.EOF
}

// memoryCounter is a driver whose count comes from the connector's memory: it is lost with
// the store, as a count read from a connector's own table would be.
type memoryCounter struct {
	*fixture.Connector
	mu   sync.Mutex
	lost bool
}

func (m *memoryCounter) LoseStore(ctx context.Context) error {
	m.mu.Lock()
	m.lost = true
	m.mu.Unlock()
	return m.Connector.LoseStore(ctx)
}

func (m *memoryCounter) CountHeld(ctx context.Context, r *v0_1.Recipient, email, key string) (int64, error) {
	m.mu.Lock()
	lost := m.lost
	m.mu.Unlock()
	if lost {
		return 0, nil
	}
	return m.Connector.CountHeld(ctx, r, email, key)
}

// The count asked for while the first page of the read after the loss is held is what the
// application held before the loss: a count that comes from what the connector remembers
// is 0 then, and fails the case.
func TestACountFromTheLostStoreFailsTheLostStoreCase(t *testing.T) {
	const id = "connector-obligations/lost-store-reads-every-record-and-makes-nothing-twice"
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			cfg, o, conn := startReference(t, tr, func(c string) bool { return c == id }, fixture.Faults{})
			o.Driver = &memoryCounter{Connector: conn}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			rep, err := Run(ctx, cfg, o)
			if err != nil {
				t.Fatal(err)
			}
			if len(rep.Results) != 1 || rep.Results[0].Outcome != Failed ||
				!strings.Contains(rep.Results[0].Message, "held 0 things") || !strings.Contains(rep.Results[0].Message, "where it held 1 before") {
				t.Errorf("%+v", rep.Results)
			}
			if rep.Results[0].MessageSent == "" {
				t.Error("the failure holds no exchange")
			}
		})
	}
}

// oidcOf is the provider identity a request carries after its four values, nil where it carries none.
func oidcOf(v []string) *v0_1.OidcSubject {
	if len(v) < 6 {
		return nil
	}
	return &v0_1.OidcSubject{Iss: v[4], Sub: v[5]}
}
