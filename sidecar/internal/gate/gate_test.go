// SPDX-License-Identifier: Apache-2.0

package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// This test and the stub are test doubles for the sidecar's own gate, and not a starting
// point for a connector: the stub stands for an application, and the driver the suite
// runs does what the suite asks of the author from the stub's memory, which a connector's
// author does in the real application. The driver is this test binary run again (TestMain
// below); it asks a small control server of the test, on 127.0.0.1, to do each thing to the
// stub and the sidecar. The template a connector's author copies is
// conformance/driver/driver.sh.
//
// The sidecar is held to the conformance suite's core: the suite is built from the
// repository's source and run against the sidecar program, built from its source, in
// front of the stub of this package, under each transport. Under push the sidecar
// serves HTTPS from certificate files of a throwaway authority the suite trusts through
// its SSL_CERT_FILE, and trusts the authority the suite printed through its own. The
// run must exit 0.
//
// The suite waits five minutes in each of two cases, a Retry-After of a day and a 413, so
// a run takes longer than the ten minutes a test binary has by default; the pipeline sets
// -timeout.

const manifestText = `{
  "protocol_version": "0.1",
  "provider": "refapp",
  "display_name": "Reference application",
  "classes": [],
  "max_read_back_page": 50,
  "identity": ["email"],
  "keys": [
    {"key": "refapp_editing", "display_name": "Editing", "recipient": "person", "kind": "switch",
     "while_off": "The person's sites stay online and read-only."},
    {"key": "refapp_hosting", "display_name": "Hosting", "recipient": "workspace", "kind": "switch",
     "while_off": "Nothing the workspace made public stays reachable."},
    {"key": "refapp_sites", "display_name": "Sites", "recipient": "workspace", "kind": "limit", "unit": "sites",
     "enforced_by": "application", "order": "least_recently_used",
     "steps": [{"id": "read_only", "does": "restrict", "sentence": "A site stays online and can no longer be edited."}]}
  ],
  "on_forget": {"value": "detach", "sentence": "The account stays without the person's name and email address."}
}`

// build builds the program of one package of one module into dir, from source.
func build(t *testing.T, dir, module, pkg, name string) string {
	t.Helper()
	out := filepath.Join(dir, name)
	cmd := exec.Command("go", "build", "-o", out, pkg)
	cmd.Dir = module
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building %s: %v\n%s", name, err, b)
	}
	return out
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// process is one run of the sidecar program.
type process struct {
	cmd  *exec.Cmd
	done chan struct{}
}

// sidecarRun starts and stops the sidecar program as the author of a connector would.
type sidecarRun struct {
	t         *testing.T
	binary    string
	transport string
	env       []string
	storeDir  string
	listen    string
	pushAddr  string
	connector string
	manifest  string
	certFile  string
	keyFile   string

	mu       sync.Mutex
	cur      *process
	out      bytes.Buffer
	refusals int
}

func (s *sidecarRun) store() string { return filepath.Join(s.storeDir, "store.json") }

// start runs the program; code is the pull code of a pairing, and a store that exists
// makes it a pairing again.
func (s *sidecarRun) start(code string) { s.run(code, false) }

// run starts the program, with --repair when the push sidecar is to make a code again.
func (s *sidecarRun) run(code string, repair bool) {
	s.t.Helper()
	args := []string{"--transport", s.transport, "--listen", s.listen, "--connector", s.connector,
		"--manifest", s.manifest, "--store", s.store()}
	if s.transport == "push" {
		args = append(args, "--push-listen", s.pushAddr, "--tls-cert", s.certFile, "--tls-key", s.keyFile)
	}
	if _, err := os.Stat(s.store()); code != "" && err == nil {
		repair = true
	}
	if repair {
		args = append(args, "--repair")
	}
	if code != "" {
		args = append(args, code)
	}
	cmd := exec.Command(s.binary, args...)
	cmd.Env = append(os.Environ(), s.env...)
	cmd.Stderr = &lockedWriter{mu: &s.mu, w: &s.out}
	if err := cmd.Start(); err != nil {
		s.t.Fatal(err)
	}
	p := &process{cmd: cmd, done: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(p.done) }()
	s.mu.Lock()
	s.cur = p
	s.mu.Unlock()
}

// corrected does what an operator does once the console refused the manifest: it
// changes the file. A pairing the console refused for the manifest is made again only
// once the file changes (a pull sidecar's call waits for it; under push the operator
// pairs with a new code once it does), and the suite refuses manifests on purpose; a
// manifest that was not refused since the last call is left as it is. A restart needs no
// change of the file: the sidecar announces the manifest after each restart. Call it with
// the sidecar stopped.
func (s *sidecarRun) corrected() {
	n := strings.Count(s.output(), "op=announce outcome=refused") + strings.Count(s.output(), "op=pair outcome=refused")
	if n == s.refusals {
		return
	}
	s.refusals = n
	raw, err := os.ReadFile(s.manifest)
	if err != nil {
		s.t.Fatal(err)
	}
	tmp := s.manifest + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		s.t.Fatal(err)
	}
	if err := os.Rename(tmp, s.manifest); err != nil {
		s.t.Fatal(err)
	}
}

// stop ends the running program and waits for it, so that its store is free.
func (s *sidecarRun) stop() {
	s.mu.Lock()
	p := s.cur
	s.cur = nil
	s.mu.Unlock()
	if p == nil {
		return
	}
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
	case <-time.After(20 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.done
	}
}

func (s *sidecarRun) output() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.out.String()
}

// deleteStore removes the store and the lock beside it.
func (s *sidecarRun) deleteStore() {
	entries, _ := os.ReadDir(s.storeDir)
	for _, e := range entries {
		_ = os.Remove(filepath.Join(s.storeDir, e.Name()))
	}
}

// code asks the running push sidecar for its pairing code. A sidecar that is paired
// makes none unless it was started with --repair, so it is stopped and started again
// with it, as an operator does who pairs a connector again.
func (s *sidecarRun) code() (string, error) {
	if c, err := s.tryCode(); err == nil {
		return c, nil
	}
	s.stop()
	s.corrected()
	s.run("", true)
	return s.tryCode()
}

func (s *sidecarRun) tryCode() (string, error) {
	deadline := time.Now().Add(20 * time.Second)
	for {
		req, _ := http.NewRequest(http.MethodPost, "http://"+s.listen+"/pairing", nil)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			var v struct {
				Code string `json:"code"`
			}
			if json.Unmarshal(raw, &v) == nil && v.Code != "" {
				return v.Code, nil
			}
			return "", fmt.Errorf("no code in %s", raw)
		}
		if time.Now().After(deadline) {
			return "", err
		}
		time.Sleep(50 * time.Millisecond)
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// driverEnv names, in the environment of the test binary run as the driver, the address of
// the test's control server.
const driverEnv = "GATE_DRIVER_URL"

// TestMain makes the test binary the suite's driver program when driverEnv is set: the suite
// runs it once for each request, as `VERB [-- VALUE...]`, and it asks the control server of
// the test to do the request.
func TestMain(m *testing.M) {
	if url := os.Getenv(driverEnv); url != "" {
		os.Exit(driverMain(url))
	}
	os.Exit(m.Run())
}

// The exit statuses the suite reads from a driver program.
const (
	exitCannot  = 3
	exitUnknown = 64
)

type controlRequest struct {
	Verb   string   `json:"verb"`
	Values []string `json:"values"`
	Stdin  string   `json:"stdin"`
}

type controlAnswer struct {
	Out  string `json:"out"`
	Err  string `json:"err"`
	Exit int    `json:"exit"`
}

func driverMain(url string) int {
	args := os.Args[1:]
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "no request")
		return exitUnknown
	}
	req := controlRequest{Verb: args[0]}
	if len(args) > 1 {
		if args[1] != "--" {
			fmt.Fprintln(os.Stderr, "the values do not follow --")
			return exitUnknown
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

// control is what the driver reaches: it starts and stops the sidecar and changes the stub,
// for each request the suite sends.
func (s *sidecarRun) control(stub *Stub) http.Handler {
	var serial sync.Mutex
	// What the driver keeps of the access it opened, by recipient and key: the secret and the
	// session, and the stub's own identifier of the account.
	type keptAccess struct{ secret, session, accountID string }
	kept := map[string]keptAccess{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req controlRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		serial.Lock()
		defer serial.Unlock()
		var ans controlAnswer
		v := req.Values
		want := func(n int) bool {
			if len(v) != n {
				ans.Exit, ans.Err = exitUnknown, fmt.Sprintf("%s takes %d values, not %d\n", req.Verb, n, len(v))
				return false
			}
			return true
		}
		switch req.Verb {
		case "restart":
			s.stop()
			s.start("")
		case "lose-store":
			s.stop()
			s.deleteStore()
			s.corrected()
			if s.transport == "push" {
				s.start("")
			}
		case "give-code":
			// The code is the one line on standard input, and may hold a space.
			s.stop()
			s.corrected()
			s.start(strings.TrimRight(req.Stdin, "\r\n"))
		case "show-code":
			code, err := s.code()
			if err != nil {
				ans.Exit, ans.Err = 1, err.Error()
				break
			}
			ans.Out = code + "\n"
		case "refuse-entry":
			if want(1) {
				stub.RefuseEntry(v[0])
			}
		case "allow-entries":
			stub.AllowEntries()
		case "switch-off":
			if want(4) {
				stub.SwitchOff(v[0], v[1], v[2], v[3])
			}
		case "make-account":
			if want(4) && !stub.MakeAccount(v[2], v[3]) {
				ans.Exit, ans.Err = exitCannot, "the stub holds an account under the email already\n"
			}
		case "give-account":
			if want(4) {
				if stub.GiveAccount(v[0], v[1], v[2], v[3]) {
					ans.Out = "given\n"
				} else {
					ans.Exit, ans.Err = exitCannot, "the stub holds an account under the email already\n"
				}
			}
		case "count-held":
			if want(4) {
				ans.Out = strconv.FormatInt(stub.Held(v[0], v[1], v[2], v[3]), 10) + "\n"
			}
		case "open-access":
			// The driver keeps the secret and the session here, by recipient and key, and
			// never prints them.
			if want(4) {
				secret, session, ok := stub.OpenAccess(v[0], v[1], v[2], v[3])
				if !ok {
					ans.Exit, ans.Err = exitCannot, "no switch is on for the recipient\n"
					break
				}
				accountID, _ := stub.AccountID(v[0], v[1], v[2])
				kept[v[0]+"/"+v[1]+"/"+v[3]] = keptAccess{secret, session, accountID}
			}
		case "try-other-access":
			if want(4) {
				k, ok := kept[v[0]+"/"+v[1]+"/"+v[3]]
				if !ok {
					ans.Exit, ans.Err = exitCannot, "no access was opened for the recipient\n"
					break
				}
				feed, issued := stub.ActWithOther(k.accountID, v[3])
				reader, _ := stub.ActWithReader(k.accountID, v[3])
				if !issued {
					ans.Out = "none\n"
					break
				}
				yesNo := map[bool]string{true: "yes\n", false: "no\n"}
				ans.Out = "feed client password " + yesNo[feed] + "reader password " + yesNo[reader]
			}
		case "replace-secret":
			if want(4) {
				k, ok := kept[v[0]+"/"+v[1]+"/"+v[3]]
				if !ok {
					ans.Exit, ans.Err = exitCannot, "no access was opened for the recipient\n"
					break
				}
				secret, set := stub.ReplaceSecret(k.accountID, v[3])
				if !set {
					ans.Exit, ans.Err = exitCannot, "no access was opened for the recipient\n"
					break
				}
				k.secret = secret
				kept[v[0]+"/"+v[1]+"/"+v[3]] = k
				ans.Out = "done\n"
			}
		case "rename-account":
			if want(5) {
				k, ok := kept[v[0]+"/"+v[1]+"/"+v[3]]
				if !ok {
					ans.Exit, ans.Err = exitCannot, "no access was opened for the recipient\n"
					break
				}
				was, renamed := stub.Rename(k.accountID, v[4])
				if !renamed {
					ans.Exit, ans.Err = exitCannot, "the stub holds no such account\n"
					break
				}
				ans.Out = was + "\n"
			}
		case "claim-identity":
			// The stub finds an account by the email in a field only its administrator sets, and
			// has no field a holder sets without proof to claim, so that the case is skipped.
			if want(4) {
				ans.Out = "none\n"
			}
		case "make-admin":
			// The stub has no role of an administrator to give, so the case that needs one is
			// skipped.
			if want(4) {
				ans.Out = "none\n"
			}
		case "try-sign-in":
			if want(4) {
				k, ok := kept[v[0]+"/"+v[1]+"/"+v[3]]
				if !ok {
					ans.Exit, ans.Err = exitCannot, "no access was opened for the recipient\n"
					break
				}
				_, worked := stub.SignIn(k.accountID, v[3], k.secret)
				ans.Out = map[bool]string{true: "yes\n", false: "no\n"}[worked]
			}
		case "account-state":
			if want(4) {
				k, ok := kept[v[0]+"/"+v[1]+"/"+v[3]]
				if !ok {
					ans.Exit, ans.Err = exitCannot, "no access was opened for the recipient\n"
					break
				}
				ans.Out = stub.AccountState(k.accountID, v[2]) + "\n"
			}
		case "share-things":
			if want(6) {
				if !stub.ShareThings(v[0], v[1], v[2], v[4], v[5]) {
					ans.Exit, ans.Err = exitCannot, "the stub holds no such accounts\n"
					break
				}
				ans.Out = "shared\n"
			}
		case "look-at-things":
			if want(6) {
				private, shared := stub.LookAtThings(v[0], v[1])
				ans.Out = "private " + private + "\nshared " + shared + "\nlinked none\n"
			}
		case "sign-up":
			// The stub has no sign-up.
			if want(2) {
				ans.Out = "no\n"
			}
		case "try-notice":
			if want(4) {
				ans.Out = map[bool]string{true: "yes\n", false: "no\n"}[stub.Notices(v[0], v[1], v[2], v[3])]
			}
		case "try-access":
			if want(5) {
				k, ok := kept[v[0]+"/"+v[1]+"/"+v[3]]
				if !ok {
					ans.Exit, ans.Err = exitCannot, "no access was opened for the recipient\n"
					break
				}
				session, worked := k.session, true
				if v[4] == "fresh" {
					session, worked = stub.SignIn(k.accountID, v[3], k.secret)
				}
				worked = worked && stub.Act(k.accountID, v[3], session)
				ans.Out = map[bool]string{true: "yes\n", false: "no\n"}[worked]
			}
		default:
			ans.Exit, ans.Err = exitUnknown, "no request named "+req.Verb+"\n"
		}
		_ = json.NewEncoder(w).Encode(ans)
	})
}

// stamp is a file of the sidecar's module that the test opens as its last act, at a
// modification time of that moment.
const stamp = "testdata/uncached"

// keepNoResult makes the go command keep no result of this test. The test builds the
// sidecar and the conformance suite in processes of its own, from sources of this module
// and of the two others. The go command keeps the result of a passed test while the files
// the test opened and the variables it read are as they were, and counts none of the
// files outside this module, so a change to the protocol, the suite or the sidecar's
// sources would leave a pass in place. The go command also keeps no result whose input
// file is less than two seconds old (the guard against a write the file system's
// timestamp does not show), so the test touches and opens a file of this module as it
// ends, and a local `go test ./...` runs the gate again without `-count=1`. The cleanup
// is registered first so that it runs after every other, the subtests' included.
func keepNoResult(t *testing.T) {
	t.Cleanup(func() {
		now := time.Now()
		if err := os.Chtimes(stamp, now, now); err != nil {
			t.Logf("the go command may keep this result, as %s cannot be stamped: %v", stamp, err)
			return
		}
		if f, err := os.Open(stamp); err == nil {
			_ = f.Close()
		}
	})
}

func TestTheConformanceSuiteCoreRunsAgainstTheSidecarUnderEachTransport(t *testing.T) {
	keepNoResult(t)
	if testing.Short() {
		t.Skip("the suite takes more than ten minutes")
	}
	root := filepath.Join("..", "..", "..")
	dir := t.TempDir()
	sidecarBin := build(t, dir, filepath.Join(root, "sidecar"), "./cmd/membcons-sidecar", "membcons-sidecar")
	suiteBin := build(t, dir, filepath.Join(root, "conformance"), "./cmd/membcons-conformance", "membcons-conformance")
	for _, transport := range []string{"push", "pull"} {
		// GATE_TRANSPORT narrows a run to one transport while a failure is looked into.
		if only := os.Getenv("GATE_TRANSPORT"); only != "" && only != transport {
			continue
		}
		t.Run(transport, func(t *testing.T) {
			t.Parallel()
			runGate(t, transport, sidecarBin, suiteBin)
		})
	}
}

func runGate(t *testing.T, transport, sidecarBin, suiteBin string) {
	work := t.TempDir()
	stub := NewStub()
	srv := httptest.NewServer(stub.Handler())
	t.Cleanup(srv.Close)
	manifest := filepath.Join(work, "manifest.json")
	if err := os.WriteFile(manifest, []byte(manifestText), 0o600); err != nil {
		t.Fatal(err)
	}
	storeDir := filepath.Join(work, "store")
	if err := os.Mkdir(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	consoleCA := filepath.Join(work, "console-ca.pem")
	sc := &sidecarRun{
		t: t, binary: sidecarBin, transport: transport, storeDir: storeDir, listen: freeAddr(t),
		connector: srv.Listener.Addr().String(), manifest: manifest,
		// The authority the suite prints is written once the suite has made it; the sidecar
		// reads the file when it first verifies the console's certificate.
		env: []string{"SSL_CERT_FILE=" + consoleCA},
	}
	t.Cleanup(sc.stop)
	t.Cleanup(func() {
		if t.Failed() {
			n := 4000
			if os.Getenv("GATE_VERBOSE") != "" {
				n = len(sc.output())
			}
			t.Logf("the sidecar wrote:\n%s", tail(sc.output(), n))
		}
	})

	consoleAddr := freeAddr(t)
	suiteArgs := []string{"-transport", transport, "-public-url", "https://" + consoleAddr + "/console",
		"-ca-dir", filepath.Join(work, "authority"), "-ca-out", consoleCA, "-report", filepath.Join(work, "report.json")}
	control := httptest.NewServer(sc.control(stub))
	t.Cleanup(control.Close)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The suite sends every request to this test binary, run again as the driver.
	suiteArgs = append(suiteArgs, "-driver", self)
	suiteEnv := append(os.Environ(), driverEnv+"="+control.URL)
	if transport == "push" {
		auth := newAuthority(t)
		authFile := filepath.Join(work, "sidecar-ca.pem")
		if err := os.WriteFile(authFile, auth.pem, 0o600); err != nil {
			t.Fatal(err)
		}
		sc.certFile, sc.keyFile = auth.issue(t, work)
		sc.pushAddr = freeAddr(t)
		sc.start("")
		code, err := sc.code()
		if err != nil {
			t.Fatal(err)
		}
		suiteArgs = append(suiteArgs, "-address", "https://"+sc.pushAddr+"/apps/forum", "-code", code)
		suiteEnv = append(suiteEnv, "SSL_CERT_FILE="+authFile)
	}

	// The run under pull takes about half an hour: besides two Retry-After waits of five
	// minutes, two cases wait five and a half minutes each for a call a correct connector
	// never makes.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, suiteBin, suiteArgs...)
	cmd.Env = suiteEnv
	var log bytes.Buffer
	cmd.Stderr = &log
	waitErr := cmd.Run()

	report := readReport(filepath.Join(work, "report.json"))
	var exitErr *exec.ExitError
	if waitErr != nil {
		code := -1
		if errors.As(waitErr, &exitErr) {
			code = exitErr.ExitCode()
		}
		t.Fatalf("the suite exited %d, not 0: %v\n%s\n%s", code, waitErr, report.failures(), tail(log.String(), 3000))
	}
	if report.passed < 20 {
		t.Errorf("only %d cases passed", report.passed)
	}
	if f := report.failures(); f != "" {
		t.Errorf("%s", f)
	}
}

type reportSummary struct {
	passed  int
	failed  []string
	pairing string
}

func (r reportSummary) failures() string {
	var b strings.Builder
	if r.pairing != "" {
		b.WriteString("pairing: " + r.pairing + "\n")
	}
	for _, f := range r.failed {
		b.WriteString(f + "\n")
	}
	return b.String()
}

func readReport(path string) reportSummary {
	var out reportSummary
	raw, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	var rep struct {
		Pairing *struct{ Message string } `json:"pairing"`
		Results []struct {
			ID, Outcome, Message string
		} `json:"results"`
	}
	if json.Unmarshal(raw, &rep) != nil {
		return out
	}
	if rep.Pairing != nil {
		out.pairing = rep.Pairing.Message
	}
	for _, r := range rep.Results {
		switch r.Outcome {
		case "passed":
			out.passed++
		case "failed":
			out.failed = append(out.failed, r.ID+": "+r.Message)
		}
	}
	return out
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}
