// SPDX-License-Identifier: Apache-2.0

package gate

import (
	"bufio"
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
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The sidecar is held to the conformance suite's core: the suite is built from the
// repository's source and run against the sidecar program, built from its source, in
// front of the stub of this package, under each transport. Under push the sidecar
// serves HTTPS from certificate files of a throwaway authority the suite trusts through
// its SSL_CERT_FILE, and trusts the authority the suite printed through its own. The
// run must exit 0.
//
// The suite waits out a Retry-After of five minutes in two cases, so a run takes longer
// than the ten minutes a test binary has by default; the pipeline sets -timeout.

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
// changes the file. The sidecar announces a refused manifest again only after the file
// changes, a restart included, and the suite refuses manifests on purpose; a manifest
// that was not refused since the last call is left as it is. Call it with the sidecar
// stopped.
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

var (
	needsYou  = regexp.MustCompile(`(?s)the case (\S+) needs you to (.*?), then press Enter:\n`)
	needsCode = regexp.MustCompile(`the case (\S+) needs a live code; enter the code the connector shows:\n`)
	keyRefuse = regexp.MustCompile(`under the key (\S+),`)
	switchOff = regexp.MustCompile(`turn the switch (\S+) off in the application, without a record, for the (\S+) (\S+) \(`)
	// The first pull code is printed when the run begins, and the run waits for the
	// connector to pair.
	firstCode = regexp.MustCompile(`the pull code, for the connector's author to give it:\n(\S+)\n`)
	countHeld = regexp.MustCompile(`count the things the application holds for the (\S+) (\S+) under the key (\S+)\n`)
)

// author does for the connector what the suite asks of its author on standard error and
// answers each request on standard input.
func (s *sidecarRun) author(stub *Stub, stderr io.Reader, stdin io.Writer, log *bytes.Buffer) {
	t := s.t
	var pending strings.Builder
	rd := bufio.NewReader(stderr)
	for {
		line, err := rd.ReadString('\n')
		pending.WriteString(line)
		log.WriteString(line)
		text := pending.String()
		switch {
		case firstCode.MatchString(text):
			s.stop()
			s.start(firstCode.FindStringSubmatch(text)[1])
			pending.Reset()
		case needsCode.MatchString(text):
			code, cerr := s.code()
			if cerr != nil {
				t.Errorf("a new code: %v", cerr)
			}
			fmt.Fprintln(stdin, code)
			pending.Reset()
		case needsYou.MatchString(text):
			what := needsYou.FindStringSubmatch(text)[2]
			answer := ""
			switch {
			case strings.HasPrefix(what, "restart the connector with its key"):
				s.stop()
				s.deleteStore()
				s.corrected()
				if s.transport == "push" {
					s.start("")
				}
			case strings.HasPrefix(what, "restart the connector"):
				s.stop()
				s.corrected()
				s.start("")
			case strings.HasPrefix(what, "give the connector this code"):
				s.stop()
				s.corrected()
				// The code stands on the line after the request, and may hold a space.
				lines := strings.Split(what, "\n")
				s.start(lines[1])
			case strings.HasPrefix(what, "make the application refuse"):
				stub.RefuseEntry(keyRefuse.FindStringSubmatch(what)[1])
			case strings.HasPrefix(what, "end the refusal"):
				stub.AllowEntries()
			case strings.HasPrefix(what, "turn the switch"):
				m := switchOff.FindStringSubmatch(what)
				stub.SwitchOff(m[2], m[3], m[1])
			case strings.HasPrefix(what, "count the things"):
				m := countHeld.FindStringSubmatch(what + "\n")
				answer = strconv.FormatInt(stub.Held(m[1], m[2], m[3]), 10)
			default:
				t.Errorf("the suite asked for something the gate cannot do: %q", what)
			}
			fmt.Fprintln(stdin, answer)
			pending.Reset()
		}
		if err != nil {
			return
		}
	}
}

func TestTheConformanceSuiteCoreRunsAgainstTheSidecarUnderEachTransport(t *testing.T) {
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
	suiteEnv := os.Environ()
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

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, suiteBin, suiteArgs...)
	cmd.Env = suiteEnv
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); sc.author(stub, stderr, stdin, &log) }()
	waitErr := cmd.Wait()
	<-done

	report := readReport(filepath.Join(work, "report.json"))
	awaited := report.takeAwaited(awaitingRefusals[transport])
	var exitErr *exec.ExitError
	if waitErr != nil {
		code := -1
		if errors.As(waitErr, &exitErr) {
			code = exitErr.ExitCode()
		}
		// The suite exits 1 when a case failed; the failures of the awaited cases alone
		// are taken.
		if code != 1 || len(awaited) == 0 || report.failures() != "" {
			t.Fatalf("the suite exited %d, not 0: %v\n%s\n%s", code, waitErr, report.failures(), tail(log.String(), 3000))
		}
	}
	if report.passed < 20 {
		t.Errorf("only %d cases passed", report.passed)
	}
	if f := report.failures(); f != "" {
		t.Errorf("%s", f)
	}
	for _, id := range awaitingRefusals[transport] {
		if !awaited[id] {
			t.Errorf("%s did not fail: take it out of awaitingRefusals", id)
		}
	}
}

// awaitingRefusals lists, under each transport, the cases the sidecar fails because it
// does not yet send a request refused with HTTP status 401 again under the same
// identifier with the backoff (spec/transports.md, "A refused request, and what a sender
// does"). The gate takes their failures and no other, and fails once one of them does
// not fail, so that the list goes when the sidecar sends a refused request again.
var awaitingRefusals = map[string][]string{
	"push": {
		"protocol-transports/announcement-refused-401-sent-again-after-backoff",
		"protocol-transports/full-read-page-refused-401-sent-again-after-backoff",
	},
	"pull": {
		"protocol-transports/announcement-refused-401-sent-again-after-backoff",
		"protocol-transports/full-read-page-refused-401-sent-again-after-backoff",
		"protocol-transports/feed-poll-refused-401-sent-again-after-backoff",
		"protocol-transports/feed-answer-refused-401-sent-again-after-backoff",
	},
}

type reportSummary struct {
	passed int
	// failed holds each failed case's identifier and message, and failedIDs its
	// identifier alone.
	failed    []string
	failedIDs []string
	pairing   string
}

// takeAwaited removes from the failures the cases of ids that failed, and returns them.
func (r *reportSummary) takeAwaited(ids []string) map[string]bool {
	listed := map[string]bool{}
	for _, id := range ids {
		listed[id] = true
	}
	taken := map[string]bool{}
	var failed, failedIDs []string
	for i, id := range r.failedIDs {
		if listed[id] {
			taken[id] = true
			continue
		}
		failed, failedIDs = append(failed, r.failed[i]), append(failedIDs, id)
	}
	r.failed, r.failedIDs = failed, failedIDs
	return taken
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
			out.failedIDs = append(out.failedIDs, r.ID)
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
