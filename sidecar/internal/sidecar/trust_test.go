// SPDX-License-Identifier: Apache-2.0

package sidecar_test

import (
	"bufio"
	"context"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"membcons.dev/connector/sidecar/internal/flags"
	"membcons.dev/connector/sidecar/internal/sidecar"
)

// helperArgs, when set, makes this test binary run as a sidecar that trusts what Go's
// system pool trusts, so that a test can set SSL_CERT_FILE for it before the pool is first
// read.
const helperArgs = "SIDECAR_TEST_HELPER_ARGS"

func TestMain(m *testing.M) {
	if raw := os.Getenv(helperArgs); raw != "" {
		os.Exit(helper(strings.Split(raw, "\x1f")))
	}
	os.Exit(m.Run())
}

// helper runs a sidecar with the default console client, says where it listens and when
// it announced, and stops when its input closes.
func helper(args []string) int {
	cfg, err := flags.Parse(args, os.Stdin, os.Stderr)
	if err != nil {
		return 2
	}
	secret := os.Getenv("SIDECAR_TEST_HELPER_SECRET")
	sc, err := sidecar.Start(context.Background(), sidecar.Options{
		Config: cfg, Secret: func() (string, error) { return secret, nil }, ManifestPoll: 10 * time.Millisecond,
	})
	if err != nil {
		os.Stderr.WriteString(err.Error() + "\n")
		return 2
	}
	defer sc.Close()
	os.Stdout.WriteString("local=" + sc.LocalAddrs[0] + "\n")
	os.Stdout.WriteString("push=" + sc.PushAddr + "\n")
	announced := false
	go func() {
		_, _ = bufio.NewReader(os.Stdin).ReadByte()
		_ = sc.Close()
		os.Exit(0)
	}()
	for {
		time.Sleep(10 * time.Millisecond)
		if !announced && sc.Announced() > 0 {
			announced = true
			os.Stdout.WriteString("announced\n")
		}
	}
}

type helperProc struct {
	cmd   *exec.Cmd
	lines chan string
}

// runSidecar runs the sidecar as a subprocess that trusts only the console's authority,
// named through SSL_CERT_FILE.
func (r *rig) runSidecar(args []string) *helperProc {
	r.t.Helper()
	caFile := filepath.Join(r.dir, "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.console.Server.Certificate().Raw})
	if err := os.WriteFile(caFile, pemBytes, 0o600); err != nil {
		r.t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), helperArgs+"="+strings.Join(args, "\x1f"), "SSL_CERT_FILE="+caFile, "SSL_CERT_DIR="+r.dir+"/none",
		"SIDECAR_TEST_HELPER_SECRET="+r.secret)
	in, err := cmd.StdinPipe()
	if err != nil {
		r.t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		r.t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		r.t.Fatal(err)
	}
	h := &helperProc{cmd: cmd, lines: make(chan string, 16)}
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			h.lines <- sc.Text()
		}
		close(h.lines)
	}()
	r.t.Cleanup(func() { _ = in.Close(); _ = cmd.Wait() })
	return h
}

func (h *helperProc) wait(t *testing.T, prefix string) string {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case l, ok := <-h.lines:
			if !ok {
				t.Fatalf("the sidecar ended before %q", prefix)
			}
			if strings.HasPrefix(l, prefix) {
				return strings.TrimPrefix(l, prefix)
			}
		case <-deadline:
			t.Fatalf("no %q from the sidecar", prefix)
		}
	}
}

func TestASidecarTrustsTheAuthorityNamedThroughSSLCertFileAndPairsWithItUnderPull(t *testing.T) {
	r := newRig(t)
	r.console.SetConnectorKey(r.sidecarKey())
	code, err := r.console.PullCode(r.secret)
	if err != nil {
		t.Fatal(err)
	}
	h := r.runSidecar(append(r.args(flags.Pull), code))
	h.wait(t, "announced")
	if pairs := r.console.Pairs(); len(pairs) != 1 || !pairs[0].Verified {
		t.Errorf("%+v", pairs)
	}
	if len(r.console.Announces()) != 1 {
		t.Errorf("%d announcements", len(r.console.Announces()))
	}
}

func TestASidecarTrustsTheAuthorityNamedThroughSSLCertFileAndAnnouncesToItUnderPush(t *testing.T) {
	r := newRig(t)
	h := r.runSidecar(r.args(flags.Push))
	local := h.wait(t, "local=")
	push := h.wait(t, "push=")
	r.console.SetConnectorKey(r.sidecarKey())
	resp, err := http.Post("http://"+local+"/pairing", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	k := r.consoleKey()
	status, _, raw, err := r.console.Call(context.Background(), "http://"+push+"/connectors/pair", connID, k.priv,
		pairBodyFor(k, k.proof(t, r.secret), r.console.Base()))
	if err != nil || status != http.StatusOK || !strings.Contains(string(raw), "paired") {
		t.Fatalf("%d %v %s", status, err, raw)
	}
	h.wait(t, "announced")
	if len(r.console.Announces()) != 1 {
		t.Errorf("%d announcements", len(r.console.Announces()))
	}
}
