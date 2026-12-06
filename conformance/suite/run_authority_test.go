// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Two runs that name one directory serve the console under one authority: what the
// first run printed for a connector to trust still verifies the second run's console,
// and the second run says it reused the authority.
func TestTwoRunsOfOneDirectoryServeTheConsoleUnderOneAuthority(t *testing.T) {
	sysFile, _ := systemRootsFile(t)
	ca := filepath.Join(t.TempDir(), "ca")
	var trustFile string
	var firstPEM []byte
	for run := 1; run <= 2; run++ {
		ln, public := consoleAt(t)
		var errOut bytes.Buffer
		reached := false
		reg := registryOf(t, Case{ID: "protocol-versions/dials", Group: ProtocolVersions, NoPairing: true, Run: func(c *T) error {
			roots := poolFromFile(t, trustFile)
			client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
			resp, err := client.Get(c.Config.PublicURL + "/nothing")
			if err != nil {
				return &Failure{Message: fmt.Sprintf("a client that trusts the trust file cannot reach the console: %v", err)}
			}
			resp.Body.Close()
			reached = true
			return nil
		}})
		trustFile = filepath.Join(ca, TrustFile)
		code := runMain(context.Background(), []string{
			"--transport", "pull", "--public-url", public, "--ca-dir", ca, "--system-roots", sysFile, "--pair-timeout", "50ms",
		}, Options{Registry: reg, Listener: ln, Stderr: &errOut})
		if code != 1 { // pairing did not happen: no connector is there
			t.Fatalf("run %d: exit status %d: %s", run, code, errOut.String())
		}
		if !reached {
			t.Fatalf("run %d: the case did not reach the console: %s", run, errOut.String())
		}
		pem, _ := os.ReadFile(filepath.Join(ca, AuthorityFile))
		if run == 1 {
			firstPEM = pem
			if !strings.Contains(errOut.String(), "made the test authority") || !strings.Contains(errOut.String(), "SSL_CERT_FILE=") {
				t.Errorf("run 1 said:\n%s", errOut.String())
			}
			continue
		}
		if !bytes.Equal(pem, firstPEM) {
			t.Error("the second run made another authority")
		}
		if !strings.Contains(errOut.String(), "the one earlier runs used") {
			t.Errorf("run 2 said:\n%s", errOut.String())
		}
	}
}

// A run whose console name is outside the permitted names does not begin.
func TestRunRefusesAConsoleNameTheAuthorityDoesNotPermit(t *testing.T) {
	sysFile, _ := systemRootsFile(t)
	ca := filepath.Join(t.TempDir(), "ca")
	cfg := Config{Transport: Pull, PublicURL: "https://console.example", CADir: ca, SystemRoots: sysFile}
	if _, err := Run(context.Background(), cfg, Options{Registry: NewRegistry()}); err == nil || !strings.Contains(err.Error(), "outside the names") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(ca); err == nil {
		t.Error("the authority's directory was made")
	}
}

// --ca-out still writes the authority's certificate, the lasting one's, so a connector
// that trusts it by that file keeps working.
func TestCAOutHoldsTheLastingAuthority(t *testing.T) {
	sysFile, _ := systemRootsFile(t)
	ca := filepath.Join(t.TempDir(), "ca")
	out := filepath.Join(t.TempDir(), "ca-out.pem")
	ln, public := consoleAt(t)
	cfg := Config{Transport: Pull, PublicURL: public, CADir: ca, SystemRoots: sysFile, CAOut: out, PairTimeout: 50 * time.Millisecond}
	if _, err := Run(context.Background(), cfg, Options{Registry: NewRegistry(), Listener: ln}); err != nil {
		t.Fatal(err)
	}
	a, _ := os.ReadFile(out)
	b, _ := os.ReadFile(filepath.Join(ca, AuthorityFile))
	if len(a) == 0 || !bytes.Equal(a, b) {
		t.Error("--ca-out does not hold the lasting authority's certificate")
	}
}

// A run with --per-run-authority serves a console named outside the permitted names
// from an authority made for the run, says so as it did before the lasting authority
// existed, and keeps nothing in the default directory.
func TestPerRunAuthorityRunServesAnyNameAndSaysItIsForThisRunAlone(t *testing.T) {
	// A home of this test's own, so that no other test's run has made a directory in it.
	home := t.TempDir()
	for k, v := range map[string]string{
		"HOME": home, "XDG_CONFIG_HOME": filepath.Join(home, "config"), "XDG_DATA_HOME": filepath.Join(home, "data"),
		"AppData": filepath.Join(home, "roaming"), "LocalAppData": filepath.Join(home, "local"),
	} {
		t.Setenv(k, v)
	}
	ln, _ := consoleAt(t)
	cfg, err := ParseArgs([]string{"--transport", "pull", "--public-url", "https://console.example.test:8443", "--per-run-authority", "--pair-timeout", "50ms"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "ca-out.pem")
	cfg.CAOut = out
	var errOut bytes.Buffer
	if _, err := Run(context.Background(), cfg, Options{Registry: NewRegistry(), Listener: ln, Stderr: &errOut}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errOut.String(), "trust this authority for this run alone") {
		t.Errorf("the run said:\n%s", errOut.String())
	}
	if strings.Contains(errOut.String(), "SSL_CERT_FILE") {
		t.Errorf("a per-run authority printed the lasting authority's trust lines:\n%s", errOut.String())
	}
	pem, _ := os.ReadFile(out)
	if len(pem) == 0 || !strings.Contains(errOut.String(), string(pem)) {
		t.Error("--ca-out does not hold the certificate the run printed")
	}
	if entries, _ := os.ReadDir(home); len(entries) != 0 {
		t.Errorf("the run made %d entries in the user's directories, the first %s", len(entries), entries[0].Name())
	}
}
