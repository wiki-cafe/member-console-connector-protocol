// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// certRun runs the cert command in a directory of its own and returns its output.
func certRun(t *testing.T, work string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = runMain(context.Background(), append([]string{"cert"}, args...), Options{Stdout: &out, Stderr: &errOut})
	return code, out.String(), errOut.String()
}

// The files the command writes load as a pair, and the certificate verifies for each
// permitted name, and for the container name, under the trust file.
func TestCertWritesAPairThatVerifiesForEachPermittedName(t *testing.T) {
	sysFile, _ := systemRootsFile(t)
	for _, name := range []string{"localhost", "connector.localhost", "127.0.0.1", "::1", "host.docker.internal"} {
		t.Run(name, func(t *testing.T) {
			work := t.TempDir()
			ca := filepath.Join(work, "ca")
			certFile, keyFile := filepath.Join(work, "c.pem"), filepath.Join(work, "k.pem")
			code, out, errOut := certRun(t, work, "--ca-dir", ca, "--system-roots", sysFile, "--name", name, "--cert-out", certFile, "--key-out", keyFile)
			if code != 0 {
				t.Fatalf("exit status %d: %s", code, errOut)
			}
			pair, err := tls.LoadX509KeyPair(certFile, keyFile)
			if err != nil {
				t.Fatalf("the files do not load as a pair: %v", err)
			}
			// The file is a chain of two: the certificate, and the intermediate that signed it.
			if len(pair.Certificate) != 2 {
				t.Fatalf("the certificate file holds %d certificates, want the certificate and the intermediate", len(pair.Certificate))
			}
			leaf, err := x509.ParseCertificate(pair.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			pool := poolFromFile(t, filepath.Join(ca, TrustFile))
			now := time.Now()
			opts := func(host string) x509.VerifyOptions {
				return chainOptions(pair, pool, dnsOnly(host), now)
			}
			for _, host := range []string{name, ContainerHost} {
				if _, err := leaf.Verify(opts(host)); err != nil {
					t.Errorf("the certificate does not verify for %s: %v", host, err)
				}
				if err := leaf.VerifyHostname(host); err != nil {
					t.Errorf("the certificate does not name %s: %v", host, err)
				}
			}
			// Apple refuses a validity of more than 825 days and an hour.
			if life := leaf.NotAfter.Sub(leaf.NotBefore); life < 800*24*time.Hour || life > 825*24*time.Hour {
				t.Errorf("the certificate is valid from %s to %s", leaf.NotBefore, leaf.NotAfter)
			}
			for _, want := range []string{"--tls-cert " + certFile, "--tls-key " + keyFile, "SSL_CERT_FILE="} {
				if !strings.Contains(out, want) {
					t.Errorf("the output lacks %q:\n%s", want, out)
				}
			}
			if runtime.GOOS != "windows" {
				if fi, _ := os.Stat(keyFile); fi.Mode().Perm() != 0o600 {
					t.Errorf("the key has mode %04o", fi.Mode().Perm())
				}
			}
		})
	}
}

// A listener served with the pair is reached by a client that trusts the trust file
// and refused by one that does not: the one authority serves both directions.
func TestCertPairServesATLSListenerTheTrustFileReaches(t *testing.T) {
	sysFile, _ := systemRootsFile(t)
	work := t.TempDir()
	ca := filepath.Join(work, "ca")
	certFile, keyFile := filepath.Join(work, "c.pem"), filepath.Join(work, "k.pem")
	if code, _, errOut := certRun(t, work, "--ca-dir", ca, "--system-roots", sysFile, "--cert-out", certFile, "--key-out", keyFile); code != 0 {
		t.Fatalf("exit status %d: %s", code, errOut)
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	get := func(roots *x509.CertPool) error {
		c := &http.Client{Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots},
			// The listener is on the loopback address; the name asked for is the certificate's.
			DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, n, ln.Addr().String())
			},
		}}
		resp, err := c.Get("https://localhost:" + port + "/")
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := get(poolFromFile(t, filepath.Join(ca, TrustFile))); err != nil {
		t.Errorf("a client that trusts the trust file: %v", err)
	}
	if err := get(x509.NewCertPool()); err == nil {
		t.Error("a client that trusts nothing reached the listener")
	}
}

// A name outside the permitted names is refused before anything is issued: no
// authority directory, no certificate and no key.
func TestCertRefusesANameOutsideTheConstraintsBeforeIssuingAnything(t *testing.T) {
	for _, args := range [][]string{
		{"--name", "example.com"},
		{"--name", "localhost", "--name", "127.0.0.2"},
		{"--name", "*.localhost"},
		{"--name", "localhost:8443"},
		{"--name", ""},
	} {
		work := t.TempDir()
		ca := filepath.Join(work, "ca")
		full := append([]string{"--ca-dir", ca, "--cert-out", filepath.Join(work, "c.pem"), "--key-out", filepath.Join(work, "k.pem")}, args...)
		code, out, errOut := certRun(t, work, full...)
		if code != 2 {
			t.Errorf("%v: exit status %d, want 2", args, code)
		}
		if !strings.Contains(errOut, "outside the names the test authority permits") && !strings.Contains(errOut, "empty") {
			t.Errorf("%v: standard error does not say why: %s", args, errOut)
		}
		if out != "" {
			t.Errorf("%v: standard output: %s", args, out)
		}
		entries, _ := os.ReadDir(work)
		if len(entries) != 0 {
			t.Errorf("%v: %d files were made", args, len(entries))
		}
	}
}

func TestCertDefaultsToLocalhostAndEveryNameIsListedOnce(t *testing.T) {
	sysFile, _ := systemRootsFile(t)
	work := t.TempDir()
	certFile := filepath.Join(work, "c.pem")
	args := []string{"--ca-dir", filepath.Join(work, "ca"), "--system-roots", sysFile, "--cert-out", certFile, "--key-out", filepath.Join(work, "k.pem")}
	if code, _, errOut := certRun(t, work, args...); code != 0 {
		t.Fatalf("exit status %d: %s", code, errOut)
	}
	leaf := leafFromFile(t, certFile)
	if got := strings.Join(leaf.DNSNames, " "); got != "localhost host.docker.internal" {
		t.Errorf("DNS names = %q", got)
	}
	again := append([]string{"--name", "host.docker.internal", "--name", "HOST.docker.internal", "--name", "app.localhost"}, args...)
	if code, _, errOut := certRun(t, work, again...); code != 0 {
		t.Fatalf("exit status %d: %s", code, errOut)
	}
	if got := strings.Join(leafFromFile(t, certFile).DNSNames, " "); got != "host.docker.internal app.localhost" {
		t.Errorf("DNS names = %q", got)
	}
}

// leafFromFile is the first certificate of a chain file.
func leafFromFile(t *testing.T, file string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	ders := derOf(data)
	if len(ders) != 2 { // the certificate and the intermediate that signed it
		t.Fatalf("%s holds %d certificates", file, len(ders))
	}
	c, err := x509.ParseCertificate(ders[0])
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Issued again, the key file keeps its owner-only mode.
func TestCertKeepsTheKeyPrivateWhenItIsWrittenAgain(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits mean nothing on Windows")
	}
	sysFile, _ := systemRootsFile(t)
	work := t.TempDir()
	keyFile := filepath.Join(work, "k.pem")
	if err := os.WriteFile(keyFile, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	args := []string{"--ca-dir", filepath.Join(work, "ca"), "--system-roots", sysFile, "--cert-out", filepath.Join(work, "c.pem"), "--key-out", keyFile}
	if code, _, errOut := certRun(t, work, args...); code != 0 {
		t.Fatalf("exit status %d: %s", code, errOut)
	}
	if fi, _ := os.Stat(keyFile); fi.Mode().Perm() != 0o600 {
		t.Errorf("the key has mode %04o", fi.Mode().Perm())
	}
}

func TestCertRefusesOneFileForBoth(t *testing.T) {
	code, _, errOut := certRun(t, t.TempDir(), "--cert-out", "x.pem", "--key-out", "x.pem")
	if code != 2 || !strings.Contains(errOut, "one file") {
		t.Errorf("exit status %d: %s", code, errOut)
	}
}
