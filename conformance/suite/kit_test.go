// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func leafOf(t *testing.T, c tls.Certificate) *x509.Certificate {
	t.Helper()
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

// systemRootsFile writes the PEM of an authority standing in for the system's, and
// returns its path and the authority.
func systemRootsFile(t *testing.T) (string, *Authority) {
	t.Helper()
	a, err := NewAuthority("a system authority", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "system.pem")
	if err := os.WriteFile(file, a.PEM, 0o644); err != nil {
		t.Fatal(err)
	}
	return file, a
}

func poolFromFile(t *testing.T, file string) *x509.CertPool {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		t.Fatalf("%s holds no certificate", file)
	}
	return pool
}

func verifies(c *x509.Certificate, roots *x509.CertPool, name string, now time.Time) error {
	_, err := c.Verify(x509.VerifyOptions{
		Roots: roots, DNSName: name, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err
}

func TestPermittedNames(t *testing.T) {
	for name, want := range map[string]string{
		"localhost": "localhost", "LocalHost": "localhost", "app.localhost": "app.localhost", "a.b.localhost": "a.b.localhost",
		"host.docker.internal": "host.docker.internal", "127.0.0.1": "127.0.0.1", "::1": "::1", "0:0:0:0:0:0:0:1": "::1",
	} {
		if got, err := PermittedName(name); err != nil || got != want {
			t.Errorf("PermittedName(%q) = %q, %v; want %q", name, got, err, want)
		}
	}
	for _, name := range []string{
		"", "example.com", "localhost.example.com", "notlocalhost", "mylocalhost", "docker.internal", "internal",
		"127.0.0.2", "10.0.0.1", "::2", "0.0.0.0", "*.localhost", "localhost.", ".localhost", "a..localhost",
		"localhost:8443", "https://localhost", "a b.localhost", "-a.localhost", strings.Repeat("a", 64) + ".localhost",
	} {
		if got, err := PermittedName(name); err == nil {
			t.Errorf("PermittedName(%q) = %q, want a refusal", name, got)
		}
	}
}

// A certificate for a name outside the constraints does not verify under Go's
// verifier, though the authority signed it; one inside does.
func TestAuthorityNameConstraintsRefuseOtherNamesUnderGo(t *testing.T) {
	a, err := newLastingAuthority(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, name := range []string{"localhost", "app.localhost", "127.0.0.1", "::1", "host.docker.internal", "x.host.docker.internal"} {
		c, err := a.Issue(name, now)
		if err != nil {
			t.Fatal(err)
		}
		leaf := leafOf(t, c)
		if err := leaf.VerifyHostname(name); err != nil {
			t.Fatal(err)
		}
		opts := x509.VerifyOptions{Roots: a.Pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		if _, err := leaf.Verify(opts); err != nil {
			t.Errorf("a certificate for %s does not verify: %v", name, err)
		}
	}
	for _, name := range []string{"example.com", "localhost.example.com", "evil.docker.internal", "127.0.0.2", "10.1.2.3", "::2"} {
		c, err := a.Issue(name, now) // Issue signs it: the verifier is what refuses it
		if err != nil {
			t.Fatal(err)
		}
		opts := x509.VerifyOptions{Roots: a.Pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		_, err = leafOf(t, c).Verify(opts)
		var invalid x509.CertificateInvalidError
		if err == nil {
			t.Errorf("a certificate for %s verifies", name)
		} else if !asInvalid(err, &invalid) || invalid.Reason != x509.CANotAuthorizedForThisName {
			t.Errorf("a certificate for %s was refused for another reason: %v", name, err)
		}
	}
}

func asInvalid(err error, target *x509.CertificateInvalidError) bool {
	e, ok := err.(x509.CertificateInvalidError)
	if ok {
		*target = e
	}
	return ok
}

// The trust file holds the system's authorities and the suite's own, so that one
// SSL_CERT_FILE still reaches a connector's own application.
func TestTrustFileVerifiesTheSystemsAuthoritiesAndTheSuites(t *testing.T) {
	sysFile, sys := systemRootsFile(t)
	now := time.Now()
	kit, err := OpenKit(filepath.Join(t.TempDir(), "ca"), sysFile, now)
	if err != nil {
		t.Fatal(err)
	}
	if kit.Trust == "" || kit.TrustErr != nil {
		t.Fatalf("no trust file: %v", kit.TrustErr)
	}
	pool := poolFromFile(t, kit.Trust)

	theirs, err := sys.Issue("shop.example.org", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifies(leafOf(t, theirs), pool, "shop.example.org", now); err != nil {
		t.Errorf("a certificate of the system's authorities: %v", err)
	}
	own, err := kit.Authority.Issue("localhost", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifies(leafOf(t, own), pool, "localhost", now); err != nil {
		t.Errorf("a certificate of the suite's own authority: %v", err)
	}
	stranger, err := NewAuthority("a stranger", now)
	if err != nil {
		t.Fatal(err)
	}
	other, err := stranger.Issue("localhost", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifies(leafOf(t, other), pool, "localhost", now); err == nil {
		t.Error("a certificate of an authority in neither set verifies")
	}
	// The authority is in the file once, after the system's.
	data, _ := os.ReadFile(kit.Trust)
	if n := bytes.Count(data, kit.Authority.PEM); n != 1 {
		t.Errorf("the trust file holds the suite's authority %d times", n)
	}
	if !bytes.HasPrefix(data, sys.PEM) {
		t.Error("the trust file does not begin with the system's authorities")
	}
}

// A second run reuses the authority: the files are the same, the trust file is not
// rewritten, and what a connector took from the first run still verifies.
func TestSecondRunReusesTheAuthorityAndNeedsNoNewTrustStep(t *testing.T) {
	sysFile, _ := systemRootsFile(t)
	dir := filepath.Join(t.TempDir(), "ca")
	now := time.Now()
	first, err := OpenKit(dir, sysFile, now)
	if err != nil {
		t.Fatal(err)
	}
	if first.State != AuthorityCreated {
		t.Fatalf("the first run's state is %v", first.State)
	}
	trustBefore, _ := os.ReadFile(first.Trust)
	infoBefore, _ := os.Stat(first.Trust)
	connectorsPool := poolFromFile(t, first.Trust) // what a connector loaded at its start

	second, err := OpenKit(dir, sysFile, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if second.State != AuthorityReused {
		t.Fatalf("the second run's state is %v", second.State)
	}
	if !bytes.Equal(first.Authority.PEM, second.Authority.PEM) {
		t.Error("the second run made another authority")
	}
	trustAfter, _ := os.ReadFile(second.Trust)
	infoAfter, _ := os.Stat(second.Trust)
	if !bytes.Equal(trustBefore, trustAfter) || !os.SameFile(infoBefore, infoAfter) || !infoBefore.ModTime().Equal(infoAfter.ModTime()) {
		t.Error("the second run rewrote the trust file")
	}
	c, err := second.Authority.Issue("127.0.0.1", now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := verifies(leafOf(t, c), connectorsPool, "127.0.0.1", now.Add(time.Hour)); err != nil {
		t.Errorf("a connector that trusted the first run's file does not trust the second run's certificate: %v", err)
	}
}

func TestAuthorityKeyStaysWithItsOwnerAlone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits mean nothing on Windows")
	}
	sysFile, _ := systemRootsFile(t)
	dir := filepath.Join(t.TempDir(), "ca")
	if _, err := OpenKit(dir, sysFile, time.Now()); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]os.FileMode{"": 0o700, AuthorityKeyFile: 0o600} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%q has mode %04o, want %04o", name, fi.Mode().Perm(), want)
		}
	}
	// A directory that holds no stray temporary file.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".authority-") {
			t.Errorf("%s was left behind", e.Name())
		}
	}
	key := filepath.Join(dir, AuthorityKeyFile)
	if err := os.Chmod(key, 0o640); err != nil {
		t.Fatal(err)
	}
	_, err := OpenKit(dir, sysFile, time.Now())
	if err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("a key readable by its group was not refused with the fix: %v", err)
	}
	if err := os.Chmod(key, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenKit(dir, sysFile, time.Now()); err != nil {
		t.Errorf("a key restored to 0600 is refused: %v", err)
	}
}

func TestExpiredAuthorityIsReplacedAndSaysSo(t *testing.T) {
	sysFile, _ := systemRootsFile(t)
	dir := filepath.Join(t.TempDir(), "ca")
	now := time.Now()
	first, err := OpenKit(dir, sysFile, now)
	if err != nil {
		t.Fatal(err)
	}
	later := now.Add(lastingAuthorityLife + 48*time.Hour)
	second, err := OpenKit(dir, sysFile, later)
	if err != nil {
		t.Fatal(err)
	}
	if second.State != AuthorityRenewed || second.ExpiredOn.IsZero() {
		t.Fatalf("state %v, expired on %v", second.State, second.ExpiredOn)
	}
	if bytes.Equal(first.Authority.PEM, second.Authority.PEM) {
		t.Error("the expired authority was kept")
	}
	stored, _ := os.ReadFile(filepath.Join(dir, AuthorityFile))
	if !bytes.Equal(stored, second.Authority.PEM) {
		t.Error("the new authority was not stored")
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(filepath.Join(dir, AuthorityKeyFile)); fi.Mode().Perm() != 0o600 {
			t.Errorf("the new key has mode %04o", fi.Mode().Perm())
		}
	}
	trust, _ := os.ReadFile(second.Trust)
	if !bytes.Contains(trust, second.Authority.PEM) || bytes.Contains(trust, first.Authority.PEM) {
		t.Error("the trust file does not hold the new authority alone")
	}
	var out bytes.Buffer
	second.Announce(&out)
	if !strings.Contains(out.String(), "expired on") {
		t.Errorf("the announcement does not say the authority expired: %s", out.String())
	}
}

func TestOpenKitRefusesAnAuthorityItDidNotMake(t *testing.T) {
	sysFile, _ := systemRootsFile(t)
	t.Run("one file alone", func(t *testing.T) {
		old := lonePatience
		lonePatience = 2
		t.Cleanup(func() { lonePatience = old })
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, AuthorityKeyFile), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := OpenKit(dir, sysFile, time.Now())
		if err == nil || !strings.Contains(err.Error(), AuthorityFile+" is missing") {
			t.Errorf("err = %v", err)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, AuthorityKeyFile)); string(b) != "x" {
			t.Error("the lone file was overwritten")
		}
	})
	t.Run("an authority with no name constraints", func(t *testing.T) {
		dir := t.TempDir()
		wide, err := NewAuthority("wide", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		kp, _ := wide.keyPEM()
		if err := os.WriteFile(filepath.Join(dir, AuthorityKeyFile), kp, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, AuthorityFile), wide.PEM, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err = OpenKit(dir, sysFile, time.Now())
		if err == nil || !strings.Contains(err.Error(), "name constraints") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("a key that is not the certificate's", func(t *testing.T) {
		dir := t.TempDir()
		a, _ := newLastingAuthority(time.Now())
		b, _ := newLastingAuthority(time.Now())
		kp, _ := b.keyPEM()
		if err := os.WriteFile(filepath.Join(dir, AuthorityKeyFile), kp, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, AuthorityFile), a.PEM, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenKit(dir, sysFile, time.Now()); err == nil || !strings.Contains(err.Error(), "do not belong together") {
			t.Errorf("err = %v", err)
		}
	})
}

// Runs that start together on an empty directory end with one authority.
func TestRunsStartingTogetherShareOneAuthority(t *testing.T) {
	sysFile, _ := systemRootsFile(t)
	dir := filepath.Join(t.TempDir(), "ca")
	const n = 8
	pems := make([][]byte, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k, err := OpenKit(dir, sysFile, time.Now())
			if err == nil {
				pems[i] = k.Authority.PEM
			}
			errs[i] = err
		}()
	}
	wg.Wait()
	for i := range pems {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if !bytes.Equal(pems[i], pems[0]) {
			t.Fatalf("run %d holds another authority", i)
		}
	}
	stored, _ := os.ReadFile(filepath.Join(dir, AuthorityFile))
	if !bytes.Equal(stored, pems[0]) {
		t.Error("the stored authority is not the one the runs hold")
	}
}

// No system authorities, no trust file: a file of the test authority alone would
// replace the connector's whole pool.
func TestNoTrustFileWithoutTheSystemsAuthorities(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	kit, err := OpenKit(dir, filepath.Join(t.TempDir(), "absent.pem"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if kit.Trust != "" || kit.TrustErr == nil {
		t.Fatalf("trust %q, error %v", kit.Trust, kit.TrustErr)
	}
	if _, err := os.Stat(filepath.Join(dir, TrustFile)); err == nil {
		t.Error("a trust file was written")
	}
	var out bytes.Buffer
	kit.Announce(&out)
	if !strings.Contains(out.String(), "--system-roots") || strings.Contains(out.String(), "SSL_CERT_FILE") {
		t.Errorf("the announcement: %s", out.String())
	}
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, []byte("no certificates here"), 0o644); err != nil {
		t.Fatal(err)
	}
	if k, _ := OpenKit(dir, empty, time.Now()); k.Trust != "" {
		t.Error("a file with no certificate was taken for the system's authorities")
	}
}

func TestSystemAuthoritiesAreFoundWhereThePlatformKeepsThem(t *testing.T) {
	ders, err := loadSystemRoots("")
	if err != nil {
		t.Skipf("this machine keeps no system authorities the suite finds: %v", err)
	}
	if len(ders) < 10 {
		t.Errorf("only %d system authorities found", len(ders))
	}
	for _, d := range ders {
		if _, err := x509.ParseCertificate(d); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTrustLinesNameEachRuntimeAndQuoteThePath(t *testing.T) {
	k := &Kit{Dir: "/home/a b/ca", Trust: "/home/a b/ca/trust.pem"}
	all := strings.Join(k.TrustLines(), "\n")
	for _, want := range []string{
		"SSL_CERT_FILE='/home/a b/ca/trust.pem'", "NODE_EXTRA_CA_CERTS='/home/a b/ca/trust.pem'",
		"REQUESTS_CA_BUNDLE='/home/a b/ca/trust.pem'", "keytool -importcert",
		"Java does not apply the authority's name limits: on Java it is trusted for every name",
		"on macOS and Windows a go.mod that names a Go older than 1.27 makes Go ignore it, with no message", "-Djavax.net.ssl.trustStore='/home/a b/ca/java-truststore'",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("the lines do not hold %q:\n%s", want, all)
		}
	}
	if got := shellQuote("it's"); got != `'it'\''s'` {
		t.Errorf("shellQuote = %s", got)
	}
}

func TestTrustFileIsPEMOfCertificatesOnly(t *testing.T) {
	sysFile, _ := systemRootsFile(t)
	kit, err := OpenKit(filepath.Join(t.TempDir(), "ca"), sysFile, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(kit.Trust)
	n := 0
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			t.Errorf("a %s block in the trust file", b.Type)
		}
		n++
	}
	if n != 2 || len(bytes.TrimSpace(data)) != 0 {
		t.Errorf("%d blocks and %q left over", n, data)
	}
}

// A certificate with no DNS name in its subject alternative names has its subject's
// common name read as a host by OpenSSL, which checks it against the authority's DNS
// constraints: "127.0.0.1" fails there (curl, Node, PHP and Ruby refuse the console),
// and Go does not read the subject, so only a look at the subject catches it.
func TestNoCertificateTheSuiteIssuesCarriesASubject(t *testing.T) {
	a, err := newLastingAuthority(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	check := func(what string, c *x509.Certificate) {
		t.Helper()
		if c.Subject.CommonName != "" || len(c.Subject.Names) != 0 || len(c.RawSubject) > 2 {
			t.Errorf("%s has the subject %q", what, c.Subject)
		}
		if len(c.DNSNames)+len(c.IPAddresses) == 0 {
			t.Errorf("%s names no host", what)
		}
		for _, e := range c.Extensions {
			if e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) && !e.Critical {
				t.Errorf("%s: an empty subject needs a critical subject alternative name", what)
			}
		}
	}
	for _, host := range []string{"127.0.0.1", "::1", "localhost", "app.localhost", "host.docker.internal"} {
		c, err := a.Issue(host, now)
		if err != nil {
			t.Fatal(err)
		}
		check("the console's certificate for "+host, leafOf(t, c))
	}
	certPEM, _, _, err := a.IssueListener([]string{"127.0.0.1", "localhost", ContainerHost}, now)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(certPEM)
	listener, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	check("the listener's certificate", listener)
	// The per-run authority's certificate, for the unconstrained library path.
	per, err := NewAuthority("per run", now)
	if err != nil {
		t.Fatal(err)
	}
	c, err := per.Issue("127.0.0.1", now)
	if err != nil {
		t.Fatal(err)
	}
	check("a per-run console certificate", leafOf(t, c))
}

// A --system-roots file that is missing or holds no certificate is a mistake of the
// command line: exit status 2 with a message, and nothing is made in the directory.
func TestSystemRootsFlagThatCannotBeReadIsAFlagError(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, []byte("no certificates here"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, file := range map[string]string{"missing": filepath.Join(t.TempDir(), "absent.pem"), "no certificate": empty} {
		for command, args := range map[string][]string{
			"run":  {"--transport", "pull", "--public-url", "https://localhost"},
			"cert": {"cert", "--cert-out", filepath.Join(t.TempDir(), "c.pem"), "--key-out", filepath.Join(t.TempDir(), "k.pem")},
		} {
			dir := filepath.Join(t.TempDir(), "ca")
			var out, errOut bytes.Buffer
			full := append(append([]string(nil), args...), "--ca-dir", dir, "--system-roots", file)
			if code := runMain(context.Background(), full, Options{Stdout: &out, Stderr: &errOut}); code != 2 {
				t.Errorf("%s, %s: exit status %d, want 2", command, name, code)
			}
			if !strings.Contains(errOut.String(), "--system-roots") {
				t.Errorf("%s, %s: the message does not name the flag: %s", command, name, errOut.String())
			}
			if out.Len() != 0 {
				t.Errorf("%s, %s: standard output: %s", command, name, out.String())
			}
			if _, err := os.Stat(dir); err == nil {
				t.Errorf("%s, %s: the authority's directory was made", command, name)
			}
		}
	}
}

// Whoever can write the directory can swap trust.pem for a file that holds an
// authority of their own, so a directory its group or others can write is refused with
// the fix, and one they can only read is not.
func TestOpenKitRefusesADirectoryOthersCanWrite(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits mean nothing on Windows")
	}
	sysFile, _ := systemRootsFile(t)
	dir := filepath.Join(t.TempDir(), "ca")
	if _, err := OpenKit(dir, sysFile, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0o770, 0o707, 0o777, 0o720} {
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		_, err := OpenKit(dir, sysFile, time.Now())
		if err == nil || !strings.Contains(err.Error(), "chmod 700 "+dir) {
			t.Errorf("a directory of mode %04o was not refused with the fix: %v", mode, err)
		}
	}
	// Made by the suite, a directory is the owner's alone; one that others may read
	// but not write is accepted.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenKit(dir, sysFile, time.Now()); err != nil {
		t.Errorf("a directory of mode 0755 is refused: %v", err)
	}
	// The cert command refuses it too, with exit status 2 and writes nothing.
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	code, _, errOut := certRun(t, work, "--ca-dir", dir, "--system-roots", sysFile,
		"--cert-out", filepath.Join(work, "c.pem"), "--key-out", filepath.Join(work, "k.pem"))
	if code != 2 || !strings.Contains(errOut, "chmod 700") {
		t.Errorf("cert: exit status %d: %s", code, errOut)
	}
	if entries, _ := os.ReadDir(work); len(entries) != 0 {
		t.Errorf("cert wrote %d files", len(entries))
	}
}

// The suite writes trust.pem in place, which follows a link, so a link in the
// directory is refused and the file it names is not touched.
func TestOpenKitWritesAndReadsNothingThroughASymbolicLink(t *testing.T) {
	sysFile, _ := systemRootsFile(t)
	for _, name := range []string{TrustFile, AuthorityFile, AuthorityKeyFile} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "ca")
			if _, err := OpenKit(dir, sysFile, time.Now()); err != nil {
				t.Fatal(err)
			}
			victim := filepath.Join(t.TempDir(), "victim")
			if err := os.WriteFile(victim, []byte("keep me"), 0o600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, name)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(victim, path); err != nil {
				t.Skipf("no symbolic links here: %v", err)
			}
			_, err := OpenKit(dir, sysFile, time.Now())
			if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "symbolic link") {
				t.Fatalf("a link in place of %s was not refused: %v", name, err)
			}
			if got, _ := os.ReadFile(victim); string(got) != "keep me" {
				t.Errorf("the file the link names holds %q", got)
			}
			work := t.TempDir()
			code, _, errOut := certRun(t, work, "--ca-dir", dir, "--system-roots", sysFile,
				"--cert-out", filepath.Join(work, "c.pem"), "--key-out", filepath.Join(work, "k.pem"))
			if code != 2 || !strings.Contains(errOut, "symbolic link") {
				t.Errorf("cert: exit status %d: %s", code, errOut)
			}
			if got, _ := os.ReadFile(victim); string(got) != "keep me" {
				t.Errorf("the cert command wrote through the link: %q", got)
			}
		})
	}
}
