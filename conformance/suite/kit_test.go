// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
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

func leafOfCert(c tls.Certificate) *x509.Certificate {
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		panic(err)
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

// chainOptions are the options a client verifies with: the roots it trusts and the
// certificates after the leaf that the server sent, as intermediates.
func chainOptions(c tls.Certificate, roots *x509.CertPool, name string, now time.Time) x509.VerifyOptions {
	inter := x509.NewCertPool()
	for _, der := range c.Certificate[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			panic(err)
		}
		inter.AddCert(cert)
	}
	return x509.VerifyOptions{
		Roots: roots, Intermediates: inter, DNSName: name, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
}

func verifies(c tls.Certificate, roots *x509.CertPool, name string, now time.Time) error {
	_, err := leafOfCert(c).Verify(chainOptions(c, roots, name, now))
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

// The name constraints sit on the intermediate. A leaf the intermediate signed for a
// name outside them does not verify under Go's verifier, though the key signed it; one
// inside them verifies through the chain of two.
func TestIntermediateNameConstraintsRefuseOtherNamesUnderGo(t *testing.T) {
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
		if len(c.Certificate) != 2 {
			t.Fatalf("the chain for %s holds %d certificates, want a leaf and the intermediate", name, len(c.Certificate))
		}
		if err := leafOf(t, c).VerifyHostname(name); err != nil {
			t.Fatal(err)
		}
		if err := verifies(c, a.Pool, dnsOnly(name), now); err != nil {
			t.Errorf("a certificate for %s does not verify through the chain: %v", name, err)
		}
		// The leaf alone does not reach the root: the intermediate is what links them.
		if _, err := leafOf(t, c).Verify(x509.VerifyOptions{Roots: a.Pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
			t.Errorf("the leaf for %s verifies without the intermediate", name)
		}
	}
	for _, name := range []string{"evil.example.com", "example.com", "localhost.example.com", "evil.docker.internal", "127.0.0.2", "10.1.2.3", "::2"} {
		c, err := a.Issue(name, now) // Issue signs it: the verifier is what refuses it
		if err != nil {
			t.Fatal(err)
		}
		_, err = leafOf(t, c).Verify(chainOptions(c, a.Pool, "", now))
		var invalid x509.CertificateInvalidError
		if err == nil {
			t.Errorf("a certificate for %s verifies", name)
		} else if !asInvalid(err, &invalid) || invalid.Reason != x509.CANotAuthorizedForThisName {
			t.Errorf("a certificate for %s was refused for another reason: %v", name, err)
		}
	}
}

// The intermediate permits no URI and no e-mail address of a real host: a leaf whose
// only names are of those forms does not verify for a host, and a leaf that has a
// permitted DNS name beside one of them does not verify at all, under Go and, where it
// is installed, OpenSSL. A leaf with only the permitted DNS and IP names verifies under
// both.
func TestIntermediateNameConstraintsRefuseURIAndEmailNames(t *testing.T) {
	now := time.Now()
	a, err := newLastingAuthority(now)
	if err != nil {
		t.Fatal(err)
	}
	mustURL := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	type leaf struct {
		name, host string
		tmpl       x509.Certificate
		ok         bool
	}
	leaves := []leaf{
		{"dns", "localhost", x509.Certificate{DNSNames: []string{"localhost"}}, true},
		{"dns and addresses", "localhost", x509.Certificate{DNSNames: []string{"localhost", "app.localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}}, true},
		{"a URI only", "evil.example.com", x509.Certificate{URIs: []*url.URL{mustURL("https://evil.example.com/")}}, false},
		{"an e-mail address only", "evil.example.com", x509.Certificate{EmailAddresses: []string{"a@evil.example.com"}}, false},
		{"localhost and a URI of another host", "localhost", x509.Certificate{DNSNames: []string{"localhost"}, URIs: []*url.URL{mustURL("https://evil.example.com/")}}, false},
		{"localhost and an e-mail address of another host", "localhost", x509.Certificate{DNSNames: []string{"localhost"}, EmailAddresses: []string{"a@evil.example.com"}}, false},
		{"localhost and a URI of localhost", "localhost", x509.Certificate{DNSNames: []string{"localhost"}, URIs: []*url.URL{mustURL("https://localhost/")}}, false},
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "root.pem"), a.PEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "inter.pem"), certPEM(a.cert.Raw), 0o644); err != nil {
		t.Fatal(err)
	}
	_, noOpenSSL := exec.LookPath("openssl")
	for i, l := range leaves {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := l.tmpl
		tmpl.SerialNumber = big.NewInt(int64(100 + i))
		tmpl.NotBefore, tmpl.NotAfter = now.Add(-time.Hour), now.Add(time.Hour)
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		der, err := x509.CreateCertificate(rand.Reader, &tmpl, a.cert, &key.PublicKey, a.key) // signed: the verifier refuses it
		if err != nil {
			t.Fatal(err)
		}
		c := tls.Certificate{Certificate: [][]byte{der, a.cert.Raw}}
		parsed := leafOf(t, c)
		if err := verifies(c, a.Pool, l.host, now); (err == nil) != l.ok {
			t.Errorf("go, %s: verifies %v, want %v (%v)", l.name, err == nil, l.ok, err)
		}
		if noOpenSSL != nil {
			continue
		}
		file := filepath.Join(dir, fmt.Sprintf("leaf%d.pem", i))
		if err := os.WriteFile(file, certPEM(parsed.Raw), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("openssl", "verify", "-CAfile", filepath.Join(dir, "root.pem"), "-untrusted", filepath.Join(dir, "inter.pem"),
			"-purpose", "sslserver", "-verify_hostname", l.host, file).CombinedOutput()
		if (err == nil) != l.ok {
			t.Errorf("openssl, %s: verifies %v, want %v: %s", l.name, err == nil, l.ok, out)
		}
	}
	for _, ip := range []string{"127.0.0.1", "::1"} {
		c, err := a.Issue(ip, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := verifies(c, a.Pool, "", now); err != nil {
			t.Errorf("a certificate for %s does not verify: %v", ip, err)
		}
		if noOpenSSL != nil {
			continue
		}
		file := filepath.Join(dir, "ip.pem")
		if err := os.WriteFile(file, certPEM(c.Certificate[0]), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("openssl", "verify", "-CAfile", filepath.Join(dir, "root.pem"), "-untrusted", filepath.Join(dir, "inter.pem"),
			"-purpose", "sslserver", "-verify_ip", ip, file).CombinedOutput(); err != nil {
			t.Errorf("openssl, %s: %v: %s", ip, err, out)
		}
	}
}

// An authority whose intermediate has the older constraints, with no URI and no e-mail
// subtree, is not the authority this suite makes.
func TestAnIntermediateWithoutTheURIAndEmailConstraintsIsRefused(t *testing.T) {
	a, err := newLastingAuthority(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !limitedToPermittedNames(a.cert) {
		t.Fatal("the authority the suite makes is refused")
	}
	older := *a.cert
	older.PermittedURIDomains, older.PermittedEmailAddresses = nil, nil
	if limitedToPermittedNames(&older) {
		t.Error("an intermediate with no URI and e-mail constraints is accepted")
	}
}

// dnsOnly is the name to verify a host by: an address is checked by VerifyHostname, and
// Verify takes DNS names only.
func dnsOnly(name string) string {
	if net.ParseIP(name) != nil {
		return ""
	}
	return name
}

// The root holds no constraints and no key survives: the intermediate cannot sign
// another authority, and the root's public key is not the one the authority signs with.
func TestLastingAuthorityIsARootAndOneIntermediateOfPathLengthZero(t *testing.T) {
	a, err := newLastingAuthority(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if a.root == nil || !a.root.IsCA || a.root.CheckSignatureFrom(a.root) != nil {
		t.Fatal("the root is not a self-signed authority")
	}
	if a.cert.CheckSignatureFrom(a.root) != nil || a.cert.Issuer.String() != a.root.Subject.String() {
		t.Error("the intermediate was not signed by the root")
	}
	if !a.cert.IsCA || a.cert.MaxPathLen != 0 || !a.cert.MaxPathLenZero {
		t.Errorf("the intermediate is not an authority of path length zero: %v %d", a.cert.IsCA, a.cert.MaxPathLen)
	}
	if !limitedToPermittedNames(a.cert) {
		t.Error("the intermediate does not carry the permitted names")
	}
	if a.root.PermittedDNSDomainsCritical || len(a.root.PermittedDNSDomains) != 0 {
		t.Error("the root carries name constraints, which a verifier that trusts it as an anchor does not apply")
	}
	if pub := a.key.PublicKey; a.root.PublicKey.(*ecdsa.PublicKey).Equal(&pub) {
		t.Error("the authority holds the root's key")
	}
	if !bytes.Equal(a.PEM, certPEM(a.root.Raw)) {
		t.Error("the authority's PEM is not the root's")
	}
	// A second authority under the intermediate is refused by Go: path length zero.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "sub"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	sub, _ := x509.ParseCertificate(der)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(8), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"localhost"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, sub, &leafKey.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(leafDER)
	inter := x509.NewCertPool()
	inter.AddCert(a.cert)
	inter.AddCert(sub)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: a.Pool, Intermediates: inter, DNSName: "localhost", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Error("a leaf under a second authority below the intermediate verifies")
	}
}

func TestDestroyKeyZeroesTheSecret(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d := key.D
	words := d.Bits()
	if len(words) == 0 {
		t.Fatal("no secret to destroy")
	}
	destroyKey(key)
	if d.Sign() != 0 {
		t.Error("the secret is not zero")
	}
	for _, w := range words {
		if w != 0 {
			t.Fatal("a word of the secret is left in the memory that held it")
		}
	}
}

// privateKeysIn returns the public key of every private key found in the PEM files
// under dir, so that a test can say which keys are on disk.
func privateKeysIn(t *testing.T, dir string) []*ecdsa.PublicKey {
	t.Helper()
	var out []*ecdsa.PublicKey
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for {
			var b *pem.Block
			b, data = pem.Decode(data)
			if b == nil {
				return nil
			}
			if !strings.HasSuffix(b.Type, "PRIVATE KEY") {
				continue
			}
			var key any
			var perr error
			switch b.Type {
			case "EC PRIVATE KEY":
				key, perr = x509.ParseECPrivateKey(b.Bytes)
			default:
				key, perr = x509.ParsePKCS8PrivateKey(b.Bytes)
			}
			if perr != nil {
				t.Errorf("%s holds a %s that does not parse: %v", path, b.Type, perr)
				continue
			}
			out = append(out, &key.(*ecdsa.PrivateKey).PublicKey)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The root's key is made, used once and gone: after a run the only private key in the
// directory is the intermediate's, and what the cert command wrote holds the leaf's.
func TestRootKeyIsNowhereOnDiskAfterARun(t *testing.T) {
	sysFile, _ := systemRootsFile(t)
	work := t.TempDir()
	ca := filepath.Join(work, "ca")
	now := time.Now()
	kit, err := OpenKit(ca, sysFile, now)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := certRun(t, work, "--ca-dir", ca, "--system-roots", sysFile, "--cert-out", filepath.Join(work, "c.pem"), "--key-out", filepath.Join(work, "k.pem")); code != 0 {
		t.Fatalf("exit status %d: %s", code, errOut)
	}
	rootPub := kit.Authority.root.PublicKey.(*ecdsa.PublicKey)
	interPub := kit.Authority.cert.PublicKey.(*ecdsa.PublicKey)
	if keys := privateKeysIn(t, ca); len(keys) != 1 || !keys[0].Equal(interPub) {
		t.Errorf("the directory holds %d private keys, and the one there should be the intermediate's", len(keys))
	}
	for _, k := range privateKeysIn(t, work) {
		if k.Equal(rootPub) {
			t.Error("the root's key is on disk")
		}
	}
	// Also after the authority has been replaced.
	later := now.Add(lastingAuthorityLife + 48*time.Hour)
	second, err := OpenKit(ca, sysFile, later)
	if err != nil {
		t.Fatal(err)
	}
	if keys := privateKeysIn(t, ca); len(keys) != 1 || !keys[0].Equal(second.Authority.cert.PublicKey.(*ecdsa.PublicKey)) {
		t.Errorf("after a replacement the directory holds %d private keys", len(keys))
	}
	entries, _ := os.ReadDir(ca)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".authority-") {
			t.Errorf("%s was left behind", e.Name())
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
	if err := verifies(theirs, pool, "shop.example.org", now); err != nil {
		t.Errorf("a certificate of the system's authorities: %v", err)
	}
	own, err := kit.Authority.Issue("localhost", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifies(own, pool, "localhost", now); err != nil {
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
	if err := verifies(other, pool, "localhost", now); err == nil {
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
	if !bytes.Equal(first.Authority.cert.Raw, second.Authority.cert.Raw) {
		t.Error("the second run made another intermediate")
	}
	interBefore, _ := os.ReadFile(filepath.Join(dir, IntermediateFile))
	rootBefore, _ := os.ReadFile(filepath.Join(dir, AuthorityFile))
	trustAfter, _ := os.ReadFile(second.Trust)
	infoAfter, _ := os.Stat(second.Trust)
	if !bytes.Equal(trustBefore, trustAfter) || !os.SameFile(infoBefore, infoAfter) || !infoBefore.ModTime().Equal(infoAfter.ModTime()) {
		t.Error("the second run rewrote the trust file")
	}
	if interAfter, _ := os.ReadFile(filepath.Join(dir, IntermediateFile)); !bytes.Equal(interBefore, interAfter) {
		t.Error("the second run rewrote the intermediate")
	}
	if rootAfter, _ := os.ReadFile(filepath.Join(dir, AuthorityFile)); !bytes.Equal(rootBefore, rootAfter) {
		t.Error("the second run rewrote the root")
	}
	c, err := second.Authority.Issue("127.0.0.1", now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := verifies(c, connectorsPool, "127.0.0.1", now.Add(time.Hour)); err != nil {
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
	for name, want := range map[string]os.FileMode{"": 0o700, IntermediateFile: 0o600} {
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
	key := filepath.Join(dir, IntermediateFile)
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
	// A new root and a new intermediate, not a new intermediate under the old root,
	// whose key is gone and could not sign one.
	if bytes.Equal(first.Authority.root.Raw, second.Authority.root.Raw) || bytes.Equal(first.Authority.cert.Raw, second.Authority.cert.Raw) {
		t.Error("the root or the intermediate of the expired authority was kept")
	}
	if second.Authority.cert.CheckSignatureFrom(second.Authority.root) != nil {
		t.Error("the new intermediate was not signed by the new root")
	}
	reopened, err := OpenKit(dir, sysFile, later.Add(time.Hour))
	if err != nil || reopened.State != AuthorityReused || !bytes.Equal(reopened.Authority.cert.Raw, second.Authority.cert.Raw) {
		t.Errorf("the replacement was not kept: %v, state %v", err, reopened.State)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(filepath.Join(dir, IntermediateFile)); fi.Mode().Perm() != 0o600 {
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
	t.Run("a file that holds no authority", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, IntermediateFile), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := OpenKit(dir, sysFile, time.Now())
		if err == nil || !strings.Contains(err.Error(), "delete "+IntermediateFile) {
			t.Errorf("err = %v", err)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, IntermediateFile)); string(b) != "x" {
			t.Error("the file was overwritten")
		}
	})
	t.Run("a file emptied by a power loss", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, IntermediateFile), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := OpenKit(dir, sysFile, time.Now())
		if err == nil || !strings.Contains(err.Error(), "no PKCS #8 private key") || !strings.Contains(err.Error(), "delete "+IntermediateFile) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("an intermediate with no name constraints", func(t *testing.T) {
		dir := t.TempDir()
		wide, err := newChain(time.Now(), lastingAuthorityLife, false)
		if err != nil {
			t.Fatal(err)
		}
		writeAuthority(t, dir, wide)
		_, err = OpenKit(dir, sysFile, time.Now())
		if err == nil || !strings.Contains(err.Error(), "name constraints") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("a per-run authority in place of the chain", func(t *testing.T) {
		dir := t.TempDir()
		wide, err := NewAuthority("wide", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		kp, _ := wide.intermediatePEM()
		kp = append(append(kp, certPEM(wide.cert.Raw)...), certPEM(wide.cert.Raw)...)
		if err := os.WriteFile(filepath.Join(dir, IntermediateFile), kp, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err = OpenKit(dir, sysFile, time.Now()); err == nil {
			t.Error("an authority that holds no intermediate was accepted")
		}
	})
	t.Run("one constrained self-signed certificate as both the root and the intermediate", func(t *testing.T) {
		// Java ignores the constraints of a trust anchor, so the root's key, which this
		// directory would then hold, would sign any name for a Java that trusts it.
		dir := t.TempDir()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "self"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(lastingAuthorityLife),
			KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true, MaxPathLen: 0, MaxPathLenZero: true,
		}
		constrain(tmpl)
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := x509.ParseCertificate(der)
		if !limitedToPermittedNames(cert) || cert.CheckSignatureFrom(cert) != nil {
			t.Fatal("the certificate the test makes is not the one it means")
		}
		kder, _ := x509.MarshalPKCS8PrivateKey(key)
		data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})
		data = append(append(data, certPEM(der)...), certPEM(der)...)
		if err := os.WriteFile(filepath.Join(dir, IntermediateFile), data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenKit(dir, sysFile, time.Now()); err == nil || !strings.Contains(err.Error(), "one certificate") {
			t.Errorf("err = %v", err)
		}
		// The same key under two certificates is the same refusal.
		tmpl2 := *tmpl
		tmpl2.SerialNumber = big.NewInt(10)
		der2, err := x509.CreateCertificate(rand.Reader, &tmpl2, &tmpl2, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		data = append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), append(certPEM(der), certPEM(der2)...)...)
		if err := os.WriteFile(filepath.Join(dir, IntermediateFile), data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenKit(dir, sysFile, time.Now()); err == nil || !strings.Contains(err.Error(), "one certificate") {
			t.Errorf("one key, two certificates: err = %v", err)
		}
	})
	t.Run("an intermediate its root did not sign", func(t *testing.T) {
		dir := t.TempDir()
		a, _ := newLastingAuthority(time.Now())
		b, _ := newLastingAuthority(time.Now())
		data, _ := a.intermediatePEM()
		data = append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pemBody(t, data)}), certPEM(a.cert.Raw)...)
		data = append(data, certPEM(b.root.Raw)...)
		if err := os.WriteFile(filepath.Join(dir, IntermediateFile), data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenKit(dir, sysFile, time.Now()); err == nil || !strings.Contains(err.Error(), "not signed by its root") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("a key that is not the intermediate's", func(t *testing.T) {
		dir := t.TempDir()
		a, _ := newLastingAuthority(time.Now())
		b, _ := newLastingAuthority(time.Now())
		der, _ := x509.MarshalPKCS8PrivateKey(b.key)
		kp := append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), certPEM(a.cert.Raw)...)
		kp = append(kp, certPEM(a.root.Raw)...)
		if err := os.WriteFile(filepath.Join(dir, IntermediateFile), kp, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenKit(dir, sysFile, time.Now()); err == nil || !strings.Contains(err.Error(), "do not belong together") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("the layout of an earlier build, the root in its own file and none in the other", func(t *testing.T) {
		dir := t.TempDir()
		a, _ := newLastingAuthority(time.Now())
		der, _ := x509.MarshalPKCS8PrivateKey(a.key)
		old := append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), certPEM(a.cert.Raw)...)
		if err := os.WriteFile(filepath.Join(dir, IntermediateFile), old, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, AuthorityFile), a.PEM, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenKit(dir, sysFile, time.Now()); err == nil || !strings.Contains(err.Error(), "delete "+IntermediateFile) {
			t.Errorf("err = %v", err)
		}
	})
}

// pemBody returns the DER of the first PEM block of data.
func pemBody(t *testing.T, data []byte) []byte {
	t.Helper()
	b, _ := pem.Decode(data)
	if b == nil {
		t.Fatal("no PEM block")
	}
	return b.Bytes
}

// writeAuthority writes an authority's files into dir as the suite does.
func writeAuthority(t *testing.T, dir string, a *Authority) {
	t.Helper()
	data, err := a.intermediatePEM()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, IntermediateFile), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, AuthorityFile), a.PEM, 0o644); err != nil {
		t.Fatal(err)
	}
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
	for _, name := range []string{TrustFile, AuthorityFile, IntermediateFile} {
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

// The default directory is the data directory of each system, written from an
// environment given and not from the host's, so that every branch is tested on any host.
func TestDefaultAuthorityDirIsTheDataDirectoryOfEachSystem(t *testing.T) {
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	for _, tc := range []struct {
		name, goos string
		env        func(string) string
		want       string
	}{
		{"linux, XDG_DATA_HOME", "linux", env("XDG_DATA_HOME", "/data/author", "HOME", "/home/a"), "/data/author/membcons-conformance"},
		{"linux, a trailing slash", "linux", env("XDG_DATA_HOME", "/data/author/", "HOME", "/home/a"), "/data/author/membcons-conformance"},
		{"linux, HOME only", "linux", env("HOME", "/home/a"), "/home/a/.local/share/membcons-conformance"},
		{"linux, XDG_DATA_HOME empty", "linux", env("XDG_DATA_HOME", "", "HOME", "/home/a"), "/home/a/.local/share/membcons-conformance"},
		// The XDG Base Directory Specification: a relative path is invalid and is ignored.
		{"linux, XDG_DATA_HOME relative", "linux", env("XDG_DATA_HOME", "data", "HOME", "/home/a"), "/home/a/.local/share/membcons-conformance"},
		{"linux, XDG_DATA_HOME a dot", "linux", env("XDG_DATA_HOME", ".", "HOME", "/home/a"), "/home/a/.local/share/membcons-conformance"},
		{"openbsd, XDG_DATA_HOME relative", "openbsd", env("XDG_DATA_HOME", "../d", "HOME", "/home/a"), "/home/a/.local/share/membcons-conformance"},
		{"linux, XDG_CONFIG_HOME is not read", "linux", env("XDG_CONFIG_HOME", "/cfg", "HOME", "/home/a"), "/home/a/.local/share/membcons-conformance"},
		{"freebsd", "freebsd", env("HOME", "/home/a"), "/home/a/.local/share/membcons-conformance"},
		{"openbsd, XDG_DATA_HOME", "openbsd", env("XDG_DATA_HOME", "/d", "HOME", "/home/a"), "/d/membcons-conformance"},
		{"netbsd", "netbsd", env("HOME", "/home/a"), "/home/a/.local/share/membcons-conformance"},
		{"macOS", "darwin", env("HOME", "/Users/a"), "/Users/a/Library/Application Support/membcons-conformance"},
		{"macOS ignores XDG_DATA_HOME", "darwin", env("HOME", "/Users/a", "XDG_DATA_HOME", "/x"), "/Users/a/Library/Application Support/membcons-conformance"},
		{"windows", "windows", env("LocalAppData", `C:\Users\a\AppData\Local`), `C:\Users\a\AppData\Local\membcons-conformance`},
		{"windows, trailing separator", "windows", env("LocalAppData", `C:\Users\a\AppData\Local\`), `C:\Users\a\AppData\Local\membcons-conformance`},
		{"windows ignores AppData and HOME", "windows", env("LocalAppData", `D:\L`, "AppData", `D:\Roaming`, "HOME", "/h"), `D:\L\membcons-conformance`},
	} {
		got, err := authorityDirIn(tc.goos, tc.env)
		if err != nil || got != tc.want {
			t.Errorf("%s: %q, %v; want %q", tc.name, got, err, tc.want)
		}
	}
	for _, tc := range []struct {
		name, goos string
		env        func(string) string
	}{
		{"linux, nothing defined", "linux", env()},
		{"linux, a relative XDG_DATA_HOME and no HOME", "linux", env("XDG_DATA_HOME", "data")},
		{"macOS, no HOME", "darwin", env()},
		{"windows, no LocalAppData", "windows", env("AppData", `C:\Roaming`, "HOME", "/h")},
		{"plan9", "plan9", env("HOME", "/h")},
		{"js", "js", env("HOME", "/h")},
	} {
		if got, err := authorityDirIn(tc.goos, tc.env); err == nil {
			t.Errorf("%s: %q, want an error", tc.name, got)
		}
	}
}

// A host with no default directory is told to name one.
func TestNoDefaultAuthorityDirNamesTheFlag(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Setenv("LocalAppData", "")
	} else {
		t.Setenv("XDG_DATA_HOME", "")
		t.Setenv("HOME", "")
	}
	if runtime.GOOS == "plan9" || runtime.GOOS == "js" || runtime.GOOS == "wasip1" {
		t.Skip("no default on this system whatever the environment")
	}
	if _, err := DefaultAuthorityDir(); err == nil || !strings.Contains(err.Error(), "--ca-dir") {
		t.Errorf("err = %v", err)
	}
}

// The authority is one file, so a run that stops after it published the authority and
// before it wrote the root file leaves a directory the next run uses, and writes the
// root file from the root inside the authority.
func TestARunThatStoppedBetweenTheTwoWritesLeavesADirectoryTheNextRunUses(t *testing.T) {
	sysFile, _ := systemRootsFile(t)
	now := time.Now()

	t.Run("the first run", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "ca")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		a, err := newLastingAuthority(now)
		if err != nil {
			t.Fatal(err)
		}
		if err := publishIntermediate(dir, a, false); err != nil { // the run stops here
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(dir, AuthorityFile)); err == nil {
			t.Fatal("the root file is there")
		}
		k, err := OpenKit(dir, sysFile, now)
		if err != nil || k.State != AuthorityReused || !bytes.Equal(k.Authority.cert.Raw, a.cert.Raw) {
			t.Fatalf("the next run: %v, state %v", err, k.State)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, AuthorityFile)); !bytes.Equal(got, a.PEM) {
			t.Error("the root file is not the root inside the authority")
		}
		if trust, _ := os.ReadFile(k.Trust); !bytes.Contains(trust, a.PEM) {
			t.Error("the trust file does not hold the root")
		}
	})

	t.Run("a replacement", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "ca")
		first, err := OpenKit(dir, sysFile, now)
		if err != nil {
			t.Fatal(err)
		}
		later := now.Add(lastingAuthorityLife + 48*time.Hour)
		fresh, err := newLastingAuthority(later)
		if err != nil {
			t.Fatal(err)
		}
		if err := publishIntermediate(dir, fresh, true); err != nil { // the run stops here
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, AuthorityFile)); !bytes.Equal(got, first.Authority.PEM) {
			t.Fatal("the root file was written before the stop")
		}
		k, err := OpenKit(dir, sysFile, later)
		if err != nil || k.State != AuthorityReused || !bytes.Equal(k.Authority.cert.Raw, fresh.cert.Raw) {
			t.Fatalf("the next run: %v, state %v", err, k.State)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, AuthorityFile)); !bytes.Equal(got, fresh.PEM) {
			t.Error("the root file is still the replaced authority's")
		}
	})

	t.Run("a root file that differs", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "ca")
		first, err := OpenKit(dir, sysFile, now)
		if err != nil {
			t.Fatal(err)
		}
		other, _ := newLastingAuthority(now)
		for _, content := range [][]byte{other.PEM, nil, []byte("not a certificate")} {
			if err := os.WriteFile(filepath.Join(dir, AuthorityFile), content, 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenKit(dir, sysFile, now); err != nil {
				t.Fatal(err)
			}
			if got, _ := os.ReadFile(filepath.Join(dir, AuthorityFile)); !bytes.Equal(got, first.Authority.PEM) {
				t.Errorf("the root file %q was not rewritten from the authority", content)
			}
		}
	})

	t.Run("a root file with no authority", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "ca")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		stale, _ := newLastingAuthority(now)
		if err := os.WriteFile(filepath.Join(dir, AuthorityFile), stale.PEM, 0o644); err != nil {
			t.Fatal(err)
		}
		k, err := OpenKit(dir, sysFile, now)
		if err != nil || k.State != AuthorityCreated {
			t.Fatalf("%v, state %v", err, k.State)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, AuthorityFile)); !bytes.Equal(got, k.Authority.PEM) {
			t.Error("the root file is not the new authority's root")
		}
	})
}

// Runs that replace an expired authority together leave a directory every later run
// uses: the authority is one file, so none of them can leave one run's intermediate
// beside another run's root.
func TestRunsReplacingAnExpiredAuthorityTogetherLeaveADirectoryTheNextRunUses(t *testing.T) {
	sysFile, _ := systemRootsFile(t)
	now := time.Now()
	later := now.Add(lastingAuthorityLife + 48*time.Hour)
	rounds := 25
	if testing.Short() {
		rounds = 5
	}
	for round := 0; round < rounds; round++ {
		dir := filepath.Join(t.TempDir(), "ca")
		if _, err := OpenKit(dir, sysFile, now); err != nil {
			t.Fatal(err)
		}
		const n = 6
		errs := make([]error, n)
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, errs[i] = OpenKit(dir, sysFile, later)
			}()
		}
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("round %d, run %d: %v", round, i, err)
			}
		}
		k, err := OpenKit(dir, sysFile, later.Add(time.Hour))
		if err != nil || k.State != AuthorityReused {
			t.Fatalf("round %d, a later run: %v, state %v", round, err, k.State)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, AuthorityFile)); !bytes.Equal(got, k.Authority.PEM) {
			t.Fatalf("round %d: the root file is not the root inside the authority", round)
		}
	}
}

// The authority's file is on disk before it has its name, and the directory is on disk
// after: the two calls that make a power loss leave the old file or the whole new one.
func TestTheAuthorityIsSyncedBeforeItsNameAndTheDirectoryAfter(t *testing.T) {
	sysFile, _ := systemRootsFile(t)
	oldFile, oldDir := syncFile, syncDirectory
	t.Cleanup(func() { syncFile, syncDirectory = oldFile, oldDir })
	for _, replace := range []bool{false, true} {
		dir := filepath.Join(t.TempDir(), "ca")
		inter := filepath.Join(dir, IntermediateFile)
		now := time.Now()
		var before []byte
		if replace {
			if _, err := OpenKit(dir, sysFile, now); err != nil {
				t.Fatal(err)
			}
			before, _ = os.ReadFile(inter)
			now = now.Add(lastingAuthorityLife + 48*time.Hour)
		}
		// held says what the authority's name holds: nothing, the old file or the new one.
		held := func() string {
			cur, err := os.ReadFile(inter)
			switch {
			case errors.Is(err, fs.ErrNotExist):
				return "nothing"
			case bytes.Equal(cur, before):
				return "the old file"
			}
			return "the new file"
		}
		var events []string
		syncFile = func(f *os.File) error {
			if strings.Contains(f.Name(), ".authority-") {
				events = append(events, "file synced while the name holds "+held())
			}
			return oldFile(f)
		}
		syncDirectory = func(d string) error {
			events = append(events, "directory synced while the name holds "+held())
			return oldDir(d)
		}
		if _, err := OpenKit(dir, sysFile, now); err != nil {
			t.Fatal(err)
		}
		syncFile, syncDirectory = oldFile, oldDir
		wantHeld := "nothing"
		if replace {
			wantHeld = "the old file"
		}
		want := []string{"file synced while the name holds " + wantHeld, "directory synced while the name holds the new file"}
		if !reflect.DeepEqual(events, want) {
			t.Errorf("replace %v: %q, want %q", replace, events, want)
		}
	}
}

// A public file that the group or others can write is made 0644 before the suite reads
// or truncates it, whether it holds the right data or not, for the authority file and the
// trust file.
func TestAPublicFileOthersCanWriteIsMade0644(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits mean nothing on Windows")
	}
	sysFile, _ := systemRootsFile(t)
	for _, name := range []string{AuthorityFile, TrustFile} {
		for _, holdsRightData := range []bool{true, false} {
			dir := filepath.Join(t.TempDir(), "ca")
			if _, err := OpenKit(dir, sysFile, time.Now()); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, name)
			if !holdsRightData {
				if err := os.WriteFile(path, []byte("stale"), 0o666); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(path, 0o666); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenKit(dir, sysFile, time.Now()); err != nil {
				t.Fatal(err)
			}
			if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o644 {
				t.Errorf("%s, right data %v: mode %04o, want 0644", name, holdsRightData, fi.Mode().Perm())
			}
		}
	}
}
