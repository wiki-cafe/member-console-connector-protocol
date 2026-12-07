// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"
)

// Authority is a test authority and the certificates it issues. A run makes one that
// lives for a day (NewAuthority), a single self-signed certificate, or opens the lasting
// one the author keeps (OpenKit), whose names are limited to those the author's own
// machine has. The lasting one is a root and an intermediate: the root signed the
// intermediate once, and its key, which was never written to disk, was dropped at
// once, so the root is what a verifier trusts and the intermediate, which carries the
// name constraints, is what signs.
type Authority struct {
	// cert and key are what signs a certificate: the intermediate of a lasting
	// authority, the authority itself for a per-run one.
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	// root is the root of a lasting authority, whose key this value does not hold; nil
	// for a per-run authority.
	root *x509.Certificate
	// Pool holds what a client trusts: the root of a lasting authority, the authority
	// itself for a per-run one. A certificate it issued verifies against it with the
	// certificates of its chain given as intermediates.
	Pool *x509.CertPool
	// PEM is the certificate a client trusts, which the authority file holds.
	PEM []byte
}

// anchor is the certificate a client trusts: the root of a lasting authority, the
// authority itself for a per-run one.
func (a *Authority) anchor() *x509.Certificate {
	if a.root != nil {
		return a.root
	}
	return a.cert
}

// chainTail is the DER of the certificates that follow a leaf in what the authority
// serves: the intermediate of a lasting authority, and nothing for a per-run one.
func (a *Authority) chainTail() [][]byte {
	if a.root == nil {
		return nil
	}
	return [][]byte{a.cert.Raw}
}

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
}

// The lasting authority's lifetime, and the longest a certificate it issues for a
// listener lives. macOS refuses a certificate from an authority the user added when
// notAfter minus notBefore is more than 825 days and an hour, and notBefore is set an
// hour back, so the certificate lives 820 days and keeps a margin under the limit.
const (
	lastingAuthorityLife = 10 * 365 * 24 * time.Hour
	listenerLife         = 820 * 24 * time.Hour
)

// The names a lasting authority permits (RFC 5280, section 4.2.1.10): `localhost` and
// the names under it, the two loopback addresses, and the name a container gives the
// host. A DNS constraint without a leading dot also covers the names under it; the
// dotted form is listed too, for a verifier that reads the bare form as exact.
var (
	permittedDNS = []string{"localhost", ".localhost", "host.docker.internal"}
	permittedIPs = []string{"127.0.0.1/32", "::1/128"}
	// permittedOther is the one URI host and the one e-mail domain the constraints
	// permit: a name under `.invalid`, which RFC 6761 reserves and no one can register, so
	// that they permit no URI and no address of any real host. A name constraint only
	// limits the name forms it lists, so a leaf with the DNS name `localhost` and a URI or an
	// e-mail address of another host would otherwise verify and be read as that host by a
	// verifier that reads those names.
	permittedOther = "membcons.invalid"
)

// ContainerHost is the name a container reaches the host's own address by.
const ContainerHost = "host.docker.internal"

// PermittedNamesText says in words which names the lasting authority permits.
const PermittedNamesText = "localhost, names under .localhost, 127.0.0.1, ::1 and host.docker.internal"

// PermittedName checks that name is one the lasting authority permits and returns it
// as it is written in a certificate: a DNS name in lower case, an address in its
// shortest form. It refuses everything else, a wildcard, a port and a trailing dot
// included.
func PermittedName(name string) (string, error) {
	outside := fmt.Errorf("%q is outside the names the test authority permits: %s", name, PermittedNamesText)
	if name == "" {
		return "", errors.New("a name is empty")
	}
	if ip := net.ParseIP(name); ip != nil {
		if ip.Equal(net.IPv4(127, 0, 0, 1)) {
			return "127.0.0.1", nil
		}
		if ip.Equal(net.IPv6loopback) {
			return "::1", nil
		}
		return "", outside
	}
	dns := strings.ToLower(name)
	if len(dns) > 253 {
		return "", outside
	}
	for _, label := range strings.Split(dns, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", outside
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return "", outside
			}
		}
	}
	for _, base := range []string{"localhost", ContainerHost} {
		if dns == base || strings.HasSuffix(dns, "."+base) {
			return dns, nil
		}
	}
	return "", outside
}

// NewAuthority makes an authority that lives for a day, with no limit on the names it
// signs. name only labels it.
func NewAuthority(name string, now time.Time) (*Authority, error) {
	return newAuthority(name, now, 24*time.Hour)
}

// newLastingAuthority makes the authority an author keeps: a root that signs one
// intermediate, ten years each. The intermediate carries the name constraints and a
// path length of zero, and is the only certificate that signs. The root's key is made
// in memory, used for the two signatures and dropped before this returns: it is never
// written to disk and nothing here keeps it. It is not scrubbed from memory the way a
// word is wiped from a page: the crypto/ecdsa package keeps its own copy of a key's
// scalar until the key is collected (destroyKey zeroes only the copy this program
// holds). A verifier that trusts the root therefore trusts a key that no file holds and
// that signs the permitted names alone, whether or not the verifier applies the
// constraints of a trust anchor, which Java does not.
func newLastingAuthority(now time.Time) (*Authority, error) {
	return newChain(now, lastingAuthorityLife, true)
}

// newChain is newLastingAuthority, with the intermediate's name constraints left out
// when constrained is false, for a test that stands for an authority that has none.
func newChain(now time.Time, life time.Duration, constrained bool) (*Authority, error) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	defer destroyKey(rootKey)
	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	rootSN, err := serial()
	if err != nil {
		return nil, err
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          rootSN,
		Subject:               pkix.Name{CommonName: "membcons conformance test root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(life),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, err
	}
	interSN, err := serial()
	if err != nil {
		return nil, err
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          interSN,
		Subject:               pkix.Name{CommonName: "membcons conformance test authority (local names only)"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(life),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	if constrained {
		constrain(interTmpl)
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, root, &interKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	inter, err := x509.ParseCertificate(interDER)
	if err != nil {
		return nil, err
	}
	return &Authority{cert: inter, key: interKey, root: root, Pool: poolOf(root), PEM: certPEM(rootDER)}, nil
}

// destroyKey overwrites the copy of a private key's secret that this program holds: the
// words of the big integer are zeroed. It is a courtesy and no guarantee: crypto/ecdsa
// keeps a copy of the scalar of its own, and a marshalled form is another, and none of
// these is reachable from here. What holds is that the key is never written to disk and
// is out of reach once newChain returns.
func destroyKey(k *ecdsa.PrivateKey) {
	words := k.D.Bits()
	for i := range words {
		words[i] = 0
	}
	k.D.SetInt64(0)
}

// constrain gives a certificate the permitted names as critical name constraints.
func constrain(tmpl *x509.Certificate) {
	tmpl.PermittedDNSDomainsCritical = true
	tmpl.PermittedDNSDomains = permittedDNS
	tmpl.PermittedURIDomains = []string{permittedOther}
	tmpl.PermittedEmailAddresses = []string{permittedOther}
	for _, c := range permittedIPs {
		_, n, _ := net.ParseCIDR(c)
		tmpl.PermittedIPRanges = append(tmpl.PermittedIPRanges, n)
	}
}

func newAuthority(name string, now time.Time, life time.Duration) (*Authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(life),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &Authority{cert: cert, key: key, Pool: poolOf(cert), PEM: certPEM(der)}, nil
}

func poolOf(cert *x509.Certificate) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool
}

func certPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// intermediatePEM is the signing key in PKCS #8 and, for a lasting authority, the
// intermediate certificate that belongs to it and the root that signed that, in one
// file so that the three are made and replaced together.
func (a *Authority) intermediatePEM() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(a.key)
	if err != nil {
		return nil, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if a.root != nil {
		out = append(out, certPEM(a.cert.Raw)...)
		out = append(out, certPEM(a.root.Raw)...)
	}
	return out, nil
}

// NotAfter is when the authority expires.
func (a *Authority) NotAfter() time.Time { return a.cert.NotAfter }

// Issue makes a certificate for host, a DNS name or an IP address, valid for a day.
func (a *Authority) Issue(host string, now time.Time) (tls.Certificate, error) {
	der, key, err := a.issue([]string{host}, now, 24*time.Hour)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: append([][]byte{der}, a.chainTail()...), PrivateKey: key}, nil
}

// IssueListener makes the certificate and key of a push connector's listener, as PEM
// files the sidecar's --tls-cert and --tls-key accept. Every name must be one the
// authority permits, and nothing is issued when one is not. The certificate file is a
// chain, the certificate and then the intermediate that signed it. The certificate
// lives for 820 days, or until the authority expires if that is sooner. The names are
// the certificate's subject alternative names, in the order given and without a repeat.
func (a *Authority) IssueListener(names []string, now time.Time) (certPEMBytes, keyPEMBytes []byte, notAfter time.Time, err error) {
	var checked []string
	seen := map[string]bool{}
	for _, n := range names {
		n, err := PermittedName(n)
		if err != nil {
			return nil, nil, time.Time{}, err
		}
		if !seen[n] {
			seen[n] = true
			checked = append(checked, n)
		}
	}
	if len(checked) == 0 {
		return nil, nil, time.Time{}, errors.New("a certificate needs a name")
	}
	der, key, err := a.issue(checked, now, listenerLife)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	notAfter = now.Add(listenerLife)
	if a.cert.NotAfter.Before(notAfter) {
		notAfter = a.cert.NotAfter
	}
	chain := certPEM(der)
	for _, d := range a.chainTail() {
		chain = append(chain, certPEM(d)...)
	}
	return chain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), notAfter, nil
}

func (a *Authority) issue(hosts []string, now time.Time, life time.Duration) ([]byte, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, nil, err
	}
	notAfter := now.Add(life)
	if a.cert.NotAfter.Before(notAfter) {
		notAfter = a.cert.NotAfter
	}
	// The subject stays empty and the names live in the subject alternative names
	// alone. A verifier that finds no DNS name there reads the subject's common name
	// as a host and checks it against the authority's DNS constraints, and "127.0.0.1"
	// reads as a DNS name that none of them permits (OpenSSL: permitted subtree
	// violation). Go then marks the extension critical, as RFC 5280 section 4.1.2.6
	// requires of a certificate with an empty subject.
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, host := range hosts {
		if ip := net.ParseIP(host); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, host)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		return nil, nil, err
	}
	return der, key, nil
}
