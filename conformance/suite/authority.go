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
// lives for a day (NewAuthority), or opens the lasting one the author keeps
// (OpenKit), whose names are limited to those the author's own machine has.
type Authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	// Pool holds the authority, for a client that trusts it.
	Pool *x509.CertPool
	// PEM is the authority's certificate.
	PEM []byte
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
	return newAuthority(name, now, 24*time.Hour, false)
}

// newLastingAuthority makes the authority an author keeps: ten years, and limited by
// name constraints to the permitted names.
func newLastingAuthority(now time.Time) (*Authority, error) {
	return newAuthority("membcons conformance test authority (local names only)", now, lastingAuthorityLife, true)
}

func newAuthority(name string, now time.Time, life time.Duration, constrained bool) (*Authority, error) {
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
	if constrained {
		tmpl.PermittedDNSDomainsCritical = true
		tmpl.PermittedDNSDomains = permittedDNS
		for _, c := range permittedIPs {
			_, n, _ := net.ParseCIDR(c)
			tmpl.PermittedIPRanges = append(tmpl.PermittedIPRanges, n)
		}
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

// keyPEM is the authority's private key in PKCS #8.
func (a *Authority) keyPEM() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(a.key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// NotAfter is when the authority expires.
func (a *Authority) NotAfter() time.Time { return a.cert.NotAfter }

// Issue makes a certificate for host, a DNS name or an IP address, valid for a day.
func (a *Authority) Issue(host string, now time.Time) (tls.Certificate, error) {
	der, key, err := a.issue([]string{host}, now, 24*time.Hour)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// IssueListener makes the certificate and key of a push connector's listener, as PEM
// files the sidecar's --tls-cert and --tls-key accept. Every name must be one the
// authority permits, and nothing is issued when one is not. The certificate lives for
// 820 days, or until the authority expires if that is sooner. The names are the
// certificate's subject alternative names, in the order given and without a repeat.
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
	return certPEM(der), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), notAfter, nil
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
