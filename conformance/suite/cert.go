// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"
)

// certUsage is what `membcons-conformance cert` prints for --help.
const certUsage = `usage: membcons-conformance cert [flags]

Issues a push connector's listener certificate and key from the test authority kept
in --ca-dir, as the PEM files the sidecar's --tls-cert and --tls-key take. The
certificate file holds the certificate and then the intermediate that signed it. The
certificate names every --name and host.docker.internal.
`

// CertConfig is the command line of `membcons-conformance cert`.
type CertConfig struct {
	// CADir is the directory the test authority is kept in; it defaults to
	// DefaultAuthorityDir.
	CADir string
	// SystemRoots is a PEM file of the system's authorities, for a platform that keeps
	// them in no file.
	SystemRoots string
	// Names are the names the certificate carries, besides host.docker.internal; the
	// default is localhost.
	Names []string
	// CertOut and KeyOut are the files written.
	CertOut, KeyOut string
}

type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(s string) error { *l = append(*l, s); return nil }

// ParseCertArgs reads the command line of the cert command. Usage and flag errors go
// to errOut. Every name is checked here, so a name outside the permitted names is
// refused before the authority's directory is touched.
func ParseCertArgs(args []string, errOut io.Writer) (CertConfig, error) {
	var c CertConfig
	var names stringList
	fs := flag.NewFlagSet("membcons-conformance cert", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.Usage = func() {
		fmt.Fprint(errOut, certUsage)
		fs.PrintDefaults()
	}
	fs.StringVar(&c.CADir, "ca-dir", "", "the directory the test authority is kept in (default: membcons-conformance in the user's configuration directory)")
	fs.StringVar(&c.SystemRoots, "system-roots", "", "a PEM file of the system's authorities, for the trust file, where the platform keeps them in no file")
	fs.Var(&names, "name", "a name the certificate carries: localhost, a name under .localhost, 127.0.0.1 or ::1; repeat it for more (default: localhost)")
	fs.StringVar(&c.CertOut, "cert-out", "membcons-listener.pem", "write the certificate to this file")
	fs.StringVar(&c.KeyOut, "key-out", "membcons-listener-key.pem", "write the private key to this file")
	if err := fs.Parse(args); err != nil {
		return CertConfig{}, err
	}
	if fs.NArg() > 0 {
		return CertConfig{}, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if len(names) == 0 {
		names = stringList{"localhost"}
	}
	for _, n := range names {
		checked, err := PermittedName(n)
		if err != nil {
			return CertConfig{}, fmt.Errorf("--name: %w", err)
		}
		c.Names = append(c.Names, checked)
	}
	if c.CertOut == c.KeyOut {
		return CertConfig{}, errors.New("--cert-out and --key-out name one file")
	}
	if err := checkSystemRootsFlag(c.SystemRoots); err != nil {
		return CertConfig{}, err
	}
	if c.CADir == "" {
		dir, err := DefaultAuthorityDir()
		if err != nil {
			return CertConfig{}, err
		}
		c.CADir = dir
	}
	return c, nil
}

// Cert issues the listener certificate and key and says what it wrote.
func Cert(c CertConfig, now time.Time, stdout io.Writer) error {
	kit, err := OpenKit(c.CADir, c.SystemRoots, now)
	if err != nil {
		return err
	}
	names := append(append([]string(nil), c.Names...), ContainerHost)
	certPEM, keyPEM, notAfter, err := kit.Authority.IssueListener(names, now)
	if err != nil {
		return err
	}
	if err := writePrivate(c.KeyOut, keyPEM); err != nil {
		return err
	}
	// Written in place, as the trust file is, and the key before the certificate: the
	// sidecar reads a pair at each handshake and serves the last one that loaded.
	if err := os.WriteFile(c.CertOut, certPEM, 0o644); err != nil {
		return err
	}
	kit.Announce(stdout)
	const p = "membcons-conformance: "
	fmt.Fprintf(stdout, p+"wrote %s and its key %s, for %s, valid until %s\n",
		c.CertOut, c.KeyOut, strings.Join(uniqueNames(names), ", "), notAfter.UTC().Format("2006-01-02"))
	fmt.Fprintf(stdout, p+"the sidecar takes them as: --tls-cert %s --tls-key %s\n", shellQuote(c.CertOut), shellQuote(c.KeyOut))
	if kit.Trust != "" {
		fmt.Fprintf(stdout, p+"run the suite against a push connector with the Go line above set, so that it trusts the connector's certificate too\n")
	}
	return nil
}

func uniqueNames(names []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range names {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// writePrivate writes a private key with its owner as its only reader, and keeps that
// when the file is written again.
func writePrivate(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := f.Chmod(0o600); err != nil {
			f.Close()
			return err
		}
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
