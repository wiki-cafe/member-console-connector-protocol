// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
)

// The files the suite keeps in the author's directory.
const (
	// AuthorityFile is the authority's root certificate, which a client that adds to
	// its trust may be given alone. It is written from the root that IntermediateFile
	// holds, as the trust file is. The root's key was never written to disk and was
	// dropped when the root had signed the intermediate.
	AuthorityFile = "authority.pem"
	// IntermediateFile holds the intermediate's private key, the intermediate's
	// certificate and the root's certificate, in that order, and is readable by its
	// owner alone. The authority is this one file: it is published with one link or one
	// rename, so that a run that stops or races in the middle of replacing the
	// authority leaves the old one or the new one whole. The intermediate carries the
	// name constraints and is the only key that signs.
	IntermediateFile = "intermediate.pem"
	// TrustFile holds the system's authorities and the test authority: the one file
	// every runtime's variable names, because SSL_CERT_FILE and REQUESTS_CA_BUNDLE
	// replace the whole pool.
	TrustFile = "trust.pem"
	// JavaTruststoreFile is where the printed line for Java makes a truststore.
	JavaTruststoreFile = "java-truststore"
	// JavaTruststorePassword is the password of that truststore: the one a JDK's own
	// cacerts has, which the truststore is made from.
	JavaTruststorePassword = "changeit"
)

// authorityDirName is the folder of the authority's directory.
const authorityDirName = "membcons-conformance"

// DefaultAuthorityDir is where the authority is kept when the author names no
// directory: a folder of the user's data directory, where the authority's key is not
// swept up with the configuration that people keep in a repository or have a domain copy
// to a profile server.
func DefaultAuthorityDir() (string, error) {
	dir, err := authorityDirIn(runtime.GOOS, os.Getenv)
	if err != nil {
		return "", fmt.Errorf("no default directory for the test authority (%v): name one with --ca-dir", err)
	}
	return dir, nil
}

// authorityDirIn is DefaultAuthorityDir for a system and its environment, so that each
// system's branch is tested on any host. Go has no os.UserDataDir; this is the data
// directory the platforms name:
//
//   - Linux and the BSDs: $XDG_DATA_HOME, or $HOME/.local/share when it is empty or
//     relative: the XDG Base Directory Specification says a relative path in these
//     variables is invalid and is ignored;
//   - macOS: $HOME/Library/Application Support;
//   - Windows: %LocalAppData%, the profile's local folder, which a roaming profile does not
//     copy.
//
// The folder is joined with the separator of the system.
func authorityDirIn(goos string, getenv func(string) string) (string, error) {
	switch goos {
	case "windows":
		dir := getenv("LocalAppData")
		if dir == "" {
			return "", errors.New("%LocalAppData% is not defined")
		}
		return strings.TrimRight(dir, `\/`) + `\` + authorityDirName, nil
	case "plan9", "js", "wasip1":
		return "", fmt.Errorf("%s has no data directory the suite knows", goos)
	case "darwin", "ios":
		home := getenv("HOME")
		if home == "" {
			return "", errors.New("$HOME is not defined")
		}
		return path.Join(home, "Library", "Application Support", authorityDirName), nil
	default:
		if dir := getenv("XDG_DATA_HOME"); strings.HasPrefix(dir, "/") {
			return path.Join(dir, authorityDirName), nil
		}
		home := getenv("HOME")
		if home == "" {
			return "", errors.New("neither $XDG_DATA_HOME nor $HOME are defined")
		}
		return path.Join(home, ".local", "share", authorityDirName), nil
	}
}

// AuthorityState says what opening the directory did.
type AuthorityState int

const (
	// AuthorityCreated: the directory held no authority, and the suite made one.
	AuthorityCreated AuthorityState = iota
	// AuthorityReused: the directory's authority is the one earlier runs used.
	AuthorityReused
	// AuthorityRenewed: the authority there had expired, and the suite made another,
	// which a connector must be given again if it holds a copy of the old one.
	AuthorityRenewed
)

// Kit is the author's lasting authority and the trust file written from it. Its
// Authority's PEM is the root, which AuthorityFile and the trust file hold.
type Kit struct {
	// Dir is the absolute path of the directory.
	Dir       string
	Authority *Authority
	State     AuthorityState
	// ExpiredOn is when the replaced authority expired, for AuthorityRenewed.
	ExpiredOn time.Time
	// Trust is the trust file, empty when none was written, and TrustErr says why.
	Trust    string
	TrustErr error
}

// Path is a file of the directory.
func (k *Kit) Path(name string) string { return filepath.Join(k.Dir, name) }

// OpenKit opens the lasting authority kept in dir, makes it when dir holds none, and
// writes the trust file from the system's authorities and the test authority. The
// system's authorities are read from systemRoots when it names a file, and found
// where the platform keeps them when it does not. A failure to find them leaves no
// trust file, never a trust file of the test authority alone, which would leave a
// connector unable to reach anything else. The directory is made readable by its
// owner alone when it is made, and a directory that others can write is refused, as
// is a file of the suite that is a symbolic link.
func OpenKit(dir, systemRoots string, now time.Time) (*Kit, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	a, state, expired, err := openAuthority(dir, now)
	if err != nil {
		return nil, err
	}
	k := &Kit{Dir: dir, Authority: a, State: state, ExpiredOn: expired}
	system, err := loadSystemRoots(systemRoots)
	if err != nil {
		k.TrustErr = err
		return k, nil
	}
	if err := writeTrustFile(k.Path(TrustFile), system, a); err != nil {
		k.TrustErr = err
		return k, nil
	}
	k.Trust = k.Path(TrustFile)
	return k, nil
}

// keyIsPrivate reports that nobody but the owner can read the key's file. The
// permission bits mean nothing on Windows, where it is not asked.
func keyIsPrivate(fi fs.FileInfo) bool {
	return runtime.GOOS == "windows" || fi.Mode().Perm()&0o077 == 0
}

// checkDirectory makes the directory when it is not there and refuses one that its
// group or others can write, because whoever can write it can swap the trust file the
// author's connectors then trust, and a file of the suite that is a symbolic link,
// because the suite would then read or write the file the link names. The permission
// bits mean nothing on Windows, where the first is not asked.
func checkDirectory(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("the authority's directory %s can be written by others (mode %04o); keep it to its owner with: chmod 700 %s", dir, fi.Mode().Perm(), shellQuote(dir))
	}
	for _, name := range []string{AuthorityFile, IntermediateFile, TrustFile} {
		if err := refuseLink(filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

// refuseLink refuses a path that is a symbolic link, and accepts one that is not
// there.
func refuseLink(path string) error {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symbolic link; the suite keeps its files in the directory itself and does not read or write through a link: delete it and run again", path)
	}
	return nil
}

// openAuthority reads the authority in dir, or makes it when the directory holds none
// or the one it holds has expired. The authority is IntermediateFile alone; AuthorityFile
// is written from the root inside it, and a file that is missing or differs is
// rewritten, so a run that stopped after it published the one and before it wrote the
// other leaves a directory the next run uses. Two runs that renew an expired authority at
// the same moment can leave the derived files, AuthorityFile and TrustFile, written from
// the run whose intermediate was replaced, until the next run rewrites them.
func openAuthority(dir string, now time.Time) (a *Authority, state AuthorityState, expired time.Time, err error) {
	if err := checkDirectory(dir); err != nil {
		return nil, 0, time.Time{}, err
	}
	interPath := filepath.Join(dir, IntermediateFile)
	state = AuthorityReused
	// Each pass reads the file as it is now, so that a run that lost a race for it
	// holds the authority the winner published.
	for try := 0; try < 10; try++ {
		data, err := os.ReadFile(interPath)
		if errors.Is(err, fs.ErrNotExist) {
			fresh, err := newLastingAuthority(now)
			if err != nil {
				return nil, 0, time.Time{}, err
			}
			err = publishIntermediate(dir, fresh, false)
			if errors.Is(err, fs.ErrExist) {
				continue // another run made it first; read that one
			}
			if err != nil {
				return nil, 0, time.Time{}, err
			}
			state = AuthorityCreated
			continue
		}
		if err != nil {
			return nil, 0, time.Time{}, err
		}
		fi, err := os.Stat(interPath)
		if err != nil {
			return nil, 0, time.Time{}, err
		}
		if !keyIsPrivate(fi) {
			return nil, 0, time.Time{}, fmt.Errorf("the intermediate's key %s can be read by others (mode %04o); keep it to its owner with: chmod 600 %s", interPath, fi.Mode().Perm(), shellQuote(interPath))
		}
		a, err := parseAuthority(data)
		if err != nil {
			return nil, 0, time.Time{}, fmt.Errorf("the authority in %s: %w; delete %s to make a new authority", dir, err, IntermediateFile)
		}
		if state != AuthorityRenewed && (now.After(a.cert.NotAfter) || now.After(a.root.NotAfter)) {
			expired = a.cert.NotAfter
			if a.root.NotAfter.Before(expired) {
				expired = a.root.NotAfter
			}
			fresh, err := newLastingAuthority(now)
			if err != nil {
				return nil, 0, time.Time{}, err
			}
			if err := publishIntermediate(dir, fresh, true); err != nil {
				return nil, 0, time.Time{}, err
			}
			state = AuthorityRenewed
			continue
		}
		if err := writeInPlace(filepath.Join(dir, AuthorityFile), a.PEM); err != nil {
			return nil, 0, time.Time{}, err
		}
		return a, state, expired, nil
	}
	return nil, 0, time.Time{}, fmt.Errorf("the authority in %s could not be made: another run keeps replacing it", dir)
}

// publishIntermediate writes the authority into dir as IntermediateFile, with one link
// for a new authority, so that a run that finds the file already there leaves it be,
// and one rename for a replacement. The file is written under a temporary name with its
// owner as its only reader, and is on disk before it has its name; the directory is on
// disk after.
func publishIntermediate(dir string, a *Authority, replace bool) error {
	data, err := a.intermediatePEM()
	if err != nil {
		return err
	}
	tmp, err := writeTemp(dir, data, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	put := os.Link
	if replace {
		put = os.Rename
	}
	if err := put(tmp, filepath.Join(dir, IntermediateFile)); err != nil {
		return err
	}
	return syncDirectory(dir)
}

// syncFile and syncDirectory put a file's data and a directory's entries on disk. They
// are variables so that a test can see when they are called.
var (
	syncFile      = func(f *os.File) error { return f.Sync() }
	syncDirectory = func(dir string) error {
		if runtime.GOOS == "windows" {
			return nil // a directory cannot be opened for writing there, and its entries are kept as the file system keeps them
		}
		d, err := os.Open(dir)
		if err != nil {
			return err
		}
		err = d.Sync()
		if cerr := d.Close(); err == nil {
			err = cerr
		}
		if errors.Is(err, errors.ErrUnsupported) || errors.Is(err, syscall.EINVAL) {
			return nil // a file system that cannot sync a directory keeps it as it keeps the rest
		}
		return err
	}
)

func writeTemp(dir string, data []byte, mode os.FileMode) (string, error) {
	f, err := os.CreateTemp(dir, ".authority-*")
	if err != nil {
		return "", err
	}
	name := f.Name()
	fail := func(err error) (string, error) { f.Close(); os.Remove(name); return "", err }
	if err := f.Chmod(mode); err != nil && runtime.GOOS != "windows" {
		return fail(err)
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := syncFile(f); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}

// writeInPlace writes a file that others read, such as AuthorityFile and TrustFile. A
// file that already holds exactly the data is left alone, and one that differs is
// rewritten in place, so that a container that has the file mounted keeps reading it.
func writeInPlace(path string, data []byte) error {
	if err := refuseLink(path); err != nil {
		return err
	}
	// A file that others can write is made 0644 before it is read or truncated, even
	// when it holds the right data: another user could replace the certificate a
	// connector then imports. The mode is only a creation default for OpenFile.
	if fi, err := os.Lstat(path); err == nil && runtime.GOOS != "windows" && fi.Mode().Perm()&0o022 != 0 {
		if err := os.Chmod(path, 0o644); err != nil {
			return fmt.Errorf("%s can be written by others (mode %04o) and the suite cannot make it 0644: %w", path, fi.Mode().Perm(), err)
		}
	}
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := syncFile(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// parseAuthority reads IntermediateFile's data: the intermediate's key, its
// certificate and the root's certificate, in that order. It checks that they make the
// authority the suite makes: a root that is not the intermediate and signed it, the key
// that belongs to the intermediate, and the permitted names as the intermediate's only
// names.
func parseAuthority(data []byte) (*Authority, error) {
	var key *ecdsa.PrivateKey
	var certs []*x509.Certificate
	for rest := data; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		switch b.Type {
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", IntermediateFile, err)
			}
			ek, ok := k.(*ecdsa.PrivateKey)
			if !ok {
				return nil, errors.New(IntermediateFile + " holds no ECDSA key")
			}
			key = ek
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", IntermediateFile, err)
			}
			certs = append(certs, c)
		}
	}
	if key == nil {
		return nil, errors.New(IntermediateFile + " holds no PKCS #8 private key")
	}
	if len(certs) != 2 {
		return nil, fmt.Errorf("%s holds %d certificates, not the intermediate's and the root's", IntermediateFile, len(certs))
	}
	inter, root := certs[0], certs[1]
	if pub, ok := inter.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("its key and its certificate do not belong together")
	}
	if bytes.Equal(root.Raw, inter.Raw) || publicKeysEqual(root, inter) {
		return nil, errors.New("its root and its intermediate are one certificate, or have one key, so the key that signs is the root's")
	}
	if !root.IsCA || root.CheckSignatureFrom(root) != nil || inter.CheckSignatureFrom(root) != nil {
		return nil, errors.New("its intermediate was not signed by its root")
	}
	if !limitedToPermittedNames(inter) {
		return nil, errors.New("its intermediate does not carry the name constraints this suite gives its authority")
	}
	return &Authority{cert: inter, key: key, root: root, Pool: poolOf(root), PEM: certPEM(root.Raw)}, nil
}

// publicKeysEqual reports that two certificates carry one public key.
func publicKeysEqual(a, b *x509.Certificate) bool {
	ak, ok1 := a.PublicKey.(*ecdsa.PublicKey)
	bk, ok2 := b.PublicKey.(*ecdsa.PublicKey)
	if ok1 && ok2 {
		return ak.Equal(bk)
	}
	return false
}

// limitedToPermittedNames reports that the certificate is an authority that signs no
// further authority and whose name constraints are the permitted names and nothing
// wider.
func limitedToPermittedNames(c *x509.Certificate) bool {
	if !c.IsCA || !c.PermittedDNSDomainsCritical || c.MaxPathLen != 0 || !c.MaxPathLenZero {
		return false
	}
	var ips []string
	for _, n := range c.PermittedIPRanges {
		ips = append(ips, n.String())
	}
	return sameSet(c.PermittedDNSDomains, permittedDNS) && sameSet(ips, permittedIPs) &&
		sameSet(c.PermittedURIDomains, []string{permittedOther}) && sameSet(c.PermittedEmailAddresses, []string{permittedOther}) &&
		len(c.ExcludedDNSDomains)+len(c.ExcludedIPRanges)+len(c.ExcludedURIDomains)+len(c.ExcludedEmailAddresses) == 0
}

func sameSet(a, b []string) bool {
	a, b = append([]string(nil), a...), append([]string(nil), b...)
	sort.Strings(a)
	sort.Strings(b)
	return strings.Join(a, "\x00") == strings.Join(b, "\x00")
}

// Where the platforms keep the system's authorities as files: the places Go reads on
// Linux and on the BSDs, the first file that exists, and then every file of the
// directories.
var (
	systemRootFiles = []string{
		"/etc/ssl/certs/ca-certificates.crt",                // Debian, Ubuntu, Gentoo
		"/etc/pki/tls/certs/ca-bundle.crt",                  // Fedora, RHEL 6
		"/etc/ssl/ca-bundle.pem",                            // openSUSE
		"/etc/pki/tls/cacert.pem",                           // OpenELEC
		"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // CentOS, RHEL 7
		"/etc/ssl/cert.pem",                                 // Alpine, OpenBSD
		"/usr/local/etc/ssl/cert.pem",                       // FreeBSD
		"/usr/local/share/certs/ca-root-nss.crt",            // DragonFly
		"/etc/openssl/certs/ca-certificates.crt",            // NetBSD
	}
	systemRootDirs = []string{"/etc/ssl/certs", "/etc/pki/tls/certs", "/usr/local/share/certs"}
	// macOSKeychains hold the system's authorities; `security` prints them as PEM.
	macOSKeychains = []string{"/System/Library/Keychains/SystemRootCertificates.keychain", "/Library/Keychains/System.keychain"}
)

// loadSystemRoots returns the DER of the system's authorities.
func loadSystemRoots(file string) ([][]byte, error) {
	if file != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("--system-roots: %w", err)
		}
		ders := derOf(data)
		if len(ders) == 0 {
			return nil, fmt.Errorf("--system-roots: %s holds no certificate", file)
		}
		return ders, nil
	}
	var ders [][]byte
	switch runtime.GOOS {
	case "darwin":
		for _, kc := range macOSKeychains {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			out, err := exec.CommandContext(ctx, "/usr/bin/security", "find-certificate", "-a", "-p", kc).Output()
			cancel()
			if err == nil {
				ders = append(ders, derOf(out)...)
			}
		}
	case "windows":
		// Windows keeps them in a store, not in a file.
	default:
		for _, f := range systemRootFiles {
			if data, err := os.ReadFile(f); err == nil {
				if d := derOf(data); len(d) > 0 {
					ders = d
					break
				}
			}
		}
		if len(ders) == 0 {
			for _, d := range systemRootDirs {
				entries, _ := os.ReadDir(d)
				for _, e := range entries {
					if data, err := os.ReadFile(filepath.Join(d, e.Name())); err == nil { // a link to a file is read, a directory is not
						ders = append(ders, derOf(data)...)
					}
				}
			}
		}
	}
	ders = dedupe(ders)
	if len(ders) == 0 {
		return nil, errors.New("the system's authorities were not found; name a PEM file that holds them with --system-roots")
	}
	return ders, nil
}

// checkSystemRootsFlag refuses a --system-roots file that cannot be read or holds no
// certificate: a mistyped flag is an error of the command line, and the run does not
// go on without the trust file the author asked for. A run that names no file is not
// asked, because a platform that keeps no system authorities is not an error.
func checkSystemRootsFlag(file string) error {
	if file == "" {
		return nil
	}
	_, err := loadSystemRoots(file)
	return err
}

// derOf returns the DER of every certificate in PEM data that parses, and leaves the
// rest, as Go does when it loads a bundle.
func derOf(data []byte) [][]byte {
	var out [][]byte
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			return out
		}
		if b.Type == "CERTIFICATE" {
			if _, err := x509.ParseCertificate(b.Bytes); err == nil {
				out = append(out, b.Bytes)
			}
		}
	}
}

func dedupe(ders [][]byte) [][]byte {
	seen := map[string]bool{}
	var out [][]byte
	for _, d := range ders {
		if !seen[string(d)] {
			seen[string(d)] = true
			out = append(out, d)
		}
	}
	return out
}

// writeTrustFile writes the system's authorities and then the test authority, as
// writeInPlace writes a file.
func writeTrustFile(path string, system [][]byte, a *Authority) error {
	var buf bytes.Buffer
	for _, d := range dedupe(append(append([][]byte(nil), system...), a.anchor().Raw)) {
		buf.Write(certPEM(d))
	}
	return writeInPlace(path, buf.Bytes())
}

// Announce says where the authority is and prints the trust line of each runtime.
func (k *Kit) Announce(w io.Writer) {
	const p = "membcons-conformance: "
	switch k.State {
	case AuthorityCreated:
		fmt.Fprintf(w, p+"made the test authority in %s\n", k.Dir)
	case AuthorityReused:
		fmt.Fprintf(w, p+"the test authority in %s is the one earlier runs used, valid until %s\n", k.Dir, k.Authority.cert.NotAfter.UTC().Format("2006-01-02"))
	case AuthorityRenewed:
		fmt.Fprintf(w, p+"the test authority in %s expired on %s; made a new one, which a connector that holds a copy of the old one must be given\n", k.Dir, k.ExpiredOn.UTC().Format("2006-01-02"))
	}
	if k.Trust == "" {
		fmt.Fprintf(w, p+"no trust file was written: %v\n", k.TrustErr)
		fmt.Fprintf(w, p+"a connector that adds to its trust may be given %s\n", k.Path(AuthorityFile))
		return
	}
	fmt.Fprintf(w, p+"trust it once, with the line of the connector's runtime; the file holds the system's authorities and this one:\n")
	for _, l := range k.TrustLines() {
		fmt.Fprintf(w, "  %s\n", l)
	}
}

// TrustLines are the lines that trust the authority, one for each runtime.
func (k *Kit) TrustLines() []string {
	trust := shellQuote(k.Trust)
	store := shellQuote(k.Path(JavaTruststoreFile))
	return []string{
		"Go      SSL_CERT_FILE=" + trust,
		"        on macOS and Windows a go.mod that names a Go older than 1.27 makes Go ignore it, with no message",
		"Node    NODE_EXTRA_CA_CERTS=" + trust,
		"Python  REQUESTS_CA_BUNDLE=" + trust,
		"Java    once: cp \"${JAVA_HOME:?set JAVA_HOME}/lib/security/cacerts\" " + store +
			" && chmod u+w " + store + " && keytool -importcert -noprompt -alias membcons-test -file " + shellQuote(k.Path(AuthorityFile)) +
			" -keystore " + store + " -storepass " + JavaTruststorePassword,
		"Java    then: -Djavax.net.ssl.trustStore=" + store + " -Djavax.net.ssl.trustStorePassword=" + JavaTruststorePassword,
	}
}

// shellQuote writes s as one word of a POSIX shell.
func shellQuote(s string) string {
	safe := s != ""
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_@%+=:,./-", r)) {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
