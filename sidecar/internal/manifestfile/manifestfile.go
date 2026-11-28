// SPDX-License-Identifier: Apache-2.0

// Package manifestfile reads the connector's manifest file, checks the version it is
// written in against the version this build speaks, and watches the file for a change.
// The sidecar announces the manifest the file holds; the connector's own code writes
// the file.
package manifestfile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// Version is the manifest version this build supports and announces.
const Version = v0_1.Version

// Snapshot is the manifest file as it was read once.
type Snapshot struct {
	// Raw is the file's bytes.
	Raw []byte
	// Hash identifies the bytes: two reads of an unchanged file have the same hash.
	Hash string
	// Manifest is the manifest the bytes decode to.
	Manifest *v0_1.Manifest
}

// VersionError is the refusal of a manifest written in a version above the build's.
type VersionError struct {
	// Manifest is the version the file names, Build the version this build supports.
	Manifest, Build string
}

func (e *VersionError) Error() string {
	return fmt.Sprintf("the manifest is written in version %s, above version %s, which this build supports", e.Manifest, e.Build)
}

// Load reads and checks the file at path. It fails when the file cannot be read, is not
// a manifest as the version spells one, or names a version above the build's.
func Load(path string) (Snapshot, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Snapshot{}, fmt.Errorf("the manifest file cannot be read: %w", err)
	}
	m, err := decode.Manifest(raw)
	if err != nil {
		var me *decode.ManifestError
		if errors.As(err, &me) {
			return Snapshot{}, fmt.Errorf("the manifest file is not a manifest: %s at %q", me.Problem, me.Field)
		}
		return Snapshot{}, fmt.Errorf("the manifest file is not a manifest: %w", err)
	}
	if err := CheckVersion(m.GetProtocolVersion()); err != nil {
		return Snapshot{}, err
	}
	sum := sha256.Sum256(raw)
	return Snapshot{Raw: raw, Hash: hex.EncodeToString(sum[:]), Manifest: m}, nil
}

// CheckVersion refuses a version above the build's with a *VersionError. A version
// that is no `major.minor`, or that the build does not speak and that is not above it,
// is refused with an ordinary error. The build speaks its own version and, from 1.0,
// every earlier minor of its major.
func CheckVersion(version string) error {
	got, ok := parse(version)
	if !ok {
		return fmt.Errorf("the manifest names no version of the form major.minor, but %q", version)
	}
	build, _ := parse(Version)
	if got[0] > build[0] || (got[0] == build[0] && got[1] > build[1]) {
		return &VersionError{Manifest: version, Build: Version}
	}
	if got == build || (build[0] >= 1 && got[0] == build[0]) {
		return nil
	}
	return fmt.Errorf("the manifest is written in version %s, which this build (version %s) does not speak", version, Version)
}

func parse(v string) (n [2]int, ok bool) {
	a, b, found := strings.Cut(v, ".")
	if !found {
		return n, false
	}
	x, err1 := strconv.Atoi(a)
	y, err2 := strconv.Atoi(b)
	if err1 != nil || err2 != nil || x < 0 || y < 0 || strconv.Itoa(x) != a || strconv.Itoa(y) != b {
		return n, false
	}
	return [2]int{x, y}, true
}

// Declares reports whether the manifest lists an optional class.
func Declares(m *v0_1.Manifest, class string) bool {
	for _, c := range m.GetClasses() {
		if c == class {
			return true
		}
	}
	return false
}

// Source holds the manifest the sidecar currently announces and watches the file for
// a change.
type Source struct {
	path string
	mu   sync.Mutex
	cur  Snapshot
}

// Open loads the file once. It fails as Load does, so a sidecar with a manifest above
// its build refuses to start.
func Open(path string) (*Source, error) {
	snap, err := Load(path)
	if err != nil {
		return nil, err
	}
	return &Source{path: path, cur: snap}, nil
}

// Current is the manifest the file held when it was last read.
func (s *Source) Current() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur
}

// Watch reads the file every interval until ctx ends and calls changed with each new
// content that loads. A content that does not load, or is above the build's version,
// is reported to bad once and the previous manifest stays current, until the file
// changes again.
func (s *Source) Watch(ctx context.Context, interval time.Duration, changed func(Snapshot), bad func(error)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	var rejected string
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		raw, err := os.ReadFile(s.path)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(raw)
		hash := hex.EncodeToString(sum[:])
		if hash == s.Current().Hash || hash == rejected {
			continue
		}
		snap, err := Load(s.path)
		if err != nil {
			rejected = hash
			bad(err)
			continue
		}
		rejected = ""
		s.mu.Lock()
		s.cur = snap
		s.mu.Unlock()
		changed(snap)
	}
}
