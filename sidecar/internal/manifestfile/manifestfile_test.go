// SPDX-License-Identifier: Apache-2.0

package manifestfile_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"membcons.dev/connector/sidecar/internal/manifestfile"
)

// write replaces the file by a rename, as the connector's code is told to: a file written
// in place can be read while it is empty.
func write(t *testing.T, path, body string) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

const base = `{
  "protocol_version": "VERSION",
  "provider": "refapp",
  "display_name": "Reference application",
  "classes": [CLASSES],
  "max_read_back_page": 50,
  "identity": ["email"],
  "keys": [{"key": "refapp_editing", "display_name": "Editing", "recipient": "person", "kind": "switch", "while_off": "Read-only."}],
  "on_forget": {"value": "detach", "sentence": "The account stays without the person's name."}
}`

func manifest(version, classes string) string {
	return strings.NewReplacer("VERSION", version, "CLASSES", classes).Replace(base)
}

func TestAManifestOfTheBuildsVersionLoads(t *testing.T) {
	p := filepath.Join(t.TempDir(), "m.json")
	write(t, p, manifest("0.1", ""))
	s, err := manifestfile.Load(p)
	if err != nil || s.Manifest.GetProvider() != "refapp" || s.Hash == "" {
		t.Fatalf("%v %+v", err, s)
	}
	again, _ := manifestfile.Load(p)
	if again.Hash != s.Hash {
		t.Error("an unchanged file hashes differently")
	}
}

func TestAManifestOneMinorAboveTheBuildIsRefusedAndBothVersionsAreNamed(t *testing.T) {
	p := filepath.Join(t.TempDir(), "m.json")
	write(t, p, manifest("0.2", ""))
	_, err := manifestfile.Load(p)
	var ve *manifestfile.VersionError
	if !errors.As(err, &ve) || ve.Manifest != "0.2" || ve.Build != "0.1" {
		t.Fatalf("%v", err)
	}
	if !strings.Contains(err.Error(), "0.2") || !strings.Contains(err.Error(), "0.1") {
		t.Errorf("the refusal names %q", err)
	}
	if _, err := manifestfile.Open(p); err == nil {
		t.Error("a source opened on it")
	}
}

func TestOtherVersionsAreRefused(t *testing.T) {
	for _, v := range []string{"1.0", "0.0", "0.01", "x", "", "0.1.0"} {
		if err := manifestfile.CheckVersion(v); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
	if err := manifestfile.CheckVersion("0.1"); err != nil {
		t.Error(err)
	}
}

func TestAFileThatIsNoManifestIsRefused(t *testing.T) {
	p := filepath.Join(t.TempDir(), "m.json")
	write(t, p, `{"protocol_version":"0.1","surprise":1}`)
	if _, err := manifestfile.Load(p); err == nil {
		t.Error("accepted")
	}
	if _, err := manifestfile.Load(filepath.Join(t.TempDir(), "none.json")); err == nil {
		t.Error("a missing file was accepted")
	}
}

func TestDeclares(t *testing.T) {
	p := filepath.Join(t.TempDir(), "m.json")
	write(t, p, manifest("0.1", `"lifecycle"`))
	s, err := manifestfile.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if !manifestfile.Declares(s.Manifest, "lifecycle") || manifestfile.Declares(s.Manifest, "usage") {
		t.Error("declared classes")
	}
}

func TestWatchReportsAChangeAndASpellingThatDoesNotLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "m.json")
	write(t, p, manifest("0.1", ""))
	src, err := manifestfile.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	changed, bad := make(chan manifestfile.Snapshot, 4), make(chan error, 4)
	go src.Watch(ctx, 5*time.Millisecond, func(s manifestfile.Snapshot) { changed <- s }, func(e error) { bad <- e })

	select {
	case <-changed:
		t.Fatal("an unchanged file was reported")
	case <-time.After(60 * time.Millisecond):
	}
	write(t, p, manifest("0.2", ""))
	select {
	case err := <-bad:
		var ve *manifestfile.VersionError
		if !errors.As(err, &ve) {
			t.Errorf("%v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a manifest above the build was not reported")
	}
	if src.Current().Manifest.GetProtocolVersion() != "0.1" {
		t.Error("the manifest that did not load became current")
	}
	write(t, p, manifest("0.1", `"lifecycle"`))
	select {
	case s := <-changed:
		if s.Hash != src.Current().Hash || len(s.Manifest.GetClasses()) != 1 {
			t.Errorf("%+v", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a change was not reported")
	}
}
