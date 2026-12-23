// SPDX-License-Identifier: Apache-2.0

package release

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"membcons.dev/connector/conformance/fixture"
	"membcons.dev/connector/conformance/suite"
	"membcons.dev/connector/protocol/v0_1"
)

var wantPrograms = []string{
	"membcons-conformance_darwin_amd64",
	"membcons-conformance_darwin_arm64",
	"membcons-conformance_linux_amd64",
	"membcons-conformance_linux_arm64",
	"membcons-conformance_windows_amd64.exe",
}

// wantLicences are the files every release carries beside its programs.
var wantLicences = []string{"01-community-specification-license-v1.md", "LICENSE"}

// wantAssets are the programs and the licence files, sorted.
var wantAssets = append(append([]string(nil), wantLicences...), wantPrograms...)

// repoRoot is the repository's root, from this package's directory.
const repoRoot = "../.."

func TestTheReleaseHoldsExactlyTheFiveProgramsAndTheTwoLicenceFiles(t *testing.T) {
	if got := Assets(); !reflect.DeepEqual(got, wantAssets) {
		t.Fatalf("assets = %v, want %v", got, wantAssets)
	}
	if got := Programs(); !reflect.DeepEqual(got, wantPrograms) {
		t.Fatalf("programs = %v, want %v", got, wantPrograms)
	}
	for _, a := range Programs() {
		if !strings.HasPrefix(a, Program) {
			t.Errorf("%s is not named for the program", a)
		}
	}
}

// writeLicences puts the licence files of the repository's root into dir, as Build does.
func writeLicences(t *testing.T, dir string) {
	t.Helper()
	for _, name := range LicenceFiles() {
		b, err := os.ReadFile(filepath.Join(repoRoot, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// The licence files a release carries are the repository's, byte for byte.
func TestBuildCopiesTheLicenceFilesOfTheRepositoryRootUnchanged(t *testing.T) {
	dir := built(t)
	for _, name := range LicenceFiles() {
		want, err := os.ReadFile(filepath.Join(repoRoot, name))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(got, want) || len(want) == 0 {
			t.Errorf("%s: %d bytes in the release, %d at the root, %v", name, len(got), len(want), err)
		}
	}
	if _, err := Build(context.Background(), BuildOptions{ModuleDir: "..", OutDir: t.TempDir(), Version: "v0.0.0-test"}); err == nil {
		t.Error("a build with no directory of the licence files was accepted")
	}
	if _, err := Build(context.Background(), BuildOptions{ModuleDir: "..", OutDir: t.TempDir(), LicenceDir: t.TempDir(), Version: "v0.0.0-test"}); err == nil {
		t.Error("a build whose licence directory lacks the licence files was accepted")
	}
}

// The pipeline of a conformance release names the repository's root, where the licence
// files are, so that a release made from a tag carries them.
func TestThePipelineAttachesTheLicenceFilesOfTheRoot(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", ".woodpecker", "release.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "-licences ..") {
		t.Error("the pipeline does not hold \"-licences ..\"")
	}
}

func TestVersionOfTag(t *testing.T) {
	for tag, want := range map[string]string{
		"conformance/v0.1.0":       "v0.1.0",
		"conformance/v12.0.3-rc.1": "v12.0.3-rc.1",
	} {
		got, err := VersionOfTag(tag)
		if err != nil || got != want {
			t.Errorf("VersionOfTag(%q) = %q, %v", tag, got, err)
		}
	}
	for _, tag := range []string{"", "v0.1.0", "sidecar/v0.1.0", "conformance/0.1.0", "conformance/v1.2", "conformance/v01.2.3", "conformance/v1.2.3/x", "refs/tags/conformance/v1.2.3"} {
		if _, err := VersionOfTag(tag); err == nil {
			t.Errorf("%q was accepted", tag)
		}
	}
}

var (
	builtOnce sync.Once
	builtDir  string
	builtErr  error
)

// built builds the five programs once for the tests that need them.
func built(t *testing.T) string {
	t.Helper()
	builtOnce.Do(func() {
		builtDir, builtErr = os.MkdirTemp("", "membcons-release-test")
		if builtErr != nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
		defer cancel()
		_, builtErr = Build(ctx, BuildOptions{ModuleDir: "..", OutDir: builtDir, LicenceDir: repoRoot, Version: "v0.0.0-test"})
	})
	if builtErr != nil {
		t.Fatal(builtErr)
	}
	return builtDir
}

func TestMain(m *testing.M) {
	code := m.Run()
	if builtDir != "" {
		_ = os.RemoveAll(builtDir)
	}
	if builtSidecarDir != "" {
		_ = os.RemoveAll(builtSidecarDir)
	}
	os.Exit(code)
}

// The five programs are built by Go 1.27 or later with the platform's certificate
// override on, and the check refuses one that is not.
func TestTheProgramsAreBuiltByGo127WithTheCertificateOverride(t *testing.T) {
	dir := built(t)
	if got, err := Listing(dir); err != nil || !reflect.DeepEqual(got, wantAssets) {
		t.Fatalf("listing = %v, %v", got, err)
	}
	if err := Check(dir); err != nil {
		t.Fatal(err)
	}
}

func TestTheCheckRefusesAProgramBuiltWithoutTheOverride(t *testing.T) {
	// A program of a module that asks for an earlier Go keeps the earlier default of
	// the setting, which leaves the platform's store alone.
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "go.mod"), []byte("module example.invalid/old\n\ngo 1.26.7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeLicences(t, dir)
	for _, name := range Programs() {
		cmd := exec.Command("go", "build", "-o", filepath.Join(dir, name), ".")
		cmd.Dir = src
		cmd.Env = append(os.Environ(), "GOWORK=off", "GOTOOLCHAIN=go1.27.1", "GOFLAGS=-mod=mod", "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	err := Check(dir)
	if err == nil || !strings.Contains(err.Error(), "x509sslcertoverrideplatform") {
		t.Fatalf("Check = %v, want a refusal that names the setting", err)
	}
}

func TestTheCheckRefusesAProgramBuiltForAnotherPlatformThanItsName(t *testing.T) {
	dir := t.TempDir()
	writeLicences(t, dir)
	windows, linux := Target{"windows", "amd64"}.Asset(), Target{"linux", "amd64"}.Asset()
	for _, name := range Programs() {
		b, err := os.ReadFile(filepath.Join(built(t), name))
		if err != nil {
			t.Fatal(err)
		}
		if name == windows {
			// The windows name holds the Linux program.
			if b, err = os.ReadFile(filepath.Join(built(t), linux)); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	err := Check(dir)
	if err == nil || !strings.Contains(err.Error(), windows+": built for linux/amd64") {
		t.Fatalf("Check = %v, want a refusal that names the platform of the windows program", err)
	}
}

// The gate on the version of Go that built a program is minGoMinor, and a version that is
// not go1.N has no minor, so the check refuses it with a problem and no panic.
func TestGoMinorReadsTheReleaseOfAGoVersionAndNothingElse(t *testing.T) {
	if minGoMinor != 27 {
		t.Fatalf("a release is built by go1.%d or later, not go1.27", minGoMinor)
	}
	for version, want := range map[string]struct {
		minor int
		ok    bool
	}{
		"go1.26.7":                    {26, true},
		"go1.27.0":                    {27, true},
		"go1.27.1":                    {27, true},
		"go1.27rc1":                   {27, true},
		"go1.30":                      {30, true},
		"devel go1.28-abc123 Mon Jan": {0, false},
		"go2.0":                       {0, false},
		"":                            {0, false},
	} {
		if minor, ok := goMinor(version); minor != want.minor || ok != want.ok {
			t.Errorf("goMinor(%q) = %d, %v, want %d, %v", version, minor, ok, want.minor, want.ok)
		}
	}
}

func TestAListingThatIsNotExactlyTheFiveProgramsAndTheTwoLicenceFilesIsRefused(t *testing.T) {
	dir := t.TempDir()
	for _, name := range Assets() {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Listing(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Listing(dir); err == nil {
		t.Error("a directory with an eighth file was accepted")
	}
	_ = os.Remove(filepath.Join(dir, "SHA256SUMS"))
	for _, name := range append(append([]string(nil), LicenceFiles()...), Programs()[0]) {
		b := []byte("x")
		_ = os.Remove(filepath.Join(dir, name))
		if _, err := Listing(dir); err == nil {
			t.Errorf("a directory without %s was accepted", name)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// fakeForge is the part of Gitea's API a release uses.
type fakeForge struct {
	mu        sync.Mutex
	srv       *httptest.Server
	releases  map[string]int64
	assets    map[int64][]string
	tokens    map[string]bool
	conflicts bool
	bodies    []string
	drafts    map[int64]bool
	// failAttach, when above 0, is how many attachments are taken before the next fails.
	failAttach int
	failing    bool
}

func newFakeForge(t *testing.T) *fakeForge {
	f := &fakeForge{releases: map[string]int64{}, assets: map[int64][]string{}, tokens: map[string]bool{}, drafts: map[int64]bool{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeForge) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens[r.Header.Get("Authorization")] = true
	const base = "/api/v1/repos/owner/name"
	switch {
	case r.Method == http.MethodPost && r.URL.Path == base+"/releases":
		var in struct {
			TagName string `json:"tag_name"`
			Draft   bool   `json:"draft"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if id, ok := f.releases[in.TagName]; ok && !f.drafts[id] {
			w.WriteHeader(http.StatusConflict)
			return
		}
		id := int64(len(f.releases) + 1)
		f.releases[in.TagName] = id
		f.drafts[id] = in.Draft
		writeJSON(w, map[string]any{"id": id, "tag_name": in.TagName, "draft": in.Draft})
	case r.Method == http.MethodGet && r.URL.Path == base+"/releases":
		out := []map[string]any{}
		for tag, id := range f.releases {
			if !f.drafts[id] {
				continue
			}
			var assets []map[string]string
			for _, n := range f.assets[id] {
				assets = append(assets, map[string]string{"name": n})
			}
			out = append(out, map[string]any{"id": id, "tag_name": tag, "draft": true, "assets": assets})
		}
		writeJSON(w, out)
	case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, base+"/releases/"):
		var id int64
		_, _ = fmt.Sscanf(strings.TrimPrefix(r.URL.Path, base+"/releases/"), "%d", &id)
		var in struct {
			Draft bool `json:"draft"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.drafts[id] = in.Draft
		writeJSON(w, map[string]any{"id": id, "draft": in.Draft})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, base+"/releases/tags/"):
		tag := strings.TrimPrefix(r.URL.Path, base+"/releases/tags/")
		id, ok := f.releases[tag]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var assets []map[string]string
		for _, n := range f.assets[id] {
			assets = append(assets, map[string]string{"name": n})
		}
		writeJSON(w, map[string]any{"id": id, "tag_name": tag, "draft": f.drafts[id], "assets": assets})
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/assets"):
		var id int64
		_, _ = fmt.Sscanf(strings.TrimPrefix(r.URL.Path, base+"/releases/"), "%d/assets", &id)
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if f.failAttach > 0 {
			f.failAttach--
			if f.failAttach == 0 {
				f.failing = true
			}
		}
		if f.failing {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		file, header, err := r.FormFile("attachment")
		if err != nil || header.Filename != r.URL.Query().Get("name") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = file.Close()
		f.assets[id] = append(f.assets[id], r.URL.Query().Get("name"))
		writeJSON(w, map[string]any{"name": r.URL.Query().Get("name")})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// dummyPrograms makes a directory of a release's files, the programs being stand-ins.
func dummyPrograms(t *testing.T) string {
	dir := t.TempDir()
	for _, name := range Assets() {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("program "+name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestPublishAttachesExactlyTheFiveProgramsAndTheTwoLicenceFilesToTheTagsRelease(t *testing.T) {
	f := newFakeForge(t)
	dir := dummyPrograms(t)
	forge := Forge{BaseURL: f.srv.URL, Repo: "owner/name", Token: "s3cret-token"}
	if err := Publish(context.Background(), forge, "conformance/v0.1.0", dir); err != nil {
		t.Fatal(err)
	}
	id := f.releases["conformance/v0.1.0"]
	got := append([]string(nil), f.assets[id]...)
	if len(got) != 7 {
		t.Fatalf("attached %v", got)
	}
	for _, want := range wantAssets {
		found := false
		for _, g := range got {
			found = found || g == want
		}
		if !found {
			t.Errorf("%s was not attached", want)
		}
	}
	if len(f.tokens) != 1 || !f.tokens["token s3cret-token"] {
		t.Errorf("authorization headers = %v", f.tokens)
	}
	// A release already made for the tag takes the programs; one that holds them is not changed.
	f2 := newFakeForge(t)
	f2.releases["conformance/v0.1.0"] = 9
	if err := Publish(context.Background(), Forge{BaseURL: f2.srv.URL, Repo: "owner/name", Token: "x"}, "conformance/v0.1.0", dir); err != nil {
		t.Fatalf("a release that exists: %v", err)
	}
	if len(f2.assets[9]) != 7 {
		t.Errorf("attached %v", f2.assets[9])
	}
	if err := Publish(context.Background(), Forge{BaseURL: f2.srv.URL, Repo: "owner/name", Token: "x"}, "conformance/v0.1.0", dir); err == nil {
		t.Error("a release that holds the programs was changed")
	}
}

// A failure half way through the attachments leaves a draft, not a public release with
// some of the programs or without a licence file, wherever it falls among the seven
// attachments, and a run again attaches the rest and publishes it.
func TestAFailureHalfWayLeavesADraftThatARunAgainCompletes(t *testing.T) {
	for failAt := 1; failAt <= len(wantAssets); failAt++ {
		f := newFakeForge(t)
		dir := dummyPrograms(t)
		forge := Forge{BaseURL: f.srv.URL, Repo: "owner/name", Token: "t"}
		f.failAttach = failAt // the attachment of this number fails, and every one after it
		if err := Publish(context.Background(), forge, "conformance/v0.1.0", dir); err == nil {
			t.Fatalf("failure %d: a failed attachment was not reported", failAt)
		}
		id := f.releases["conformance/v0.1.0"]
		if !f.drafts[id] {
			t.Fatalf("failure %d: the release is public with %v", failAt, f.assets[id])
		}
		if len(f.assets[id]) != failAt-1 {
			t.Fatalf("failure %d: attached %v before the failure", failAt, f.assets[id])
		}
		f.failing = false
		if err := Publish(context.Background(), forge, "conformance/v0.1.0", dir); err != nil {
			t.Fatalf("failure %d: a run again: %v", failAt, err)
		}
		if f.drafts[id] || len(f.releases) != 1 {
			t.Errorf("failure %d: draft = %v, releases = %v", failAt, f.drafts[id], f.releases)
		}
		got := append([]string(nil), f.assets[id]...)
		sort.Strings(got)
		if !reflect.DeepEqual(got, wantAssets) {
			t.Errorf("failure %d: the release holds %v, want each file once: %v", failAt, got, wantAssets)
		}
		if err := Publish(context.Background(), forge, "conformance/v0.1.0", dir); err == nil {
			t.Error("a published release that holds the files was changed")
		}
	}
}

func TestPublishRefusesWhatIsNotAReleaseOfTheFivePrograms(t *testing.T) {
	f := newFakeForge(t)
	forge := Forge{BaseURL: f.srv.URL, Repo: "owner/name", Token: "t"}
	dir := dummyPrograms(t)
	if err := Publish(context.Background(), forge, "v0.1.0", dir); err == nil {
		t.Error("a tag that is not a conformance tag was accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "extra"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Publish(context.Background(), forge, "conformance/v0.1.0", dir); err == nil {
		t.Error("an eighth file was accepted")
	}
	if len(f.releases) != 0 {
		t.Errorf("a release was made: %v", f.releases)
	}
	_ = os.Remove(filepath.Join(dir, "extra"))
	for _, name := range LicenceFiles() {
		_ = os.Remove(filepath.Join(dir, name))
		if err := Publish(context.Background(), forge, "conformance/v0.1.0", dir); err == nil {
			t.Errorf("a release without %s was accepted", name)
		}
		if len(f.releases) != 0 {
			t.Errorf("a release was made without %s: %v", name, f.releases)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := Publish(context.Background(), Forge{BaseURL: f.srv.URL, Repo: "owner/name"}, "conformance/v0.1.0", dir); err == nil {
		t.Error("no token was accepted")
	}
}

func TestAnErrorNamesNoToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer srv.Close()
	err := Publish(context.Background(), Forge{BaseURL: srv.URL, Repo: "owner/name", Token: "s3cret-token"}, "conformance/v0.1.0", dummyPrograms(t))
	if err == nil || strings.Contains(err.Error(), "s3cret-token") {
		t.Fatalf("err = %v", err)
	}
}

// ---------------------------------------------------------------- the program in a container

// promptEnd closes a request the program makes of its author on standard error.
var (
	needsYou      = regexp.MustCompile(`(?s)the case (\S+) needs you to (.*?), then press Enter:\n`)
	providerOf    = regexp.MustCompile(`\(provider identity (\S+) (\S+)\)`)
	needsCode     = regexp.MustCompile(`the case (\S+) needs a live code; enter the code the connector shows:\n`)
	keyRefuse     = regexp.MustCompile(`calls that change the key (\S+) fail,`)
	switchOff     = regexp.MustCompile(`turn the switch (\S+) off in the application, without a record, for the (\S+) (\S+)(?: \(email (\S+)\))?(?: \(provider identity \S+ \S+\))?\s\(`)
	pullCode      = regexp.MustCompile(`https://\S+#k=\S+`)
	countHeld     = regexp.MustCompile(`count the things the application holds for the (\S+) (\S+)(?: \(email (\S+)\))?(?: \(provider identity \S+ \S+\))? under the key (\S+)\n`)
	makeAcc       = regexp.MustCompile(`^make, in the application, by hand .* the switch (\S+) gates, for the (\S+) (\S+?)(?: \(email (\S+)\))?(?: \(provider identity (\S+) (\S+)\))?, with the identity in the field .*; no record`)
	giveAcc       = regexp.MustCompile(`^give an account to the (\S+) (\S+?)(?: \(email (\S+)\))?(?: \(provider identity (\S+) (\S+)\))?(?: \(whose records carry no identity item\))?, as the connector's documentation .* the switch (\S+) gates, and give it to that recipient; no record`)
	openAcc       = regexp.MustCompile(`^open, in the application, for the (\S+) (\S+?)(?: \(email (\S+)\))?(?: \(provider identity \S+ \S+\))?, whose switch (\S+) is on`)
	replaceSecret = regexp.MustCompile(`^replace, in the application, for the (\S+) (\S+?)(?: \(email (\S+)\))?(?: \(provider identity \S+ \S+\))?, whose switch (\S+) is off`)
	claimId       = regexp.MustCompile(`^make an account for the stranger (\S+) (\S+) in the application, .* with the switch (\S+) off, .* to the address (\S+) every field`)
	renameAcc     = regexp.MustCompile(`^rename the account you opened access on for the (\S+) (\S+?)(?: \(email (\S+)\))?(?: \(provider identity \S+ \S+\))? under the key (\S+) to the name ([^\s,]+),`)
	liftFlag      = regexp.MustCompile(`^take off, as the application's administrator does, the flag that disables the account you opened access on for the (\S+) (\S+?)(?: \(email (\S+)\))?(?: \(provider identity \S+ \S+\))?, whose switch (\S+) is off`)
	makeAdmin     = regexp.MustCompile(`^give the account you opened access on for the (\S+) (\S+?)(?: \(email (\S+)\))?(?: \(provider identity \S+ \S+\))? under the key (\S+),`)
	trySignIn     = regexp.MustCompile(`^sign in anew to the account you opened access on for the (\S+) (\S+?)(?: \(email (\S+)\))?(?: \(provider identity \S+ \S+\))? under the key (\S+),`)
	acctState     = regexp.MustCompile(`^say what the application holds of the account you opened access on for the (\S+) (\S+?)(?: \(email (\S+)\))?(?: \(provider identity \S+ \S+\))? under the key (\S+),`)
	tryOther      = regexp.MustCompile(`^try the act the switch (\S+) allows \([^)]*\) for the (\S+) (\S+?)(?: \(email (\S+)\))?(?: \(provider identity \S+ \S+\))?, with the other way in`)
	tryAcc        = regexp.MustCompile(`^try the act the switch (\S+) allows \([^)]*\) for the (\S+) (\S+?)(?: \(email (\S+)\))?(?: \(provider identity \S+ \S+\))?, (with the credential|by signing in anew)`)
	shareThings   = regexp.MustCompile(`^put into the account of the (\S+) (\S+?)(?: \(email (\S+)\))?(?: \(provider identity \S+ \S+\))? that the switch (\S+) gates one thing .* with the account of the (\S+) (\S+) \(([^)]*)\) with the right`)
	lookAtThings  = regexp.MustCompile(`^look at the (private|shared) thing you put into the account of the (\S+) (\S+?)(?: \(email (\S+)\))?(?: \(provider identity \S+ \S+\))? under the key (\S+), and at what the account of the (\S+) (\S+) \(([^)]*)\) reaches`)
	lookAtLink    = regexp.MustCompile(`^open, as someone with no account, the link to the thing the (\S+) (\S+) opened by a link`)
	signUp        = regexp.MustCompile(`(?s)^sign up to the application as a stranger with the address ([^\s,]+),.* what the switch (\S+) allows`)
	tryNotice     = regexp.MustCompile(`(?s)^turn the notice on for that person .* only the switch (\S+) lets the (\S+) (\S+?)(?: \(email (\S+)\))?(?: \(provider identity \S+ \S+\))? read,`)
)

// oidcOf is the provider identity a request names, nil where it names none.
func oidcOf(iss, sub string) *v0_1.OidcSubject {
	if iss == "" && sub == "" {
		return nil
	}
	return &v0_1.OidcSubject{Iss: iss, Sub: sub}
}

// author does for the connector what the program asks of its author on standard error,
// and answers each request on standard input.
func author(t *testing.T, conn *fixture.Connector, stderr io.Reader, stdin io.Writer, log *bytes.Buffer) {
	var pending strings.Builder
	rd := bufio.NewReader(stderr)
	ctx := context.Background()
	// The question about the link names one person, so it is answered from the look before it.
	var linked string
	for {
		line, err := rd.ReadString('\n')
		pending.WriteString(line)
		log.WriteString(line)
		text := pending.String()
		switch {
		case needsCode.MatchString(text):
			code, cerr := conn.NewCode()
			if cerr != nil {
				t.Errorf("a new code: %v", cerr)
			}
			fmt.Fprintln(stdin, code)
			pending.Reset()
		case needsYou.MatchString(text):
			what := needsYou.FindStringSubmatch(text)[2]
			var derr error
			answer := ""
			switch {
			case strings.HasPrefix(what, "restart the connector with its key"):
				derr = conn.LoseStore(ctx)
			case strings.HasPrefix(what, "restart the connector"):
				derr = conn.Restart(ctx)
			case strings.HasPrefix(what, "give the connector this code"):
				derr = conn.GivePullCode(ctx, pullCode.FindString(what))
			case strings.HasPrefix(what, "make the connector's calls that change the key"):
				derr = conn.RefuseEntry(ctx, keyRefuse.FindStringSubmatch(what)[1])
			case strings.HasPrefix(what, "end the refusal"):
				derr = conn.AllowEntries(ctx)
			case strings.HasPrefix(what, "turn the switch"):
				m := switchOff.FindStringSubmatch(what)
				answer, derr = conn.SwitchOffDirectly(ctx, &v0_1.Recipient{Kind: m[2], Id: m[3]}, m[4], m[1])
			case strings.HasPrefix(what, "make, in the application"):
				m := makeAcc.FindStringSubmatch(what)
				var got string
				got, derr = conn.MakeAccountOrNone(ctx, &v0_1.Recipient{Kind: m[2], Id: m[3]}, m[4], m[1], oidcOf(m[5], m[6]))
				if got == "none" {
					answer = got
				}
			case strings.HasPrefix(what, "give an account to the"):
				m := giveAcc.FindStringSubmatch(what)
				var got string
				got, derr = conn.GiveAccount(ctx, &v0_1.Recipient{Kind: m[1], Id: m[2]}, m[3], m[6], oidcOf(m[4], m[5]))
				if got == "refused" || got == "none" {
					answer = got
				}
			case strings.HasPrefix(what, "make an account for the stranger"):
				m := claimId.FindStringSubmatch(what)
				answer, derr = conn.ClaimIdentity(ctx, &v0_1.Recipient{Kind: m[1], Id: m[2]}, m[4], m[3])
			case strings.HasPrefix(what, "count the things"):
				m := countHeld.FindStringSubmatch(what + "\n")
				var n int64
				n, derr = conn.CountHeld(ctx, &v0_1.Recipient{Kind: m[1], Id: m[2]}, m[3], m[4])
				answer = strconv.FormatInt(n, 10)
			case strings.HasPrefix(what, "open, in the application"):
				m := openAcc.FindStringSubmatch(what)
				derr = conn.OpenAccess(ctx, &v0_1.Recipient{Kind: m[1], Id: m[2]}, m[3], m[4])
			case strings.HasPrefix(what, "rename the account"):
				m := renameAcc.FindStringSubmatch(what)
				answer, derr = conn.RenameAccount(ctx, &v0_1.Recipient{Kind: m[1], Id: m[2]}, m[3], m[4], m[5])
			case strings.HasPrefix(what, "replace, in the application"):
				m := replaceSecret.FindStringSubmatch(what)
				answer, derr = conn.ReplaceSecret(ctx, &v0_1.Recipient{Kind: m[1], Id: m[2]}, m[3], m[4])
			case strings.HasPrefix(what, "take off, as the application's administrator does"):
				m := liftFlag.FindStringSubmatch(what)
				answer, derr = conn.LiftFlag(ctx, &v0_1.Recipient{Kind: m[1], Id: m[2]}, m[3], m[4])
			case strings.HasPrefix(what, "give the account you opened access on"):
				m := makeAdmin.FindStringSubmatch(what)
				answer, derr = conn.MakeAdmin(ctx, &v0_1.Recipient{Kind: m[1], Id: m[2]}, m[3], m[4])
			case strings.HasPrefix(what, "say what the application holds of the account"):
				m := acctState.FindStringSubmatch(what)
				answer, derr = conn.AccountState(ctx, &v0_1.Recipient{Kind: m[1], Id: m[2]}, m[3], m[4])
			case strings.HasPrefix(what, "sign in anew to the account"):
				m := trySignIn.FindStringSubmatch(what)
				var worked bool
				worked, derr = conn.TrySignIn(ctx, &v0_1.Recipient{Kind: m[1], Id: m[2]}, m[3], m[4])
				answer = map[bool]string{true: "yes", false: "no"}[worked]
			case strings.HasPrefix(what, "try the act") && strings.Contains(what, ", with the other way in"):
				m := tryOther.FindStringSubmatch(what)
				var ways map[string]bool
				ways, derr = conn.TryOtherAccess(ctx, &v0_1.Recipient{Kind: m[2], Id: m[3]}, m[4], m[1])
				var parts []string
				for name, worked := range ways {
					parts = append(parts, name+" "+map[bool]string{true: "yes", false: "no"}[worked])
				}
				answer = strings.Join(parts, ", ")
			case strings.HasPrefix(what, "try the act"):
				m := tryAcc.FindStringSubmatch(what)
				var worked bool
				worked, derr = conn.TryAccess(ctx, &v0_1.Recipient{Kind: m[2], Id: m[3]}, m[4], m[1], strings.HasPrefix(m[5], "by signing"))
				answer = map[bool]string{true: "yes", false: "no"}[worked]
			case strings.HasPrefix(what, "put into the account of the"):
				m := shareThings.FindStringSubmatch(what)
				answer, derr = conn.ShareThings(ctx, &v0_1.Recipient{Kind: m[1], Id: m[2]}, m[3], m[4], &v0_1.Recipient{Kind: m[5], Id: m[6]}, m[7])
			case strings.HasPrefix(what, "look at the"):
				m := lookAtThings.FindStringSubmatch(what)
				var private, shared string
				private, shared, linked, derr = conn.LookAtThings(ctx, &v0_1.Recipient{Kind: m[2], Id: m[3]}, m[4], m[5], &v0_1.Recipient{Kind: m[6], Id: m[7]}, m[8])
				answer = map[string]string{"private": private, "shared": shared}[m[1]]
			case lookAtLink.MatchString(what):
				answer = linked
			case strings.HasPrefix(what, "sign up to the application"):
				m := signUp.FindStringSubmatch(what)
				answer, derr = conn.SignUp(ctx, m[1], m[2])
			case strings.HasPrefix(what, "turn the notice on"):
				m := tryNotice.FindStringSubmatch(what)
				answer, derr = conn.TryNotice(ctx, &v0_1.Recipient{Kind: m[2], Id: m[3]}, m[4], m[1])
			default:
				t.Errorf("the program asked for something the test cannot do: %q", what)
			}
			if derr != nil {
				t.Errorf("%q: %v", what, derr)
			}
			fmt.Fprintln(stdin, answer)
			pending.Reset()
		}
		if err != nil {
			return
		}
	}
}

func dockerAvailable() bool {
	if _, err := exec.LookPath("docker"); err != nil {
		return false
	}
	return exec.Command("docker", "info").Run() == nil
}

// The Linux amd64 program runs the core cases against the reference connector from a
// container image that holds the program and nothing else, so no Go toolchain and no
// system certificate store, and exits 0.
func TestTheLinuxProgramRunsTheCoreCasesInAContainerWithNoGoToolchain(t *testing.T) {
	if testing.Short() || runtime.GOOS != "linux" || !dockerAvailable() {
		t.Skip("needs docker on Linux")
	}
	dir := built(t)
	binary, err := os.ReadFile(filepath.Join(dir, Target{"linux", "amd64"}.Asset()))
	if err != nil {
		t.Fatal(err)
	}
	var tarball bytes.Buffer
	tw := tar.NewWriter(&tarball)
	if err := tw.WriteHeader(&tar.Header{Name: "membcons-conformance", Mode: 0o755, Size: int64(len(binary))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(binary); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	image := fmt.Sprintf("membcons-release-test:%d", time.Now().UnixNano())
	imp := exec.Command("docker", "import", "-", image)
	imp.Stdin = &tarball
	if out, err := imp.CombinedOutput(); err != nil {
		t.Fatalf("docker import: %v\n%s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rmi", "-f", image).Run() })

	work := t.TempDir()
	if err := os.Chmod(work, 0o777); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := ln.Addr().String()
	_ = ln.Close() // the program listens on it from the container, which shares the host's network

	auth, err := fixture.NewAuthority("release test connector authority")
	if err != nil {
		t.Fatal(err)
	}
	connectorCA := filepath.Join(work, "connector-ca.pem")
	if err := os.WriteFile(connectorCA, auth.PEM, 0o644); err != nil {
		t.Fatal(err)
	}
	consoleCA := filepath.Join(work, "console-ca.pem")
	pool := func() *x509.CertPool {
		for i := 0; i < 600; i++ {
			if pem, err := os.ReadFile(consoleCA); err == nil && len(pem) > 0 {
				p := x509.NewCertPool()
				p.AppendCertsFromPEM(pem)
				return p
			}
			time.Sleep(50 * time.Millisecond)
		}
		return x509.NewCertPool()
	}
	conn, err := fixture.New(fixture.Options{Transport: fixture.Push, Authority: auth, Prefix: "/hooks", ConsolePool: pool})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	// Three cases wait five minutes each, a Retry-After of a day, a 413 and a 400.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "run", "--rm", "-i", "--network", "host", "--memory", "2g",
		"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"-v", work+":/work", "-e", "SSL_CERT_FILE=/work/connector-ca.pem", "--entrypoint", "/membcons-conformance", image,
		"-transport", "push", "-address", conn.Address(), "-code", conn.Code(),
		"-listen", listen, "-public-url", "https://"+listen+"/console",
		"-ca-dir", "/work/authority", "-ca-out", "/work/console-ca.pem", "-report", "/work/report.json")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	done := make(chan struct{})
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { defer close(done); author(t, conn, stderr, stdin, &log) }()
	waitErr := cmd.Wait()
	<-done
	if waitErr != nil {
		failed := ""
		if raw, err := os.ReadFile(filepath.Join(work, "report.json")); err == nil {
			var rep struct {
				Pairing *struct{ Message string } `json:"pairing"`
				Results []struct {
					ID, Outcome, Message string
				} `json:"results"`
			}
			if json.Unmarshal(raw, &rep) == nil {
				if rep.Pairing != nil {
					failed += "pairing: " + rep.Pairing.Message + "\n"
				}
				for _, r := range rep.Results {
					if r.Outcome == "failed" {
						failed += r.ID + ": " + r.Message + "\n"
					}
				}
			}
		}
		t.Fatalf("the program did not exit 0: %v\n%s\n%s", waitErr, failed, tail(log.String(), 3000))
	}
	raw, err := os.ReadFile(filepath.Join(work, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rep struct {
		Release string `json:"release"`
		Results []struct {
			ID      string `json:"id"`
			Outcome string `json:"outcome"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Release != "v0.0.0-test" {
		t.Errorf("the report names the release %q", rep.Release)
	}
	passed := 0
	for _, r := range rep.Results {
		switch r.Outcome {
		case "passed":
			passed++
		case "failed":
			t.Errorf("%s failed", r.ID)
		}
	}
	if passed < 20 {
		t.Errorf("only %d cases passed", passed)
	}
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

// Every request the suite shows the author on standard error is one the test above answers: the
// prompt of each verb a driver may be asked is the one its pattern reads, with the recipient, the
// address and the key it names. A prompt reworded without its pattern would leave the program
// asking for something the test cannot do, which the container test finds only where docker runs.
func TestEveryPromptTheAuthorIsShownMatchesWhatTheTestAnswers(t *testing.T) {
	ctx := context.Background()
	person := &v0_1.Recipient{Kind: "person", Id: "p-1"}
	const email, key = "p-1@x.invalid", "app_editing"
	type got struct{ kind, id, email, key string }
	want := got{"person", "p-1", email, key}
	empties := strings.Repeat("\n", 20)
	prompt := func(ask func(d suite.Driver)) string {
		var out strings.Builder
		ask(suite.NewStdinDriver(strings.NewReader(empties), &out, "group/case"))
		m := needsYou.FindStringSubmatch(out.String())
		if m == nil {
			t.Fatalf("no request the test can read in %q", out.String())
		}
		return m[2]
	}
	for _, tc := range []struct {
		name   string
		prefix string
		re     *regexp.Regexp
		read   func(m []string) got
		ask    func(d suite.Driver)
	}{
		{"switch-off", "turn the switch", switchOff, func(m []string) got { return got{m[2], m[3], m[4], m[1]} },
			func(d suite.Driver) { _, _ = d.(suite.DirectChanger).SwitchOffDirectly(ctx, person, email, key) }},
		{"make-account", "make, in the application", makeAcc, func(m []string) got { return got{m[2], m[3], m[4], m[1]} },
			func(d suite.Driver) {
				_, _ = d.(suite.AccountMakerOrNone).MakeAccountOrNone(ctx, person, email, key, nil)
			}},
		{"give-account", "give an account to the", giveAcc, func(m []string) got { return got{m[1], m[2], m[3], m[6]} },
			func(d suite.Driver) { _, _ = d.(suite.AccountGiver).GiveAccount(ctx, person, email, key, nil) }},
		{"count-held", "count the things", countHeld, func(m []string) got { return got{m[1], m[2], m[3], m[4]} },
			func(d suite.Driver) { _, _ = d.(suite.HeldCounter).CountHeld(ctx, person, email, key) }},
		{"open-access", "open, in the application", openAcc, func(m []string) got { return got{m[1], m[2], m[3], m[4]} },
			func(d suite.Driver) { _ = d.(suite.AccessChecker).OpenAccess(ctx, person, email, key) }},
		{"replace-secret", "replace, in the application", replaceSecret, func(m []string) got { return got{m[1], m[2], m[3], m[4]} },
			func(d suite.Driver) { _, _ = d.(suite.SecretReplacer).ReplaceSecret(ctx, person, email, key) }},
		{"lift-flag", "take off, as the application's administrator does", liftFlag, func(m []string) got { return got{m[1], m[2], m[3], m[4]} },
			func(d suite.Driver) { _, _ = d.(suite.FlagLifter).LiftFlag(ctx, person, email, key) }},
		{"make-admin", "give the account you opened access on", makeAdmin, func(m []string) got { return got{m[1], m[2], m[3], m[4]} },
			func(d suite.Driver) { _, _ = d.(suite.AdminMaker).MakeAdmin(ctx, person, email, key) }},
		{"rename-account", "rename the account", renameAcc, func(m []string) got { return got{m[1], m[2], m[3], m[4]} },
			func(d suite.Driver) { _, _ = d.(suite.AccountRenamer).RenameAccount(ctx, person, email, key, "mc1") }},
		{"account-state", "say what the application holds of the account", acctState, func(m []string) got { return got{m[1], m[2], m[3], m[4]} },
			func(d suite.Driver) { _, _ = d.(suite.AccountInspector).AccountState(ctx, person, email, key) }},
		{"try-sign-in", "sign in anew to the account", trySignIn, func(m []string) got { return got{m[1], m[2], m[3], m[4]} },
			func(d suite.Driver) { _, _ = d.(suite.SignInChecker).TrySignIn(ctx, person, email, key) }},
		{"try-other-access", "try the act", tryOther, func(m []string) got { return got{m[2], m[3], m[4], m[1]} },
			func(d suite.Driver) { _, _ = d.(suite.OtherAccessChecker).TryOtherAccess(ctx, person, email, key) }},
		{"try-access kept", "try the act", tryAcc, func(m []string) got { return got{m[2], m[3], m[4], m[1]} },
			func(d suite.Driver) { _, _ = d.(suite.AccessChecker).TryAccess(ctx, person, email, key, false) }},
		{"try-access fresh", "try the act", tryAcc, func(m []string) got { return got{m[2], m[3], m[4], m[1]} },
			func(d suite.Driver) { _, _ = d.(suite.AccessChecker).TryAccess(ctx, person, email, key, true) }},
		{"share-things", "put into the account of the", shareThings, func(m []string) got { return got{m[1], m[2], m[3], m[4]} },
			func(d suite.Driver) { _, _ = d.(suite.ThingSharer).ShareThings(ctx, person, email, key, person, email) }},
		{"look-at-things", "look at the", lookAtThings, func(m []string) got { return got{m[2], m[3], m[4], m[5]} },
			func(d suite.Driver) {
				_, _, _, _ = d.(suite.ThingSharer).LookAtThings(ctx, person, email, key, person, email)
			}},
		{"try-notice", "turn the notice on", tryNotice, func(m []string) got { return got{m[2], m[3], m[4], m[1]} },
			func(d suite.Driver) { _, _ = d.(suite.NoticeTrier).TryNotice(ctx, person, email, key) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			what := prompt(tc.ask)
			if !strings.HasPrefix(what, tc.prefix) {
				t.Fatalf("the request does not start %q: %q", tc.prefix, what)
			}
			m := tc.re.FindStringSubmatch(what)
			if m == nil {
				t.Fatalf("the pattern does not read the request: %q", what)
			}
			if g := tc.read(m); g != want {
				t.Errorf("the pattern read %+v from %q, want %+v", g, what, want)
			}
		})
	}
	t.Run("sign-up", func(t *testing.T) {
		what := prompt(func(d suite.Driver) { _, _ = d.(suite.SignUpper).SignUp(ctx, email, key) })
		if m := signUp.FindStringSubmatch(what); m == nil || m[1] != email || m[2] != key {
			t.Errorf("the pattern reads %q from %q", m, what)
		}
	})
	// A manifest that declares oidc_subject adds the provider identity to the two requests that
	// make an account, which the patterns read.
	t.Run("provider identity", func(t *testing.T) {
		oidc := &v0_1.OidcSubject{Iss: "https://idp.example", Sub: "s-1"}
		for name, tc := range map[string]struct {
			re         *regexp.Regexp
			email, iss int
			ask        func(d suite.Driver)
		}{
			"make-account": {makeAcc, 4, 5, func(d suite.Driver) {
				_, _ = d.(suite.AccountMakerOrNone).MakeAccountOrNone(ctx, person, "", key, oidc)
			}},
			"give-account": {giveAcc, 3, 4, func(d suite.Driver) { _, _ = d.(suite.AccountGiver).GiveAccount(ctx, person, "", key, oidc) }},
		} {
			what := prompt(tc.ask)
			m := tc.re.FindStringSubmatch(what)
			if m == nil {
				t.Errorf("%s: the pattern does not read %q", name, what)
				continue
			}
			if got := oidcOf(m[tc.iss], m[tc.iss+1]); got == nil || got.Iss != oidc.Iss || got.Sub != oidc.Sub {
				t.Errorf("%s: the pattern read the provider identity %v from %q", name, got, what)
			}
			if m[tc.email] != "" {
				t.Errorf("%s: the pattern read the email %q from a request with none", name, m[tc.email])
			}
		}
	})
	// Every request about a person names the provider identity the record carried, after the address.
	t.Run("provider identity in every request", func(t *testing.T) {
		oidc := &v0_1.OidcSubject{Iss: "https://idp.example", Sub: "s-1"}
		withOIDC := suite.WithIdentity(ctx, "", oidc)
		for name, tc := range map[string]struct {
			re  *regexp.Regexp
			ask func(d suite.Driver)
		}{
			"switch-off":       {switchOff, func(d suite.Driver) { _, _ = d.(suite.DirectChanger).SwitchOffDirectly(withOIDC, person, "", key) }},
			"count-held":       {countHeld, func(d suite.Driver) { _, _ = d.(suite.HeldCounter).CountHeld(withOIDC, person, "", key) }},
			"open-access":      {openAcc, func(d suite.Driver) { _ = d.(suite.AccessChecker).OpenAccess(withOIDC, person, "", key) }},
			"replace-secret":   {replaceSecret, func(d suite.Driver) { _, _ = d.(suite.SecretReplacer).ReplaceSecret(withOIDC, person, "", key) }},
			"lift-flag":        {liftFlag, func(d suite.Driver) { _, _ = d.(suite.FlagLifter).LiftFlag(withOIDC, person, "", key) }},
			"make-admin":       {makeAdmin, func(d suite.Driver) { _, _ = d.(suite.AdminMaker).MakeAdmin(withOIDC, person, "", key) }},
			"account-state":    {acctState, func(d suite.Driver) { _, _ = d.(suite.AccountInspector).AccountState(withOIDC, person, "", key) }},
			"try-sign-in":      {trySignIn, func(d suite.Driver) { _, _ = d.(suite.SignInChecker).TrySignIn(withOIDC, person, "", key) }},
			"try-other-access": {tryOther, func(d suite.Driver) { _, _ = d.(suite.OtherAccessChecker).TryOtherAccess(withOIDC, person, "", key) }},
			"try-access":       {tryAcc, func(d suite.Driver) { _, _ = d.(suite.AccessChecker).TryAccess(withOIDC, person, "", key, true) }},
		} {
			what := prompt(tc.ask)
			if !tc.re.MatchString(what) {
				t.Errorf("%s: the pattern does not read %q", name, what)
			}
			if m := providerOf.FindStringSubmatch(what); m == nil || m[1] != oidc.Iss || m[2] != oidc.Sub {
				t.Errorf("%s: the request does not name the provider identity: %q", name, what)
			}
		}
	})
	// A manifest that declares no identity item names the recipient by its kind and identifier alone.
	t.Run("no identity item", func(t *testing.T) {
		what := prompt(func(d suite.Driver) { _, _ = d.(suite.AccountGiver).GiveAccount(ctx, person, "", key, nil) })
		m := giveAcc.FindStringSubmatch(what)
		if m == nil || m[1] != "person" || m[2] != "p-1" || m[3] != "" || m[4] != "" || m[6] != key {
			t.Errorf("the pattern reads %q from %q", m, what)
		}
	})
	t.Run("claim-identity", func(t *testing.T) {
		what := prompt(func(d suite.Driver) {
			_, _ = d.(suite.IdentityClaimer).ClaimIdentity(ctx, &v0_1.Recipient{Kind: "person", Id: "s-1"}, email, key)
		})
		m := claimId.FindStringSubmatch(what)
		if !strings.HasPrefix(what, "make an account for the stranger") || m == nil || m[1] != "person" || m[2] != "s-1" || m[3] != key || m[4] != email {
			t.Errorf("the pattern reads %q from %q", m, what)
		}
	})
}
