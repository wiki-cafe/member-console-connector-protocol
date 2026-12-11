// SPDX-License-Identifier: Apache-2.0

package release

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"membcons.dev/connector/conformance/fixture"
)

var wantSidecarPrograms = []string{
	"membcons-sidecar_darwin_amd64",
	"membcons-sidecar_darwin_arm64",
	"membcons-sidecar_linux_amd64",
	"membcons-sidecar_linux_arm64",
	"membcons-sidecar_windows_amd64.exe",
}

// wantSidecarAssets are the programs and the licence files, sorted.
var wantSidecarAssets = append(append([]string(nil), wantLicences...), wantSidecarPrograms...)

var (
	sidecarOnce     sync.Once
	builtSidecarDir string
	builtSidecarErr error
)

// builtSidecar builds the sidecar's five programs once for the tests that need them.
func builtSidecar(t *testing.T) string {
	t.Helper()
	sidecarOnce.Do(func() {
		builtSidecarDir, builtSidecarErr = os.MkdirTemp("", "membcons-sidecar-release-test")
		if builtSidecarErr != nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
		defer cancel()
		_, builtSidecarErr = Build(ctx, BuildOptions{ModuleDir: filepath.Join("..", "..", "sidecar"), OutDir: builtSidecarDir, LicenceDir: repoRoot, Version: "v0.0.0-test", Product: &Sidecar})
	})
	if builtSidecarErr != nil {
		t.Fatal(builtSidecarErr)
	}
	return builtSidecarDir
}

// The release step lists exactly the five programs of the sidecar, under the name
// membcons-sidecar, and the two licence files, and takes only a sidecar tag.
func TestTheSidecarReleaseListsExactlyTheFiveProgramsAndTheTwoLicenceFiles(t *testing.T) {
	if got := Sidecar.Programs(); !reflect.DeepEqual(got, wantSidecarPrograms) {
		t.Fatalf("programs = %v, want %v", got, wantSidecarPrograms)
	}
	if got := Sidecar.Assets(); !reflect.DeepEqual(got, wantSidecarAssets) {
		t.Fatalf("assets = %v, want %v", got, wantSidecarAssets)
	}
	dir := builtSidecar(t)
	if got, err := Sidecar.Listing(dir); err != nil || !reflect.DeepEqual(got, wantSidecarAssets) {
		t.Fatalf("listing = %v, %v", got, err)
	}
	// The conformance suite's programs are not the sidecar's.
	if _, err := Conformance.Listing(dir); err == nil {
		t.Error("a directory of sidecar programs passed for a conformance release")
	}
	for tag, want := range map[string]string{"sidecar/v0.1.0": "v0.1.0", "sidecar/v1.2.3-rc.1": "v1.2.3-rc.1"} {
		if got, err := Sidecar.VersionOfTag(tag); err != nil || got != want {
			t.Errorf("VersionOfTag(%q) = %q, %v", tag, got, err)
		}
	}
	for _, tag := range []string{"", "conformance/v0.1.0", "v0.1.0", "sidecar/0.1.0", "sidecar/v1.2", "sidecar/v1.2.3/x"} {
		if _, err := Sidecar.VersionOfTag(tag); err == nil {
			t.Errorf("%q was accepted as a sidecar tag", tag)
		}
	}
}

// Each program reports go1.27 or later and no x509sslcertoverrideplatform=0, as
// `go version -m` shows it.
func TestEachSidecarProgramIsBuiltByGo127WithTheCertificateOverride(t *testing.T) {
	dir := builtSidecar(t)
	if err := Sidecar.Check(dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range Sidecar.Programs() {
		out, err := exec.Command("go", "version", "-m", filepath.Join(dir, name)).CombinedOutput()
		if err != nil {
			t.Fatalf("go version -m %s: %v\n%s", name, err, out)
		}
		first, _, _ := strings.Cut(string(out), "\n")
		m := regexp.MustCompile(`: (go\S+)`).FindStringSubmatch(first)
		if m == nil {
			t.Errorf("%s: %q reports no Go version", name, first)
		} else if minor, ok := goMinor(m[1]); !ok || minor < minGoMinor {
			t.Errorf("%s: %q reports no go1.%d or later", name, first, minGoMinor)
		}
		if strings.Contains(string(out), "x509sslcertoverrideplatform=0") {
			t.Errorf("%s names x509sslcertoverrideplatform=0", name)
		}
		if !strings.Contains(string(out), "x509sslcertoverrideplatform=1") {
			t.Errorf("%s does not name x509sslcertoverrideplatform=1:\n%s", name, out)
		}
	}
}

func TestPublishAttachesExactlyTheFiveSidecarProgramsAndTheTwoLicenceFilesToTheSidecarTagsRelease(t *testing.T) {
	f := newFakeForge(t)
	dir := t.TempDir()
	for _, name := range Sidecar.Assets() {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("program "+name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	forge := Forge{BaseURL: f.srv.URL, Repo: "owner/name", Token: "t"}
	if err := Sidecar.Publish(context.Background(), forge, "conformance/v0.1.0", dir); err == nil {
		t.Error("a conformance tag was accepted for the sidecar")
	}
	if err := Sidecar.Publish(context.Background(), forge, "sidecar/v0.1.0", dir); err != nil {
		t.Fatal(err)
	}
	id := f.releases["sidecar/v0.1.0"]
	if got := f.assets[id]; len(got) != 7 {
		t.Fatalf("attached %v", got)
	}
	for _, want := range wantSidecarAssets {
		found := false
		for _, g := range f.assets[id] {
			found = found || g == want
		}
		if !found {
			t.Errorf("%s was not attached", want)
		}
	}
	// A directory of conformance programs is not a sidecar release.
	if err := Sidecar.Publish(context.Background(), forge, "sidecar/v0.2.0", dummyPrograms(t)); err == nil {
		t.Error("conformance programs were attached to a sidecar release")
	}
}

// The step that attaches the programs runs on a sidecar tag and on nothing else, and
// takes its token from a Woodpecker secret.
func TestThePipelineAttachesTheSidecarProgramsOnlyOnASidecarTagWithTheForgeSecret(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", ".woodpecker", "release-sidecar.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{"event: tag", "ref: refs/tags/sidecar/v*", "from_secret: forge_token", "-product sidecar", "-licences ..", "membcons-release publish"} {
		if !strings.Contains(text, want) {
			t.Errorf("the pipeline does not hold %q", want)
		}
	}
	if strings.Contains(text, "event: push") || strings.Contains(text, "pull_request") {
		t.Error("the pipeline runs on more than a tag")
	}
	// The token is never written in the file.
	if regexp.MustCompile(`(?m)FORGE_TOKEN:\s*["']?[A-Za-z0-9]{8,}`).MatchString(text) {
		t.Error("the pipeline names a token")
	}
}

// ---------------------------------------------------------------- the program in a container

func writePEMPair(t *testing.T, dir string, cert []byte, key *ecdsa.PrivateKey) (certFile, keyFile string) {
	t.Helper()
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, "sidecar.crt"), filepath.Join(dir, "sidecar.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o644); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

const sidecarManifest = `{
  "protocol_version": "0.1",
  "provider": "refapp",
  "display_name": "Reference application",
  "classes": [],
  "max_read_back_page": 50,
  "identity": ["email"],
  "keys": [{"key": "refapp_editing", "display_name": "Editing", "recipient": "person", "kind": "switch", "while_off": "Read-only."}],
  "on_forget": {"value": "detach", "sentence": "The account stays without the person's name."}
}`

// linesOf collects what a process writes, a line at a time.
type linesOf struct {
	mu   sync.Mutex
	text strings.Builder
}

func (l *linesOf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

func (l *linesOf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

func freeLoopback(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// The Linux amd64 program runs from a container image that holds the program and
// nothing else, so no Go toolchain and no system certificate store, trusts the console's
// authority through SSL_CERT_FILE, pairs with a console and announces its manifest to
// it. The console is the conformance suite's program, built from this repository.
func TestTheLinuxSidecarPairsFromAContainerImageWithNoGoToolchain(t *testing.T) {
	if testing.Short() || runtime.GOOS != "linux" {
		t.Skip("needs Linux")
	}
	if !dockerAvailable() {
		t.Skip("no container runtime is reachable: this test needs docker; the programs are checked by the tests above")
	}
	binary, err := os.ReadFile(filepath.Join(builtSidecar(t), Target{"linux", "amd64"}.assetOf(Sidecar)))
	if err != nil {
		t.Fatal(err)
	}
	var tarball bytes.Buffer
	tw := tar.NewWriter(&tarball)
	if err := tw.WriteHeader(&tar.Header{Name: "membcons-sidecar", Mode: 0o755, Size: int64(len(binary))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(binary); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	image := fmt.Sprintf("membcons-sidecar-release-test:%d", time.Now().UnixNano())
	imp := exec.Command("docker", "import", "-", image)
	imp.Stdin = &tarball
	if out, err := imp.CombinedOutput(); err != nil {
		t.Fatalf("docker import: %v\n%s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rmi", "-f", image).Run() })

	suiteBin := filepath.Join(t.TempDir(), "membcons-conformance")
	build := exec.Command("go", "build", "-o", suiteBin, "./cmd/membcons-conformance")
	build.Dir = ".."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the suite: %v\n%s", err, out)
	}

	work := t.TempDir()
	if err := os.Chmod(work, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "manifest.json"), []byte(sidecarManifest), 0o644); err != nil {
		t.Fatal(err)
	}
	auth, err := fixture.NewAuthority("sidecar release test authority")
	if err != nil {
		t.Fatal(err)
	}
	authFile := filepath.Join(work, "sidecar-ca.pem")
	if err := os.WriteFile(authFile, auth.PEM, 0o644); err != nil {
		t.Fatal(err)
	}
	leaf, err := auth.Issue("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	writePEMPair(t, work, leaf.Certificate[0], leaf.PrivateKey.(*ecdsa.PrivateKey))

	local, pushAddr, consoleAddr := freeLoopback(t), freeLoopback(t), freeLoopback(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	name := fmt.Sprintf("membcons-sidecar-release-%d", time.Now().UnixNano())
	var sidecarOut linesOf
	side := exec.CommandContext(ctx, "docker", "run", "--rm", "--name", name, "--network", "host", "--memory", "2g",
		"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"-v", work+":/work", "-e", "SSL_CERT_FILE=/work/console-ca.pem", "--entrypoint", "/membcons-sidecar", image,
		"--transport", "push", "--listen", local, "--connector", "127.0.0.1:9", "--manifest", "/work/manifest.json",
		"--store", "/work/store.json", "--push-listen", pushAddr, "--tls-cert", "/work/sidecar.crt", "--tls-key", "/work/sidecar.key")
	side.Stderr = &sidecarOut
	if err := side.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", name).Run()
		_ = side.Wait()
	})

	var code string
	for deadline := time.Now().Add(60 * time.Second); code == "" && time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		resp, err := http.Post("http://"+local+"/pairing", "application/json", nil)
		if err != nil {
			continue
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var v struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(raw, &v)
		code = v.Code
	}
	if code == "" {
		t.Fatalf("the sidecar in the container made no code:\n%s", sidecarOut.String())
	}

	var suiteErr linesOf
	suite := exec.CommandContext(ctx, suiteBin, "-transport", "push", "-address", "https://"+pushAddr, "-code", code,
		"-public-url", "https://"+consoleAddr+"/console", "-ca-dir", filepath.Join(work, "authority"), "-ca-out", filepath.Join(work, "console-ca.pem"))
	suite.Env = append(os.Environ(), "SSL_CERT_FILE="+authFile)
	suite.Stderr = &suiteErr
	suite.Stdin = strings.NewReader("")
	if err := suite.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = suite.Wait() })

	// The sidecar pairs, then announces its manifest, which needs it to trust the
	// console's authority through SSL_CERT_FILE alone.
	want := []string{"op=pair outcome=paired", "op=announce outcome="}
	for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		out := sidecarOut.String()
		missing := ""
		for _, w := range want {
			if !strings.Contains(out, w) {
				missing = w
			}
		}
		if missing == "" {
			return
		}
	}
	t.Fatalf("the sidecar in the container did not pair and announce:\nsidecar:\n%s\nsuite:\n%s", tail(sidecarOut.String(), 3000), tail(suiteErr.String(), 3000))
}
