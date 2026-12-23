// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
	"time"

	"membcons.dev/connector/pairing"
)

// runReported runs the command line against a push connector that pairs, with a report
// file, and returns the exit status, the report on standard output and the file's path.
func runReported(t *testing.T, ctx context.Context, reg *Registry, extra ...string) (int, Report, string) {
	t.Helper()
	tc := newTestConnector(t, trustedAuthority, sampleManifest(t), "")
	ln, public := consoleAt(t)
	file := filepath.Join(t.TempDir(), "report.json")
	args := append([]string{
		"--transport", "push", "--address", tc.srv.URL, "--code", pairing.ShowSecret(tc.secret),
		"--public-url", public, "--report", file, "--pair-timeout", "5s",
	}, extra...)
	var out, errOut bytes.Buffer
	code := runMain(ctx, args, Options{Registry: reg, Listener: ln, Stdout: &out, Stderr: &errOut})
	var rep Report
	if out.Len() > 0 {
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("the report on standard output: %v: %s; stderr: %s", err, out.String(), errOut.String())
		}
	}
	return code, rep, file
}

func readReportFile(t *testing.T, file string) (Report, map[string]any) {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var rep Report
	var raw map[string]any
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatalf("the report file: %v: %s", err, b)
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	return rep, raw
}

func ids(rep Report, o Outcome) (out []string) {
	for _, r := range rep.Results {
		if r.Outcome == o {
			out = append(out, r.ID)
		}
	}
	return out
}

// A signal in the middle of a run starts no further case, reports the case in flight and
// every later one not_run, writes the file with core incomplete and exits 3.
func TestRunStoppedByASignalReportsTheRestNotRunAndExitsThree(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	started := map[string]bool{}
	mark := func(id string) { started[id] = true }
	reg := registryOf(t,
		Case{ID: "connector-pairing/first", Group: ConnectorPairing, Run: func(*T) error { mark("first"); return nil }},
		Case{ID: "connector-pairing/second", Group: ConnectorPairing, Run: func(c *T) error {
			mark("second")
			stop()
			<-c.Ctx.Done()
			return c.Ctx.Err() // the failure a cancelled case reports, which must not count against the connector
		}},
		Case{ID: "connector-pairing/third", Group: ConnectorPairing, Run: func(*T) error { mark("third"); return nil }},
		Case{ID: "connector-pairing/fourth", Group: ConnectorPairing, Run: func(*T) error { mark("fourth"); return nil }},
	)
	code, rep, file := runReported(t, ctx, reg)
	if code != 3 {
		t.Fatalf("exit status %d, want 3; report: %+v", code, rep)
	}
	if got := ids(rep, Passed); len(got) != 1 || got[0] != "connector-pairing/first" {
		t.Errorf("passed = %v", got)
	}
	want := []string{"connector-pairing/second", "connector-pairing/third", "connector-pairing/fourth"}
	if got := ids(rep, NotRun); len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Errorf("not_run = %v, want %v", got, want)
	}
	if got := ids(rep, Failed); len(got) != 0 {
		t.Errorf("failed = %v, want none", got)
	}
	if started["third"] || started["fourth"] {
		t.Errorf("a case began after the signal: %v", started)
	}
	if rep.Core != CoreIncomplete {
		t.Errorf("core = %q on standard output", rep.Core)
	}
	if rep.EndedAt == "" {
		t.Error("the stopped run's report names no end")
	}
	onDisk, _ := readReportFile(t, file)
	if onDisk.Core != CoreIncomplete || len(onDisk.Results) != 4 || len(ids(onDisk, NotRun)) != 3 {
		t.Errorf("the file = %+v", onDisk)
	}
}

// A failure before the signal stays a failure: the run is failed, exits 1, and the cases
// after it are not_run.
func TestRunStoppedAfterAFailureIsFailedAndExitsOne(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	reg := registryOf(t,
		Case{ID: "connector-pairing/first", Group: ConnectorPairing, Run: func(*T) error { return errors.New("broken") }},
		Case{ID: "connector-pairing/second", Group: ConnectorPairing, Run: func(c *T) error { stop(); <-c.Ctx.Done(); return nil }},
		Case{ID: "connector-pairing/third", Group: ConnectorPairing, Run: okRun},
	)
	code, rep, _ := runReported(t, ctx, reg)
	if code != 1 || rep.Core != CoreFailed {
		t.Fatalf("exit status %d, core %q, want 1 and failed", code, rep.Core)
	}
	if got := ids(rep, NotRun); len(got) != 2 {
		t.Errorf("not_run = %v, want the second and third", got)
	}
}

// A run stopped before it paired does not report pairing failed.
func TestRunStoppedBeforePairingReportsNoPairingFailure(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	stop()
	reg := registryOf(t, Case{ID: "connector-pairing/first", Group: ConnectorPairing, Run: okRun})
	code, rep, _ := runReported(t, ctx, reg)
	if code != 3 || rep.Pairing != nil || rep.Core != CoreIncomplete {
		t.Fatalf("exit status %d, pairing %+v, core %q, want 3, none and incomplete", code, rep.Pairing, rep.Core)
	}
	if got := ids(rep, NotRun); len(got) != 1 {
		t.Errorf("not_run = %v", got)
	}
}

// The file exists when the run begins and after every case, and says incomplete until
// the last case ends, after a case failed too.
func TestReportFileExistsMidRunAndSaysIncomplete(t *testing.T) {
	var file string
	type seen struct {
		core    Core
		results int
		ended   bool
	}
	var seenBy = map[string]seen{}
	look := func(id string) func(*T) error {
		return func(*T) error {
			rep, raw := readReportFile(t, file)
			_, ended := raw["ended_at"]
			seenBy[id] = seen{rep.Core, len(rep.Results), ended}
			return nil
		}
	}
	reg := registryOf(t,
		Case{ID: "connector-pairing/first", Group: ConnectorPairing, Run: func(c *T) error {
			_ = look("first")(c) // the case fails whatever it saw
			return errors.New("the connector broke a rule")
		}},
		Case{ID: "connector-pairing/second", Group: ConnectorPairing, Run: look("second")},
	)
	tc := newTestConnector(t, trustedAuthority, sampleManifest(t), "")
	ln, public := consoleAt(t)
	file = filepath.Join(t.TempDir(), "report.json")
	var out, errOut bytes.Buffer
	code := runMain(context.Background(), []string{
		"--transport", "push", "--address", tc.srv.URL, "--code", pairing.ShowSecret(tc.secret),
		"--public-url", public, "--report", file, "--pair-timeout", "5s",
	}, Options{Registry: reg, Listener: ln, Stdout: &out, Stderr: &errOut})
	if code != ExitFailed {
		t.Fatalf("exit status %d; stderr: %s", code, errOut.String())
	}
	if got := seenBy["first"]; got != (seen{CoreIncomplete, 0, false}) {
		t.Errorf("while the first case ran, the file held %+v", got)
	}
	if got := seenBy["second"]; got != (seen{CoreIncomplete, 1, false}) {
		t.Errorf("while the second case ran, the file held %+v", got)
	}
	final, raw := readReportFile(t, file)
	if final.Core != CoreFailed || len(final.Results) != 2 {
		t.Errorf("the final file = %+v", final)
	}
	at, _ := raw["ended_at"].(string)
	if ended, err := time.Parse(time.RFC3339, at); err != nil || ended.Location() != time.UTC {
		t.Errorf("ended_at = %q (%v), want RFC 3339 in UTC", at, err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(file)); len(entries) != 1 {
		t.Errorf("the report's directory holds %d files, want only the report", len(entries))
	}
}

// A run in which no case ran does not exit 0.
func TestRunWithNoCaseExitsThree(t *testing.T) {
	code, rep, _ := runReported(t, context.Background(), NewRegistry())
	if code != 3 || rep.Core != CoreIncomplete {
		t.Fatalf("exit status %d, core %q, want 3 and incomplete", code, rep.Core)
	}
}

// A report that cannot be written where the run begins ends it with 2, before any case.
func TestReportThatCannotBeWrittenEndsTheRunWithTwo(t *testing.T) {
	ran := false
	reg := registryOf(t, Case{ID: "connector-pairing/first", Group: ConnectorPairing, Run: func(*T) error { ran = true; return nil }})
	tc := newTestConnector(t, trustedAuthority, sampleManifest(t), "")
	ln, public := consoleAt(t)
	var out, errOut bytes.Buffer
	code := runMain(context.Background(), []string{
		"--transport", "push", "--address", tc.srv.URL, "--code", pairing.ShowSecret(tc.secret),
		"--public-url", public, "--report", filepath.Join(t.TempDir(), "missing", "report.json"),
	}, Options{Registry: reg, Listener: ln, Stdout: &out, Stderr: &errOut})
	if code != 2 || ran || out.Len() != 0 {
		t.Fatalf("exit status %d, ran %v, stdout %q; stderr: %s", code, ran, out.String(), errOut.String())
	}
}

// A development build names its revision and whether the tree was modified; a release
// names neither.
func TestRevisionIsNamedForADevelopmentBuildOnly(t *testing.T) {
	defer func(f func() (*debug.BuildInfo, bool)) { readBuildInfo = f }(readBuildInfo)
	readBuildInfo = func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "0123abc"}, {Key: "vcs.modified", Value: "true"},
		}}, true
	}
	rev, modified := buildRevision("development")
	if rev != "0123abc" || modified == nil || !*modified {
		t.Errorf("development: revision %q, modified %v", rev, modified)
	}
	if rev, modified := buildRevision("v0.1.0"); rev != "" || modified != nil {
		t.Errorf("release: revision %q, modified %v", rev, modified)
	}
	readBuildInfo = func() (*debug.BuildInfo, bool) { return &debug.BuildInfo{}, true }
	if rev, modified := buildRevision("development"); rev != "" || modified != nil {
		t.Errorf("a build with no revision named %q, %v", rev, modified)
	}
	// A build that recorded no version-control data but whose main module's version is a
	// pseudo-version, as `go install module@commit` leaves it, names the commit the version
	// names.
	for _, tc := range []struct {
		version  string
		wantRev  string
		modified bool
		named    bool
	}{
		{"v0.0.0-20261219101530-0123456789ab", "0123456789ab", false, true},
		{"v1.2.4-0.20261219101530-0123456789ab", "0123456789ab", false, true},
		{"v1.2.4-rc.1.0.20261219101530-0123456789ab", "0123456789ab", false, true},
		{"v2.0.0-20261219101530-0123456789ab+incompatible", "0123456789ab", false, true},
		{"v0.0.0-20261219101530-0123456789ab+dirty", "0123456789ab", true, true},
		{"v2.0.0-20261219101530-0123456789ab+incompatible+dirty", "0123456789ab", true, true},
		{"v0.1.0", "", false, false},
		{"(devel)", "", false, false},
		{"", "", false, false},
		{"v0.0.0-20261219101530-0123456789", "", false, false},
		{"v0.0.0-20261219-0123456789ab", "", false, false},
		{"v0.0.0-20261219101530-0123456789AB", "", false, false},
	} {
		readBuildInfo = func() (*debug.BuildInfo, bool) {
			return &debug.BuildInfo{Main: debug.Module{Version: tc.version}}, true
		}
		rev, modified := buildRevision("development")
		if rev != tc.wantRev || (modified != nil) != tc.named || (modified != nil && *modified != tc.modified) {
			t.Errorf("the main module's version %q: revision %q, modified %v", tc.version, rev, modified)
		}
	}
	// The revision the build recorded wins over the pseudo-version.
	readBuildInfo = func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{
			Main:     debug.Module{Version: "v0.0.0-20261219101530-0123456789ab"},
			Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "fedcba9876543210fedcba9876543210fedcba98"}},
		}, true
	}
	if rev, modified := buildRevision("development"); rev != "fedcba9876543210fedcba9876543210fedcba98" || modified != nil {
		t.Errorf("a recorded revision: %q, %v", rev, modified)
	}
	b, err := Report{Revision: "0123abc", RevisionModified: new(bool)}.JSON()
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	if err := json.Unmarshal(b, &back); err != nil || back["revision"] != "0123abc" || back["revision_modified"] != false {
		t.Errorf("the report holds %s (%v)", b, err)
	}
}
