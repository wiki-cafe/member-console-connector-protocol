// SPDX-License-Identifier: Apache-2.0

package sidecar_test

import (
	"context"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/retry"
	"membcons.dev/connector/sidecar/internal/flags"
	"membcons.dev/connector/sidecar/internal/sidecar"
)

// pairedPush pairs a push sidecar and waits for the first announcement; the sidecar is
// stopped when it returns, so a test restarts it.
func pairedPush(t *testing.T, r *rig) {
	t.Helper()
	sc := r.start(r.args(flags.Push)...)
	r.pairPush(sc)
	eventually(t, "the first announcement", func() bool { return len(r.console.Announces()) == 1 })
	sc.Close()
}

func TestTheManifestIsAnnouncedAfterPairingToTheConsoleBaseTheCallCarried(t *testing.T) {
	r := newRig(t)
	sc := r.start(r.args(flags.Push)...)
	r.pairPush(sc)
	eventually(t, "the announcement", func() bool { return len(r.console.Announces()) == 1 })
	a := r.console.Announces()[0]
	if !a.Verified || a.Manifest.GetProvider() != "refapp" || a.Manifest.GetProtocolVersion() != v0_1.Version {
		t.Errorf("%+v", a)
	}
}

func TestTheManifestIsAnnouncedAgainAfterARestartUnderThePinnedKeys(t *testing.T) {
	r := newRig(t)
	pairedPush(t, r)
	r.start(r.args(flags.Push)...)
	eventually(t, "the announcement after the restart", func() bool { return len(r.console.Announces()) == 2 })
	if !r.console.Announces()[1].Verified {
		t.Error("the second announcement is not signed by the connection's key")
	}
}

func TestTheManifestIsAnnouncedAgainWheneverTheFileChanges(t *testing.T) {
	r := newRig(t)
	pairedPush(t, r)
	r.start(r.args(flags.Push)...)
	eventually(t, "the announcement after the restart", func() bool { return len(r.console.Announces()) == 2 })
	r.writeManifest(manifestBody("0.1", "second"))
	eventually(t, "the announcement after the change", func() bool { return len(r.console.Announces()) == 3 })
	if got := r.console.Announces()[2].Manifest.GetDisplayName(); !strings.Contains(got, "second") {
		t.Errorf("announced %q", got)
	}
	// Writing the same bytes again is no change.
	r.writeManifest(manifestBody("0.1", "second"))
	time.Sleep(100 * time.Millisecond)
	if n := len(r.console.Announces()); n != 3 {
		t.Errorf("%d announcements", n)
	}
}

func TestAManifestOneMinorAboveTheBuildRefusesTheStartAndBindsNothing(t *testing.T) {
	r := newRig(t)
	r.writeManifest(manifestBody("0.2", ""))
	port := freePort(t)
	args := r.args(flags.Push)
	args = append(args, "--listen", "127.0.0.1:"+port)
	_, err := sidecar.Start(context.Background(), r.options(args))
	if err == nil || !strings.Contains(err.Error(), "0.2") || !strings.Contains(err.Error(), "0.1") {
		t.Fatalf("%v", err)
	}
	assertFree(t, port)
}

func TestACertificateAndKeyThatDoNotMatchRefuseTheStartAndBindNothing(t *testing.T) {
	r := newRig(t)
	certA, _ := writePair(t, r.dir, "a")
	_, keyB := writePair(t, r.dir, "b")
	port := freePort(t)
	args := append(r.args(flags.Push, "--tls-cert", certA, "--tls-key", keyB), "--listen", "127.0.0.1:"+port)
	if _, err := sidecar.Start(context.Background(), r.options(args)); err == nil {
		t.Fatal("started")
	}
	assertFree(t, port)
	// A matching pair starts, and the push listener speaks TLS.
	certC, keyC := writePair(t, r.dir, "c")
	sc := r.start(r.args(flags.Push, "--tls-cert", certC, "--tls-key", keyC)...)
	conn, err := net.DialTimeout("tcp", sc.PushAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestAManifestRefusedForAKnownClassIsShownAndAnnouncedAgainOnlyByARestartOrAChangeOfTheFile(t *testing.T) {
	testRefusal(t, decode.ProblemNotAllowed, "/provider")
}

func TestAManifestRefusedForAClassThisVersionDoesNotKnowIsTreatedTheSame(t *testing.T) {
	testRefusal(t, "a_problem_from_a_later_minor", "/keys/0/something")
}

func testRefusal(t *testing.T, problem, field string) {
	t.Helper()
	r := newRig(t)
	// The console refuses the first two announcements of the file, and stages every later one.
	r.console.AnnounceAnswer = func(n int, _ *v0_1.Manifest) *v0_1.AnnounceResult {
		if n <= 2 {
			return &v0_1.AnnounceResult{Outcome: decode.AnnounceRefused, Problem: problem, Field: field}
		}
		return &v0_1.AnnounceResult{Outcome: decode.AnnounceStaged}
	}
	sc := r.start(r.args(flags.Push)...)
	r.pairPush(sc)
	eventually(t, "the refusal shown", func() bool { return strings.Contains(r.shown.all(), problem) })
	if !strings.Contains(r.shown.all(), field) {
		t.Errorf("field not shown: %q", r.shown.all())
	}
	time.Sleep(100 * time.Millisecond)
	if n := len(r.console.Announces()); n != 1 {
		t.Fatalf("%d announcements: the refused file was announced again", n)
	}
	sc.Close()

	// A restart announces the manifest again before any other request, though the store
	// holds the console's refusal of the file and the file is unchanged
	// (spec/obligations.md, "The store, and a loss of it"). The console refuses it again,
	// and the sidecar shows the refusal again and keeps it.
	r.shown.lines = nil
	sc = r.start(r.args(flags.Push)...)
	eventually(t, "the announcement after the restart", func() bool { return len(r.console.Announces()) == 2 })
	eventually(t, "the refusal shown after the restart", func() bool { return strings.Contains(r.shown.all(), problem) })
	// Within the run the refused file is not announced again until it changes.
	time.Sleep(100 * time.Millisecond)
	if n := len(r.console.Announces()); n != 2 {
		t.Fatalf("%d announcements after the restart: the refused file was announced again within the run", n)
	}
	// The file changes: the sidecar announces.
	r.writeManifest(manifestBody("0.1", "corrected"))
	eventually(t, "the announcement after the change", func() bool { return len(r.console.Announces()) == 3 })
	// The console staged it, so the refusal is gone, and a restart announces again.
	sc.Close()
	r.start(r.args(flags.Push)...)
	eventually(t, "the announcement after the next restart", func() bool { return len(r.console.Announces()) == 4 })
}

// The refusal the store keeps still holds back an announcement, once the restart has sent
// the one it owes: when the file returns to the bytes the console refused before the console
// answered the other content. The console refuses the file twice, the second time at the
// restart; the next announcement, of other content, is answered with an HTTP status that is
// no answer to the manifest, so the store keeps the refusal; the file then returns to the
// refused bytes, and nothing is sent.
func TestARefusedFileThatReturnsBeforeTheConsoleAnsweredOtherContentIsNotAnnounced(t *testing.T) {
	r := newRig(t)
	// The rig shortens every wait to 10 ms. The five minutes after a 400 stay long, or the
	// other content could be sent again, and answered, before the file returns.
	r.wait = func(_ int, retryAfter time.Duration) time.Duration {
		if retryAfter == retry.MaxWait {
			return time.Hour
		}
		return 10 * time.Millisecond
	}
	refused, err := os.ReadFile(r.manifest)
	if err != nil {
		t.Fatal(err)
	}
	r.console.AnnounceAnswer = func(n int, _ *v0_1.Manifest) *v0_1.AnnounceResult {
		return &v0_1.AnnounceResult{Outcome: decode.AnnounceRefused, Problem: decode.ProblemNotAllowed, Field: "/provider"}
	}
	sc := r.start(r.args(flags.Push)...)
	r.pairPush(sc)
	eventually(t, "the refusal", func() bool { return len(r.console.Announces()) == 1 })
	time.Sleep(50 * time.Millisecond)
	sc.Close()

	// The restart announces the refused file again, and the console refuses it again.
	r.start(r.args(flags.Push)...)
	eventually(t, "the restart's announcement", func() bool { return len(r.console.Announces()) == 2 })
	time.Sleep(50 * time.Millisecond)

	// Other content is answered with HTTP status 400 and waits to be sent again, which
	// keeps the store's refusal.
	r.console.RefuseAnnouncements(1, http.StatusBadRequest)
	r.writeManifest(manifestBody("0.1", "other"))
	eventually(t, "the announcement of other content shown as not answered", func() bool {
		return strings.Contains(r.shown.all(), "answered with HTTP status 400")
	})

	// The file returns to the refused bytes: the store's refusal holds the announcement back.
	r.shown.lines = nil
	r.writeManifest(string(refused))
	eventually(t, "the hold-back shown", func() bool { return strings.Contains(r.shown.all(), "refused this manifest earlier") })
	time.Sleep(100 * time.Millisecond)
	if n := len(r.console.Announces()); n != 2 {
		t.Fatalf("%d announcements: the file that returned to the refused bytes was announced", n)
	}
}

func TestARestartAfterARefusalWithAChangedFileAnnounces(t *testing.T) {
	r := newRig(t)
	r.console.AnnounceAnswer = func(n int, _ *v0_1.Manifest) *v0_1.AnnounceResult {
		return &v0_1.AnnounceResult{Outcome: decode.AnnounceRefused, Problem: decode.ProblemNotAllowed, Field: "/provider"}
	}
	sc := r.start(r.args(flags.Push)...)
	r.pairPush(sc)
	eventually(t, "the refusal", func() bool { return len(r.console.Announces()) == 1 })
	time.Sleep(50 * time.Millisecond)
	sc.Close()
	r.writeManifest(manifestBody("0.1", "while stopped"))
	r.start(r.args(flags.Push)...)
	eventually(t, "the announcement of the changed file", func() bool { return len(r.console.Announces()) == 2 })
}

func TestAKeyReplacedAnswerIsShownAndTheMessageIsNotSentAgain(t *testing.T) {
	r := newRig(t)
	r.console.AnnounceAnswer = func(int, *v0_1.Manifest) *v0_1.AnnounceResult {
		return &v0_1.AnnounceResult{Outcome: decode.OutcomeKeyReplaced}
	}
	sc := r.start(r.args(flags.Push)...)
	r.pairPush(sc)
	eventually(t, "key_replaced shown", func() bool { return strings.Contains(r.shown.all(), "key_replaced") })
	time.Sleep(150 * time.Millisecond)
	if n := len(r.console.Announces()); n != 1 {
		t.Errorf("the message was sent %d times", n)
	}
}

func TestAnAnnouncementThatGetsA429IsSentAgainUnderItsIdentifier(t *testing.T) {
	r := newRig(t)
	sc := r.start(r.args(flags.Push)...)
	r.pairPush(sc)
	eventually(t, "the first announcement", func() bool { return len(r.console.Announces()) == 1 })
	sc.Close()
	r.console.Refuse(2, 0)
	r.start(r.args(flags.Push)...)
	eventually(t, "the announcement after two 429s", func() bool { return len(r.console.Announces()) == 2 })
}

// A refusal that says the console does not speak the manifest's version and names the
// version the sidecar speaks is announced again in it, a few times at most; one that
// names versions the sidecar cannot write waits for the file to change.
func TestAVersionRefusalThatNamesTheVersionTheSidecarSpeaksIsAnnouncedAgain(t *testing.T) {
	r := newRig(t)
	r.console.AnnounceAnswer = func(n int, _ *v0_1.Manifest) *v0_1.AnnounceResult {
		if n == 1 {
			return &v0_1.AnnounceResult{Outcome: decode.AnnounceRefused, Problem: decode.ProblemUnsupportedVersion, Field: "/protocol_version", Versions: []string{v0_1.Version}}
		}
		return &v0_1.AnnounceResult{Outcome: decode.AnnounceStaged}
	}
	sc := r.start(r.args(flags.Push)...)
	r.pairPush(sc)
	eventually(t, "the second announcement", func() bool { return len(r.console.Announces()) == 2 })
	sc.Close()
	// The announcement was accepted the second time, so a restart announces and no
	// refusal is kept.
	r.start(r.args(flags.Push)...)
	eventually(t, "the announcement after a restart", func() bool { return len(r.console.Announces()) == 3 })
}

func TestAVersionRefusalThatNamesNoVersionTheSidecarSpeaksWaitsForTheFile(t *testing.T) {
	r := newRig(t)
	r.console.AnnounceAnswer = func(n int, _ *v0_1.Manifest) *v0_1.AnnounceResult {
		return &v0_1.AnnounceResult{Outcome: decode.AnnounceRefused, Problem: decode.ProblemUnsupportedVersion, Field: "/protocol_version", Versions: []string{"1.0"}}
	}
	sc := r.start(r.args(flags.Push)...)
	r.pairPush(sc)
	eventually(t, "the refusal shown", func() bool { return strings.Contains(r.shown.all(), decode.ProblemUnsupportedVersion) })
	time.Sleep(100 * time.Millisecond)
	if n := len(r.console.Announces()); n != 1 {
		t.Fatalf("%d announcements", n)
	}
}

func TestAVersionRefusalThatNeverEndsIsAnnouncedAgainThreeTimesAtMost(t *testing.T) {
	r := newRig(t)
	r.console.AnnounceAnswer = func(n int, _ *v0_1.Manifest) *v0_1.AnnounceResult {
		return &v0_1.AnnounceResult{Outcome: decode.AnnounceRefused, Problem: decode.ProblemUnsupportedVersion, Field: "/protocol_version", Versions: []string{v0_1.Version}}
	}
	sc := r.start(r.args(flags.Push)...)
	r.pairPush(sc)
	eventually(t, "three announcements", func() bool { return len(r.console.Announces()) == 3 })
	time.Sleep(150 * time.Millisecond)
	if n := len(r.console.Announces()); n != 3 {
		t.Fatalf("%d announcements", n)
	}
}
