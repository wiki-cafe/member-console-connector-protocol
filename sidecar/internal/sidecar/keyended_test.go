// SPDX-License-Identifier: Apache-2.0

package sidecar_test

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"strings"
	"testing"
	"time"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/protocol/v0_1/envelope"
	"membcons.dev/connector/sidecar/internal/flags"
)

func keyReplacedAnswer(int, *v0_1.Manifest) *v0_1.AnnounceResult {
	return &v0_1.AnnounceResult{Outcome: decode.OutcomeKeyReplaced}
}

// Once the console answered key_replaced, a push sidecar signs no answer to the console's
// calls: a signed read_back is met with 503 and no signature, and so after a restart,
// which also announces nothing under the ended key.
func TestAKeyReplacedPushSidecarSignsNoAnswerEvenAfterARestart(t *testing.T) {
	r := newRig(t)
	r.console.AnnounceAnswer = keyReplacedAnswer
	sc := r.start(r.args(flags.Push)...)
	k := r.pairPush(sc)
	eventually(t, "key_replaced shown", func() bool { return strings.Contains(r.shown.all(), "key_replaced") })
	call := func(step string) {
		t.Helper()
		status, header, body, err := r.console.Call(context.Background(), pushURL(r.sc, "/connectors/read_back"), connID, k.priv,
			&v0_1.ReadBack{ProtocolVersion: v0_1.Version, ConnectionId: connID, Op: decode.OpReadBack, Limit: 10})
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		if status != http.StatusServiceUnavailable || header.Get("webhook-signature") != "" {
			t.Fatalf("%s: status %d, signature %q, body %s: the ended key answered", step, status, header.Get("webhook-signature"), body)
		}
	}
	call("after key_replaced")
	// A call whose signature does not verify is refused as on any connector, 401 and a
	// challenge, not met with the 503 of a call that is the console's.
	_, stranger, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	status, header, body, err := r.console.Call(context.Background(), pushURL(r.sc, "/connectors/read_back"), connID, stranger,
		&v0_1.ReadBack{ProtocolVersion: v0_1.Version, ConnectionId: connID, Op: decode.OpReadBack, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusUnauthorized || header.Get("WWW-Authenticate") != envelope.Challenge || !strings.Contains(string(body), `"unauthenticated"`) {
		t.Fatalf("a call signed by a key the connection never had, after key_replaced: status %d, challenge %q, body %s", status, header.Get("WWW-Authenticate"), body)
	}
	if c, _ := r.storeOpen().Connection(connID); !c.KeyEnded {
		t.Fatal("the store does not keep that the key was ended")
	}
	sc.Close()
	r.start(r.args(flags.Push)...)
	time.Sleep(200 * time.Millisecond)
	call("after a restart")
	if n := len(r.console.Announces()); n != 1 {
		t.Errorf("the restarted sidecar announced under an ended key: %d announcements", n)
	}
}

// Under pull, a sidecar the console answered key_replaced sends nothing more, on any
// endpoint, and a restart keeps it so.
func TestAKeyReplacedPullSidecarSendsNothingMoreEvenAfterARestart(t *testing.T) {
	r := newRig(t)
	r.console.AnnounceAnswer = keyReplacedAnswer
	r.console.SetConnectorKey(r.sidecarKey())
	sc, _ := r.pullStart()
	eventually(t, "key_replaced shown", func() bool { return strings.Contains(r.shown.all(), "key_replaced") })
	time.Sleep(200 * time.Millisecond)
	n := r.console.Requests()
	time.Sleep(200 * time.Millisecond)
	if got := r.console.Requests(); got != n {
		t.Fatalf("the console took %d requests after key_replaced, %d before", got, n)
	}
	if c, _ := r.storeOpen().Connection(connID); !c.KeyEnded {
		t.Fatal("the store does not keep that the key was ended")
	}
	sc.Close()
	r.start(r.args(flags.Pull)...)
	time.Sleep(400 * time.Millisecond)
	if got := r.console.Requests(); got != n {
		t.Fatalf("the restarted sidecar sent %d requests under an ended key", got-n)
	}
}
