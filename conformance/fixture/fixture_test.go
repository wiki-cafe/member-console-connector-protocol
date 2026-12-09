// SPDX-License-Identifier: Apache-2.0

package fixture

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sign"
)

// The reference manifest decodes strictly, and each of its keys carries the provider's
// prefix, a holder and a kind.
func TestTheReferenceManifestDeclaresKeysWithTheProvidersPrefix(t *testing.T) {
	m := Manifest()
	if len(m.Keys) != 3 {
		t.Fatalf("%d keys", len(m.Keys))
	}
	for _, k := range m.Keys {
		if !strings.HasPrefix(k.Key, Provider+"_") || k.Recipient == "" || k.Kind == "" {
			t.Errorf("key %+v", k)
		}
	}
	if len(m.Classes) != 0 {
		t.Errorf("classes = %v, want none", m.Classes)
	}
}

func TestANewConnectorNeedsATransport(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Error("a connector with no transport was made")
	}
}

// The reference manifest is accepted by the repository's strict manifest reader, and each of its limits carries a unit.
func TestTheReferenceManifestIsAcceptedAndEveryLimitCarriesAUnit(t *testing.T) {
	if _, err := decode.Manifest([]byte(manifestJSON)); err != nil {
		t.Fatalf("the strict reading refuses the manifest: %v", err)
	}
	limits := 0
	for _, k := range Manifest().Keys {
		if k.Kind != decode.KindLimit {
			continue
		}
		limits++
		if k.Unit == "" {
			t.Errorf("the limit %s carries no unit", k.Key)
		}
	}
	if limits == 0 {
		t.Error("the manifest declares no limit")
	}
}

// postPair sends a signed `pair` to a push connector and returns the answer's status and
// body. member is the text that follows the proof in the body: a `console_base` member,
// or nothing.
func postPair(t *testing.T, c *Connector, path, member string) (int, []byte, error) {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(c.CAPEM())
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}, Timeout: 10 * time.Second}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const id = "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"
	b64 := base64.RawURLEncoding.EncodeToString
	body := []byte(`{"protocol_version":"` + v0_1.Version + `","connection_id":"` + id + `","op":"pair","caller_key":"` + b64(pub) +
		`","proof":"` + b64(make([]byte, 32)) + `"` + member + `}`)
	h, err := sign.SignMessage([]ed25519.PrivateKey{priv}, id, "msg_pair", time.Now(), body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, c.Address()+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("webhook-id", h.ID)
	req.Header.Set("webhook-timestamp", h.Timestamp)
	req.Header.Set("webhook-signature", h.Signature)
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	got, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, got, nil
}

// The connector that pairs to any console base answers a base with no scheme, as it
// answers one that is not https, by leaving it to the envelope's refusal: HTTP status
// 400 and no body, and never a failure of its own.
func TestTheFaultOfPairingToAnyConsoleBaseLeavesABaseWithNoSchemeToTheEnvelope(t *testing.T) {
	c, err := New(Options{Transport: Push, Faults: Faults{PairsToAnyConsoleBase: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, base := range []string{"", "x", "ab", "console.example.org", "://"} {
		status, got, err := postPair(t, c, v0_1.PathPair, `,"console_base":"`+base+`"`)
		if err != nil {
			t.Errorf("console_base %q: %v", base, err)
			continue
		}
		if status != http.StatusBadRequest || len(got) != 0 {
			t.Errorf("console_base %q: status %d, body %q", base, status, got)
		}
	}
}

// A `pair` sent to a push connector at the pull route, `/connectors/pair/<identifier>`,
// is refused for its console_base as one sent at the push route is: HTTP status 400 and
// no body.
func TestAPairAtThePullRouteOfAPushConnectorIsCheckedForItsConsoleBase(t *testing.T) {
	c, err := New(Options{Transport: Push})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const pullRoute = "/connectors/pair/0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"
	for name, member := range map[string]string{
		"no base": ``, "http": `,"console_base":"http://console.example.org"`, "a trailing slash": `,"console_base":"https://console.example.org/"`,
	} {
		for _, path := range []string{v0_1.PathPair, pullRoute} {
			status, got, err := postPair(t, c, path, member)
			if err != nil || status != http.StatusBadRequest || len(got) != 0 {
				t.Errorf("%s at %s: status %d, body %q, %v", name, path, status, got, err)
			}
		}
	}
}

// feedKeeperRig is a keeper over a connector that has finished its first full read.
func feedKeeperRig() (*Connector, *feedKeeper) {
	c := &Connector{}
	gen := c.beginFirstRead("conn")
	c.finishRead("conn", gen, "p0")
	return c, &feedKeeper{c: c, connection: "conn", owed: map[string]struct{}{}}
}

func applyItem(id, kind, recipient string) *v0_1.FeedItem {
	return &v0_1.FeedItem{Id: id, Op: decode.OpApply, Record: &v0_1.Record{Recipient: &v0_1.Recipient{Kind: kind, Id: recipient}}}
}

func savedPosition(c *Connector) string {
	_, p := c.feedResume("conn")
	return p
}

// An answer given up for one item of a record does not stop every later save: a later
// answered item of the same record settles it, and an item of another record does not.
func TestAGivenUpApplyItemIsSettledByALaterAnsweredItemOfItsRecordOnly(t *testing.T) {
	ctx := t.Context()
	c, k := feedKeeperRig()
	k.answered(applyItem("a1", "k", "r1"), false)
	k.afterPage(ctx, "p1")
	if got := savedPosition(c); got != "p0" {
		t.Fatalf("saved %q past an unanswered item", got)
	}
	k.answered(applyItem("b1", "k", "r2"), true)
	k.afterPage(ctx, "p2")
	if got := savedPosition(c); got != "p0" {
		t.Fatalf("saved %q after an item of another record was answered", got)
	}
	k.answered(applyItem("a2", "k", "r1"), true)
	k.afterPage(ctx, "p3")
	if got := savedPosition(c); got != "p3" {
		t.Fatalf("saved %q after a later item of the same record was answered, want p3", got)
	}
}

// A read_back or forget item is settled only by its own answer, and an item whose op the
// connector does not know is never owed.
func TestAReadBackOrForgetItemIsSettledOnlyByItsOwnAnswerAndAnUnknownOpIsNeverOwed(t *testing.T) {
	ctx := t.Context()
	c, k := feedKeeperRig()
	k.answered(&v0_1.FeedItem{Id: "r1", Op: decode.OpReadBack}, false)
	k.answered(&v0_1.FeedItem{Id: "r2", Op: decode.OpReadBack}, true)
	k.afterPage(ctx, "p1")
	if got := savedPosition(c); got != "p0" {
		t.Fatalf("saved %q though a read_back item is unanswered", got)
	}
	k.answered(&v0_1.FeedItem{Id: "r1", Op: decode.OpReadBack}, true)
	k.afterPage(ctx, "p2")
	if got := savedPosition(c); got != "p2" {
		t.Fatalf("saved %q after the read_back item was answered, want p2", got)
	}
	k.answered(&v0_1.FeedItem{Id: "f1", Op: decode.OpForget}, false)
	k.afterPage(ctx, "p3")
	if got := savedPosition(c); got != "p2" {
		t.Fatalf("saved %q though a forget item is unanswered", got)
	}
	k.answered(&v0_1.FeedItem{Id: "f1", Op: decode.OpForget}, true)
	k.answered(&v0_1.FeedItem{Id: "x1", Op: "an_op_of_a_later_minor"}, false)
	k.afterPage(ctx, "p4")
	if got := savedPosition(c); got != "p4" {
		t.Fatalf("saved %q, an item of an unknown op held the position back", got)
	}
}

// A failed or stopped full read after position_lost leaves the saved position as it was
// and blocks saving until a full read succeeds; one that succeeded saves the position its
// first page gave, or the one the feed began from while an item is owed.
func TestAFailedFullReadAfterPositionLostSavesNothingUntilOneSucceeds(t *testing.T) {
	ctx := t.Context()
	c, k := feedKeeperRig()
	failed := make(chan bool, 1)
	failed <- false
	k.read = failed
	k.afterPage(ctx, "p1")
	if got := savedPosition(c); got != "p0" {
		t.Fatalf("saved %q after a full read failed, with nothing owed", got)
	}
	gen := c.supersedeRead("conn")
	succeeded := make(chan bool, 1)
	succeeded <- true
	k.read = succeeded
	k.finishFirstRead(gen, "p2", "p1", false)
	if got := savedPosition(c); got != "p2" {
		t.Fatalf("saved %q when a full read succeeded, want the position of its first page, p2", got)
	}
	k.afterPage(ctx, "p3")
	if got := savedPosition(c); got != "p3" {
		t.Fatalf("saved %q after a full read succeeded, want p3", got)
	}
	k.answered(applyItem("a1", "k", "r1"), false)
	gen = c.supersedeRead("conn")
	k.finishFirstRead(gen, "p5", "p3", false)
	if got := savedPosition(c); got != "p3" {
		t.Fatalf("saved %q when a read succeeded past an item that is owed, want the position the feed began from, p3", got)
	}
}

// A first read that has not finished is no read to resume from, and a position saved by
// the read it replaced is gone.
func TestAnUnfinishedFirstReadIsReadAgainAndAReplacedReadSavesNothing(t *testing.T) {
	c, _ := feedKeeperRig()
	first := c.beginFirstRead("conn")
	if read, p := c.feedResume("conn"); read || p != "" {
		t.Fatalf("after a pairing began a read: finished %v, position %q", read, p)
	}
	later := c.supersedeRead("conn")
	c.finishRead("conn", later, "p9")
	c.finishRead("conn", first, "p1")
	if read, p := c.feedResume("conn"); !read || p != "p9" {
		t.Fatalf("a read a later one replaced saved: finished %v, position %q", read, p)
	}
}

// A first read that began again after position_lost gives a first page past the position
// the feed began from. Its end saves the position of the last first page when no item is
// owed, and the position the feed began from when one is.
func TestTheEndOfAFirstReadSavesNoPositionPastAnItemThatIsOwed(t *testing.T) {
	forget := &v0_1.FeedItem{Id: "f1", Op: decode.OpForget}
	for _, c := range []struct {
		name   string
		owed   bool
		answer bool
		want   string
	}{
		{"an item owed", true, false, "p0"},
		{"no item owed", false, false, "p1"},
		{"an item answered", true, true, "p1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			conn := &Connector{}
			gen := conn.beginFirstRead("conn")
			k := &feedKeeper{c: conn, connection: "conn", owed: map[string]struct{}{}}
			if c.owed {
				k.answered(forget, c.answer)
			}
			k.finishFirstRead(gen, "p1", "p0", false)
			if read, got := conn.feedResume("conn"); !read || got != c.want {
				t.Errorf("after the read: finished %v, position %q, want %q", read, got, c.want)
			}
		})
	}
}

// A first read that ended after the console refused its first request with 503 saves the
// position its feed reached with every item before it settled, whatever the first page
// gave: the feed may not have reached it, or may be partway through a page whose items
// are not settled.
func TestTheEndOfAReadRefusedBeforeItsFirstPageSavesWhatTheFeedReached(t *testing.T) {
	forget := &v0_1.FeedItem{Id: "f2", Op: decode.OpForget}
	for _, c := range []struct {
		name string
		// polls says, for each poll the feed made before the read ended, whether the item
		// it served is answered, "" when it served none.
		polls []bool
		want  string
	}{
		{"the feed reached nothing", nil, ""},
		{"a poll whose item is not answered", []bool{false}, ""},
		{"a poll whose item is answered", []bool{true}, "p1"},
		{"an answered poll and one not answered", []bool{true, false}, "p1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			conn := &Connector{}
			gen := conn.beginFirstRead("conn")
			k := &feedKeeper{c: conn, connection: "conn", owed: map[string]struct{}{}, read: make(chan bool)}
			for i, answered := range c.polls {
				k.answered(forget, answered)
				k.afterPage(context.Background(), "p"+strconv.Itoa(i+1))
			}
			k.finishFirstRead(gen, "p9", "", true)
			if read, got := conn.feedResume("conn"); !read || got != c.want {
				t.Errorf("after the read: finished %v, position %q, want %q", read, got, c.want)
			}
		})
	}
}
