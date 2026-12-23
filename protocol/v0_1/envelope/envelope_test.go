// SPDX-License-Identifier: Apache-2.0

package envelope_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	"membcons.dev/connector/pairing"
	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/connectapi"
	"membcons.dev/connector/protocol/v0_1/envelope"
	"membcons.dev/connector/sign"
)

const connection = "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"

var (
	consoleKey   = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	connectorKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	clock        = time.Unix(1_800_000_000, 0)
)

// service counts what reaches it. It fills in none of the answer's envelope.
type service struct {
	connectapi.UnimplementedService
	applies, forgets, pairs atomic.Int32
	// feedOp and readOp are the `op` the Feed and FullRead handlers set, "" for none.
	feedOp, readOp string
}

func (s *service) Feed(context.Context, *connect.Request[v0_1.Feed]) (*connect.Response[v0_1.FeedItems], error) {
	return connect.NewResponse(&v0_1.FeedItems{Op: s.feedOp}), nil
}

func (s *service) FeedAnswer(context.Context, *connect.Request[v0_1.FeedAnswer]) (*connect.Response[v0_1.FeedAnswerResult], error) {
	return connect.NewResponse(&v0_1.FeedAnswerResult{}), nil
}

func (s *service) FullRead(context.Context, *connect.Request[v0_1.FullRead]) (*connect.Response[v0_1.FullReadPage], error) {
	return connect.NewResponse(&v0_1.FullReadPage{Op: s.readOp}), nil
}

func (s *service) Apply(_ context.Context, r *connect.Request[v0_1.Apply]) (*connect.Response[v0_1.ApplyResult], error) {
	s.applies.Add(1)
	return connect.NewResponse(&v0_1.ApplyResult{
		Outcome:           "applied",
		Recipient:         r.Msg.GetRecord().GetRecipient(),
		AppliedGeneration: r.Msg.GetRecord().GetGeneration(),
	}), nil
}

func (s *service) Forget(context.Context, *connect.Request[v0_1.Forget]) (*connect.Response[v0_1.ForgetResult], error) {
	s.forgets.Add(1)
	return connect.NewResponse(&v0_1.ForgetResult{Outcome: "forgotten"}), nil
}

func (s *service) Pair(context.Context, *connect.Request[v0_1.Pair]) (*connect.Response[v0_1.PairResult], error) {
	s.pairs.Add(1)
	return connect.NewResponse(&v0_1.PairResult{Outcome: "no_code"}), nil
}

func config() envelope.Config {
	return envelope.Config{
		ConnectionID: connection,
		Keys:         func() sign.Keys { return sign.Keys{consoleKey.Public().(ed25519.PublicKey)} },
		SigningKeys:  func() []ed25519.PrivateKey { return []ed25519.PrivateKey{connectorKey} },
		Now:          func() time.Time { return clock },
	}
}

func server(t *testing.T) (*httptest.Server, *service) {
	t.Helper()
	return serverWith(t, config())
}

func serverWith(t *testing.T, cfg envelope.Config) (*httptest.Server, *service) {
	t.Helper()
	svc := &service{}
	mux := http.NewServeMux()
	envelope.Mount(mux, cfg, svc)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, svc
}

func applyBody(over map[string]string) string {
	f := map[string]string{
		"protocol_version": `"0.1"`,
		"connection_id":    `"` + connection + `"`,
		"op":               `"apply"`,
	}
	for k, v := range over {
		if v == "" {
			delete(f, k)
		} else {
			f[k] = v
		}
	}
	var parts []string
	for k, v := range f {
		parts = append(parts, fmt.Sprintf("%q:%s", k, v))
	}
	return `{` + strings.Join(parts, ",") + `,"record":{"recipient":{"kind":"person","id":"p1"},"generation":"4","entitlements":[]}}`
}

type request struct {
	path        string
	body        string
	id          string
	contentType string
	key         ed25519.PrivateKey
	at          time.Time
	gzipBody    bool
	// stored writes the gzip body with no compression, so that it is longer coded than
	// decoded.
	stored bool
	// hollow writes empty stored blocks before the body until the coded body is at least
	// this long.
	hollow   int
	unsigned bool
}

func (r request) do(t *testing.T, srv *httptest.Server) *http.Response {
	t.Helper()
	if r.id == "" {
		r.id = "msg_1"
	}
	if r.contentType == "" {
		r.contentType = "application/json"
	}
	if r.key == nil {
		r.key = consoleKey
	}
	if r.at.IsZero() {
		r.at = clock
	}
	wire := []byte(r.body)
	if r.gzipBody {
		var b bytes.Buffer
		level := gzip.DefaultCompression
		if r.stored {
			level = gzip.NoCompression
		}
		zw, _ := gzip.NewWriterLevel(&b, level)
		for b.Len() < r.hollow {
			_ = zw.Flush()
		}
		_, _ = zw.Write(wire)
		_ = zw.Close()
		wire = b.Bytes()
	}
	req, err := http.NewRequest(http.MethodPost, srv.URL+r.path, bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", r.contentType)
	if r.gzipBody {
		req.Header.Set("Content-Encoding", "gzip")
	}
	if !r.unsigned {
		h, err := sign.SignMessage([]ed25519.PrivateKey{r.key}, connection, r.id, r.at, []byte(r.body))
		if err != nil && strings.Contains(r.id, ".") {
			// The signer refuses an identifier outside its shape, so sign the string
			// a malicious sender would.
			ts := sign.Timestamp(r.at)
			d := sign.Digest(connection, r.id, ts, []byte(r.body))
			h = sign.Headers{ID: r.id, Timestamp: ts, Signature: sign.Entry(ed25519.Sign(r.key, d[:]))}
		} else if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("webhook-id", h.ID)
		req.Header.Set("webhook-timestamp", h.Timestamp)
		req.Header.Set("webhook-signature", h.Signature)
	}
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func readAll(t *testing.T, res *http.Response) []byte {
	t.Helper()
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func answers() envelope.Answers {
	return envelope.Answers{
		ConnectionID: connection,
		Keys:         func() sign.Keys { return sign.Keys{connectorKey.Public().(ed25519.PublicKey)} },
		Now:          func() time.Time { return clock },
	}
}

func TestAnApplyIsAnsweredSignedAndNamesItsRequest(t *testing.T) {
	srv, svc := server(t)
	res := request{path: v0_1.PathApply, body: applyBody(nil), id: "msg_apply"}.do(t, srv)
	body := readAll(t, res)
	if res.StatusCode != 200 || svc.applies.Load() != 1 {
		t.Fatalf("status %d, handler calls %d: %s", res.StatusCode, svc.applies.Load(), body)
	}
	got, err := answers().Verify("apply", "msg_apply", res.Header, body)
	if err != nil {
		t.Fatalf("the answer does not verify: %v\n%s", err, body)
	}
	for _, want := range []string{`"op":"apply_result"`, `"in_reply_to":"msg_apply"`, `"protocol_version":"0.1"`, `"connection_id":"` + connection + `"`} {
		if !strings.Contains(string(got), want) {
			t.Errorf("the answer lacks %s: %s", want, got)
		}
	}
}

func TestARepeatedWebhookIDIsAnsweredAgainWithAFreshSignature(t *testing.T) {
	srv, svc := server(t)
	var ids []string
	for i := 0; i < 2; i++ {
		res := request{path: v0_1.PathApply, body: applyBody(nil), id: "msg_same"}.do(t, srv)
		body := readAll(t, res)
		if res.StatusCode != 200 {
			t.Fatalf("attempt %d: status %d: %s", i, res.StatusCode, body)
		}
		if _, err := answers().Verify("apply", "msg_same", res.Header, body); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, res.Header.Get("webhook-id"))
	}
	if svc.applies.Load() != 2 {
		t.Fatalf("the handler ran %d times, not 2", svc.applies.Load())
	}
	if ids[0] == ids[1] {
		t.Fatal("the two answers carry the same webhook-id: a signed answer was kept")
	}
}

func TestARequestTheChecksRefuseReachesNoHandler(t *testing.T) {
	cases := []struct {
		name string
		req  request
		want int
	}{
		{"an apply body posted to the forget endpoint", request{path: v0_1.PathForget, body: applyBody(nil)}, 400},
		// A body that names another connection names one the receiver holds no key for.
		{"another connection", request{path: v0_1.PathApply, body: applyBody(map[string]string{"connection_id": `"1c9d8b25-6e4f-4071-8b2c-3d5e7f901b23"`})}, 401},
		{"an upper-cased connection", request{path: v0_1.PathApply, body: applyBody(map[string]string{"connection_id": `"` + strings.ToUpper(connection) + `"`})}, 401},
		{"a missing operation", request{path: v0_1.PathApply, body: applyBody(map[string]string{"op": ""})}, 400},
		{"an unknown operation", request{path: v0_1.PathApply, body: applyBody(map[string]string{"op": `"reserved_value"`})}, 400},
		{"a null operation", request{path: v0_1.PathApply, body: applyBody(map[string]string{"op": `null`})}, 400},
		{"another endpoint's operation", request{path: v0_1.PathApply, body: applyBody(map[string]string{"op": `"read_back"`})}, 400},
		{"an answer's operation", request{path: v0_1.PathApply, body: applyBody(map[string]string{"op": `"apply_result"`})}, 400},
		{"another major", request{path: v0_1.PathApply, body: applyBody(map[string]string{"protocol_version": `"1.0"`})}, 400},
		{"another 0.y, which is another major", request{path: v0_1.PathApply, body: applyBody(map[string]string{"protocol_version": `"0.2"`})}, 400},
		{"a missing version", request{path: v0_1.PathApply, body: applyBody(map[string]string{"protocol_version": ""})}, 400},
		{"no signature", request{path: v0_1.PathApply, body: applyBody(nil), unsigned: true}, 401},
		{"a stale timestamp", request{path: v0_1.PathApply, body: applyBody(nil), at: clock.Add(-6 * time.Minute)}, 401},
		{"another key", request{path: v0_1.PathApply, body: applyBody(nil), key: connectorKey}, 401},
		{"a webhook-id with a full stop", request{path: v0_1.PathApply, body: applyBody(nil), id: "msg.1"}, 401},
		// The headers are checked first, then the body is read, then the signature.
		{"no JSON object, unsigned", request{path: v0_1.PathApply, body: `[1, 2]`, unsigned: true}, 401},
		{"no JSON object, signed", request{path: v0_1.PathApply, body: `[1, 2]`}, 400},
		{"no JSON object, with a bad signature", request{path: v0_1.PathApply, body: `[1, 2]`, key: connectorKey}, 400},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv, svc := server(t)
			res := c.req.do(t, srv)
			body := readAll(t, res)
			if res.StatusCode != c.want {
				t.Fatalf("status %d, want %d: %s", res.StatusCode, c.want, body)
			}
			// Every 401 carries a challenge (RFC 9110, section 15.5.2), and no other
			// refusal does.
			if got := res.Header.Get("WWW-Authenticate"); (got == envelope.Challenge) != (c.want == 401) || (got != "" && got != "Webhook-Signature") {
				t.Fatalf("status %d with WWW-Authenticate %q", res.StatusCode, got)
			}
			if code := map[int]string{400: "invalid_argument", 401: "unauthenticated"}[c.want]; !strings.Contains(string(body), `"code":"`+code+`"`) {
				t.Fatalf("status %d with the body %s", res.StatusCode, body)
			}
			if svc.applies.Load()+svc.forgets.Load() != 0 {
				t.Fatal("a handler ran")
			}
			for _, outcome := range []string{`"outcome"`, `"applied"`, `"forgotten"`} {
				if strings.Contains(string(body), outcome) {
					t.Fatalf("a refusal carries an outcome: %s", body)
				}
			}
		})
	}
}

func TestAMinorOfTheSameMajorIsNotRefusedForItsVersionAlone(t *testing.T) {
	// 0.1 is its own major, so the one body that is spoken is 0.1 itself.
	srv, svc := server(t)
	res := request{path: v0_1.PathApply, body: applyBody(map[string]string{"protocol_version": `"0.1"`})}.do(t, srv)
	readAll(t, res)
	if res.StatusCode != 200 || svc.applies.Load() != 1 {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestARequestOfGRPCIsAnswered415AndReachesNoHandler(t *testing.T) {
	for _, ct := range []string{"application/grpc+proto", "application/grpc", "application/grpc-web+proto", "Application/GRPC+proto"} {
		t.Run(ct, func(t *testing.T) {
			srv, svc := server(t)
			res := request{path: v0_1.PathApply, body: applyBody(nil), contentType: ct}.do(t, srv)
			readAll(t, res)
			if res.StatusCode != http.StatusUnsupportedMediaType || svc.applies.Load() != 0 {
				t.Fatalf("status %d, handler calls %d", res.StatusCode, svc.applies.Load())
			}
		})
	}
}

func TestAnAnswerNamingAnotherRequestIsRefused(t *testing.T) {
	srv, _ := server(t)
	res := request{path: v0_1.PathApply, body: applyBody(nil), id: "msg_a"}.do(t, srv)
	body := readAll(t, res)
	if _, err := answers().Verify("apply", "msg_b", res.Header, body); !errors.Is(err, envelope.ErrInReplyTo) {
		t.Fatalf("an answer to msg_a was taken for the answer to msg_b: %v", err)
	}
}

func TestAnAnswerOfAnotherOperationOrConnectionIsRefused(t *testing.T) {
	srv, _ := server(t)
	res := request{path: v0_1.PathApply, body: applyBody(nil), id: "msg_a"}.do(t, srv)
	body := readAll(t, res)
	if _, err := answers().Verify("forget", "msg_a", res.Header, body); !errors.Is(err, envelope.ErrOperation) {
		t.Fatalf("an apply answer was taken for a forget answer: %v", err)
	}
	other := answers()
	other.ConnectionID = "1c9d8b25-6e4f-4071-8b2c-3d5e7f901b23"
	if _, err := other.Verify("apply", "msg_a", res.Header, body); err == nil {
		t.Fatal("an answer was taken under another connection")
	}
}

func TestAGzippedAnswerThroughAProxyVerifiesOverTheUncodedBytes(t *testing.T) {
	srv, _ := server(t)
	res := request{path: v0_1.PathApply, body: applyBody(nil), id: "msg_gz"}.do(t, srv)
	body := readAll(t, res)
	if res.Header.Get("Content-Encoding") != "" {
		t.Fatal("the handler coded its answer")
	}
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = zw.Write(body)
	_ = zw.Close()
	h := res.Header.Clone()
	h.Set("Content-Encoding", "gzip")
	got, err := answers().Verify("apply", "msg_gz", h, b.Bytes())
	if err != nil {
		t.Fatalf("a gzipped answer does not verify: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatal("the decoded bytes are not the signed bytes")
	}
	// A signature over the coded bytes is no signature of the answer.
	h.Del("Content-Encoding")
	if _, err := answers().Verify("apply", "msg_gz", h, b.Bytes()); err == nil {
		t.Fatal("coded bytes were taken for the answer")
	}
}

func TestAnAnswerIsNotCompressedWhenTheCallerAsksForGzip(t *testing.T) {
	srv, _ := server(t)
	payload := applyBody(nil)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+v0_1.PathApply, strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept-Encoding", "gzip")
	h, err := sign.SignMessage([]ed25519.PrivateKey{consoleKey}, connection, "msg_ae", clock, []byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("webhook-id", h.ID)
	req.Header.Set("webhook-timestamp", h.Timestamp)
	req.Header.Set("webhook-signature", h.Signature)
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readAll(t, res)
	if res.Header.Get("Content-Encoding") != "" {
		t.Fatalf("the answer is coded: %q", res.Header.Get("Content-Encoding"))
	}
	if _, err := answers().Verify("apply", "msg_ae", res.Header, body); err != nil {
		t.Fatal(err)
	}
}

// tooLarge says whether an answer is the refusal of a body above the bound: HTTP status
// 413 and a Connect error whose code is resource_exhausted.
func tooLarge(res *http.Response, body []byte) bool {
	return res.StatusCode == http.StatusRequestEntityTooLarge && strings.Contains(string(body), `"code":"resource_exhausted"`)
}

// paddedApply is an apply body of exactly n bytes: white space after its opening brace.
func paddedApply(t *testing.T, n int) string {
	t.Helper()
	b := applyBody(nil)
	if n < len(b) {
		t.Fatalf("an apply body is %d bytes", len(b))
	}
	return "{" + strings.Repeat(" ", n-len(b)) + b[1:]
}

// A body of exactly 1 MiB is taken, and one byte more is answered 413 with the Connect
// code resource_exhausted and reaches no handler.
func TestABodyOfExactly1MiBIsTakenAndOneByteMoreIsAnswered413(t *testing.T) {
	srv, svc := server(t)
	res := request{path: v0_1.PathApply, body: paddedApply(t, 1048576)}.do(t, srv)
	body := readAll(t, res)
	if res.StatusCode != 200 || svc.applies.Load() != 1 {
		t.Fatalf("a body of exactly 1 MiB: status %d: %.300s", res.StatusCode, body)
	}
	res = request{path: v0_1.PathApply, body: paddedApply(t, 1048577)}.do(t, srv)
	body = readAll(t, res)
	if !tooLarge(res, body) || svc.applies.Load() != 1 {
		t.Fatalf("a body one byte longer: status %d: %.300s", res.StatusCode, body)
	}
}

// The headers are checked before the body is read: a body above the bound whose headers
// are missing or whose timestamp is stale is answered 401, not 413.
func TestABodyAboveTheBoundWithFailingHeadersIsAnswered401(t *testing.T) {
	for name, r := range map[string]request{
		"unsigned":          {path: v0_1.PathApply, body: paddedApply(t, 1048577), unsigned: true},
		"a stale timestamp": {path: v0_1.PathApply, body: paddedApply(t, 1048577), at: clock.Add(-6 * time.Minute)},
	} {
		t.Run(name, func(t *testing.T) {
			srv, _ := server(t)
			res := r.do(t, srv)
			body := readAll(t, res)
			if res.StatusCode != http.StatusUnauthorized || res.Header.Get("WWW-Authenticate") != envelope.Challenge {
				t.Fatalf("status %d: %.200s", res.StatusCode, body)
			}
		})
	}
}

// A gzip body of a few KiB that decodes past the bound is answered 413 before it is
// verified, as a body that passes the bound as sent is.
func TestARequestThatDecodesPastTheBoundIsAnswered413BeforeItIsVerified(t *testing.T) {
	srv, svc := server(t)
	r := request{path: v0_1.PathApply, body: strings.Repeat(" ", 4*sign.MaxBodyBytes), gzipBody: true}
	res := r.do(t, srv)
	body := readAll(t, res)
	if !tooLarge(res, body) || svc.applies.Load() != 0 {
		t.Fatalf("status %d: %s", res.StatusCode, body)
	}
	if n := res.Request.ContentLength; n > 16<<10 {
		t.Fatalf("the coded body sent is %d bytes, not a few KiB", n)
	}
}

// The bound counts the decoded bytes, whatever the coded size: a body of exactly 1 MiB
// written in gzip with no compression, longer than 1 MiB as sent, is taken, and one byte
// more is answered 413.
func TestTheBoundCountsTheDecodedBytesOfACodedRequest(t *testing.T) {
	srv, svc := server(t)
	r := request{path: v0_1.PathApply, body: paddedApply(t, sign.MaxBodyBytes), gzipBody: true, stored: true}
	res := r.do(t, srv)
	body := readAll(t, res)
	if res.StatusCode != 200 || svc.applies.Load() != 1 {
		t.Fatalf("a coded body of exactly 1 MiB: status %d: %.300s", res.StatusCode, body)
	}
	if n := res.Request.ContentLength; n <= sign.MaxBodyBytes {
		t.Fatalf("the coded body sent is %d bytes, not longer than the bound", n)
	}
	r.body = paddedApply(t, sign.MaxBodyBytes+1)
	res = r.do(t, srv)
	body = readAll(t, res)
	if !tooLarge(res, body) || svc.applies.Load() != 1 {
		t.Fatalf("a coded body one byte longer: status %d: %.300s", res.StatusCode, body)
	}
}

// A valid gzip body of about 3 MiB, empty stored blocks and then a body of exactly 1 MiB,
// is taken: no limit on the coded bytes refuses it.
func TestACodedRequestOfAnyLengthWhoseDecodedBytesAreWithinTheBoundIsTaken(t *testing.T) {
	srv, svc := server(t)
	r := request{path: v0_1.PathApply, body: paddedApply(t, sign.MaxBodyBytes), gzipBody: true, stored: true, hollow: 3 << 20}
	res := r.do(t, srv)
	body := readAll(t, res)
	if res.StatusCode != 200 || svc.applies.Load() != 1 {
		t.Fatalf("status %d: %.300s", res.StatusCode, body)
	}
	if n := res.Request.ContentLength; n < 3<<20 {
		t.Fatalf("the coded body sent is %d bytes, not 3 MiB", n)
	}
	r.body = paddedApply(t, sign.MaxBodyBytes+1)
	res = r.do(t, srv)
	body = readAll(t, res)
	if !tooLarge(res, body) || svc.applies.Load() != 1 {
		t.Fatalf("one byte more: status %d: %.300s", res.StatusCode, body)
	}
}

func TestAGzippedRequestIsDecodedBeforeItIsVerified(t *testing.T) {
	srv, svc := server(t)
	res := request{path: v0_1.PathApply, body: applyBody(nil), gzipBody: true}.do(t, srv)
	body := readAll(t, res)
	if res.StatusCode != 200 || svc.applies.Load() != 1 {
		t.Fatalf("status %d: %s", res.StatusCode, body)
	}
}

// proof32 is a proof as the specification writes it: unpadded base64url of 32 bytes.
var proof32 = base64.RawURLEncoding.EncodeToString(make([]byte, 32))

func pairBodyOf(id, callerKey, proof string) string {
	return `{"protocol_version":"0.1","connection_id":"` + id + `","op":"pair","caller_key":"` + callerKey + `","proof":"` + proof + `","console_base":"https://console.example.org"}`
}

func pairBody(callerKey string) string { return pairBodyOf(connection, callerKey, proof32) }

func TestThePairCallIsVerifiedUnderTheKeyItCarries(t *testing.T) {
	srv, svc := server(t)
	fresh := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	body := pairBody(sign.EncodeKey(fresh.Public().(ed25519.PublicKey)))
	res := request{path: v0_1.PathPair, body: body, key: fresh}.do(t, srv)
	readAll(t, res)
	if res.StatusCode != 200 || svc.pairs.Load() != 1 {
		t.Fatalf("status %d", res.StatusCode)
	}
	// A call signed by another key than the one it carries is refused.
	res = request{path: v0_1.PathPair, body: body, key: consoleKey}.do(t, srv)
	readAll(t, res)
	if res.StatusCode != 401 || svc.pairs.Load() != 1 {
		t.Fatalf("a pair signed by another key: status %d", res.StatusCode)
	}
}

// pullConsoleConfig is the configuration of a console that receives a pull connector's
// `pair`, which carries no console_base.
func pullConsoleConfig() envelope.Config {
	cfg := config()
	cfg.PullConsole = true
	return cfg
}

func TestAPairOnThePullRouteNamingAnotherConnectionThanThePathIsAnsweredNoCode(t *testing.T) {
	srv, svc := serverWith(t, pullConsoleConfig())
	fresh := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	key := sign.EncodeKey(fresh.Public().(ed25519.PublicKey))
	const other = "1c9d8b25-6e4f-4071-8b2c-3d5e7f901b23"
	res := request{path: v0_1.PairPath(other), body: pairBody(key), key: fresh, id: "msg_np"}.do(t, srv)
	answer := readAll(t, res)
	if res.StatusCode != 200 || svc.pairs.Load() != 0 {
		t.Fatalf("status %d, handler calls %d: %s", res.StatusCode, svc.pairs.Load(), answer)
	}
	if !strings.Contains(string(answer), `"outcome":"no_code"`) || strings.Contains(string(answer), "answer_proof") {
		t.Fatalf("not a bare no_code: %s", answer)
	}
	// The same call on the path of its own connection reaches the handler.
	res = request{path: v0_1.PairPath(connection), body: pairBody(key), key: fresh}.do(t, srv)
	readAll(t, res)
	if res.StatusCode != 200 || svc.pairs.Load() != 1 {
		t.Fatalf("status %d, handler calls %d", res.StatusCode, svc.pairs.Load())
	}
	// A body whose identifier is malformed stays a 400 with no body on the path.
	res = request{path: v0_1.PairPath(other), body: pairBodyOf("not-a-connection", key, proof32)}.do(t, srv)
	if got := readAll(t, res); res.StatusCode != 400 || len(got) != 0 {
		t.Fatalf("status %d, body %q", res.StatusCode, got)
	}
}

func TestAPairOnThePushRouteTakesTheIdentifierFromTheCall(t *testing.T) {
	cfg := config()
	cfg.ConnectionID = ""
	cfg.Keys = nil
	srv, svc := serverWith(t, cfg)
	fresh := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	res := request{path: v0_1.PathPair, body: pairBody(sign.EncodeKey(fresh.Public().(ed25519.PublicKey))), key: fresh}.do(t, srv)
	readAll(t, res)
	if res.StatusCode != 200 || svc.pairs.Load() != 1 {
		t.Fatalf("status %d, handler calls %d", res.StatusCode, svc.pairs.Load())
	}
}

func TestAnUnpairedConnectorAcceptsItsFirstPairUnderTheIdentifierTheCallCarries(t *testing.T) {
	cfg := config()
	cfg.ConnectionID = ""
	cfg.Keys = nil
	srv, svc := serverWith(t, cfg)
	fresh := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	body := pairBody(sign.EncodeKey(fresh.Public().(ed25519.PublicKey)))
	res := request{path: v0_1.PathPair, body: body, key: fresh, id: "msg_pair"}.do(t, srv)
	answer := readAll(t, res)
	if res.StatusCode != 200 || svc.pairs.Load() != 1 {
		t.Fatalf("status %d, handler calls %d: %s", res.StatusCode, svc.pairs.Load(), answer)
	}
	// The answer is signed and named under the call's identifier, not the empty one.
	got, err := answers().Verify("pair", "msg_pair", res.Header, answer)
	if err != nil {
		t.Fatalf("the answer does not verify under the call's identifier: %v\n%s", err, answer)
	}
	if !strings.Contains(string(got), `"connection_id":"`+connection+`"`) {
		t.Fatalf("the answer names another identifier: %s", got)
	}
	// Every other call is refused until the connector holds an identifier.
	res = request{path: v0_1.PathApply, body: applyBody(nil)}.do(t, srv)
	readAll(t, res)
	if res.StatusCode != 401 || svc.applies.Load() != 0 {
		t.Fatalf("an apply to an unpaired connector: status %d", res.StatusCode)
	}
}

func TestAMalformedPairIsRefusedWithNoBodyAndReachesNoHandler(t *testing.T) {
	srv, svc := server(t)
	good := sign.EncodeKey(consoleKey.Public().(ed25519.PublicKey))
	cases := map[string]string{
		"an empty key":                  pairBodyOf(connection, "", proof32),
		"a short key":                   pairBodyOf(connection, "short", proof32),
		"a key of 31 bytes":             pairBodyOf(connection, sign.EncodeKey(make([]byte, 31)), proof32),
		"an upper-case identifier":      pairBodyOf(strings.ToUpper(connection), good, proof32),
		"an identifier with no hyphens": pairBodyOf(strings.ReplaceAll(connection, "-", ""), good, proof32),
		"an identifier that is no UUID": pairBodyOf("not-a-connection", good, proof32),
		"a proof of 31 bytes":           pairBodyOf(connection, good, base64.RawURLEncoding.EncodeToString(make([]byte, 31))),
		"a padded proof":                pairBodyOf(connection, good, base64.StdEncoding.EncodeToString(make([]byte, 32))),
		"a proof that is no string":     strings.Replace(pairBodyOf(connection, good, proof32), `"`+proof32+`"`, `7`, 1),
		"a missing proof":               strings.Replace(pairBodyOf(connection, good, proof32), `"proof":"`+proof32+`",`, ``, 1),
		// Only the snake_case names are read (spec/json-spelling.md), so a pair that
		// writes its identifier and key in lowerCamelCase carries neither.
		"lowerCamelCase names": strings.NewReplacer(`"connection_id"`, `"connectionId"`, `"caller_key"`, `"callerKey"`).
			Replace(pairBodyOf(connection, good, proof32)),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			res := request{path: v0_1.PathPair, body: body}.do(t, srv)
			got := readAll(t, res)
			if res.StatusCode != 400 || len(got) != 0 || svc.pairs.Load() != 0 {
				t.Fatalf("status %d, body %q, handler calls %d", res.StatusCode, got, svc.pairs.Load())
			}
		})
	}
}

func plainBody(op string) string {
	return `{"protocol_version":"0.1","connection_id":"` + connection + `","op":"` + op + `"}`
}

func TestAPositionLostAnswerKeepsItsOpAndVerifiesInBothDirections(t *testing.T) {
	cases := []struct {
		name, path, op string
		set            func(*service, string)
	}{
		{"feed", v0_1.PathFeed, "feed", func(s *service, op string) { s.feedOp = op }},
		{"full_read", v0_1.PathRecords, "full_read", func(s *service, op string) { s.readOp = op }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for handlerOp, want := range map[string]string{
				"":              map[string]string{"feed": "feed_items", "full_read": "full_read_page"}[c.op],
				"position_lost": "position_lost",
			} {
				srv, svc := server(t)
				c.set(svc, handlerOp)
				res := request{path: c.path, body: plainBody(c.op), id: "msg_p"}.do(t, srv)
				body := readAll(t, res)
				if res.StatusCode != 200 {
					t.Fatalf("handler op %q: status %d: %s", handlerOp, res.StatusCode, body)
				}
				got, op, err := answers().VerifyAnswer(c.op, "msg_p", res.Header, body)
				if err != nil || op != want || !strings.Contains(string(got), `"op":"`+want+`"`) {
					t.Fatalf("handler op %q: op %q, err %v, want op %q: %s", handlerOp, op, err, want, body)
				}
				if _, err := answers().Verify(c.op, "msg_p", res.Header, body); err != nil {
					t.Fatalf("Verify refuses the %q answer: %v", want, err)
				}
			}
		})
	}
}

func TestAPositionLostAnswerIsNoAnswerToAnotherOperation(t *testing.T) {
	srv, svc := server(t)
	svc.feedOp = "position_lost"
	res := request{path: v0_1.PathFeed, body: plainBody("feed"), id: "msg_p"}.do(t, srv)
	body := readAll(t, res)
	for _, op := range []string{"apply", "read_back", "forget", "announce", "feed_answer"} {
		if _, err := answers().Verify(op, "msg_p", res.Header, body); !errors.Is(err, envelope.ErrOperation) {
			t.Errorf("a position_lost answer was taken for the answer to %s: %v", op, err)
		}
	}
}

func TestAHandlerOpOutsideTheEndpointsAnswersIsAnErrorAndSignsNothing(t *testing.T) {
	srv, svc := server(t)
	svc.feedOp = "apply_result"
	res := request{path: v0_1.PathFeed, body: plainBody("feed")}.do(t, srv)
	body := readAll(t, res)
	if res.StatusCode != 500 || res.Header.Get("webhook-signature") != "" || strings.Contains(string(body), "apply_result") {
		t.Fatalf("status %d, signature %q: %s", res.StatusCode, res.Header.Get("webhook-signature"), body)
	}
}

func TestEveryRouteIsGuardedBeforeItsHandler(t *testing.T) {
	// Mount panics for a route the package has no checks for, so a new route cannot
	// be served unguarded; each existing one refuses an unsigned request.
	svc := &service{}
	routes := envelope.Routes(config(), svc)
	if len(routes) != len(connectapi.Routes(svc)) {
		t.Fatalf("%d routes", len(routes))
	}
	mux := http.NewServeMux()
	for _, r := range routes {
		mux.Handle(r.Pattern, r.Handler)
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	for _, r := range routes {
		_, path, _ := strings.Cut(r.Pattern, " ")
		t.Run(path, func(t *testing.T) {
			res := request{path: path, body: pairBody(sign.EncodeKey(consoleKey.Public().(ed25519.PublicKey))), unsigned: true}.do(t, srv)
			body := readAll(t, res)
			if res.StatusCode != 401 {
				t.Fatalf("an unsigned request: status %d: %s", res.StatusCode, body)
			}
		})
	}
	if svc.applies.Load()+svc.forgets.Load()+svc.pairs.Load() != 0 {
		t.Fatal("a handler ran")
	}
}

// answerOf makes a real answer, signed by the connector, to the request msg_v.
func answerOf(t *testing.T) (http.Header, []byte) {
	t.Helper()
	srv, _ := server(t)
	res := request{path: v0_1.PathApply, body: applyBody(nil), id: "msg_v"}.do(t, srv)
	body := readAll(t, res)
	if res.StatusCode != 200 {
		t.Fatalf("status %d: %s", res.StatusCode, body)
	}
	return res.Header, body
}

func TestAnAnswerIsRefusedForItsSignature(t *testing.T) {
	h, body := answerOf(t)
	if _, err := answers().Verify("apply", "msg_v", h, body); err != nil {
		t.Fatal(err)
	}
	t.Run("a key the requester does not hold", func(t *testing.T) {
		a := answers()
		a.Keys = func() sign.Keys { return sign.Keys{consoleKey.Public().(ed25519.PublicKey)} }
		if _, err := a.Verify("apply", "msg_v", h, body); !errors.Is(err, sign.ErrSignature) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("no key", func(t *testing.T) {
		a := answers()
		a.Keys = nil
		if _, err := a.Verify("apply", "msg_v", h, body); err == nil {
			t.Fatal("an answer was taken with no key held")
		}
	})
	t.Run("an unsigned answer", func(t *testing.T) {
		u := h.Clone()
		u.Del("webhook-signature")
		if _, err := answers().Verify("apply", "msg_v", u, body); !errors.Is(err, sign.ErrUnsigned) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a changed byte", func(t *testing.T) {
		changed := bytes.Replace(body, []byte(`"applied"`), []byte(`"failed" `), 1)
		if bytes.Equal(changed, body) {
			t.Fatal("the body has no outcome to change")
		}
		if _, err := answers().Verify("apply", "msg_v", h, changed); !errors.Is(err, sign.ErrSignature) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a timestamp 301 seconds away", func(t *testing.T) {
		a := answers()
		a.Now = func() time.Time { return clock.Add(301 * time.Second) }
		if _, err := a.Verify("apply", "msg_v", h, body); !errors.Is(err, sign.ErrTimestamp) {
			t.Fatalf("got %v", err)
		}
	})
}

// droppedKey is a console key a second key's proof dropped.
var droppedKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))

func TestAMessageSignedByADroppedKeyIsAnsweredCodeProvedTwiceAndReachesNoHandler(t *testing.T) {
	v, err := pairing.NewVerifier(connectorKey, pairing.Pairing{
		ConnectionID: connection,
		Pinned:       [][]byte{consoleKey.Public().(ed25519.PublicKey)},
		Dropped:      [][]byte{droppedKey.Public().(ed25519.PublicKey)},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config()
	cfg.Gate = v.Classify
	srv, svc := serverWith(t, cfg)

	for _, c := range []struct{ path, op, answer string }{
		{v0_1.PathApply, "apply", "apply_result"},
		{v0_1.PathReadBack, "read_back", "read_back_result"},
		{v0_1.PathForget, "forget", "forget_result"},
	} {
		body := plainBody(c.op)
		if c.op == "apply" {
			body = applyBody(nil)
		}
		res := request{path: c.path, body: body, key: droppedKey, id: "msg_d"}.do(t, srv)
		got := readAll(t, res)
		if res.StatusCode != 200 {
			t.Fatalf("%s: status %d: %s", c.op, res.StatusCode, got)
		}
		decoded, err := answers().Verify(c.op, "msg_d", res.Header, got)
		if err != nil || !strings.Contains(string(decoded), `"outcome":"code_proved_twice"`) || !strings.Contains(string(decoded), `"op":"`+c.answer+`"`) {
			t.Fatalf("%s: %v: %s", c.op, err, got)
		}
	}
	if svc.applies.Load()+svc.forgets.Load() != 0 {
		t.Fatal("a handler ran for a dropped key")
	}
	// A key nobody pinned or dropped is refused with no outcome, and a pinned key still works.
	res := request{path: v0_1.PathApply, body: applyBody(nil), key: connectorKey}.do(t, srv)
	if got := readAll(t, res); res.StatusCode != 401 || strings.Contains(string(got), "code_proved_twice") {
		t.Fatalf("an unknown key: status %d: %s", res.StatusCode, got)
	}
	res = request{path: v0_1.PathApply, body: applyBody(nil)}.do(t, srv)
	readAll(t, res)
	if res.StatusCode != 200 || svc.applies.Load() != 1 {
		t.Fatalf("a pinned key: status %d", res.StatusCode)
	}
	// A dropped key's message that fails the other checks is no answer to carry out.
	res = request{path: v0_1.PathApply, body: applyBody(map[string]string{"op": `"forget"`}), key: droppedKey}.do(t, srv)
	if got := readAll(t, res); res.StatusCode != 401 || strings.Contains(string(got), "code_proved_twice") {
		t.Fatalf("status %d: %s", res.StatusCode, got)
	}
}

func TestMajor(t *testing.T) {
	for v, want := range map[string]string{"0.1": "0.1", "0.12": "0.12", "1.0": "1", "1.3": "1", "2.10": "2"} {
		if got, ok := envelope.Major(v); !ok || got != want {
			t.Errorf("Major(%q) = %q, %v; want %q", v, got, ok, want)
		}
	}
	for _, v := range []string{"", "1", "1.", ".1", "a.b", "01.1", "1.01", "1.2.3", "-1.0"} {
		if _, ok := envelope.Major(v); ok {
			t.Errorf("Major(%q) read as a version", v)
		}
	}
}

// connect-go reports a procedure by its last two path segments, so the path of the
// feed answers reaches the interceptor as `/feed/answers`; the answer still names
// its operation.
func TestFeedAnswersAreAnsweredWithTheirOperation(t *testing.T) {
	srv, _ := server(t)
	res := request{path: v0_1.PathFeedAnswers, body: plainBody("feed_answer"), id: "msg_fa"}.do(t, srv)
	body := readAll(t, res)
	got, op, err := answers().VerifyAnswer("feed_answer", "msg_fa", res.Header, body)
	if err != nil || op != "feed_answer_result" || !strings.Contains(string(got), `"op":"feed_answer_result"`) {
		t.Fatalf("op %q, err %v: %s", op, err, body)
	}
}

// A `pair` that a push connector receives, whose console_base does not have the scheme
// https, is malformed as the other members are: HTTP status 400 and no body, and the
// handler is not reached. The same holds at the pull route of a connector. A console
// under pull receives a connector's call there, which carries no console_base, and
// reaches the handler without one.
func TestAPushPairWhoseConsoleBaseIsNotHTTPSIsRefused400WithNoBody(t *testing.T) {
	srv, svc := server(t)
	fresh := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	key := sign.EncodeKey(fresh.Public().(ed25519.PublicKey))
	withBase := func(member string) string {
		return `{"protocol_version":"0.1","connection_id":"` + connection + `","op":"pair","caller_key":"` + key + `","proof":"` + proof32 + `"` + member + `}`
	}
	for name, body := range map[string]string{
		"http":              withBase(`,"console_base":"http://console.example.org"`),
		"no scheme":         withBase(`,"console_base":"console.example.org"`),
		"empty":             withBase(`,"console_base":""`),
		"absent":            withBase(``),
		"not a text":        withBase(`,"console_base":7`),
		"a trailing slash":  withBase(`,"console_base":"https://console.example.org/"`),
		"a query":           withBase(`,"console_base":"https://console.example.org?x=1"`),
		"an empty query":    withBase(`,"console_base":"https://console.example.org?"`),
		"a fragment":        withBase(`,"console_base":"https://console.example.org#f"`),
		"an empty fragment": withBase(`,"console_base":"https://console.example.org#"`),
		"a port past 65535": withBase(`,"console_base":"https://console.example.org:65536"`),
		"user information":  withBase(`,"console_base":"https://user:secret@console.example.org"`),
	} {
		res := request{path: v0_1.PathPair, body: body, key: fresh}.do(t, srv)
		if got := readAll(t, res); res.StatusCode != 400 || len(got) != 0 || svc.pairs.Load() != 0 {
			t.Errorf("%s: status %d, body %q, handler calls %d", name, res.StatusCode, got, svc.pairs.Load())
		}
	}
	res := request{path: v0_1.PathPair, body: withBase(`,"console_base":"https://console.example.org"`), key: fresh}.do(t, srv)
	readAll(t, res)
	if res.StatusCode != 200 || svc.pairs.Load() != 1 {
		t.Fatalf("an https base: status %d, handler calls %d", res.StatusCode, svc.pairs.Load())
	}
	// A connector's pair at the pull route is a push connector's pair at the wrong
	// route: it is checked as the push route's is and refused with the same bare 400.
	for name, body := range map[string]string{
		"no base":          withBase(``),
		"http":             withBase(`,"console_base":"http://console.example.org"`),
		"a trailing slash": withBase(`,"console_base":"https://console.example.org/"`),
	} {
		res := request{path: v0_1.PairPath(connection), body: body, key: fresh}.do(t, srv)
		if got := readAll(t, res); res.StatusCode != 400 || len(got) != 0 || svc.pairs.Load() != 1 {
			t.Errorf("the pull route, %s: status %d, body %q, handler calls %d", name, res.StatusCode, got, svc.pairs.Load())
		}
	}
	res = request{path: v0_1.PairPath(connection), body: withBase(`,"console_base":"https://console.example.org"`), key: fresh}.do(t, srv)
	readAll(t, res)
	if res.StatusCode != 200 || svc.pairs.Load() != 2 {
		t.Fatalf("an https base at the pull route: status %d, handler calls %d", res.StatusCode, svc.pairs.Load())
	}
	// A console under pull receives the call at that route with no base, and is not
	// refused for it.
	pullSrv, pullSvc := serverWith(t, pullConsoleConfig())
	res = request{path: v0_1.PairPath(connection), body: withBase(``), key: fresh}.do(t, pullSrv)
	readAll(t, res)
	if res.StatusCode != 200 || pullSvc.pairs.Load() != 1 {
		t.Fatalf("a pair at the pull route of a console with no console_base: status %d, handler calls %d", res.StatusCode, pullSvc.pairs.Load())
	}
}

func TestAShortConfiguredReadDeadlineEndsABodyThatStalls(t *testing.T) {
	cfg := config()
	cfg.ReadDeadline = 200 * time.Millisecond
	srv, svc := serverWith(t, cfg)

	pr, pw := io.Pipe()
	defer pw.Close()
	req, err := http.NewRequest(http.MethodPost, srv.URL+v0_1.PathApply, pr)
	if err != nil {
		t.Fatal(err)
	}
	h, err := sign.SignMessage([]ed25519.PrivateKey{consoleKey}, connection, "msg_slow", clock, []byte(applyBody(nil)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("webhook-id", h.ID)
	req.Header.Set("webhook-timestamp", h.Timestamp)
	req.Header.Set("webhook-signature", h.Signature)
	go func() { _, _ = pw.Write([]byte(`{"protocol_version":`)) }() // and then nothing

	// Were the deadline not to end the body, the sender ends it after three seconds, so
	// that the test fails and does not wait on the default deadline.
	time.AfterFunc(3*time.Second, func() { _ = pw.Close() })
	began := time.Now()
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got := readAll(t, res)
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(string(got), "the body cannot be read") {
		t.Fatalf("status %d: %s", res.StatusCode, got)
	}
	if took := time.Since(began); took > 2*time.Second {
		t.Fatalf("the body was ended after %v, not at the 200 ms deadline", took)
	}
	if svc.applies.Load() != 0 {
		t.Fatal("a handler ran for a body that did not arrive")
	}
}

// A receiver whose key was ended answers a call whose signature verifies with 503, and
// one whose signature does not verify with the 401 it gets on any receiver.
func TestAKeyEndedReceiverAnswers503OnlyToACallWhoseSignatureVerifies(t *testing.T) {
	cfg := config()
	cfg.KeyEnded = func() bool { return true }
	srv, svc := serverWith(t, cfg)
	for _, c := range []struct {
		name string
		req  request
		want int
	}{
		{"a verified call", request{path: v0_1.PathApply, body: applyBody(nil)}, 503},
		{"a call signed by another key", request{path: v0_1.PathApply, body: applyBody(nil), key: connectorKey}, 401},
		{"an unsigned call", request{path: v0_1.PathApply, body: applyBody(nil), unsigned: true}, 401},
	} {
		res := c.req.do(t, srv)
		body := readAll(t, res)
		if res.StatusCode != c.want || res.Header.Get("webhook-signature") != "" {
			t.Errorf("%s: status %d, signature %q, want %d unsigned: %s", c.name, res.StatusCode, res.Header.Get("webhook-signature"), c.want, body)
		}
		if c.want == 401 && res.Header.Get("WWW-Authenticate") != envelope.Challenge {
			t.Errorf("%s: no challenge on a 401", c.name)
		}
	}
	if n := svc.applies.Load(); n != 0 {
		t.Errorf("%d calls reached the handler of a receiver whose key was ended", n)
	}
}

// An answer that no key signs is answered 503, which the sender reads as no answer, and
// carries no signature.
func TestAnAnswerNoKeySignsIsAnswered503(t *testing.T) {
	cfg := config()
	cfg.SigningKeys = func() []ed25519.PrivateKey { return nil }
	srv, _ := serverWith(t, cfg)
	res := request{path: v0_1.PathApply, body: applyBody(nil)}.do(t, srv)
	body := readAll(t, res)
	if res.StatusCode != 503 || res.Header.Get("webhook-signature") != "" {
		t.Fatalf("status %d, signature %q: %s", res.StatusCode, res.Header.Get("webhook-signature"), body)
	}
}
