// SPDX-License-Identifier: Apache-2.0

package connectapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/connectapi"
)

// stub answers every procedure with a body that names the request it answers.
type stub struct {
	connectapi.UnimplementedService
	apply func(context.Context, *connect.Request[v0_1.Apply]) (*connect.Response[v0_1.ApplyResult], error)
}

func (s stub) Apply(ctx context.Context, r *connect.Request[v0_1.Apply]) (*connect.Response[v0_1.ApplyResult], error) {
	if s.apply != nil {
		return s.apply(ctx, r)
	}
	return connect.NewResponse(&v0_1.ApplyResult{
		ProtocolVersion:   v0_1.Version,
		ConnectionId:      r.Msg.GetConnectionId(),
		Op:                "apply_result",
		InReplyTo:         r.Header().Get("webhook-id"),
		Outcome:           "applied",
		AppliedGeneration: r.Msg.GetRecord().GetGeneration(),
	}), nil
}

func (stub) Pair(_ context.Context, r *connect.Request[v0_1.Pair]) (*connect.Response[v0_1.PairResult], error) {
	return connect.NewResponse(&v0_1.PairResult{Op: "pair_result", Outcome: "paired", AnswerKey: r.Msg.GetCallerKey()}), nil
}

func (stub) Announce(context.Context, *connect.Request[v0_1.Announce]) (*connect.Response[v0_1.AnnounceResult], error) {
	return connect.NewResponse(&v0_1.AnnounceResult{Op: "announce_result", Outcome: "staged"}), nil
}

func (stub) ReadBack(context.Context, *connect.Request[v0_1.ReadBack]) (*connect.Response[v0_1.ReadBackResult], error) {
	return connect.NewResponse(&v0_1.ReadBackResult{Op: "read_back_result"}), nil
}

func (stub) Forget(context.Context, *connect.Request[v0_1.Forget]) (*connect.Response[v0_1.ForgetResult], error) {
	return connect.NewResponse(&v0_1.ForgetResult{Op: "forget_result", Outcome: "forgotten"}), nil
}

func (stub) Feed(context.Context, *connect.Request[v0_1.Feed]) (*connect.Response[v0_1.FeedItems], error) {
	return connect.NewResponse(&v0_1.FeedItems{Op: "feed_items"}), nil
}

func (stub) FeedAnswer(context.Context, *connect.Request[v0_1.FeedAnswer]) (*connect.Response[v0_1.FeedAnswerResult], error) {
	return connect.NewResponse(&v0_1.FeedAnswerResult{Op: "feed_answer_result"}), nil
}

func (stub) FullRead(context.Context, *connect.Request[v0_1.FullRead]) (*connect.Response[v0_1.FullReadPage], error) {
	return connect.NewResponse(&v0_1.FullReadPage{Op: "full_read_page", Last: true}), nil
}

func serve(t *testing.T, s stub) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	connectapi.Mount(mux, s)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func post(t *testing.T, srv *httptest.Server, path, contentType, body string, header ...string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, b
}

// Requirement "JSON over HTTP is the required binding": the eight procedures are
// served at their paths, the console's pairing path carries the identifier.
func TestEveryProcedureIsServedAtItsPath(t *testing.T) {
	srv := serve(t, stub{})
	id := "0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d"
	for _, c := range []struct{ path, op string }{
		{v0_1.PathPair, "pair_result"},
		{v0_1.PairPath(id), "pair_result"},
		{v0_1.PathManifest, "announce_result"},
		{v0_1.PathApply, "apply_result"},
		{v0_1.PathReadBack, "read_back_result"},
		{v0_1.PathForget, "forget_result"},
		{v0_1.PathFeed, "feed_items"},
		{v0_1.PathFeedAnswers, "feed_answer_result"},
		{v0_1.PathRecords, "full_read_page"},
	} {
		res, body := post(t, srv, c.path, "application/json", `{}`)
		if res.StatusCode != http.StatusOK {
			t.Errorf("%s: status %d %s", c.path, res.StatusCode, body)
			continue
		}
		var got map[string]any
		if err := json.Unmarshal(body, &got); err != nil {
			t.Errorf("%s: %v", c.path, err)
			continue
		}
		if got["op"] != c.op {
			t.Errorf("%s: op %v, want %s", c.path, got["op"], c.op)
		}
	}
}

func TestPathsAreTheDocumentedOnes(t *testing.T) {
	want := map[string]string{
		v0_1.PathPair: "/connectors/pair", v0_1.PathManifest: "/connectors/manifest",
		v0_1.PathApply: "/connectors/apply", v0_1.PathReadBack: "/connectors/read_back",
		v0_1.PathForget: "/connectors/forget", v0_1.PathFeed: "/connectors/feed",
		v0_1.PathFeedAnswers: "/connectors/feed/answers", v0_1.PathRecords: "/connectors/records",
	}
	for got, w := range want {
		if got != w {
			t.Errorf("path %q, want %q", got, w)
		}
	}
	if got := v0_1.PairPath("abc"); got != "/connectors/pair/abc" {
		t.Errorf("PairPath = %q", got)
	}
}

// The answer is written in snake_case, 64-bit integers as strings, and a
// request's unknown field is discarded.
func TestAnswerSpellingAndUnknownFieldDiscarded(t *testing.T) {
	srv := serve(t, stub{})
	res, body := post(t, srv, v0_1.PathApply, "application/json",
		`{"protocol_version": "0.1", "connection_id": "c", "op": "apply", "record": {"generation": "18", "reserved_for_tests": {"x": 1}}, "unknown_field": true}`,
		"webhook-id", "R-18")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d %s", res.StatusCode, body)
	}
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got["in_reply_to"] != "R-18" || got["applied_generation"] != "18" || got["connection_id"] != "c" {
		t.Errorf("got %s", body)
	}
	for k := range got {
		if strings.ContainsAny(k, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
			t.Errorf("field %q is not snake_case", k)
		}
	}
}

// Scenario "A number is not a value" at the decoder: a number in a closed-list
// field refuses the message.
func TestANumberInAClosedListFieldIsRefused(t *testing.T) {
	srv := serve(t, stub{})
	res, _ := post(t, srv, v0_1.PathFeedAnswers, "application/json", `{"outcome": 1}`)
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("status %d, want 400", res.StatusCode)
	}
}

// Scenario "An error answer carries no package name".
func TestAnErrorAnswerCarriesCodeAndMessageOnly(t *testing.T) {
	srv := serve(t, stub{apply: func(context.Context, *connect.Request[v0_1.Apply]) (*connect.Response[v0_1.ApplyResult], error) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("unknown kind"))
	}})
	res, body := post(t, srv, v0_1.PathApply, "application/json", `{}`)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", res.StatusCode)
	}
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if _, ok := got["code"]; !ok {
		t.Errorf("no code in %s", body)
	}
	if _, ok := got["message"]; !ok {
		t.Errorf("no message in %s", body)
	}
	if _, ok := got["details"]; ok || len(got) != 2 {
		t.Errorf("error answer holds more than code and message: %s", body)
	}
}

// The only binding is JSON over HTTP: Protobuf's binary form, gRPC and gRPC-Web
// are refused.
func TestOnlyJSONOverHTTPIsServed(t *testing.T) {
	srv := serve(t, stub{})
	for _, ct := range []string{"application/proto", "application/grpc", "application/grpc+proto", "application/grpc-web+proto", "text/plain", ""} {
		res, _ := post(t, srv, v0_1.PathApply, ct, `{}`)
		if res.StatusCode != http.StatusUnsupportedMediaType {
			t.Errorf("content type %q: status %d, want 415", ct, res.StatusCode)
		}
	}
	// A charset parameter is still JSON, and is answered in snake_case like the
	// bare content type.
	for _, ct := range []string{"application/json", "application/json; charset=utf-8"} {
		res, body := post(t, srv, v0_1.PathApply, ct, `{"connection_id": "c"}`, "webhook-id", "m1")
		if res.StatusCode != http.StatusOK {
			t.Errorf("%s: status %d", ct, res.StatusCode)
			continue
		}
		if !strings.Contains(string(body), `"in_reply_to"`) || !strings.Contains(string(body), `"connection_id"`) ||
			strings.Contains(string(body), "inReplyTo") || strings.Contains(string(body), "connectionId") {
			t.Errorf("%s: names are not snake_case: %s", ct, body)
		}
	}
}

// Scenario "The last-page mark is always written" and the manifest's empty lists,
// through the exported codec every handler uses.
func TestFieldsTheSpellingRequiresAreWritten(t *testing.T) {
	b, err := connectapi.Codec().Marshal(&v0_1.FullReadPage{Op: "full_read_page", NextCursor: "p2"})
	if err != nil || !strings.Contains(string(b), `"last":false`) {
		t.Errorf("a page that is not the last: %s %v", b, err)
	}
	b, err = connectapi.Codec().Marshal(&v0_1.Announce{Manifest: &v0_1.Manifest{ProtocolVersion: v0_1.Version, Provider: "wikifarm"}})
	if err != nil || !strings.Contains(string(b), `"classes":[]`) || !strings.Contains(string(b), `"identity":[]`) {
		t.Errorf("a manifest with empty lists: %s %v", b, err)
	}
	b, err = connectapi.Codec().Marshal(&v0_1.ApplyResult{Outcome: "unlinked"})
	if err != nil || !strings.Contains(string(b), `"applied_generation":"0"`) {
		t.Errorf("an apply answer with generation 0: %s %v", b, err)
	}
}

// Scenario "No answer carries Connect error details": a detail a service attached
// does not reach the wire.
func TestAnErrorDetailDoesNotReachTheWire(t *testing.T) {
	srv := serve(t, stub{apply: func(context.Context, *connect.Request[v0_1.Apply]) (*connect.Response[v0_1.ApplyResult], error) {
		e := connect.NewError(connect.CodeInvalidArgument, errors.New("unknown kind"))
		d, err := connect.NewErrorDetail(&v0_1.Recipient{Id: "p1"})
		if err != nil {
			return nil, err
		}
		e.AddDetail(d)
		return nil, e
	}})
	res, body := post(t, srv, v0_1.PathApply, "application/json", `{}`)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", res.StatusCode)
	}
	if strings.Contains(string(body), "details") || strings.Contains(string(body), "membcons") {
		t.Errorf("error answer: %s", body)
	}
}

// A signature covers the body's bytes before any content coding, so a response
// is never compressed by the handler.
func TestResponseIsNotCompressed(t *testing.T) {
	srv := serve(t, stub{})
	res, _ := post(t, srv, v0_1.PathApply, "application/json", `{}`, "Accept-Encoding", "gzip", "Connect-Accept-Encoding", "gzip")
	if enc := res.Header.Get("Content-Encoding"); enc != "" {
		t.Errorf("Content-Encoding %q", enc)
	}
}

// Procedures a side does not serve answer as unimplemented, and a path outside
// the protocol is not served.
func TestUnservedProcedureAndPath(t *testing.T) {
	mux := http.NewServeMux()
	connectapi.Mount(mux, connectapi.UnimplementedService{})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	if res, _ := post(t, srv, v0_1.PathApply, "application/json", `{}`); res.StatusCode != http.StatusNotImplemented {
		t.Errorf("status %d, want 501", res.StatusCode)
	}
	if res, _ := post(t, srv, "/connectors/lifecycle", "application/json", `{}`); res.StatusCode != http.StatusNotFound {
		t.Errorf("status %d, want 404", res.StatusCode)
	}
	if res, _ := post(t, srv, "/v1/connectors/apply", "application/json", `{}`); res.StatusCode != http.StatusNotFound {
		t.Errorf("a versioned path was served: %d", res.StatusCode)
	}
}

// Scenario "A receiver refuses any other spelling": the handler answers
// invalid_argument and the stub never sees the record.
func TestARequestInAnotherSpellingIsRefusedWithStatus400(t *testing.T) {
	srv := serve(t, stub{})
	for name, body := range map[string]string{
		"a generation as a number":      `{"record": {"generation": 18}}`,
		"a lowerCamelCase name":         `{"record": {"contentHash": "h", "generation": "18"}}`,
		"a name given twice":            `{"record": {"generation": "18", "generation": "18"}}`,
		"a limit with an exponent":      `{"record": {"entitlements": [{"key": "k", "limit": "1e1"}], "generation": "18"}}`,
		"a repeat in a discarded field": `{"x": {"a": 1, "a": 2}, "record": {"generation": "18"}}`,
	} {
		res, out := post(t, srv, v0_1.PathApply, "application/json", body)
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d %s", name, res.StatusCode, out)
		}
	}
}

// A fault in the manifest of an `announce` or a `pair` is the console's to answer as
// a refused manifest, so the codec does not refuse the message before the handler
// (design.md, ruling 83): the handler runs and finds no manifest in the message.
func TestAManifestOfAnotherSpellingReachesTheHandlerAsAMessage(t *testing.T) {
	srv := serve(t, stub{})
	for _, manifest := range []string{
		`{"displayName":"x"}`,
		`{"max_read_back_page":"200"}`,
		`{"provider":"p","provider":"p"}`,
	} {
		for _, path := range []string{v0_1.PathPair, v0_1.PathManifest} {
			res, body := post(t, srv, path, "application/json", `{"manifest":`+manifest+`}`)
			if res.StatusCode != http.StatusOK {
				t.Errorf("%s with %s: status %d %s", path, manifest, res.StatusCode, body)
			}
		}
	}
}

// A body past the largest a receiver reads is refused before the codec reads it.
func TestABodyPastTheLargestAReceiverReadsIsRefused(t *testing.T) {
	srv := serve(t, stub{})
	big := `{"x":"` + strings.Repeat("a", 17<<20) + `"}`
	res, _ := post(t, srv, v0_1.PathApply, "application/json", big)
	if res.StatusCode == http.StatusOK {
		t.Fatal("a body of 17 MB was read")
	}
}
