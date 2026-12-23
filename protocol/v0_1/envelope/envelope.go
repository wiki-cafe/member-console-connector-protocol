// SPDX-License-Identifier: Apache-2.0

// Package envelope makes, for protocol 0.1, the checks every endpoint makes before
// any handler runs, and signs every answer when it is sent. It exists once per
// protocol version, under the version's package, and takes the version constant it
// sends from the generated package of its own version (spec/versions.md).
//
// A receiver wraps the routes of connectapi with Routes. For each request, before
// the handler runs, it refuses:
//
//   - a request whose content type begins with `application/grpc`, with HTTP status
//     415, because connect-go's handlers also serve gRPC and gRPC-Web
//     (spec/transports.md);
//
// and then, in the order of spec/signatures.md:
//
//   - a request whose three headers are not present, whose `webhook-id` is outside its
//     shape or whose timestamp is outside the tolerance, before its body is read;
//   - a body longer than sign.MaxBodyBytes once any content coding is removed, with
//     HTTP status 413 and the Connect code `resource_exhausted`, read no further than
//     one byte past the bound;
//   - a body that is not one JSON object, with HTTP status 400 and `invalid_argument`,
//     and one that names another connection than the receiver's;
//   - a request with no signature that verifies under a key the receiver holds for
//     the connection, over the decoded body. A receiver that gives Config a Gate
//     answers a request signed by a console key it dropped with `code_proved_twice`
//     instead, and runs no handler;
//   - a body whose `op` is missing, unknown or not the operation of the endpoint it
//     arrived at, or whose `protocol_version` names another major than this version's,
//     with HTTP status 400 and `invalid_argument`.
//
// A refusal of the headers, the connection or the signature is HTTP status 401, the
// Connect code `unauthenticated` and the header `WWW-Authenticate: Webhook-Signature`. A
// refusal never ends a key (spec/signatures.md): the package refuses the message and
// changes nothing it holds.
//
// A console that receives a pull connector's `pair` at `/connectors/pair/<identifier>`
// must set Config.PullConsole. That call carries no `console_base`, and a receiver
// that leaves the field unset is a connector and refuses it as malformed.
//
// It does not refuse a request whose `webhook-id` it has seen: a repeated request is
// answered again. It signs each answer as it sends it, with a fresh `webhook-id` and
// timestamp, and stores no signed bytes. The caller that sent a request checks the
// answer with Answers.Verify.
package envelope

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"membcons.dev/connector/internal/canonical"
	"membcons.dev/connector/pairing"
	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/connectapi"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sign"
)

// Version is the protocol version the package sends and speaks.
const Version = v0_1.Version

// The refusals of a message's checks. A request refused for one of them is answered
// with a Connect error and no outcome of the answer vocabulary.
var (
	ErrBody       = errors.New("envelope: the body is not a JSON object")
	ErrConnection = errors.New("envelope: the body names another connection")
	ErrOperation  = errors.New("envelope: the body's op is missing, unknown or not this endpoint's")
	ErrVersion    = errors.New("envelope: the body names another major than this version")
	ErrInReplyTo  = errors.New("envelope: the answer names another request")
)

// Major returns the major a version spells, as protocol-versions defines it: below
// 1.0 each 0.y is a major of its own, so "0.1" is major "0.1", and from 1.0 the
// major is its first number. ok is false for a spelling that is not "major.minor".
func Major(version string) (major string, ok bool) {
	a, b, found := strings.Cut(version, ".")
	if !found || !digits(a) || !digits(b) {
		return "", false
	}
	if a == "0" {
		return version, true
	}
	return a, true
}

func digits(s string) bool {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return false
	}
	_, err := strconv.ParseUint(s, 10, 32)
	return err == nil
}

// Config is what a receiver holds for one connection.
type Config struct {
	// ConnectionID is the identifier of the connection whose keys the receiver holds.
	// It may be empty while a push connector is unpaired: a `pair` is verified, and
	// answered, under the identifier it carries (spec/signatures.md), and every other
	// call is refused until the receiver holds one.
	ConnectionID string
	// Keys returns the public keys the receiver trusts for the connection. It is
	// called for each request, so a pairing that changes them takes effect at once.
	// The `pair` endpoint does not use it: that call is verified under the
	// `caller_key` it carries (spec/signatures.md).
	Keys func() sign.Keys
	// Gate is optional. It is asked about a request whose signature does not verify
	// under Keys, and when it returns pairing.GateCodeProvedTwice (the key is one a
	// second key's proof dropped) the request reaches no handler and is answered, for
	// an `apply`, a `read_back` or a `forget`, with a signed answer whose outcome is
	// `code_proved_twice`. Verifier.Classify is the usual Gate.
	Gate func(m sign.Message, now time.Time) (pairing.Gate, error)
	// SigningKeys returns the receiver's private keys for the connection: one, or two
	// during an overlap of keys, which signs each answer with an entry for each.
	SigningKeys func() []ed25519.PrivateKey
	// KeyEnded is optional. It reports that `key_replaced` ended the key the receiver
	// answers under, and that it is not paired again: a call other than `pair` whose
	// signature verifies is then answered with HTTP status 503, which the sender reads as no
	// answer (spec/signatures.md), and reaches no handler. A call whose signature does not
	// verify is refused as on any receiver, with 401.
	KeyEnded func() bool
	// Now is the receiver's clock. It defaults to time.Now.
	Now func() time.Time
	// PullConsole is set by a console that receives a pull connector's `pair` at
	// `/connectors/pair/<connection identifier>`, a call that carries no `console_base`.
	// A receiver that leaves it unset is a connector: a `pair` it receives at either
	// route is checked for a `console_base` (pairing.CheckConsoleBase) and refused
	// with HTTP status 400 and no body when the base is malformed. A console under pull
	// must set it: one that does not refuses the pull connector's `pair` at its first
	// pairing.
	PullConsole bool
	// ReadDeadline is how long the receiver gives a request's body, from the moment its
	// headers pass, and so bounds a coded stream that does not end. Zero means
	// DefaultReadDeadline, 30 seconds.
	ReadDeadline time.Duration
}

func (c Config) readDeadline() time.Duration {
	if c.ReadDeadline > 0 {
		return c.ReadDeadline
	}
	return DefaultReadDeadline
}

func (c Config) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

type endpoint struct {
	op string
	// answers are the operations an answer may name; the first is the one written
	// when the handler leaves `op` empty.
	answers []string
}

func (e endpoint) answer() string { return e.answers[0] }

func (e endpoint) allows(op string) bool {
	for _, a := range e.answers {
		if a == op {
			return true
		}
	}
	return false
}

// endpoints maps each request path to its operation and the operations of its answer.
// A feed and a full read are also answered `position_lost` (spec/transports.md).
var endpoints = map[string]endpoint{
	v0_1.PathPair:        {decode.OpPair, []string{decode.OpPairResult}},
	v0_1.PathPair + "/":  {decode.OpPair, []string{decode.OpPairResult}},
	v0_1.PathManifest:    {decode.OpAnnounce, []string{decode.OpAnnounceResult}},
	v0_1.PathApply:       {decode.OpApply, []string{decode.OpApplyResult}},
	v0_1.PathReadBack:    {decode.OpReadBack, []string{decode.OpReadBackResult}},
	v0_1.PathForget:      {decode.OpForget, []string{decode.OpForgetResult}},
	v0_1.PathFeed:        {decode.OpFeed, []string{decode.OpFeedItems, decode.OpPositionLost}},
	v0_1.PathFeedAnswers: {decode.OpFeedAnswer, []string{decode.OpFeedAnswerRes}},
	v0_1.PathRecords:     {decode.OpFullRead, []string{decode.OpFullReadPage, decode.OpPositionLost}},
}

// AnswerOp returns the operation an answer to op names, as `op` of the answer: the
// first of AnswerOps.
func AnswerOp(op string) (string, bool) {
	if ops := AnswerOps(op); len(ops) > 0 {
		return ops[0], true
	}
	return "", false
}

// AnswerOps returns every operation an answer to op may name. A `feed` and a
// `full_read` are answered by their page or by `position_lost`.
func AnswerOps(op string) []string {
	for _, e := range endpoints {
		if e.op == op {
			return append([]string(nil), e.answers...)
		}
	}
	return nil
}

// provedTwice makes the empty answer, by operation, that a Gate's `code_proved_twice`
// is written into. Only the answers that carry a push connector's outcome are here.
var provedTwice = map[string]func() proto.Message{
	decode.OpApply:    func() proto.Message { return &v0_1.ApplyResult{} },
	decode.OpReadBack: func() proto.Message { return &v0_1.ReadBackResult{} },
	decode.OpForget:   func() proto.Message { return &v0_1.ForgetResult{} },
}

// endpointOfProcedure finds the endpoint of a procedure as connect-go reports it,
// which keeps only the last two segments of a path: `/feed/answers` for
// `/connectors/feed/answers`.
func endpointOfProcedure(procedure string) (endpoint, bool) {
	if ep, ok := endpoints[procedure]; ok {
		return ep, true
	}
	for path, ep := range endpoints {
		if strings.HasSuffix(path, procedure) && strings.Count(procedure, "/") == 2 {
			return ep, true
		}
	}
	return endpoint{}, false
}

type connectionKey struct{}

// connectionOf is the identifier an answer is written under: the one the guard
// verified the request under.
func (c Config) connectionOf(ctx context.Context) string {
	if id, ok := ctx.Value(connectionKey{}).(string); ok {
		return id
	}
	return c.ConnectionID
}

// DisableCompression is the connect-go handler option that turns off response
// compression. A signature covers the bytes before any content coding, so a signing
// layer must never see compressed bytes. connectapi.Routes already applies it, and
// the option is for a handler built outside Routes.
func DisableCompression() connect.HandlerOption {
	return connect.WithCompression("gzip", nil, nil)
}

// Routes returns the routes of svc, each behind the checks of this package, and
// with the answer's `protocol_version`, `connection_id`, `op` and `in_reply_to`
// written by the package, so a handler fills in none of them. A feed or a full read
// handler may set `op` to `position_lost`, which is kept; any other `op` outside the
// endpoint's answers is a handler error. A route the package has no checks for panics.
func Routes(cfg Config, svc connectapi.Service, opts ...connect.HandlerOption) []connectapi.Route {
	opts = append([]connect.HandlerOption{DisableCompression(), connect.WithInterceptors(cfg.interceptor())}, opts...)
	routes := connectapi.Routes(svc, opts...)
	for i, r := range routes {
		_, path, _ := strings.Cut(r.Pattern, " ")
		ep, ok := endpoints[path]
		if !ok {
			// A route with no checks would be served unguarded, so it is a mistake
			// that stops the program that makes it.
			panic("envelope: no checks for the route " + r.Pattern)
		}
		routes[i].Handler = cfg.guard(ep, r.Handler)
	}
	return routes
}

// Mount registers every route of Routes on mux.
func Mount(mux *http.ServeMux, cfg Config, svc connectapi.Service, opts ...connect.HandlerOption) {
	for _, r := range Routes(cfg, svc, opts...) {
		mux.Handle(r.Pattern, r.Handler)
	}
}

// interceptor names, on each answer, the connection, the version, the operation and
// the request the answer is for.
func (c Config) interceptor() connect.Interceptor {
	return connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			res, err := next(ctx, req)
			if err != nil || res == nil {
				return res, err
			}
			msg, ok := res.Any().(proto.Message)
			if !ok {
				return res, err
			}
			m := msg.ProtoReflect()
			setString(m, "protocol_version", Version)
			setString(m, "connection_id", c.connectionOf(ctx))
			setString(m, "in_reply_to", req.Header().Get("webhook-id"))
			if ep, ok := endpointOfProcedure(req.Spec().Procedure); ok {
				switch got := getString(m, "op"); {
				case got == "":
					setString(m, "op", ep.answer())
				case !ep.allows(got):
					return nil, connect.NewError(connect.CodeInternal, errors.New("the handler's op is not an answer of this endpoint"))
				}
			}
			return res, nil
		}
	})
}

func setString(m protoreflect.Message, name string, v string) {
	fd := m.Descriptor().Fields().ByName(protoreflect.Name(name))
	if fd != nil && fd.Kind() == protoreflect.StringKind && !fd.IsList() {
		m.Set(fd, protoreflect.ValueOfString(v))
	}
}

func getString(m protoreflect.Message, name string) string {
	fd := m.Descriptor().Fields().ByName(protoreflect.Name(name))
	if fd != nil && fd.Kind() == protoreflect.StringKind && !fd.IsList() {
		return m.Get(fd).String()
	}
	return ""
}

// TooLarge is the `message` of the refusal of a body longer than sign.MaxBodyBytes.
const TooLarge = "the body is larger than 1 MiB"

// Challenge is the `WWW-Authenticate` value of every 401: a challenge with no parameter
// that names the header holding the signature (RFC 9110, section 15.5.2, requires one).
// A sender reads nothing from it.
const Challenge = "Webhook-Signature"

// DefaultReadDeadline is how long a receiver gives a request's body when Config's
// ReadDeadline is zero.
const DefaultReadDeadline = 30 * time.Second

// Refuse writes a Connect error answer: `code` and `message`, no `details` and no
// outcome. message is for whoever runs the sender, and no program parses it. A 401
// carries the challenge.
func Refuse(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", Challenge)
	}
	w.WriteHeader(status)
	b, _ := json.Marshal(map[string]string{"code": code, "message": message})
	_, _ = w.Write(b)
}

func (c Config) guard(ep endpoint, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Connect's handlers also serve gRPC and gRPC-Web; this protocol speaks JSON
		// over HTTP only, and the request reaches no handler.
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))), "application/grpc") {
			http.Error(w, "unsupported content type", http.StatusUnsupportedMediaType)
			return
		}
		// The headers are checked before the body is read, so a body above the bound whose
		// headers are missing or stale is refused for them (spec/signatures.md).
		if sign.CheckHeaders(r.Header.Get("webhook-id"), r.Header.Get("webhook-timestamp"), r.Header.Get("webhook-signature"), c.now()) != nil {
			Refuse(w, http.StatusUnauthorized, "unauthenticated", "the signature is refused")
			return
		}
		// A receiver removes any content coding as it reads, before it verifies, and stops
		// once the decoded bytes pass the bound, whatever the body's coded size. No limit
		// is set on the coded bytes, so a stream that does not end is bounded by the
		// request's read deadline.
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(c.readDeadline()))
		body, err := sign.ReadBody(r.Body, r.Header.Get("Content-Encoding"))
		switch {
		case errors.Is(err, sign.ErrTooLarge):
			Refuse(w, http.StatusRequestEntityTooLarge, "resource_exhausted", TooLarge)
			return
		case errors.Is(err, sign.ErrCoding):
			Refuse(w, http.StatusBadRequest, "invalid_argument", "the body's content coding is refused")
			return
		case err != nil:
			Refuse(w, http.StatusBadRequest, "invalid_argument", "the body cannot be read")
			return
		}
		fields, err := parseEnvelope(body)
		if err != nil {
			Refuse(w, http.StatusBadRequest, "invalid_argument", err.Error())
			return
		}
		id, keys := c.ConnectionID, sign.Keys(nil)
		if ep.op == decode.OpPair {
			// A `pair` is verified under the key and the identifier it carries, and
			// one malformed in any of them is refused at no cost: HTTP status 400 and
			// no body, before any key is stretched or checked.
			call, ok := pairCall(fields)
			if !ok {
				w.WriteHeader(pairing.MalformedStatus)
				return
			}
			pathID, onPullRoute := pairPathID(r.URL.Path)
			if !(onPullRoute && c.PullConsole) {
				// A push connector's `pair` carries the console's base, and one that
				// is not an https URL of the form the console's base has is malformed as
				// the other members are, at whichever route the connector was sent it.
				// Only a console under pull receives a call that carries none.
				base, _ := stringField(fields, "console_base")
				if pairing.CheckConsoleBase(base) != nil {
					w.WriteHeader(pairing.MalformedStatus)
					return
				}
			}
			if onPullRoute && pathID != call.ConnectionID {
				// The pull route names the receiver's connection in its path, and a
				// body of another connection is not for it: the path names no code
				// this call proves.
				c.pairNoCode(w, pathID, r.Header.Get("webhook-id"))
				return
			}
			id, keys = call.ConnectionID, sign.Keys{call.CallerKey}
		} else {
			// A body that names another connection than the receiver's names one it holds no
			// key for, and is refused as its signature would be.
			if got, ok := stringField(fields, "connection_id"); !ok || got != c.ConnectionID || c.ConnectionID == "" {
				Refuse(w, http.StatusUnauthorized, "unauthenticated", "the signature is refused")
				return
			}
			if c.Keys != nil {
				keys = c.Keys()
			}
		}
		msg := sign.Message{
			ConnectionID: id,
			WebhookID:    r.Header.Get("webhook-id"),
			Timestamp:    r.Header.Get("webhook-timestamp"),
			Signature:    r.Header.Get("webhook-signature"),
			Body:         body,
		}
		if err := keys.Verify(msg, c.now()); err != nil {
			if ep.op != decode.OpPair && c.droppedKey(w, ep, msg, fields) {
				return
			}
			Refuse(w, http.StatusUnauthorized, "unauthenticated", "the signature is refused")
			return
		}
		if ep.op != decode.OpPair && c.KeyEnded != nil && c.KeyEnded() {
			// The signature verified, so the call is the console's, and the receiver
			// signs no answer under an ended key: the call reaches no handler and is
			// met as a connector that cannot answer is.
			Refuse(w, http.StatusServiceUnavailable, "unavailable", "the key was replaced and the connector is not paired again")
			return
		}
		if err := checkFields(fields, id, ep.op); err != nil {
			Refuse(w, http.StatusBadRequest, "invalid_argument", err.Error())
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), connectionKey{}, id))
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Del("Content-Encoding")
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
		rec := &recorder{header: http.Header{}, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		c.send(w, id, rec)
	})
}

// pairCall reads a `pair` as CheckPair does: ok is false when its `connection_id` is
// not lowercase 8-4-4-4-12, or its `caller_key` or `proof` is absent or does not
// decode to 32 bytes.
func pairCall(fields map[string]json.RawMessage) (pairing.Call, bool) {
	id, ok1 := stringField(fields, "connection_id")
	key, ok2 := stringField(fields, "caller_key")
	proof, ok3 := stringField(fields, "proof")
	if !ok1 || !ok2 || !ok3 {
		return pairing.Call{}, false
	}
	call, err := pairing.CheckPair(id, key, proof)
	return call, err == nil
}

// pairPathID returns the identifier a pull `pair` names in its path,
// `/connectors/pair/<connection identifier>`, ok false on the push route or when the
// path names none.
func pairPathID(path string) (string, bool) {
	i := strings.LastIndex(path, v0_1.PathPair+"/")
	if i < 0 {
		return "", false
	}
	id := strings.Trim(path[i+len(v0_1.PathPair)+1:], "/")
	return id, id != ""
}

// pairNoCode answers a `pair` that names another connection than its path with
// `no_code`, written under the connection the path names.
func (c Config) pairNoCode(w http.ResponseWriter, id, requestID string) {
	m := &v0_1.PairResult{}
	r := m.ProtoReflect()
	setString(r, "protocol_version", Version)
	setString(r, "connection_id", id)
	setString(r, "op", decode.OpPairResult)
	setString(r, "in_reply_to", requestID)
	setString(r, "outcome", decode.PairNoCode)
	b, err := canonical.Marshal(m)
	if err != nil {
		Refuse(w, http.StatusInternalServerError, "internal", "the answer cannot be made")
		return
	}
	rec := &recorder{header: http.Header{"Content-Type": {"application/json"}}, status: http.StatusOK}
	rec.body.Write(b)
	c.send(w, id, rec)
}

// droppedKey answers a request signed by a console key a second key's proof dropped.
// It returns false, and writes nothing, when the receiver has no Gate, the gate does
// not say the key is dropped, the endpoint has no answer that carries the outcome, or
// the body fails the checks of its connection, operation and version.
func (c Config) droppedKey(w http.ResponseWriter, ep endpoint, msg sign.Message, fields map[string]json.RawMessage) bool {
	mk, ok := provedTwice[ep.op]
	if !ok || c.Gate == nil {
		return false
	}
	if g, _ := c.Gate(msg, c.now()); g != pairing.GateCodeProvedTwice {
		return false
	}
	if checkFields(fields, msg.ConnectionID, ep.op) != nil {
		return false
	}
	m := mk()
	r := m.ProtoReflect()
	setString(r, "protocol_version", Version)
	setString(r, "connection_id", msg.ConnectionID)
	setString(r, "op", ep.answer())
	setString(r, "in_reply_to", msg.WebhookID)
	setString(r, "outcome", decode.PairCodeProvedTwice)
	b, err := canonical.Marshal(m)
	if err != nil {
		Refuse(w, http.StatusInternalServerError, "internal", "the answer cannot be made")
		return true
	}
	rec := &recorder{header: http.Header{"Content-Type": {"application/json"}}, status: http.StatusOK}
	rec.body.Write(b)
	c.send(w, msg.ConnectionID, rec)
	return true
}

func parseEnvelope(body []byte) (map[string]json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil || fields == nil {
		return nil, ErrBody
	}
	return fields, nil
}

// stringField reads the member under its snake_case name, the only name a receiver
// reads (spec/json-spelling.md, "Names").
func stringField(fields map[string]json.RawMessage, name string) (string, bool) {
	var s string
	if err := json.Unmarshal(fields[name], &s); err != nil {
		return "", false
	}
	return s, true
}

// checkFields makes the checks of version, connection and operation on a body.
func checkFields(fields map[string]json.RawMessage, connectionID, op string) error {
	if id, ok := stringField(fields, "connection_id"); !ok || id != connectionID {
		return ErrConnection
	}
	if got, ok := stringField(fields, "op"); !ok || got != op {
		return ErrOperation
	}
	v, ok := stringField(fields, "protocol_version")
	if !ok {
		return ErrVersion
	}
	want, _ := Major(Version)
	if got, ok := Major(v); !ok || got != want {
		return ErrVersion
	}
	return nil
}

// recorder holds a handler's answer until it is signed.
type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header { return r.header }

func (r *recorder) WriteHeader(status int) { r.status = status }

func (r *recorder) Write(p []byte) (int, error) { return r.body.Write(p) }

func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("envelope: no randomness: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// send signs an answer as it is sent. A handler that coded its answer is decoded
// first, because a signature covers the bytes before any coding. An error answer is
// not signed: it is a refusal and carries no outcome.
func (c Config) send(w http.ResponseWriter, id string, rec *recorder) {
	body := rec.body.Bytes()
	if enc := rec.header.Get("Content-Encoding"); enc != "" {
		decoded, err := sign.DecodeBody(enc, body)
		if err != nil {
			Refuse(w, http.StatusInternalServerError, "internal", "the answer cannot be signed")
			return
		}
		body = decoded
		rec.header.Del("Content-Encoding")
		rec.header.Del("Content-Length")
	}
	for k, vs := range rec.header {
		w.Header()[k] = vs
	}
	if rec.status/100 == 2 && len(body) > 0 && c.SigningKeys != nil {
		keys := c.SigningKeys()
		if len(keys) == 0 {
			// A receiver with no key to sign under is as a connector whose key was ended:
			// the sender reads HTTP status 503 as no answer and sends the call again.
			Refuse(w, http.StatusServiceUnavailable, "unavailable", "the answer cannot be signed: no key signs it")
			return
		}
		h, err := sign.SignMessage(keys, id, newID(), c.now(), body)
		if err != nil {
			Refuse(w, http.StatusInternalServerError, "internal", "the answer cannot be signed")
			return
		}
		w.Header().Set("webhook-id", h.ID)
		w.Header().Set("webhook-timestamp", h.Timestamp)
		w.Header().Set("webhook-signature", h.Signature)
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(rec.status)
	_, _ = w.Write(body)
}

// Answers checks the answers a requester gets.
type Answers struct {
	// ConnectionID is the connection the requester speaks for.
	ConnectionID string
	// Keys returns the public keys the requester trusts for the connection.
	Keys func() sign.Keys
	// Now is the requester's clock. It defaults to time.Now.
	Now func() time.Time
}

// Verify checks an answer to the request of operation op and `webhook-id`
// requestID: the content coding is removed, a `v2a` entry verifies under a key the
// requester holds, and the body names this connection, this version's major, an
// operation that answers op (AnswerOps), and the request. It returns the body with
// its coding removed. An answer that fails a check counts as not done: the requester
// sends the request again and shows the lag. A caller that must tell `position_lost`
// from the page uses VerifyAnswer.
func (a Answers) Verify(op, requestID string, h http.Header, body []byte) ([]byte, error) {
	decoded, _, err := a.VerifyAnswer(op, requestID, h, body)
	return decoded, err
}

// VerifyAnswer is Verify that also returns the `op` the answer names, so a caller
// branches on `position_lost`: a pull connector that gets it reads every record again
// from the first page.
func (a Answers) VerifyAnswer(op, requestID string, h http.Header, body []byte) (decoded []byte, answerOp string, err error) {
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	decoded, err = sign.DecodeBody(h.Get("Content-Encoding"), body)
	if err != nil {
		return nil, "", err
	}
	var keys sign.Keys
	if a.Keys != nil {
		keys = a.Keys()
	}
	err = keys.Verify(sign.Message{
		ConnectionID: a.ConnectionID,
		WebhookID:    h.Get("webhook-id"),
		Timestamp:    h.Get("webhook-timestamp"),
		Signature:    h.Get("webhook-signature"),
		Body:         decoded,
	}, now())
	if err != nil {
		return nil, "", err
	}
	fields, err := parseEnvelope(decoded)
	if err != nil {
		return nil, "", err
	}
	got, _ := stringField(fields, "op")
	var allowed bool
	for _, o := range AnswerOps(op) {
		allowed = allowed || o == got
	}
	if !allowed {
		return nil, "", ErrOperation
	}
	if err := checkFields(fields, a.ConnectionID, got); err != nil {
		return nil, "", err
	}
	if got, ok := stringField(fields, "in_reply_to"); !ok || got != requestID {
		return nil, "", ErrInReplyTo
	}
	return decoded, got, nil
}
