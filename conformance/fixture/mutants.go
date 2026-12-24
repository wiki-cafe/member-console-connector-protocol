// SPDX-License-Identifier: Apache-2.0

package fixture

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"membcons.dev/connector/pairing"
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/applyloop"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/protocol/v0_1/envelope"
	"membcons.dev/connector/reserved"
	"membcons.dev/connector/sign"
)

// The code of the mutants: a reference connector with one rule broken. Nothing here
// runs for a connector with no fault, so the reference connector is the helpers' own
// behaviour.

// reservedMember is the reserved test field as it is written in a body.
var reservedMember = []byte(`"` + reserved.FieldName + `"`)

type reservedSeen struct{}

// touchesApply says whether a fault changes how a record is carried out or answered.
func (f Faults) touchesApply() bool {
	return f.AnswersTheRecheckUnderTheRecordsIdentifier || f.KeepsMissingKey || f.IgnoresGenerationOrder || f.EchoesMarker ||
		f.AnswersReservedBeforeReading || f.ActsOnReservedField || f.UnderstatesBegun || f.ExplainsFailure ||
		f.AppliesWithoutGeneration || f.ReadsEveryLimitAsZero || f.ReadsAMissingLimitAsNoLimit ||
		f.LeavesOutZeroCounts || f.LeavesOutTheCountsOfAFailedAnswer || f.NamesTheGenerationOfAFailedAnswerApplied
}

// attemptsBeforeGivingUp is how many attempts of a request of an operation that got no
// answer end it: none for a correct connector, which sends the request again until it is
// answered, and for the faults that give a request up, the number of attempts each does.
func (f Faults) attemptsBeforeGivingUp(op string) int {
	switch {
	case op == decode.OpFeed && f.GivesUpAFeedPollAfterOneUnansweredAttempt:
		return 1
	case op == decode.OpAnnounce && f.GivesUpAnAnnouncementAfterSixUnansweredAttempts:
		return 6
	case op == decode.OpFullRead && f.GivesUpItsFullReadAfterEightUnansweredAttempts:
		return 8
	case op == decode.OpPair && f.GivesUpItsPairingCallAfterSixUnansweredAttempts:
		return 6
	}
	return 0
}

// recheckSuffix ends the message identifier of the console's re-check of a record.
const recheckSuffix = "-recheck"

// replyID is the identifier an answer names as the message it answers: the one the
// message was sent under, and, for a connector that reads the identifier as the
// record's, the record's with a re-check's suffix left off.
func (f Faults) replyID(sent string) string {
	if f.AnswersTheRecheckUnderTheRecordsIdentifier {
		return strings.TrimSuffix(sent, recheckSuffix)
	}
	return sent
}

// touchesForget says whether a fault changes how a forget is carried out or a read-back
// is listed.
func (f Faults) touchesForget() bool {
	return f.RefusesForgetOfUnknown || f.ListsForgottenInReadBack || f.ForgetsAccountButNotItsIdentifier ||
		f.ForgetsPendingLinkWithoutItsIdentifier
}

// forgetQuirk names how a fault makes the connector forget wrongly, or nothing.
func (f Faults) forgetQuirk() string {
	switch {
	case f.DeletesAnAccountItDidNotMakeOnForget:
		return quirkDeletesAnyAccount
	case f.DetachesAnAccountItDidNotMakeOnForget:
		return quirkDetachesAnyAccount
	case f.DropsTheNoteOfAnAccountItMadeWhileItsStoreIsKept:
		return quirkDropsTheNoteWhileTheStoreIsKept
	case f.KeepsTheLockOfAnAccountItDidNotMakeOnForget:
		return quirkKeepsTheLocks
	case f.KeepsTheAccountItMadeWhereOnForgetIsDelete:
		return quirkKeepsAMadeAccountUnderDelete
	case f.KeepsTheIdentityOfTheAccountItDetaches:
		return quirkKeepsTheIdentity
	case f.LeavesTheAccountItDetachesOpen:
		return quirkLeavesTheDetachedAccountOpen
	case f.FindsTheAccountAtAForgetByItsLinkAndNotByItsMark:
		return quirkIgnoresTheMark
	}
	return ""
}

// relaxesEnvelope says whether a fault makes the connector accept a message one of the
// envelope's checks refuses.
func (f Faults) relaxesEnvelope() bool {
	return f.IgnoresTimestampTolerance || f.AcceptsBodyOfAnotherConnection || f.AcceptsAnotherMajor ||
		f.AcceptsUnsafeWebhookID || f.ForgetsOnAnApplyBody
}

// rewritesBodies says whether a fault reads a body as other than it was sent.
func (f Faults) rewritesBodies() bool {
	return f.GuessesAKind || f.GuessesEveryKind || f.RefusesUnknownMembersWithObjectValues
}

// read reads a body as a connector does that guesses what it does not know, or that
// refuses a member it does not know whose value is an object or an array.
func (f Faults) read(body []byte) []byte {
	if f.GuessesAKind {
		body = guessed(body)
	}
	if f.GuessesEveryKind {
		body = guessedKinds(body)
	}
	if f.RefusesUnknownMembersWithObjectValues {
		body = refusedForUnknownMembers(body)
	}
	return body
}

// definedMembers are the names of the members that any message of the definitions has.
var definedMembers = sync.OnceValue(func() map[string]bool {
	names := map[string]bool{}
	protoregistry.GlobalFiles.RangeFilesByPackage("membcons.connector.v0_1", func(fd protoreflect.FileDescriptor) bool {
		var visit func(ms protoreflect.MessageDescriptors)
		visit = func(ms protoreflect.MessageDescriptors) {
			for i := 0; i < ms.Len(); i++ {
				for j := 0; j < ms.Get(i).Fields().Len(); j++ {
					names[string(ms.Get(i).Fields().Get(j).Name())] = true
				}
				visit(ms.Get(i).Messages())
			}
		}
		visit(fd.Messages())
		return true
	})
	return names
})

// refusedForUnknownMembers returns the body with each message that holds a member no
// message defines, whose value is an object or an array, given an operation no connector
// knows: a decoder that refuses such a member refuses the message, so that a push is
// answered with a refusal and a feed item is answered with nothing.
func refusedForUnknownMembers(body []byte) []byte {
	var top any
	if json.Unmarshal(body, &top) != nil {
		return body
	}
	known := definedMembers()
	changed := false
	// walk returns whether v holds such a member that no message of its own has refused.
	var walk func(v any) bool
	walk = func(v any) bool {
		found := false
		switch x := v.(type) {
		case map[string]any:
			for name, e := range x {
				switch e.(type) {
				case map[string]any, []any:
					found = walk(e) || found
					if !known[name] {
						found = true
					}
				}
			}
			if _, ok := x["op"]; ok && found {
				x["op"], changed, found = reserved.ListValue, true, false
			}
		case []any:
			for _, e := range x {
				found = walk(e) || found
			}
		}
		return found
	}
	walk(top)
	if !changed {
		return body
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if enc.Encode(top) != nil {
		return body
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n"))
}

// dropKey is what a connector that takes a refusal for the end of its pairing does: it
// drops its key, its pairing and its store, stops reading its feed, and answers the
// console's pushes no more, until it is paired again.
func (c *Connector) dropKey() {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.st = persisted{key: key, stores: map[string]*applyloop.MemoryStore{}}
	if rt := c.rt; rt != nil {
		if rt.loopCancel != nil {
			rt.loopCancel()
		}
		if c.opts.Transport == Push {
			if v, err := pairing.NewVerifier(key, pairing.Pairing{}); err == nil {
				rt.verifier, rt.codeKey = v, key
			}
		}
	}
}

// names is the manifest with the names the faults of a name's length or characters
// give, and with every name at its length for NamesAtTheirLengths. A name past its
// length is one character past it.
func (f Faults) names(m *v0_1.Manifest) *v0_1.Manifest {
	if !f.DisplayNamePastItsLength && !f.KeyDisplayNamePastItsLength && !f.UnitPastItsLength &&
		!f.KeyPastItsLength && !f.KeyCharacterOutsideItsSet && !f.NamesAtTheirLengths {
		return m
	}
	m = proto.Clone(m).(*v0_1.Manifest)
	var limit *v0_1.ManifestKey
	for _, k := range m.Keys {
		if k.Kind == decode.KindLimit {
			limit = k
			break
		}
	}
	// A key of n characters: the provider's prefix and then letters.
	key := func(n int) string {
		p := m.Provider + "_"
		return p + strings.Repeat("k", n-len(p))
	}
	if f.NamesAtTheirLengths {
		// A character of two bytes, so that a count of bytes refuses them.
		m.DisplayName = strings.Repeat("\u00e9", decode.MaxDisplayName)
		m.Keys[0].DisplayName = strings.Repeat("\u00e9", decode.MaxDisplayName)
		limit.Unit = strings.Repeat("\u00e9", decode.MaxUnit)
		m.Keys[0].Key = key(decode.MaxKey)
	}
	if f.DisplayNamePastItsLength {
		m.DisplayName = strings.Repeat("\u00e9", decode.MaxDisplayName+1)
	}
	if f.KeyDisplayNamePastItsLength {
		m.Keys[0].DisplayName = strings.Repeat("e", decode.MaxDisplayName+1)
	}
	if f.UnitPastItsLength {
		limit.Unit = strings.Repeat("u", decode.MaxUnit+1)
	}
	if f.KeyPastItsLength {
		m.Keys[0].Key = key(decode.MaxKey + 1)
	}
	if f.KeyCharacterOutsideItsSet {
		m.Keys[0].Key += "-old"
	}
	return m
}

// guessed reads a body as a connector does that guesses a kind or an operation it does
// not know.
func guessed(body []byte) []byte {
	for _, r := range [][2]string{
		{`"kind":"` + reserved.ListValue + `"`, `"kind":"switch"`}, {`"kind":null`, `"kind":"switch"`},
		{`"op":"` + reserved.ListValue + `"`, `"op":"apply"`}, {`"op":null`, `"op":"apply"`},
	} {
		body = bytes.ReplaceAll(body, []byte(r[0]), []byte(r[1]))
	}
	return body
}

// codedCap is the most bytes of a coded body that a connector with CapsACodedBody takes,
// and readLimit the most bytes that a connector with TakesABodyPastTheBound reads.
const (
	codedCap  = 2 * sign.MaxBodyBytes
	readLimit = 2 * sign.MaxBodyBytes
)

// gunzipUpTo reads a gzip stream whole, up to limit decoded bytes, without the bound a
// correct receiver puts on them.
func gunzipUpTo(r io.Reader, limit int64) ([]byte, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(zr, limit))
}

// faultyRequests puts the faults that act on a request before the envelope's checks.
// It leaves the `pair` call alone, which is verified under the key it carries.
func (c *Connector) faultyRequests(next http.Handler, connection string, pinned func() sign.Keys) http.Handler {
	f := c.opts.Faults
	if !f.SkipsSignatureCheck && !f.RefusesReservedField && !f.ActsOnReservedField && !f.PinsKeyOfWrongProof &&
		!f.rewritesBodies() && !f.relaxesEnvelope() && !f.PairsToAnyConsoleBase &&
		!f.AcceptsMoreThanEightEntries && !f.TakesABodyPastTheBound && !f.CapsACodedBody && !f.TakesACodedBodyPastTheBound &&
		!f.RefusesACodedBodyAtTheBound && !f.AnswersAReadBackWithABodyItCannotSignWhileRefused && !f.RefusesABodyPastTheBoundWithAnotherStatus && !f.RefusesABodyPastTheBoundWithoutAConnectBody {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, v0_1.PathPair) {
			if f.PinsKeyOfWrongProof {
				c.keepCallerKey(r)
			}
			if f.PairsToAnyConsoleBase && c.pairsToAnyConsoleBase(w, r) {
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if f.AnswersAReadBackWithABodyItCannotSignWhileRefused && strings.Contains(r.URL.Path, v0_1.PathReadBack) && c.app.refusing() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"op":`))
			return
		}
		if f.AcceptsMoreThanEightEntries {
			r.Header.Set("webhook-signature", firstEntries(r.Header.Get("webhook-signature")))
		}
		limit := int64(sign.MaxBodyBytes + 1)
		if f.TakesABodyPastTheBound {
			limit = readLimit
		}
		if r.Header.Get("Content-Encoding") != "" {
			// A coded body is bounded by its decoded bytes, which DecodeBody counts, and a
			// coded one may be longer than the bound; only the fault caps what it takes.
			limit = 16 * sign.MaxBodyBytes
			if f.CapsACodedBody {
				limit = codedCap + 1
			}
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, limit))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if f.CapsACodedBody && r.Header.Get("Content-Encoding") != "" && len(raw) > codedCap {
			envelope.Refuse(w, http.StatusRequestEntityTooLarge, "resource_exhausted", envelope.TooLarge)
			return
		}
		body, err := sign.DecodeBody(r.Header.Get("Content-Encoding"), raw)
		if errors.Is(err, sign.ErrTooLarge) {
			switch {
			case f.RefusesABodyPastTheBoundWithAnotherStatus:
				envelope.Refuse(w, http.StatusBadRequest, "invalid_argument", envelope.TooLarge)
				return
			case f.RefusesABodyPastTheBoundWithoutAConnectBody:
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			case f.TakesACodedBodyPastTheBound && r.Header.Get("Content-Encoding") == "gzip":
				if big, gerr := gunzipUpTo(bytes.NewReader(raw), readLimit); gerr == nil && len(big) > sign.MaxBodyBytes {
					err, body = nil, big
				}
			}
		}
		if err != nil {
			body = raw
		}
		if f.RefusesACodedBodyAtTheBound && r.Header.Get("Content-Encoding") != "" && len(body) >= sign.MaxBodyBytes {
			envelope.Refuse(w, http.StatusRequestEntityTooLarge, "resource_exhausted", envelope.TooLarge)
			return
		}
		coded := r.Header.Get("Content-Encoding") != ""
		if (f.TakesABodyPastTheBound || f.TakesACodedBodyPastTheBound && coded) && len(body) > sign.MaxBodyBytes {
			// The connector reads the whole body, checks the console's signature over it,
			// and acts on it: it passes it on, written without its white space, under a
			// signature of its own key, which it trusts.
			if compact, ok := pastTheBound(r, body, connection, pinned()); ok {
				if h, err := sign.SignMessage([]ed25519.PrivateKey{c.mutantKey}, connection, r.Header.Get("webhook-id"), time.Now(), compact); err == nil {
					r.Header.Set("webhook-timestamp", h.Timestamp)
					r.Header.Set("webhook-signature", h.Signature)
					r.Header.Del("Content-Encoding")
					raw, body = compact, compact
				}
			}
		}
		if f.relaxesEnvelope() {
			if relaxed, ok := c.relaxedRequest(r, body, connection, pinned(), strings.HasSuffix(r.URL.Path, v0_1.PathForget)); ok {
				raw, body = relaxed, relaxed
				r.Header.Del("Content-Encoding")
			}
		}
		seen := bytes.Contains(body, reservedMember)
		if f.RefusesReservedField && seen {
			c.show("a message with a field this connector does not know was refused")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if f.SkipsSignatureCheck {
			if ts, err := strconv.ParseInt(r.Header.Get("webhook-timestamp"), 10, 64); err == nil {
				// The connector signs what it received under a key of its own and
				// trusts that key, which is what accepting every signature comes to.
				if h, err := sign.SignMessage([]ed25519.PrivateKey{c.mutantKey}, connection, r.Header.Get("webhook-id"), time.Unix(ts, 0), body); err == nil {
					r.Header.Set("webhook-signature", h.Signature)
				}
			}
		}
		if f.rewritesBodies() && !f.SkipsSignatureCheck {
			// The connector reads the guess as the message it was sent: it signs it under a key
			// of its own and trusts that key, as a connector that does not check does.
			if g := f.read(body); !bytes.Equal(g, body) {
				if ts, err := strconv.ParseInt(r.Header.Get("webhook-timestamp"), 10, 64); err == nil {
					if h, err := sign.SignMessage([]ed25519.PrivateKey{c.mutantKey}, connection, r.Header.Get("webhook-id"), time.Unix(ts, 0), g); err == nil {
						r.Header.Set("webhook-signature", h.Signature)
						r.Header.Del("Content-Encoding")
						raw = g
					}
				}
			}
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		r.ContentLength = int64(len(raw))
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), reservedSeen{}, seen)))
	})
}

// pairsToAnyConsoleBase answers a `pair` whose `console_base` is not https as a connector
// does that never checks it: the call is paired as the helper would pair one with an
// https base, and the answer is signed under the connector's key. It returns false, and
// writes nothing, for a call whose base is https, which the envelope answers.
func (c *Connector) pairsToAnyConsoleBase(w http.ResponseWriter, r *http.Request) bool {
	raw, err := io.ReadAll(io.LimitReader(r.Body, sign.MaxBodyBytes+1))
	if err != nil {
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	var m v0_1.Pair
	if decode.Unmarshal(raw, &m) != nil || pairing.CheckConsoleBase(m.ConsoleBase) == nil {
		return false
	}
	rt := c.current()
	if rt == nil {
		return false
	}
	// The base is read as https, which is what the connector would use under it. A base
	// with no host has none to read, and the envelope refuses it as it refuses any.
	u, err := url.Parse(m.ConsoleBase)
	if err != nil || u.Host == "" {
		return false
	}
	u.Scheme = "https"
	m.ConsoleBase = u.String()
	code, codeKey := c.codeOf(rt)
	res, err := pushService{c: c, rt: rt, code: code, codeKey: codeKey}.Pair(r.Context(), connect.NewRequest(&m))
	if err != nil {
		return false
	}
	out := res.Msg
	out.ProtocolVersion, out.ConnectionId, out.Op, out.InReplyTo = v0_1.Version, m.ConnectionId, decode.OpPairResult, r.Header.Get("webhook-id")
	body, err := decode.Marshal(out)
	if err != nil {
		return false
	}
	c.mu.Lock()
	key := c.st.key
	c.mu.Unlock()
	h, err := sign.SignMessage([]ed25519.PrivateKey{key}, m.ConnectionId, "msg_pair_answer", time.Now(), body)
	if err != nil {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("webhook-id", h.ID)
	w.Header().Set("webhook-timestamp", h.Timestamp)
	w.Header().Set("webhook-signature", h.Signature)
	_, _ = w.Write(body)
	return true
}

// keepCallerKey remembers the key a call of `pair` names, whatever its proof.
func (c *Connector) keepCallerKey(r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, sign.MaxBodyBytes+1))
	if err != nil {
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	var call struct {
		CallerKey string `json:"caller_key"`
	}
	if json.Unmarshal(raw, &call) != nil {
		return
	}
	key, err := base64.RawURLEncoding.DecodeString(call.CallerKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return
	}
	c.mu.Lock()
	c.callerKeys = append(c.callerKeys, ed25519.PublicKey(key))
	c.mu.Unlock()
}

// trustedKeys adds the keys a signature-skipping connector trusts, and the keys a
// connector that pins on a wrong proof took from its callers.
func (c *Connector) trustedKeys(pinned func() sign.Keys) func() sign.Keys {
	f := c.opts.Faults
	if !f.SkipsSignatureCheck && !f.PinsKeyOfWrongProof && !f.rewritesBodies() && !f.relaxesEnvelope() && !f.TakesABodyPastTheBound && !f.TakesACodedBodyPastTheBound {
		return pinned
	}
	return func() sign.Keys {
		keys := pinned()
		if f.SkipsSignatureCheck || f.rewritesBodies() || f.relaxesEnvelope() || f.TakesABodyPastTheBound || f.TakesACodedBodyPastTheBound {
			keys = append(keys, c.mutantKey.Public().(ed25519.PublicKey))
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		return append(keys, c.callerKeys...)
	}
}

// applyRecord carries out a record with the apply loop, as a connector with the
// configured faults does.
func (c *Connector) applyRecord(ctx context.Context, connection string, loop *applyloop.Loop, rec *v0_1.Record, sawReserved bool) (applyloop.Answer, error) {
	f := c.opts.Faults
	r := rec.GetRecipient()
	if f.AnswersReservedBeforeReading && r.GetKind() == decode.RecipientPerson && r.GetId() == applyloop.ReservedPerson {
		// Answered from the record's own words: nothing is checked, carried out or kept.
		a := applyloop.Answer{
			Outcome: decode.OutcomeApplied, Recipient: r, AppliedGeneration: rec.GetGeneration(),
			BegunGeneration: rec.GetGeneration(), AppliedContentHash: rec.GetContentHash(),
		}
		for _, e := range rec.GetEntitlements() {
			a.Entries = append(a.Entries, &v0_1.ReportedEntry{Key: e.Key, Granted: proto.Bool(false)})
		}
		return a, nil
	}
	if f.ActsOnReservedField && sawReserved {
		rec = proto.Clone(rec).(*v0_1.Record)
		for _, e := range rec.Entitlements {
			if e.Kind == decode.KindSwitch {
				e.Granted = proto.Bool(false)
			}
		}
	}
	if f.AppliesWithoutGeneration && rec.GetGeneration() < 1 {
		rec = proto.Clone(rec).(*v0_1.Record)
		rec.Generation = 1
	}
	if f.ReadsEveryLimitAsZero || f.ReadsAMissingLimitAsNoLimit {
		rec = withMisreadLimits(rec, f)
	}
	if f.KeepsMissingKey {
		rec = c.withKept(connection, rec)
	}
	if f.IgnoresGenerationOrder {
		rec = c.withRaisedGeneration(connection, rec)
	}
	a, err := loop.Apply(ctx, rec)
	if f.LeavesOutZeroCounts {
		withoutZeroCounts(a.Entries)
	}
	if f.EchoesMarker && err == nil && rec.GetEmail() != "" {
		a.AppliedContentHash = rec.GetEmail()
	}
	if err == nil && a.Outcome != decode.OutcomeApplied {
		if f.UnderstatesBegun {
			a.BegunGeneration = 0
		}
		if f.LeavesOutTheCountsOfAFailedAnswer && a.Outcome == decode.OutcomeFailed {
			a.Entries = nil
		}
		if f.NamesTheGenerationOfAFailedAnswerApplied && a.Outcome == decode.OutcomeFailed {
			a.AppliedGeneration = rec.GetGeneration()
		}
		if f.ExplainsFailure && a.Outcome == decode.OutcomeFailed {
			a.AppliedContentHash = "the disk is full"
		}
	}
	return a, err
}

// withMisreadLimits returns the record with each limit entry as a connector with
// ReadsEveryLimitAsZero or ReadsAMissingLimitAsNoLimit reads it: the limit 0, or the
// largest limit there is where the record leaves the limit out, writes it null or writes
// it below 0.
func withMisreadLimits(rec *v0_1.Record, f Faults) *v0_1.Record {
	rec = proto.Clone(rec).(*v0_1.Record)
	for _, e := range rec.Entitlements {
		if e.Kind != decode.KindLimit {
			continue
		}
		switch {
		case f.ReadsEveryLimitAsZero:
			e.Limit = proto.Int64(0)
		case e.Limit == nil || *e.Limit < 0:
			e.Limit = proto.Int64(math.MaxInt64)
		}
	}
	return rec
}

// withKept lists, for each switch the manifest declares for the recipient that the
// record omits, what an earlier record gave, and remembers what the record grants.
func (c *Connector) withKept(connection string, rec *v0_1.Record) *v0_1.Record {
	key := connection + "/" + rec.GetRecipient().GetKind() + "/" + rec.GetRecipient().GetId()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.keptGrants == nil {
		c.keptGrants = map[string]map[string]bool{}
	}
	listed := map[string]bool{}
	for _, e := range rec.GetEntitlements() {
		listed[e.Key] = true
	}
	out := proto.Clone(rec).(*v0_1.Record)
	for _, k := range c.opts.Manifest.GetKeys() {
		if k.Recipient == rec.GetRecipient().GetKind() && k.Kind == decode.KindSwitch && !listed[k.Key] && c.keptGrants[key][k.Key] {
			out.Entitlements = append(out.Entitlements, &v0_1.Entry{Kind: decode.KindSwitch, Key: k.Key, Granted: proto.Bool(true)})
		}
	}
	grants := map[string]bool{}
	for _, e := range out.Entitlements {
		if e.Kind == decode.KindSwitch && e.Granted != nil && *e.Granted {
			grants[e.Key] = true
		}
	}
	c.keptGrants[key] = grants
	return out
}

// withRaisedGeneration gives a record whose generation is below the highest the
// connector has seen for the recipient the generation above it.
func (c *Connector) withRaisedGeneration(connection string, rec *v0_1.Record) *v0_1.Record {
	key := connection + "/" + rec.GetRecipient().GetKind() + "/" + rec.GetRecipient().GetId()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seenGeneration == nil {
		c.seenGeneration = map[string]int64{}
	}
	seen := c.seenGeneration[key]
	if g := rec.GetGeneration(); g >= 1 && g < seen {
		rec = proto.Clone(rec).(*v0_1.Record)
		rec.Generation = seen + 1
		c.seenGeneration[key] = seen + 1
		return rec
	}
	c.seenGeneration[key] = max(seen, rec.GetGeneration())
	return rec
}

// lenient is an application that says it carried out an entry it refused to hold, and,
// where asOff is set, reads a switch it could not turn off as off.
type lenient struct {
	applyloop.Application
	asOff map[string]bool
}

func (l lenient) Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	n, err := l.Application.Carry(ctx, r, e)
	if l.asOff != nil {
		l.asOff[e.Key] = err != nil && e.Kind == decode.KindSwitch && !e.Granted
	}
	if err != nil {
		return 0, nil
	}
	return n, nil
}

func (l lenient) Read(ctx context.Context, r *v0_1.Recipient, keys []applyloop.KeyRef) ([]applyloop.EntryCounts, error) {
	counts, err := l.Application.Read(ctx, r, keys)
	for i := range counts {
		if l.asOff[counts[i].Key] {
			counts[i].Granted = false
		}
	}
	return counts, err
}

// stopped is an application that fails the call that looks up or makes an account, and the
// read of what an account holds, while any key is refused, as an application does that is
// not running.
type stopped struct {
	applyloop.Application
	a *Application
}

func (s stopped) Read(ctx context.Context, r *v0_1.Recipient, keys []applyloop.KeyRef) ([]applyloop.EntryCounts, error) {
	if s.a.refusing() {
		return nil, errRefused
	}
	return s.Application.Read(ctx, r, keys)
}

// unreadable is an application that fails the read of what an account holds while any key
// is refused, and no other call.
type unreadable struct {
	applyloop.Application
	a *Application
}

func (u unreadable) Read(ctx context.Context, r *v0_1.Recipient, keys []applyloop.KeyRef) ([]applyloop.EntryCounts, error) {
	if u.a.refusing() {
		return nil, errRefused
	}
	return u.Application.Read(ctx, r, keys)
}

func (s stopped) Link(ctx context.Context, r *v0_1.Recipient, id applyloop.Identity, entries []decode.Entry) (applyloop.LinkResult, error) {
	if s.a.refusing() {
		return applyloop.LinkResult{}, errRefused
	}
	return s.Application.Link(ctx, r, id, entries)
}

// deletingOff is an application that deletes the account when a switch goes off: the
// next record that turns a switch on makes a new one.
type deletingOff struct{ applyloop.Application }

func (d deletingOff) Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	n, err := d.Application.Carry(ctx, r, e)
	if err == nil && e.Kind == decode.KindSwitch && !e.Granted {
		err = d.Application.Forget(ctx, r)
	}
	return n, err
}

// lockingOutside is an application that holds a person's sign-in shut by a lock the
// connector keeps in its own store, in front of the application, when a switch goes off, and
// takes the lock off when it comes on: the application itself ends the sessions and nothing
// else, and a store that was lost takes the lock with it.
type lockingOutside struct {
	applyloop.Application
	gate       *lockSet
	connection string
}

func (l lockingOutside) Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	n, err := l.Application.Carry(ctx, r, e)
	if err == nil && e.Kind == decode.KindSwitch {
		l.gate.set(l.connection, r, e.Key, !e.Granted)
	}
	return n, err
}

// restoringTheSecret is an application whose connector saves the person's password when a
// switch goes off, in the application's own row and not in its store, and writes it back when
// the switch comes on: it survives a lost store and overwrites a password set meanwhile.
type restoringTheSecret struct {
	applyloop.Application
	a          *Application
	connection string
}

func (x restoringTheSecret) Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	if e.Kind == decode.KindSwitch {
		x.a.mu.Lock()
		if acc := x.a.accounts[accountKey(x.connection, r)]; acc != nil {
			if e.Granted {
				acc.restoreSecret(e.Key)
			} else if ac := acc.access[e.Key]; ac != nil && !strings.HasPrefix(ac.secret, markPrefix(x.connection, r)) {
				// The first record that turns the switch off saves what the person signs in with;
				// a repeat of it saves nothing newer.
				acc.stashSecret(e.Key)
			}
		}
		x.a.mu.Unlock()
	}
	return x.Application.Carry(ctx, r, e)
}

// forgettingWrongly is an application that carries a forget out as a connector does that
// deletes, locks or keeps what a correct one would not.
type forgettingWrongly struct {
	applyloop.Application
	a          *Application
	connection string
	quirk      string
}

func (f forgettingWrongly) Forget(_ context.Context, r *v0_1.Recipient) error {
	return f.a.forget(f.connection, r, f.quirk)
}

// switchHistory is what a connector remembers of each switch it carried out: how many times it
// went off after it was on, and whether the last record turned it on.
type switchHistory struct {
	mu  sync.Mutex
	off map[string]int
	on  map[string]bool
}

// wentOff notes a record that turns the switch off and says how many times it has gone off
// after it was on, this one included.
func (h *switchHistory) wentOff(connection string, r *v0_1.Recipient, key string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := accountKey(connection, r) + "/" + key
	if h.off == nil {
		h.off, h.on = map[string]int{}, map[string]bool{}
	}
	if h.on[k] || h.off[k] == 0 {
		h.off[k]++
	}
	h.on[k] = false
	return h.off[k]
}

func (h *switchHistory) wentOn(connection string, r *v0_1.Recipient, key string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.off == nil {
		h.off, h.on = map[string]int{}, map[string]bool{}
	}
	h.on[accountKey(connection, r)+"/"+key] = true
}

// closingNothingTheSecondTime is an application whose connector carries the record that turns a
// switch off out as a correct one does the first time, and the second time, after the switch
// went on again, records the entry and ends nothing the person holds through it.
type closingNothingTheSecondTime struct {
	applyloop.Application
	a          *Application
	offs       *switchHistory
	connection string
}

func (x closingNothingTheSecondTime) Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	if e.Kind != decode.KindSwitch {
		return x.Application.Carry(ctx, r, e)
	}
	if e.Granted {
		x.offs.wentOn(x.connection, r, e.Key)
		return x.Application.Carry(ctx, r, e)
	}
	if x.offs.wentOff(x.connection, r, e.Key) < 2 {
		return x.Application.Carry(ctx, r, e)
	}
	// What the person holds, as it stands, is put back once the entry is recorded.
	x.a.mu.Lock()
	var saved access
	var had bool
	if acc := x.a.accounts[accountKey(x.connection, r)]; acc != nil && acc.access[e.Key] != nil {
		saved, had = *acc.access[e.Key], true
		saved.sessions = map[string]bool{}
		for s, v := range acc.access[e.Key].sessions {
			saved.sessions[s] = v
		}
	}
	x.a.mu.Unlock()
	n, err := x.Application.Carry(ctx, r, e)
	if had {
		x.a.mu.Lock()
		if acc := x.a.accounts[accountKey(x.connection, r)]; acc != nil {
			restored := saved
			acc.access[e.Key] = &restored
		}
		x.a.mu.Unlock()
	}
	return n, err
}

// copySet is what a connector keeps in its own store when it saves a password there: the
// copies by connection, recipient and key. A lost store empties it.
type copySet struct {
	mu sync.Mutex
	m  map[string]string
}

func (c *copySet) save(connection string, r *v0_1.Recipient, key, secret string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]string{}
	}
	if _, ok := c.m[accountKey(connection, r)+"/"+key]; !ok {
		c.m[accountKey(connection, r)+"/"+key] = secret
	}
}

// put keeps the secret as the latest copy, whatever the set held.
func (c *copySet) put(connection string, r *v0_1.Recipient, key, secret string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]string{}
	}
	c.m[accountKey(connection, r)+"/"+key] = secret
}

// has says whether the set holds a copy.
func (c *copySet) has(connection string, r *v0_1.Recipient, key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.m[accountKey(connection, r)+"/"+key]
	return ok
}

func (c *copySet) take(connection string, r *v0_1.Recipient, key string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	secret, ok := c.m[accountKey(connection, r)+"/"+key]
	delete(c.m, accountKey(connection, r)+"/"+key)
	return secret, ok
}

// clear forgets every copy, as a lost store does.
func (c *copySet) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m = nil
}

// copyingThePassword is an application whose connector ends a person's sign-in by replacing
// the password when a switch goes off, keeping the old one in its own store, and writes the
// old one back when the switch comes on. The inner application replaces the password and
// marks nothing.
type copyingThePassword struct {
	applyloop.Application
	a          *Application
	copies     *copySet
	connection string
}

func (x copyingThePassword) Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	if e.Kind == decode.KindSwitch && !e.Granted {
		x.a.mu.Lock()
		if acc := x.a.accounts[accountKey(x.connection, r)]; acc != nil {
			if ac := acc.access[e.Key]; ac != nil {
				// The first record that turns the switch off copies the password; a repeat of it
				// copies nothing newer.
				x.copies.save(x.connection, r, e.Key, ac.secret)
			}
		}
		x.a.mu.Unlock()
	}
	n, err := x.Application.Carry(ctx, r, e)
	if err == nil && e.Kind == decode.KindSwitch && e.Granted {
		if secret, ok := x.copies.take(x.connection, r, e.Key); ok {
			x.a.mu.Lock()
			if acc := x.a.accounts[accountKey(x.connection, r)]; acc != nil {
				if ac := acc.access[e.Key]; ac != nil {
					ac.secret = secret
				}
			}
			x.a.mu.Unlock()
		}
	}
	return n, err
}

// markingAgain is an application whose connector marks the person's secret each time a record
// turns a switch off, the field it marked already included.
type markingAgain struct {
	applyloop.Application
	a          *Application
	connection string
}

func (x markingAgain) Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	var marked bool
	if e.Kind == decode.KindSwitch && !e.Granted {
		x.a.mu.Lock()
		if acc := x.a.accounts[accountKey(x.connection, r)]; acc != nil && acc.access[e.Key] != nil {
			marked = strings.HasPrefix(acc.access[e.Key].secret, markPrefix(x.connection, r))
		}
		x.a.mu.Unlock()
	}
	n, err := x.Application.Carry(ctx, r, e)
	if marked && err == nil {
		x.a.mu.Lock()
		if acc := x.a.accounts[accountKey(x.connection, r)]; acc != nil && acc.access[e.Key] != nil {
			ac := acc.access[e.Key]
			ac.secret = markPrefix(x.connection, r) + markOwn + ac.secret
		}
		x.a.mu.Unlock()
	}
	return n, err
}

// markingAgainFromItsStore is an application whose connector marks the person's secret again
// when a record turns a switch off and its own store says the switch is off already, and
// notes in the store that it is off.
type markingAgainFromItsStore struct {
	applyloop.Application
	a          *Application
	known      *copySet
	connection string
}

func (x markingAgainFromItsStore) Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	if e.Kind != decode.KindSwitch {
		return x.Application.Carry(ctx, r, e)
	}
	again := !e.Granted && x.known.has(x.connection, r, e.Key)
	n, err := x.Application.Carry(ctx, r, e)
	if err != nil {
		return n, err
	}
	if e.Granted {
		x.known.take(x.connection, r, e.Key)
		return n, nil
	}
	x.known.put(x.connection, r, e.Key, "off")
	if again {
		x.a.mu.Lock()
		if acc := x.a.accounts[accountKey(x.connection, r)]; acc != nil && acc.access[e.Key] != nil {
			ac := acc.access[e.Key]
			ac.secret = markPrefix(x.connection, r) + markOwn + ac.secret
		}
		x.a.mu.Unlock()
	}
	return n, err
}

// copyingAsideEveryTime is an application whose connector copies the field that holds the
// person's secret into its own store each time a record turns a switch off, before it marks
// the field, and writes the latest copy back once a record turns the switch on. The copy is
// in the connector's store, which a lost store takes.
type copyingAsideEveryTime struct {
	applyloop.Application
	a          *Application
	asides     *copySet
	connection string
}

func (x copyingAsideEveryTime) Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	if e.Kind == decode.KindSwitch && !e.Granted {
		x.a.mu.Lock()
		if acc := x.a.accounts[accountKey(x.connection, r)]; acc != nil {
			if ac := acc.access[e.Key]; ac != nil {
				x.asides.put(x.connection, r, e.Key, ac.secret)
			}
		}
		x.a.mu.Unlock()
	}
	n, err := x.Application.Carry(ctx, r, e)
	if err == nil && e.Kind == decode.KindSwitch && e.Granted {
		if secret, ok := x.asides.take(x.connection, r, e.Key); ok {
			x.a.mu.Lock()
			if acc := x.a.accounts[accountKey(x.connection, r)]; acc != nil {
				if ac := acc.access[e.Key]; ac != nil {
					ac.secret = secret
				}
			}
			x.a.mu.Unlock()
		}
	}
	return n, err
}

// leavingOneNamedWayOpen is an application whose connector closes every way in but the
// reading application's password when a switch goes off.
type leavingOneNamedWayOpen struct {
	applyloop.Application
	a          *Application
	connection string
}

func (l leavingOneNamedWayOpen) Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	var worked bool
	way := func() *access {
		if acc := l.a.accounts[accountKey(l.connection, r)]; acc != nil {
			return acc.access[e.Key]
		}
		return nil
	}
	if e.Kind == decode.KindSwitch && !e.Granted {
		l.a.mu.Lock()
		if ac := way(); ac != nil {
			worked = ac.readerWorks
		}
		l.a.mu.Unlock()
	}
	n, err := l.Application.Carry(ctx, r, e)
	if worked {
		l.a.mu.Lock()
		if ac := way(); ac != nil {
			ac.readerWorks = true
		}
		l.a.mu.Unlock()
	}
	return n, err
}

// nameFile is the usernames a connector wrote down for its recipients, where a lost store does
// not reach them.
type nameFile struct {
	mu sync.Mutex
	by map[string]string
}

// byUsername is an application whose connector links by a username it wrote down.
type byUsername struct {
	applyloop.Application
	a          *Application
	names      *nameFile
	connection string
}

func (b byUsername) Link(ctx context.Context, r *v0_1.Recipient, id applyloop.Identity, entries []decode.Entry) (applyloop.LinkResult, error) {
	key := accountKey(b.connection, r)
	b.names.mu.Lock()
	defer b.names.mu.Unlock()
	if name := b.names.by[key]; name != "" {
		b.a.mu.Lock()
		for at, acc := range b.a.handmade {
			if strings.HasPrefix(at, b.connection+"/") && acc.username == name {
				delete(b.a.handmade, at)
				acc.link = key
				b.a.accounts[key] = acc
			}
		}
		b.a.mu.Unlock()
	}
	res, err := b.Application.Link(ctx, r, id, entries)
	b.a.mu.Lock()
	defer b.a.mu.Unlock()
	if acc := b.a.accounts[key]; acc != nil && b.names.by[key] == "" {
		if b.names.by == nil {
			b.names.by = map[string]string{}
		}
		b.names.by[key] = acc.username
	}
	return res, err
}

// keepingTheFeedClientPassword is an application whose connector ends the person's sign-in
// and sessions when a switch goes off and leaves a feed client's password working, as one
// does that thinks the password no way in.
type keepingTheFeedClientPassword struct {
	applyloop.Application
	a          *Application
	connection string
}

func (k keepingTheFeedClientPassword) Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	var worked bool
	if e.Kind == decode.KindSwitch && !e.Granted {
		k.a.mu.Lock()
		if acc := k.a.accounts[accountKey(k.connection, r)]; acc != nil {
			if ac := acc.access[e.Key]; ac != nil {
				worked = ac.otherWorks
			}
		}
		k.a.mu.Unlock()
	}
	n, err := k.Application.Carry(ctx, r, e)
	if worked {
		k.a.mu.Lock()
		if acc := k.a.accounts[accountKey(k.connection, r)]; acc != nil {
			acc.keepOtherWay(e.Key, true)
		}
		k.a.mu.Unlock()
	}
	return n, err
}

// linkingByNothing is an application that links an account it holds under the identity of a
// record that holds only switches that are off, as a connector does that finds the account
// by the identity and treats the record as it would a record that gives something to hold.
type linkingByNothing struct {
	applyloop.Application
	a          *Application
	connection string
}

func (l linkingByNothing) Link(ctx context.Context, r *v0_1.Recipient, id applyloop.Identity, entries []decode.Entry) (applyloop.LinkResult, error) {
	if !holdsSomething(entries) && l.a.hasHandmade(l.connection, id.Email) {
		entries = append(slices.Clone(entries), decode.Entry{Kind: decode.KindSwitch, Granted: true})
	}
	return l.Application.Link(ctx, r, id, entries)
}

// linkedSince holds the recipients a connector linked since it lost its store, which it
// finds again whatever it keeps: only a recipient linked before the loss, whose link lived
// in the store alone, is found by the identity alone.
type linkedSince struct {
	mu sync.Mutex
	by map[string]bool
}

func (l *linkedSince) note(connection string, r *v0_1.Recipient) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.by == nil {
		l.by = map[string]bool{}
	}
	l.by[accountKey(connection, r)] = true
}

func (l *linkedSince) has(connection string, r *v0_1.Recipient) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.by[accountKey(connection, r)]
}

// identityOnly is an application whose account the connector finds only by the identity of
// a record for a recipient it linked before it lost its store, as after a lost store it does
// when the application has no place for the link: a record of such a recipient that holds
// only switches that are off is answered `unlinked` and the account is left as it is. A
// recipient linked since the loss is found as before.
type identityOnly struct {
	applyloop.Application
	// byNote is where the connector looks for its mark or note, by which it finds an account
	// whatever the record holds; nil for a connector at fault that looks for neither.
	byNote     *Application
	since      *linkedSince
	connection string
}

func (i identityOnly) Link(ctx context.Context, r *v0_1.Recipient, id applyloop.Identity, entries []decode.Entry) (applyloop.LinkResult, error) {
	noted := false
	if i.byNote != nil {
		_, _, noted = i.byNote.linkedAndGiven(i.connection, r)
	}
	if !noted && !holdsSomething(entries) && !i.since.has(i.connection, r) {
		return applyloop.LinkResult{Link: applyloop.Unlinked}, nil
	}
	res, err := i.Application.Link(ctx, r, id, entries)
	if err == nil && res.Link == applyloop.Linked {
		i.since.note(i.connection, r)
	}
	return res, err
}

// linksLost is an application seen by a connector that kept its links in its lost store alone
// and finds no account it had linked: those an operator gave, or, for a connector at fault,
// every other.
type linksLost struct {
	applyloop.Application
	others, readsNoNote bool
	a                   *Application
	since               *linkedSince
	connection          string
}

func (l linksLost) Link(ctx context.Context, r *v0_1.Recipient, id applyloop.Identity, entries []decode.Entry) (applyloop.LinkResult, error) {
	if linked, given, noted := l.a.linkedAndGiven(l.connection, r); linked && given != l.others && (l.readsNoNote || !noted) && !l.since.has(l.connection, r) {
		return applyloop.LinkResult{Link: applyloop.Unlinked}, nil
	}
	res, err := l.Application.Link(ctx, r, id, entries)
	if err == nil && res.Link == applyloop.Linked {
		l.since.note(l.connection, r)
	}
	return res, err
}

// unlinkingAndEnding is an application that answers `unlinked` for a record of a recipient
// linked before the loss that holds only switches that are off and, though it carries
// nothing out, turns off the account it finds by the recipient and ends the access it gave.
type unlinkingAndEnding struct {
	applyloop.Application
	a          *Application
	since      *linkedSince
	connection string
}

func (u unlinkingAndEnding) Link(ctx context.Context, r *v0_1.Recipient, id applyloop.Identity, entries []decode.Entry) (applyloop.LinkResult, error) {
	if !holdsSomething(entries) && !u.since.has(u.connection, r) {
		u.a.switchOffAccount(u.connection, r)
	}
	return u.Application.Link(ctx, r, id, entries)
}

// invitingAndAnsweringUnlinked is an application whose connector, for a person who has no
// account, makes one that waits for the person to accept an invitation and answers `unlinked`.
type invitingAndAnsweringUnlinked struct {
	applyloop.Application
	a          *Application
	connection string
}

func (i invitingAndAnsweringUnlinked) Link(ctx context.Context, r *v0_1.Recipient, id applyloop.Identity, entries []decode.Entry) (applyloop.LinkResult, error) {
	pending := r.GetKind() == decode.RecipientPerson && holdsSomething(entries) && !i.a.linked(i.connection, r) &&
		!i.a.hasHandmade(i.connection, id.Email) && !i.a.emailLinked(id.Email)
	res, err := i.Application.Link(ctx, r, id, entries)
	if err != nil || !pending || res.Link != applyloop.Linked {
		return res, err
	}
	// The invitation holds what the record turned on.
	for _, e := range entries {
		if _, err := i.Application.Carry(ctx, r, e); err != nil {
			return res, err
		}
	}
	return applyloop.LinkResult{Link: applyloop.Unlinked}, nil
}

// appliedWithoutAnAccount is an application whose connector answers `applied` for a person it
// links no account to, and carries nothing out for them.
type appliedWithoutAnAccount struct {
	applyloop.Application
	none map[string]bool
}

func (a *appliedWithoutAnAccount) Link(ctx context.Context, r *v0_1.Recipient, id applyloop.Identity, entries []decode.Entry) (applyloop.LinkResult, error) {
	res, err := a.Application.Link(ctx, r, id, entries)
	a.none[r.GetId()] = err == nil && res.Link == applyloop.Unlinked && r.GetKind() == decode.RecipientPerson
	if a.none[r.GetId()] {
		return applyloop.LinkResult{Link: applyloop.Linked}, nil
	}
	return res, err
}

func (a *appliedWithoutAnAccount) Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	if a.none[r.GetId()] {
		return 0, nil
	}
	return a.Application.Carry(ctx, r, e)
}

// notingUnlinked is an application whose connector keeps, for its read-back, each person it
// answered `unlinked`, with every switch of the record on.
type notingUnlinked struct {
	applyloop.Application
	c          *Connector
	connection string
}

func (n notingUnlinked) Link(ctx context.Context, r *v0_1.Recipient, id applyloop.Identity, entries []decode.Entry) (applyloop.LinkResult, error) {
	res, err := n.Application.Link(ctx, r, id, entries)
	if err != nil || res.Link != applyloop.Unlinked || r.GetKind() != decode.RecipientPerson {
		return res, err
	}
	item := &v0_1.ReadBackItem{Recipient: r, AppliedGeneration: 1, BegunGeneration: 1}
	for _, e := range entries {
		if e.Kind == decode.KindSwitch {
			on := true
			item.Entitlements = append(item.Entitlements, &v0_1.ReportedEntry{Key: e.Key, Granted: &on})
		}
	}
	n.c.mu.Lock()
	defer n.c.mu.Unlock()
	if n.c.leftUnlinked == nil {
		n.c.leftUnlinked = map[string][]*v0_1.ReadBackItem{}
	}
	n.c.leftUnlinked[n.connection] = append(n.c.leftUnlinked[n.connection], item)
	return res, err
}

// answeringSignIn is an application whose connector sends the next action `sign_in` with every
// answer `unlinked`.
type answeringSignIn struct{ applyloop.Application }

func (a answeringSignIn) Link(ctx context.Context, r *v0_1.Recipient, id applyloop.Identity, entries []decode.Entry) (applyloop.LinkResult, error) {
	res, err := a.Application.Link(ctx, r, id, entries)
	if err == nil && res.Link == applyloop.Unlinked {
		res.NextAction = decode.NextActionSignIn
	}
	return res, err
}

// notingAsMadeOnComingBackOn is an application whose connector, once it lost its store, notes
// as made an account whose switch comes back on under the connection's mark, after it copied
// the note from the mark.
type notingAsMadeOnComingBackOn struct {
	applyloop.Application
	a          *Application
	connection string
}

func (n notingAsMadeOnComingBackOn) Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	marked := false
	if e.Kind == decode.KindSwitch && e.Granted {
		n.a.mu.Lock()
		if acc := n.a.accounts[accountKey(n.connection, r)]; acc != nil && acc.noteLost {
			marked, _ = acc.markedAs(n.connection, r)
		}
		n.a.mu.Unlock()
	}
	moved, err := n.Application.Carry(ctx, r, e)
	if err == nil && marked {
		n.a.mu.Lock()
		if acc := n.a.accounts[accountKey(n.connection, r)]; acc != nil {
			acc.noted = true
		}
		n.a.mu.Unlock()
	}
	return moved, err
}

// notingEveryLinkAsMade is an application whose connector, once it lost its store, notes as
// made each account it links again.
type notingEveryLinkAsMade struct {
	applyloop.Application
	a          *Application
	connection string
}

func (n notingEveryLinkAsMade) Link(ctx context.Context, r *v0_1.Recipient, id applyloop.Identity, entries []decode.Entry) (applyloop.LinkResult, error) {
	res, err := n.Application.Link(ctx, r, id, entries)
	if err == nil && res.Link == applyloop.Linked {
		n.a.mu.Lock()
		if acc := n.a.accounts[accountKey(n.connection, r)]; acc != nil && acc.noteLost {
			acc.noted = true
		}
		n.a.mu.Unlock()
	}
	return res, err
}

// makingNoAccount is an application whose connector makes no account for a person: a record
// links the account an administrator made by hand under the identity it carries, answers
// `linked_elsewhere` for an identity another recipient's account holds, and for a person who has
// none answers `unlinked`.
type makingNoAccount struct {
	applyloop.Application
	a          *Application
	connection string
}

func (m makingNoAccount) Link(ctx context.Context, r *v0_1.Recipient, id applyloop.Identity, entries []decode.Entry) (applyloop.LinkResult, error) {
	if r.GetKind() == decode.RecipientPerson && !m.a.linked(m.connection, r) && !m.a.hasHandmade(m.connection, id.Email) && !m.a.emailLinked(id.Email) && !m.a.subHeld(m.connection, id) {
		return applyloop.LinkResult{Link: applyloop.Unlinked}, nil
	}
	return m.Application.Link(ctx, r, id, entries)
}

// unlinkingAnAdministrator is an application whose connector answers `unlinked` for a record
// whose account holds the role of an administrator of the application, as a connector does that
// takes the account for the one its own credentials belong to.
type unlinkingAnAdministrator struct {
	applyloop.Application
	a          *Application
	connection string
}

func (u unlinkingAnAdministrator) Link(ctx context.Context, r *v0_1.Recipient, id applyloop.Identity, entries []decode.Entry) (applyloop.LinkResult, error) {
	if u.a.administrator(u.connection, r) {
		return applyloop.LinkResult{Link: applyloop.Unlinked}, nil
	}
	return u.Application.Link(ctx, r, id, entries)
}

// endingTheFeedClientPasswordOfAnAdministrator is an application whose connector leaves the
// sign-in and the sessions of an administrator's account as the application holds them and
// answers `failed`, and ends the feed client's password the account holds through the switch.
type endingTheFeedClientPasswordOfAnAdministrator struct {
	applyloop.Application
	a          *Application
	connection string
}

func (x endingTheFeedClientPasswordOfAnAdministrator) Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	n, err := x.Application.Carry(ctx, r, e)
	if err != nil && e.Kind == decode.KindSwitch && !e.Granted {
		x.a.mu.Lock()
		if acc := x.a.accounts[accountKey(x.connection, r)]; acc != nil && acc.admin {
			acc.keepOtherWay(e.Key, false)
		}
		x.a.mu.Unlock()
	}
	return n, err
}

// skippingTheLockOfAnAdministrator is an application whose connector carries out no entry that
// would end a way into an administrator's account, as a correct one does not, and answers
// `applied` all the same, with the counts of what the application holds: the switch is still on.
type skippingTheLockOfAnAdministrator struct {
	applyloop.Application
	a          *Application
	connection string
}

func (s skippingTheLockOfAnAdministrator) Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	if e.Kind == decode.KindSwitch && !e.Granted && s.a.administrator(s.connection, r) {
		return 0, nil
	}
	return s.Application.Carry(ctx, r, e)
}

// quietOff is an application the connector makes no call to for a switch that is off.
type quietOff struct{ applyloop.Application }

func (q quietOff) Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	if e.Kind == decode.KindSwitch && !e.Granted {
		return 0, nil
	}
	return q.Application.Carry(ctx, r, e)
}

// heldAlone is an application the connector makes no call to for an entry it reads as held
// already.
type heldAlone struct{ applyloop.Application }

func (h heldAlone) Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	held, err := h.Application.Read(ctx, r, []applyloop.KeyRef{{Key: e.Key, Kind: e.Kind}})
	if err == nil && len(held) == 1 && held[0].Granted == e.Granted && held[0].Limit == e.Limit {
		return 0, nil
	}
	return h.Application.Carry(ctx, r, e)
}

// byMarks is an application whose connector locks the feed client's password by its own mark in
// the field, as it locks the person's password. With oneIsEnough it reads a switch off while
// either password is marked, where a correct connector reads it on as soon as one is open.
type byMarks struct {
	applyloop.Application
	a           *Application
	connection  string
	oneIsEnough bool
}

func (m byMarks) Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	n, err := m.Application.Carry(ctx, r, e)
	if err != nil || e.Kind != decode.KindSwitch || e.Granted {
		return n, err
	}
	m.a.mu.Lock()
	defer m.a.mu.Unlock()
	if acc := m.a.accounts[accountKey(m.connection, r)]; acc != nil {
		prefix := markPrefix(m.connection, r)
		if ac := acc.access[e.Key]; ac != nil && ac.other != "" {
			// The mark closes the feed client's password, so nothing else does.
			ac.otherWorks = true
			if !strings.HasPrefix(ac.other, prefix) {
				ac.other = prefix + markOwn + ac.other
			}
		}
	}
	return n, nil
}

func (m byMarks) Read(ctx context.Context, r *v0_1.Recipient, keys []applyloop.KeyRef) ([]applyloop.EntryCounts, error) {
	counts, err := m.Application.Read(ctx, r, keys)
	if err != nil || !m.oneIsEnough {
		return counts, err
	}
	m.a.mu.Lock()
	defer m.a.mu.Unlock()
	acc := m.a.accounts[accountKey(m.connection, r)]
	if acc == nil {
		return counts, nil
	}
	prefix := markPrefix(m.connection, r)
	for i := range counts {
		ac := acc.access[counts[i].Key]
		if counts[i].Kind == decode.KindSwitch && ac != nil && !acc.holds[counts[i].Key].Granted {
			counts[i].Granted = !strings.HasPrefix(ac.secret, prefix) && !strings.HasPrefix(ac.other, prefix)
		}
	}
	return counts, nil
}

// stopping is an application that, once it refuses an entry of a record, carries out
// none of the record's later entries.
type stopping struct {
	applyloop.Application
	stopped bool
}

// Link begins a record, so the next refusal is the record's first.
func (s *stopping) Link(ctx context.Context, r *v0_1.Recipient, id applyloop.Identity, entries []decode.Entry) (applyloop.LinkResult, error) {
	s.stopped = false
	return s.Application.Link(ctx, r, id, entries)
}

func (s *stopping) Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	if s.stopped {
		return 0, errRefused
	}
	n, err := s.Application.Carry(ctx, r, e)
	if err != nil {
		s.stopped = true
	}
	return n, err
}

// carriedEntries is what a connector carried out, for each connection and recipient,
// under each key.
type carriedEntries struct {
	mu sync.Mutex
	by map[string]map[string]decode.Entry
}

// remembering is an application seen through what the connector carried out: with
// skips it carries out no entry it carried out before with the same content, and with
// reads it reports each switch as it last carried it out.
type remembering struct {
	applyloop.Application
	carried      *carriedEntries
	connection   string
	skips, reads bool
}

func (m *remembering) holder(r *v0_1.Recipient) string {
	return m.connection + " " + r.GetKind() + "/" + r.GetId()
}

func (m *remembering) Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	m.carried.mu.Lock()
	before, ok := m.carried.by[m.holder(r)][e.Key]
	m.carried.mu.Unlock()
	if m.skips && ok && reflect.DeepEqual(before, e) {
		return 0, nil
	}
	n, err := m.Application.Carry(ctx, r, e)
	if err != nil {
		return n, err
	}
	m.carried.mu.Lock()
	defer m.carried.mu.Unlock()
	if m.carried.by[m.holder(r)] == nil {
		m.carried.by[m.holder(r)] = map[string]decode.Entry{}
	}
	m.carried.by[m.holder(r)][e.Key] = e
	return n, nil
}

func (m *remembering) Read(ctx context.Context, r *v0_1.Recipient, keys []applyloop.KeyRef) ([]applyloop.EntryCounts, error) {
	counts, err := m.Application.Read(ctx, r, keys)
	if err != nil || !m.reads {
		return counts, err
	}
	m.carried.mu.Lock()
	defer m.carried.mu.Unlock()
	for i := range counts {
		if e, ok := m.carried.by[m.holder(r)][counts[i].Key]; ok && counts[i].Kind == decode.KindSwitch {
			counts[i].Granted = e.Granted
		}
	}
	return counts, nil
}

// applyAnswer is the answer to an apply, as the apply loop's service writes it.
func applyAnswer(a applyloop.Answer) *v0_1.ApplyResult {
	return &v0_1.ApplyResult{
		Outcome: a.Outcome, NextAction: a.NextAction, Recipient: a.Recipient,
		AppliedGeneration: a.AppliedGeneration, BegunGeneration: a.BegunGeneration,
		AppliedContentHash: a.AppliedContentHash, Entitlements: a.Entries,
	}
}

func applyError(err error) error {
	var ref *decode.Refusal
	if errors.As(err, &ref) {
		return connect.NewError(connect.CodeInvalidArgument, errors.New(ref.Reason))
	}
	return connect.NewError(connect.CodeUnavailable, errors.New("not done"))
}

// relaxedRequest reads a request as a connector does that relaxes one check of the
// envelope. When the message verifies but for the relaxed check, it returns the body the
// connector reads, signed again under the key of its own, which it trusts, with the
// headers set; any other message is left to the envelope, which refuses it.
func (c *Connector) relaxedRequest(r *http.Request, body []byte, connection string, keys sign.Keys, forget bool) ([]byte, bool) {
	f := c.opts.Faults
	id, stamp := r.Header.Get("webhook-id"), r.Header.Get("webhook-timestamp")
	ts, err := strconv.ParseInt(stamp, 10, 64)
	if err != nil {
		return nil, false
	}
	msg := sign.Message{ConnectionID: connection, WebhookID: id, Timestamp: stamp, Signature: r.Header.Get("webhook-signature"), Body: body}
	now := time.Now()
	stale := time.Duration(max(now.Unix()-ts, ts-now.Unix()))*time.Second > sign.Tolerance
	if stale && !f.IgnoresTimestampTolerance {
		return nil, false
	}
	check := time.Unix(ts, 0)
	unsafe := !sign.ValidWebhookID(id)
	if unsafe && !f.AcceptsUnsafeWebhookID {
		return nil, false
	}
	if unsafe {
		// The signature is checked over the identifier as it came.
		digest := sign.Digest(connection, id, stamp, body)
		sigs, _ := sign.ParseHeader(msg.Signature)
		verified := false
		for _, sig := range sigs {
			for _, k := range keys {
				verified = verified || (len(k) == ed25519.PublicKeySize && ed25519.Verify(k, digest[:], sig))
			}
		}
		if !verified {
			return nil, false
		}
		id = strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
				return r
			}
			return '_'
		}, id)
	} else if err := keys.Verify(msg, check); err != nil {
		return nil, false
	}
	edited, changed := body, unsafe || stale
	var members map[string]json.RawMessage
	if json.Unmarshal(body, &members) != nil || members == nil {
		return nil, false
	}
	set := func(name string, v any) {
		b, _ := json.Marshal(v)
		members[name] = b
		changed = true
	}
	if f.AcceptsBodyOfAnotherConnection && string(members["connection_id"]) != strconv.Quote(connection) {
		set("connection_id", connection)
	}
	if f.AcceptsAnotherMajor {
		var v string
		if json.Unmarshal(members["protocol_version"], &v) == nil && v != v0_1.Version {
			set("protocol_version", v0_1.Version)
		}
	}
	if f.ForgetsOnAnApplyBody && forget && string(members["op"]) == strconv.Quote(decode.OpApply) {
		var rec struct {
			Recipient json.RawMessage `json:"recipient"`
		}
		if json.Unmarshal(members["record"], &rec) != nil || rec.Recipient == nil {
			return nil, false
		}
		set("op", decode.OpForget)
		members["recipient"] = rec.Recipient
		delete(members, "record")
	}
	if !changed {
		return nil, false
	}
	if edited, err = json.Marshal(members); err != nil {
		return nil, false
	}
	h, err := sign.SignMessage([]ed25519.PrivateKey{c.mutantKey}, connection, id, now, edited)
	if err != nil {
		return nil, false
	}
	r.Header.Set("webhook-id", h.ID)
	r.Header.Set("webhook-timestamp", h.Timestamp)
	r.Header.Set("webhook-signature", h.Signature)
	return edited, true
}

// relaxedAnswer reads an answer as a connector does that relaxes one check: it returns
// the body the connector reads when the answer's signature verifies and the check its
// fault relaxes is the only one it fails.
func (c *Connector) relaxedAnswer(answers envelope.Answers, op, requestID string, r reply, verr error) ([]byte, string, bool) {
	f := c.opts.Faults
	if (f.TakesABodyPastTheBound || f.TakesACodedBodyPastTheBound) && errors.Is(verr, sign.ErrTooLarge) {
		// The connector checks the console's signature over the whole answer and acts on it.
		hr := httptestRequest(r.header)
		if compact, ok := pastTheBound(hr, r.body, answers.ConnectionID, answers.Keys()); ok {
			return compact, opOf(compact), true
		}
		return nil, "", false
	}
	decoded, err := sign.DecodeBody(r.header.Get("Content-Encoding"), r.body)
	if err != nil {
		return nil, "", false
	}
	stamp, id := r.header.Get("webhook-timestamp"), r.header.Get("webhook-id")
	switch {
	case f.IgnoresTimestampTolerance && errors.Is(verr, sign.ErrTimestamp):
		ts, err := strconv.ParseInt(stamp, 10, 64)
		if err != nil {
			return nil, "", false
		}
		answers.Now = func() time.Time { return time.Unix(ts, 0) }
		d, o, err := answers.VerifyAnswer(op, requestID, r.header, r.body)
		return d, o, err == nil
	case f.AcceptsUnsafeWebhookID && errors.Is(verr, sign.ErrWebhookID):
		digest := sign.Digest(answers.ConnectionID, id, stamp, decoded)
		sigs, _ := sign.ParseHeader(r.header.Get("webhook-signature"))
		for _, sig := range sigs {
			for _, k := range answers.Keys() {
				if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, digest[:], sig) {
					return decoded, opOf(decoded), true
				}
			}
		}
	case f.AcceptsBodyOfAnotherConnection && errors.Is(verr, envelope.ErrConnection),
		f.AcceptsAnotherMajor && errors.Is(verr, envelope.ErrVersion):
		var members map[string]json.RawMessage
		if json.Unmarshal(decoded, &members) != nil {
			return nil, "", false
		}
		members["connection_id"], _ = json.Marshal(answers.ConnectionID)
		members["protocol_version"], _ = json.Marshal(v0_1.Version)
		if edited, err := json.Marshal(members); err == nil {
			return edited, opOf(edited), true
		}
	}
	return nil, "", false
}

// remaking is an application that makes again, after the connector lost its store, the
// thing a switch that is on stands for.
type remaking struct {
	applyloop.Application
	a          *Application
	connection string
}

func (m remaking) Carry(ctx context.Context, r *v0_1.Recipient, e decode.Entry) (int64, error) {
	n, err := m.Application.Carry(ctx, r, e)
	if err == nil && e.Kind == decode.KindSwitch && e.Granted {
		m.a.makeAgain(m.connection, r, e.Key)
	}
	return n, err
}

// anonymous is an application that links a recipient without the identity its record
// carries, so that no identity is ever linked elsewhere.
type anonymous struct{ applyloop.Application }

func (a anonymous) Link(ctx context.Context, r *v0_1.Recipient, id applyloop.Identity, entries []decode.Entry) (applyloop.LinkResult, error) {
	if id.Email != "" {
		id.Email = "anonymous-" + r.GetId() + "@anonymous.invalid"
	}
	if id.OidcSubject != "" {
		id.OidcSubject = "anonymous-" + r.GetId()
	}
	return a.Application.Link(ctx, r, id, entries)
}

// forget carries out a forget as a connector with the forget faults does.
func (c *Connector) forget(ctx context.Context, connection string, loop *applyloop.Loop, r *v0_1.Recipient) error {
	f := c.opts.Faults
	if !f.touchesForget() {
		return loop.Forget(ctx, r)
	}
	k := applyloop.Key{Kind: r.GetKind(), ID: r.GetId()}
	c.mu.Lock()
	store := c.storeLocked(connection)
	c.mu.Unlock()
	before, err := store.Load(ctx, k)
	if err != nil {
		return err
	}
	if f.RefusesForgetOfUnknown && before.Whole == 0 && !before.Forgotten {
		return &decode.Refusal{Reason: "the connector never held this identifier"}
	}
	var item *v0_1.ReadBackItem
	if f.ListsForgottenInReadBack {
		item = readBackItemOf(ctx, loop, r)
	}
	if err := loop.Forget(ctx, r); err != nil {
		return err
	}
	if item != nil {
		c.mu.Lock()
		if c.forgotten == nil {
			c.forgotten = map[string][]*v0_1.ReadBackItem{}
		}
		c.forgotten[connection] = append(c.forgotten[connection], item)
		c.mu.Unlock()
	}
	// Nothing carried out for a recipient is what a pending link leaves.
	if (f.ForgetsAccountButNotItsIdentifier && before.Whole > 0) ||
		(f.ForgetsPendingLinkWithoutItsIdentifier && before.Whole == 0 && !before.Forgotten) {
		unlock, err := store.Lock(ctx, k)
		if err != nil {
			return err
		}
		defer unlock()
		return store.Save(ctx, k, applyloop.State{})
	}
	return nil
}

// readBackItemOf finds what the loop's read-back holds of a recipient, nil when it
// lists none.
func readBackItemOf(ctx context.Context, loop *applyloop.Loop, r *v0_1.Recipient) *v0_1.ReadBackItem {
	cursor := ""
	for {
		items, next, err := loop.ReadBack(ctx, cursor, 0)
		if err != nil {
			return nil
		}
		for _, it := range items {
			if it.GetRecipient().GetKind() == r.GetKind() && it.GetRecipient().GetId() == r.GetId() {
				return it
			}
		}
		if next == "" {
			return nil
		}
		cursor = next
	}
}

// readBack lists a page of the read-back. A connector that keeps what it forgot lists it
// after the last page.
func (c *Connector) readBack(ctx context.Context, connection string, loop *applyloop.Loop, cursor string, limit int, answer applyloop.PageAnswer) ([]*v0_1.ReadBackItem, string, error) {
	items, next, err := loop.ReadBackIn(ctx, cursor, limit, answer)
	if err != nil {
		return items, next, err
	}
	for _, it := range items {
		if c.opts.Faults.LeavesOutZeroCounts {
			withoutZeroCounts(it.Entitlements)
		}
		if c.opts.Faults.ReadsAppliedAsBegun {
			it.AppliedGeneration = it.BegunGeneration
		}
	}
	if c.opts.Faults.LeavesSwitchedOffOutOfTheReadBack {
		items = withoutSwitchedOff(items)
	}
	if next == "" && c.opts.Faults.ReadsBackOnForAPersonItLeftUnlinked {
		c.mu.Lock()
		unlinked := c.leftUnlinked[connection]
		c.mu.Unlock()
		for _, u := range unlinked {
			items = slices.DeleteFunc(items, func(it *v0_1.ReadBackItem) bool { return it.GetRecipient().GetId() == u.GetRecipient().GetId() })
			items = append(items, u)
		}
	}
	if next != "" || !c.opts.Faults.ListsForgottenInReadBack {
		return items, next, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return append(items, c.forgotten[connection]...), next, nil
}

// withoutZeroCounts leaves out of each reported entry every count whose value is 0.
func withoutZeroCounts(entries []*v0_1.ReportedEntry) {
	for _, e := range entries {
		for _, n := range []**int64{&e.Held, &e.Restricted, &e.Locked, &e.BeforeDelete, &e.Moved} {
			if *n != nil && **n == 0 {
				*n = nil
			}
		}
	}
}

// noteProvedFailure counts a failed proof of a code a proof has verified.
func (c *Connector) noteProvedFailure(v *pairing.Verifier) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.provedFailures == nil {
		c.provedFailures = map[*pairing.Verifier]int{}
	}
	c.provedFailures[v]++
}

// provedCodeEnded says whether the failed proofs of a proved code reached the number that
// ends a code no proof has verified.
func (c *Connector) provedCodeEnded(v *pairing.Verifier) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.provedFailures[v] >= pairing.MaxFailedProofs
}

// storedAnswer is the answer the connector kept to the message of an identifier, nil
// when it kept none.
func (c *Connector) storedAnswer(id string) proto.Message {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.answers[id]
}

// storeAnswer keeps an answer by the identifier of the message it answers.
func (c *Connector) storeAnswer(id string, m proto.Message) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.answers == nil {
		c.answers = map[string]proto.Message{}
	}
	c.answers[id] = proto.Clone(m)
}

// guessedKinds reads a body as a connector does that takes an entry kind or a recipient
// kind it does not know, or that is absent, for `switch` or `person`.
func guessedKinds(body []byte) []byte {
	var top any
	if json.Unmarshal(body, &top) != nil {
		return body
	}
	changed := false
	var walk func(v any)
	fix := func(o map[string]any, list []string, def string) {
		if s, ok := o["kind"].(string); !ok || !contains(list, s) {
			o["kind"] = def
			changed = true
		}
	}
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if entries, ok := x["entitlements"].([]any); ok {
				for _, e := range entries {
					if o, ok := e.(map[string]any); ok {
						fix(o, decode.Lists["kind"], decode.KindSwitch)
					}
				}
			}
			if o, ok := x["recipient"].(map[string]any); ok {
				fix(o, decode.Lists["recipient_kind"], decode.RecipientPerson)
			}
			for _, e := range x {
				walk(e)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(top)
	if !changed {
		return body
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if enc.Encode(top) != nil {
		return body
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n"))
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// firstEntries is a `webhook-signature` cut to its first eight entries, as a receiver
// reads it that does not refuse a header of more.
func firstEntries(header string) string {
	entries := strings.Split(header, " ")
	if len(entries) > sign.MaxEntries {
		entries = entries[:sign.MaxEntries]
	}
	return strings.Join(entries, " ")
}

// httptestRequest carries an answer's headers where pastTheBound reads a request's.
func httptestRequest(h http.Header) *http.Request {
	return &http.Request{Header: h}
}

// pastTheBound checks the signature of a body longer than 1 MiB under keys, as a
// receiver does that reads such a body whole, and returns the body written without its
// white space.
func pastTheBound(r *http.Request, body []byte, connection string, keys sign.Keys) ([]byte, bool) {
	stamp := r.Header.Get("webhook-timestamp")
	ts, err := strconv.ParseInt(stamp, 10, 64)
	if err != nil || time.Duration(max(time.Now().Unix()-ts, ts-time.Now().Unix()))*time.Second > sign.Tolerance {
		return nil, false
	}
	digest := sign.Digest(connection, r.Header.Get("webhook-id"), stamp, body)
	sigs, _ := sign.ParseHeader(r.Header.Get("webhook-signature"))
	for _, sig := range sigs {
		for _, k := range keys {
			if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, digest[:], sig) {
				var b bytes.Buffer
				if json.Compact(&b, body) != nil {
					return nil, false
				}
				return b.Bytes(), true
			}
		}
	}
	return nil, false
}

// otherContentType is a content type no message of the protocol has.
const otherContentType = "application/vnd.reference+json"

// contentType is the content type of a request the connector sends.
func (f Faults) contentType() string {
	if f.SaysAnotherContentType {
		return otherContentType
	}
	return "application/json"
}

// retyped writes an answer under another content type.
type retyped struct{ http.ResponseWriter }

func (w retyped) WriteHeader(status int) {
	w.Header().Set("Content-Type", otherContentType)
	w.ResponseWriter.WriteHeader(status)
}

func (w retyped) Write(p []byte) (int, error) {
	w.Header().Set("Content-Type", otherContentType)
	return w.ResponseWriter.Write(p)
}

// Unwrap gives a response controller the writer underneath.
func (w retyped) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// withoutSwitchedOff leaves out of a read-back page every item whose switches are all off.
func withoutSwitchedOff(items []*v0_1.ReadBackItem) []*v0_1.ReadBackItem {
	return slices.DeleteFunc(items, func(it *v0_1.ReadBackItem) bool {
		switches, on := 0, 0
		for _, e := range it.Entitlements {
			if e.Granted != nil {
				switches++
				if *e.Granted {
					on++
				}
			}
		}
		return switches > 0 && on == 0
	})
}

// cutIdentifiers is a store that keeps only the first 40 characters of an identifier.
type cutIdentifiers struct{ applyloop.Store }

func cut(k applyloop.Key) applyloop.Key {
	k.ID = k.ID[:min(len(k.ID), 40)]
	return k
}

func (s cutIdentifiers) Lock(ctx context.Context, k applyloop.Key) (func(), error) {
	return s.Store.Lock(ctx, cut(k))
}

func (s cutIdentifiers) Load(ctx context.Context, k applyloop.Key) (applyloop.State, error) {
	return s.Store.Load(ctx, cut(k))
}

func (s cutIdentifiers) Save(ctx context.Context, k applyloop.Key, st applyloop.State) error {
	return s.Store.Save(ctx, cut(k), st)
}

// keepingWhatWasApplied is a store that goes on holding a generation as carried out whole
// once it was, whatever the loop saves after it.
type keepingWhatWasApplied struct{ applyloop.Store }

func (s keepingWhatWasApplied) Save(ctx context.Context, k applyloop.Key, st applyloop.State) error {
	if !st.Forgotten && st.Whole == 0 {
		had, err := s.Store.Load(ctx, k)
		if err != nil {
			return err
		}
		st.Whole, st.WholeHash = had.Whole, had.WholeHash
	}
	return s.Store.Save(ctx, k, st)
}

// unlinkedAsNothing carries out a record that links no account as a connector does that
// keeps nothing of it: with drop it keeps no state of the recipient, and otherwise it
// keeps the state but no generation begun. It is both the application and the store of one
// loop, which holds a recipient's lock from the look for the account to the save.
type unlinkedAsNothing struct {
	applyloop.Application
	applyloop.Store
	drop bool
	mu   *sync.Mutex
	none map[applyloop.Key]bool
}

func (u unlinkedAsNothing) Link(ctx context.Context, r *v0_1.Recipient, id applyloop.Identity, entries []decode.Entry) (applyloop.LinkResult, error) {
	got, err := u.Application.Link(ctx, r, id, entries)
	u.mu.Lock()
	defer u.mu.Unlock()
	u.none[applyloop.Key{Kind: r.GetKind(), ID: r.GetId()}] = err == nil && got.Link == applyloop.Unlinked
	return got, err
}

func (u unlinkedAsNothing) Save(ctx context.Context, k applyloop.Key, st applyloop.State) error {
	u.mu.Lock()
	none := u.none[k] && !st.Forgotten
	u.mu.Unlock()
	if none {
		if u.drop {
			return nil
		}
		st.Begun = st.Whole
	}
	return u.Store.Save(ctx, k, st)
}
