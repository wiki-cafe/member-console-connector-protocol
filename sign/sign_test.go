// SPDX-License-Identifier: Apache-2.0

package sign_test

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"membcons.dev/connector/sign"
)

type vector struct {
	Name             string   `json:"name"`
	ConnectionID     string   `json:"connection_id"`
	WebhookID        string   `json:"webhook_id"`
	WebhookTimestamp string   `json:"webhook_timestamp"`
	Body             string   `json:"body"`
	BodyBase64       string   `json:"body_base64"`
	ContentEncoding  string   `json:"content_encoding"`
	WebhookSignature string   `json:"webhook_signature"`
	PublicKeys       []string `json:"public_keys"`
	VerifierClock    int64    `json:"verifier_clock"`
	Verdict          string   `json:"verdict"`
	Refusal          string   `json:"refusal"`
	DigestHex        string   `json:"digest_hex"`
}

type file struct {
	Seeds   map[string]string `json:"test_key_seeds_hex"`
	Vectors []vector          `json:"vectors"`
}

func load(t *testing.T) file {
	t.Helper()
	b, err := os.ReadFile("../vectors/0.1/signatures.json")
	if err != nil {
		t.Fatal(err)
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

var refusals = map[string]error{
	"webhook_id": sign.ErrWebhookID,
	"timestamp":  sign.ErrTimestamp,
	"unsigned":   sign.ErrUnsigned,
	"signature":  sign.ErrSignature,
	"coding":     sign.ErrCoding,
}

func (v vector) message() sign.Message {
	body := []byte(v.Body)
	if v.BodyBase64 != "" {
		body, _ = base64.StdEncoding.DecodeString(v.BodyBase64)
	}
	return sign.Message{
		ConnectionID: v.ConnectionID, WebhookID: v.WebhookID, Timestamp: v.WebhookTimestamp,
		Signature: v.WebhookSignature, Body: body, ContentEncoding: v.ContentEncoding,
	}
}

// A verifier reaches each vector's verdict and, where it refuses, the check the
// vector names.
func TestVerifyReachesEveryVectorsVerdict(t *testing.T) {
	f := load(t)
	for _, v := range f.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			var keys sign.Keys
			for _, k := range v.PublicKeys {
				pub, err := sign.DecodeKey(k)
				if err != nil {
					t.Fatal(err)
				}
				keys = append(keys, pub)
			}
			err := keys.Verify(v.message(), time.Unix(v.VerifierClock, 0))
			switch v.Verdict {
			case "valid":
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
			case "refused":
				if want := refusals[v.Refusal]; !errors.Is(err, want) {
					t.Fatalf("got %v, want %v", err, want)
				}
			default:
				t.Fatalf("verdict %q", v.Verdict)
			}
		})
	}
}

func TestDigestIsTheVectorsDigest(t *testing.T) {
	for _, v := range load(t).Vectors {
		if v.DigestHex == "" || v.BodyBase64 != "" {
			continue
		}
		d := sign.Digest(v.ConnectionID, v.WebhookID, v.WebhookTimestamp, []byte(v.Body))
		if hex.EncodeToString(d[:]) != v.DigestHex {
			t.Errorf("%s: digest %x, want %s", v.Name, d, v.DigestHex)
		}
	}
}

func key(t *testing.T, f file, name string) ed25519.PrivateKey {
	t.Helper()
	seed, err := hex.DecodeString(f.Seeds[name])
	if err != nil || len(seed) != 32 {
		t.Fatalf("seed %q", name)
	}
	return ed25519.NewKeyFromSeed(seed)
}

// Signing the vectors' messages with their keys writes their entries, byte for byte.
func TestSignWritesTheVectorsEntries(t *testing.T) {
	f := load(t)
	main, old := key(t, f, "signature main"), key(t, f, "signature old")
	byName := map[string]vector{}
	for _, v := range f.Vectors {
		byName[v.Name] = v
	}
	v := byName["connection identifier"]
	sig, err := sign.Sign(main, v.ConnectionID, v.WebhookID, v.WebhookTimestamp, []byte(v.Body))
	if err != nil {
		t.Fatal(err)
	}
	if got := sign.Entry(sig); got != v.WebhookSignature {
		t.Errorf("entry %s, want %s", got, v.WebhookSignature)
	}

	// Two keys during an overlap give two entries in the header, the receiver of
	// either accepting it.
	two := byName["two entries, receiver holds the new key"]
	at := time.Unix(1767225600, 0)
	h, err := sign.SignMessage([]ed25519.PrivateKey{main, old}, two.ConnectionID, two.WebhookID, at, []byte(two.Body))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(h.Signature, " ") + 1; got != 2 {
		t.Fatalf("%d entries, want 2", got)
	}
	for _, k := range []ed25519.PrivateKey{main, old} {
		pub := k.Public().(ed25519.PublicKey)
		m := sign.Message{ConnectionID: two.ConnectionID, WebhookID: h.ID, Timestamp: h.Timestamp, Signature: h.Signature, Body: []byte(two.Body)}
		if err := sign.Verify(m, []ed25519.PublicKey{pub}, at); err != nil {
			t.Errorf("receiver of one key: %v", err)
		}
	}
}

// A re-check goes under the identifier of its record and generation followed by
// `-recheck` (spec/versions.md), which is a message identifier like any other.
func TestARecheckIdentifierIsAMessageIdentifier(t *testing.T) {
	for _, id := range []string{"R-17", "R-17-recheck", "pr-3f9a_x-1-recheck", strings.Repeat("a", 248) + "-recheck"} {
		if !sign.ValidWebhookID(id) {
			t.Errorf("%q is refused as a webhook-id", id)
		}
	}
	if sign.ValidWebhookID(strings.Repeat("a", 249) + "-recheck") {
		t.Error("an identifier of 257 characters is accepted")
	}
}

func TestSignRefusesWhatNoReceiverAccepts(t *testing.T) {
	f := load(t)
	k := key(t, f, "signature main")
	cid := "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"
	if _, err := sign.Sign(k, cid, "msg.1", "1767225600", nil); !errors.Is(err, sign.ErrWebhookID) {
		t.Errorf("full stop in webhook-id: %v", err)
	}
	if _, err := sign.Sign(k, cid, strings.Repeat("a", 257), "1767225600", nil); !errors.Is(err, sign.ErrWebhookID) {
		t.Errorf("257 characters: %v", err)
	}
	if _, err := sign.Sign(k, cid, "msg_1", "1.5", nil); !errors.Is(err, sign.ErrTimestamp) {
		t.Errorf("fractional timestamp: %v", err)
	}
	if _, err := sign.SignMessage(nil, cid, "msg_1", time.Now(), nil); !errors.Is(err, sign.ErrNoSigners) {
		t.Errorf("no keys: %v", err)
	}
}

// Header parsing skips every prefix but v2a, and tells an unsigned message from
// one whose entries do not verify.
func TestHeaderParsing(t *testing.T) {
	f := load(t)
	k := key(t, f, "signature main")
	sig, _ := sign.Sign(k, "c", "m", "1", nil)
	entry := sign.Entry(sig)
	got, saw := sign.ParseHeader("v1,AAAA v1a,BBBB " + entry + " v3,CCCC")
	if !saw || len(got) != 1 || !bytes.Equal(got[0], sig) {
		t.Errorf("parsed %d signatures, saw %v", len(got), saw)
	}
	if got, saw := sign.ParseHeader("v1a,AAAA v3,x"); saw || len(got) != 0 {
		t.Errorf("skipped entries read as v2a")
	}
	if got, saw := sign.ParseHeader("v2a,not base64!"); !saw || len(got) != 0 {
		t.Errorf("malformed entry: %d, %v", len(got), saw)
	}
	if got, saw := sign.ParseHeader(""); saw || len(got) != 0 {
		t.Errorf("empty header")
	}
}

// Five minutes exactly is accepted and 301 seconds is refused, in both directions.
func TestToleranceBoundary(t *testing.T) {
	f := load(t)
	k := key(t, f, "signature main")
	pub := k.Public().(ed25519.PublicKey)
	cid := "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"
	body := []byte(`{}`)
	ts := int64(1767225600)
	h, err := sign.SignMessage([]ed25519.PrivateKey{k}, cid, "msg_1", time.Unix(ts, 0), body)
	if err != nil {
		t.Fatal(err)
	}
	m := sign.Message{ConnectionID: cid, WebhookID: h.ID, Timestamp: h.Timestamp, Signature: h.Signature, Body: body}
	for _, c := range []struct {
		skew int64
		ok   bool
	}{{0, true}, {300, true}, {-300, true}, {301, false}, {-301, false}} {
		err := sign.Verify(m, []ed25519.PublicKey{pub}, time.Unix(ts+c.skew, 0))
		if (err == nil) != c.ok {
			t.Errorf("skew %d: %v", c.skew, err)
		}
	}
	for _, bad := range []string{"", "+1767225600", "01767225600", "1767225600 ", "1.7e9"} {
		m.Timestamp = bad
		if err := sign.Verify(m, []ed25519.PublicKey{pub}, time.Unix(ts, 0)); !errors.Is(err, sign.ErrTimestamp) {
			t.Errorf("timestamp %q: %v", bad, err)
		}
	}
}

// A repeated webhook-id is not refused, and a retry carries a fresh timestamp and a
// fresh signature under the same identifier.
func TestARepeatedIdentifierIsNotRefused(t *testing.T) {
	f := load(t)
	k := key(t, f, "signature main")
	pub := k.Public().(ed25519.PublicKey)
	cid := "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"
	body := []byte(`{"a":1}`)
	t0 := time.Unix(1767225600, 0)
	h1, _ := sign.SignMessage([]ed25519.PrivateKey{k}, cid, "msg_1", t0, body)
	h2, _ := sign.SignMessage([]ed25519.PrivateKey{k}, cid, "msg_1", t0.Add(10*time.Minute), body)
	if h1.Signature == h2.Signature || h1.Timestamp == h2.Timestamp {
		t.Fatal("a retry reused the first timestamp or signature")
	}
	keys := sign.Keys{pub}
	for _, h := range []sign.Headers{h1, h1, h2} {
		m := sign.Message{ConnectionID: cid, WebhookID: h.ID, Timestamp: h.Timestamp, Signature: h.Signature, Body: body}
		if err := keys.Verify(m, t0.Add(10*time.Minute)); err != nil && h.Timestamp == h2.Timestamp {
			t.Errorf("fresh retry refused: %v", err)
		}
	}
	// The first signature, replayed after its timestamp left the tolerance, is refused.
	m := sign.Message{ConnectionID: cid, WebhookID: h1.ID, Timestamp: h1.Timestamp, Signature: h1.Signature, Body: body}
	if err := keys.Verify(m, t0.Add(10*time.Minute)); !errors.Is(err, sign.ErrTimestamp) {
		t.Errorf("stale signature: %v", err)
	}
	// And the same message twice inside the tolerance is accepted twice.
	for i := 0; i < 2; i++ {
		if err := keys.Verify(m, t0); err != nil {
			t.Errorf("repeat %d: %v", i, err)
		}
	}
}

func TestContentCodingIsRemovedBeforeVerifying(t *testing.T) {
	f := load(t)
	k := key(t, f, "signature main")
	pub := k.Public().(ed25519.PublicKey)
	cid := "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"
	body := bytes.Repeat([]byte(`{"x":"y"}`), 50)
	t0 := time.Unix(1767225600, 0)
	h, _ := sign.SignMessage([]ed25519.PrivateKey{k}, cid, "msg_1", t0, body)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(body)
	zw.Close()
	m := sign.Message{ConnectionID: cid, WebhookID: h.ID, Timestamp: h.Timestamp, Signature: h.Signature, Body: buf.Bytes(), ContentEncoding: "gzip"}
	if err := sign.Verify(m, []ed25519.PublicKey{pub}, t0); err != nil {
		t.Errorf("gzipped: %v", err)
	}
	m.ContentEncoding = ""
	if err := sign.Verify(m, []ed25519.PublicKey{pub}, t0); !errors.Is(err, sign.ErrSignature) {
		t.Errorf("coded bytes read as uncoded: %v", err)
	}
	m.ContentEncoding, m.Body = "br", buf.Bytes()
	if err := sign.Verify(m, []ed25519.PublicKey{pub}, t0); !errors.Is(err, sign.ErrCoding) {
		t.Errorf("unknown coding: %v", err)
	}
	m.ContentEncoding, m.Body = "gzip", []byte("not gzip")
	if err := sign.Verify(m, []ed25519.PublicKey{pub}, t0); !errors.Is(err, sign.ErrCoding) {
		t.Errorf("bad gzip: %v", err)
	}
}

func TestADecodedBodyIsCappedAtMaxBodyBytes(t *testing.T) {
	zeros := func(n int) []byte { return make([]byte, n) }
	coders := map[string]func([]byte) []byte{
		"gzip": func(b []byte) []byte {
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			zw.Write(b)
			zw.Close()
			return buf.Bytes()
		},
		"deflate": func(b []byte) []byte {
			var buf bytes.Buffer
			zw := zlib.NewWriter(&buf)
			zw.Write(b)
			zw.Close()
			return buf.Bytes()
		},
	}
	coders["identity"] = func(b []byte) []byte { return b }
	coders[""] = coders["identity"]
	for name, code := range coders {
		t.Run(name, func(t *testing.T) {
			if got, err := sign.DecodeBody(name, code(zeros(sign.MaxBodyBytes))); err != nil || len(got) != sign.MaxBodyBytes {
				t.Fatalf("a body of exactly the cap: %d bytes, %v", len(got), err)
			}
			if _, err := sign.DecodeBody(name, code(zeros(sign.MaxBodyBytes+1))); !errors.Is(err, sign.ErrTooLarge) {
				t.Fatalf("a body one byte over the cap: %v", err)
			}
		})
	}
	// A gzip body of a few KiB that decodes past the bound is refused.
	small := coders["gzip"](zeros(16 * sign.MaxBodyBytes))
	if len(small) > 64<<10 {
		t.Fatalf("the coded body is %d bytes", len(small))
	}
	if _, err := sign.DecodeBody("gzip", small); !errors.Is(err, sign.ErrTooLarge) {
		t.Fatalf("a small body that decodes past the bound: %v", err)
	}
}

// The bound is 1 MiB, and a reader refuses a longer body whole instead of returning it
// cut short at the bound.
func TestReadBodyRefusesALongerBodyWhole(t *testing.T) {
	if sign.MaxBodyBytes != 1048576 {
		t.Fatalf("MaxBodyBytes is %d, not 1 MiB", sign.MaxBodyBytes)
	}
	got, err := sign.ReadBody(bytes.NewReader(make([]byte, sign.MaxBodyBytes)), "")
	if err != nil || len(got) != sign.MaxBodyBytes {
		t.Fatalf("a body of exactly 1 MiB: %d bytes, %v", len(got), err)
	}
	got, err = sign.ReadBody(bytes.NewReader(make([]byte, sign.MaxBodyBytes+1)), "")
	if !errors.Is(err, sign.ErrTooLarge) || got != nil {
		t.Fatalf("a body one byte longer: %d bytes, %v", len(got), err)
	}
}

func TestKeyForms(t *testing.T) {
	f := load(t)
	pub := key(t, f, "signature main").Public().(ed25519.PublicKey)
	enc := sign.EncodeKey(pub)
	if len(enc) != 43 || strings.ContainsAny(enc, "=+/") {
		t.Fatalf("encoded %q", enc)
	}
	back, err := sign.DecodeKey(enc)
	if err != nil || !bytes.Equal(back, pub) {
		t.Fatalf("round trip: %v", err)
	}
	// Standard Webhooks' own key, in both forms.
	const swURL, swWhpk = "uWKK13PfwqyOgrqT0OrWKcS2uVD7e89-oUKnkoPjx7w", "whpk_uWKK13PfwqyOgrqT0OrWKcS2uVD7e89+oUKnkoPjx7w="
	if got, err := sign.WhpkFromKey(swURL); err != nil || got != swWhpk {
		t.Errorf("whpk %q, %v", got, err)
	}
	if got, err := sign.KeyFromWhpk(swWhpk); err != nil || got != swURL {
		t.Errorf("back %q, %v", got, err)
	}
	for name, bad := range map[string]string{
		"padded":      enc + "=",
		"standard":    strings.NewReplacer("-", "+", "_", "/").Replace("uWKK13PfwqyOgrqT0OrWKcS2uVD7e89-oUKnkoPjx7w"),
		"whpk":        swWhpk,
		"31 bytes":    base64.RawURLEncoding.EncodeToString(pub[:31]),
		"33 bytes":    base64.RawURLEncoding.EncodeToString(append(append([]byte{}, pub...), 0)),
		"empty":       "",
		"nonzero pad": enc[:42] + "B",
	} {
		if _, err := sign.DecodeKey(bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// A header of more than eight entries is refused as a signature that does not verify,
// before any entry is verified: nine entries that each verify are refused, and the same
// eight are not. A signer makes no header of more than eight.
func TestAHeaderOfMoreThanEightEntriesIsRefusedBeforeAnyIsVerified(t *testing.T) {
	cid := "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"
	t0 := time.Unix(1767225600, 0)
	pub, priv, _ := ed25519.GenerateKey(nil)
	body := []byte(`{"op":"feed"}`)
	h, err := sign.SignMessage([]ed25519.PrivateKey{priv}, cid, "msg_1", t0, body)
	if err != nil {
		t.Fatal(err)
	}
	entries := func(n int) string { return strings.TrimSpace(strings.Repeat(h.Signature+" ", n)) }
	m := sign.Message{ConnectionID: cid, WebhookID: h.ID, Timestamp: h.Timestamp, Signature: entries(sign.MaxEntries), Body: body}
	if err := sign.Verify(m, []ed25519.PublicKey{pub}, t0); err != nil {
		t.Fatalf("eight entries: %v", err)
	}
	m.Signature = entries(sign.MaxEntries + 1)
	if err := sign.Verify(m, []ed25519.PublicKey{pub}, t0); !errors.Is(err, sign.ErrEntries) || !errors.Is(err, sign.ErrSignature) {
		t.Fatalf("nine entries: %v", err)
	}
	keys := make([]ed25519.PrivateKey, sign.MaxEntries+1)
	for i := range keys {
		keys[i] = priv
	}
	if _, err := sign.SignMessage(keys, cid, "msg_1", t0, body); !errors.Is(err, sign.ErrEntries) {
		t.Fatalf("a signer of nine keys: %v", err)
	}
}

// The headers are checked before the body is read: a body above the bound is refused for
// its headers when they are missing or its timestamp is stale, and for its size only
// when they pass.
func TestTheHeadersAreCheckedBeforeTheBody(t *testing.T) {
	cid := "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"
	t0 := time.Unix(1767225600, 0)
	pub, priv, _ := ed25519.GenerateKey(nil)
	body := make([]byte, sign.MaxBodyBytes+1)
	h, err := sign.SignMessage([]ed25519.PrivateKey{priv}, cid, "msg_1", t0, []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	keys := []ed25519.PublicKey{pub}
	for _, c := range []struct {
		name string
		m    sign.Message
		want error
	}{
		{"no signature header", sign.Message{ConnectionID: cid, WebhookID: h.ID, Timestamp: h.Timestamp, Body: body}, sign.ErrUnsigned},
		{"no identifier", sign.Message{ConnectionID: cid, Timestamp: h.Timestamp, Signature: h.Signature, Body: body}, sign.ErrWebhookID},
		{"a stale timestamp", sign.Message{ConnectionID: cid, WebhookID: h.ID, Timestamp: sign.Timestamp(t0.Add(-6 * time.Minute)), Signature: h.Signature, Body: body}, sign.ErrTimestamp},
		{"headers that pass", sign.Message{ConnectionID: cid, WebhookID: h.ID, Timestamp: h.Timestamp, Signature: h.Signature, Body: body}, sign.ErrTooLarge},
	} {
		if err := sign.Verify(c.m, keys, t0); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	if err := sign.CheckHeaders(h.ID, h.Timestamp, h.Signature, t0); err != nil {
		t.Errorf("CheckHeaders of headers that pass: %v", err)
	}
}

// The bound counts a coded body's decoded bytes and no coded byte: a body of exactly 1 MiB
// written in gzip with no compression, longer than 1 MiB as it came, is read whole, and
// one byte more is refused.
func TestReadBodyBoundsTheDecodedBytesOfACodedBody(t *testing.T) {
	stored := func(n int) []byte {
		var buf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&buf, gzip.NoCompression)
		zw.Write(make([]byte, n))
		zw.Close()
		return buf.Bytes()
	}
	at := stored(sign.MaxBodyBytes)
	if len(at) <= sign.MaxBodyBytes {
		t.Fatalf("the coded body is %d bytes, not longer than the bound", len(at))
	}
	if got, err := sign.ReadBody(bytes.NewReader(at), "gzip"); err != nil || len(got) != sign.MaxBodyBytes {
		t.Fatalf("a coded body of exactly 1 MiB: %d bytes, %v", len(got), err)
	}
	if got, err := sign.DecodeBody("gzip", at); err != nil || len(got) != sign.MaxBodyBytes {
		t.Fatalf("DecodeBody of a coded body of exactly 1 MiB: %d bytes, %v", len(got), err)
	}
	if _, err := sign.ReadBody(bytes.NewReader(stored(sign.MaxBodyBytes+1)), "gzip"); !errors.Is(err, sign.ErrTooLarge) {
		t.Fatalf("a coded body one byte longer: %v", err)
	}
	if _, err := sign.ReadBody(bytes.NewReader([]byte("{}")), "br"); !errors.Is(err, sign.ErrCoding) {
		t.Fatalf("a coding this reader does not remove: %v", err)
	}
}

// emptyBlocks writes a gzip stream of empty stored blocks, as many as make it at least
// coded bytes long, and then body.
func emptyBlocks(coded int, body []byte) []byte {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.NoCompression)
	for buf.Len() < coded {
		zw.Flush()
	}
	zw.Write(body)
	zw.Close()
	return buf.Bytes()
}

// A valid gzip stream of about 3 MiB whose decoded body is exactly 1 MiB is read whole:
// empty stored blocks carry nothing, and no limit on the coded bytes refuses them.
func TestReadBodyAcceptsAnyCodedLengthOfAnExactBody(t *testing.T) {
	body := append(bytes.Repeat([]byte{' '}, sign.MaxBodyBytes-2), '{', '}')
	coded := emptyBlocks(3<<20, body)
	if len(coded) < 3<<20 {
		t.Fatalf("the coded body is %d bytes, not 3 MiB", len(coded))
	}
	got, err := sign.ReadBody(bytes.NewReader(coded), "gzip")
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("%d coded bytes of exactly 1 MiB decoded: %d bytes, %v", len(coded), len(got), err)
	}
	if got, err := sign.DecodeBody("gzip", coded); err != nil || len(got) != sign.MaxBodyBytes {
		t.Fatalf("DecodeBody: %d bytes, %v", len(got), err)
	}
	over := emptyBlocks(3<<20, append(body, ' '))
	if _, err := sign.ReadBody(bytes.NewReader(over), "gzip"); !errors.Is(err, sign.ErrTooLarge) {
		t.Fatalf("the same stream with one byte more: %v", err)
	}
}

// A stream that stops with an error of its own, as one does that passes its deadline, is
// that error and not a body in no coding.
func TestReadBodyKeepsTheErrorOfAStreamThatCannotBeRead(t *testing.T) {
	stalled := errors.New("the read deadline passed")
	head := []byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff}
	r := io.MultiReader(bytes.NewReader(head), bytes.NewReader(bytes.Repeat([]byte{0, 0, 0, 0xff, 0xff}, 1000)), errReader{stalled})
	if _, err := sign.ReadBody(r, "gzip"); !errors.Is(err, stalled) || errors.Is(err, sign.ErrCoding) {
		t.Fatalf("a stream that stalls: %v", err)
	}
	if _, err := sign.ReadBody(bytes.NewReader([]byte("not gzip at all")), "gzip"); !errors.Is(err, sign.ErrCoding) {
		t.Fatalf("a body that is no gzip stream: %v", err)
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }
