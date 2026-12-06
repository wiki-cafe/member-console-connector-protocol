// SPDX-License-Identifier: Apache-2.0

package vectors

import (
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"strconv"
	"strings"
)

// Standard Webhooks' own test vector for `v2a`, copied from its specification at
// the commit below (spec/standard-webhooks.md, "Asymmetric signatures"). Its
// endpoint identifier is not a connection identifier: the signing layer takes
// any identifier without a full stop.
const (
	swRepository = "https://github.com/standard-webhooks/standard-webhooks"
	swCommit     = "3d65b1824b6697f05a5a4584e7062bd23512fc8e"
	swEndpoint   = "ep_2fVZdC8Kx9TR4ZoCqHWt3NnLgRb"
	swMessageID  = "msg_2KWPBgLlAfxdpx2AI54pPJ85f4W"
	swTimestamp  = "1674087231"
	swBody       = `{"type":"contact.created","timestamp":"2022-11-03T20:26:10.344522Z","data":{"id":"1f81eb52-5198-4599-803e-771906343485"}}`
	swSecretKey  = "whsk_4uKPjji/dhB8w6GW3YYDnIMYvXcdHrvH6lidTr4Z+EY="
	swPublicKey  = "whpk_uWKK13PfwqyOgrqT0OrWKcS2uVD7e89+oUKnkoPjx7w="
	swDigest     = "YXCi5iN+rjB+iEb6bvg1XbWbVBL+r2S+as3k3n1Ih/A="
	swSignature  = "v2a,kG9XaxZjAEpKB8KeQQb5G1Xp73YH5Rf5gxoWe7cg1kYMiyspdtZXe9w+dAwKeOurAwxfqmlOG/QR4m9s37DzAg=="
)

func swPublic() []byte {
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(swPublicKey, "whpk_"))
	if err != nil {
		panic(err)
	}
	return b
}

type sigVector struct {
	Name             string   `json:"name"`
	Reason           string   `json:"reason"`
	ConnectionID     string   `json:"connection_id"`
	WebhookID        string   `json:"webhook_id"`
	WebhookTimestamp string   `json:"webhook_timestamp"`
	ContentEncoding  string   `json:"content_encoding,omitempty"`
	Body             string   `json:"body,omitempty"`
	BodyBase64       string   `json:"body_base64,omitempty"`
	SignedString     string   `json:"signed_string,omitempty"`
	DigestHex        string   `json:"digest_hex,omitempty"`
	WebhookSignature string   `json:"webhook_signature"`
	PublicKeys       []string `json:"public_keys"`
	VerifierClock    int64    `json:"verifier_clock"`
	Verdict          string   `json:"verdict"`
	Refusal          string   `json:"refusal,omitempty"`
}

type signaturesFile struct {
	Description      string `json:"description"`
	Version          string `json:"protocol_version"`
	StandardWebhooks struct {
		Repository string `json:"repository"`
		Commit     string `json:"commit"`
		File       string `json:"file"`
		Section    string `json:"section"`
	} `json:"standard_webhooks"`
	Signing string            `json:"signing"`
	Seeds   map[string]string `json:"test_key_seeds_hex"`
	Vectors []sigVector       `json:"vectors"`
}

// Refusal names a vector gives, one for each error Verify returns.
var refusalName = map[error]string{
	ErrWebhookID: "webhook_id", ErrTimestamp: "timestamp", ErrUnsigned: "unsigned", ErrSignature: "signature", ErrBodyCoding: "coding",
}

func buildSignatures(apply string) (*signaturesFile, error) {
	f := &signaturesFile{Version: "0.1"}
	f.Description = "Signature vectors of protocol 0.1: Standard Webhooks v2a, pure Ed25519 over the SHA-256 hash of connection_id.webhook-id.webhook-timestamp.body. A verifier takes the vector's connection_id as the identifier of the connection whose keys it holds, public_keys as its list of keys, and verifier_clock as its clock, and reaches the verdict."
	f.StandardWebhooks.Repository = swRepository
	f.StandardWebhooks.Commit = swCommit
	f.StandardWebhooks.File = "spec/standard-webhooks.md"
	f.StandardWebhooks.Section = "Asymmetric signatures"
	f.Signing = "Each signature entry is `v2a,` and the standard base64 of a pure Ed25519 signature (RFC 8032, section 5.1) over the 32 bytes of the SHA-256 hash of the signed string, the body being its bytes before any content coding. The header holds entries separated by single spaces. Keys are written as the pull code writes them, unpadded base64url of 32 bytes; the Standard Webhooks vector also names its key in the whpk_ form."
	f.Seeds = map[string]string{}

	const ts = 1767225600
	tsS := strconv.Itoa(ts)
	body := []byte(apply)
	signer := func(name string) (ed25519.PrivateKey, string) {
		k := keyFor(name)
		f.Seeds[name] = hex.EncodeToString(k.Seed())
		b64, _ := KeyForms(pub(k))
		return k, b64
	}
	main, mainKey := signer("signature main")
	old, oldKey := signer("signature old")
	_, strangerKey := signer("signature stranger")

	add := func(v sigVector) {
		v.PublicKeys = orEmpty(v.PublicKeys)
		d := SignedDigest(v.ConnectionID, v.WebhookID, v.WebhookTimestamp, decodedBody(v))
		v.DigestHex = hex.EncodeToString(d[:])
		v.SignedString = v.ConnectionID + "." + v.WebhookID + "." + v.WebhookTimestamp + "." + string(decodedBody(v))
		f.Vectors = append(f.Vectors, v)
	}
	valid := func(v sigVector) { v.Verdict = "valid"; add(v) }
	refused := func(v sigVector, err error) { v.Verdict = "refused"; v.Refusal = refusalName[err]; add(v) }
	base := func(name, reason string) sigVector {
		return sigVector{Name: name, Reason: reason, ConnectionID: ConnID, WebhookID: "msg_2f9Lk3", WebhookTimestamp: tsS,
			Body: apply, WebhookSignature: SignV2a(main, ConnID, "msg_2f9Lk3", tsS, body), PublicKeys: []string{mainKey}, VerifierClock: ts}
	}

	// Standard Webhooks' own vector.
	valid(sigVector{Name: "standard webhooks vector", Reason: "the vector of Standard Webhooks' specification at the commit above, under its endpoint identifier",
		ConnectionID: swEndpoint, WebhookID: swMessageID, WebhookTimestamp: swTimestamp, Body: swBody, WebhookSignature: swSignature,
		PublicKeys: []string{keyB64(swPublic())}, VerifierClock: 1674087231})
	refused(sigVector{Name: "standard webhooks vector under another endpoint", Reason: "the same signature checked under another endpoint identifier",
		ConnectionID: OtherConnID, WebhookID: swMessageID, WebhookTimestamp: swTimestamp, Body: swBody, WebhookSignature: swSignature,
		PublicKeys: []string{keyB64(swPublic())}, VerifierClock: 1674087231}, ErrSignature)

	// A vector with a connection identifier.
	valid(base("connection identifier", "a push body signed under its connection's identifier"))
	v := base("another connection's identifier", "the same signature checked under another connection's identifier")
	v.ConnectionID = OtherConnID
	refused(v, ErrSignature)
	v = base("identifier upper-cased", "the identifier is compared byte for byte, so its upper-case form verifies nothing")
	v.ConnectionID = strings.ToUpper(ConnID)
	refused(v, ErrSignature)

	// Entries.
	v = base("v1a entry alone", "a v1a entry, which signs msg_id.timestamp.payload as the earlier scheme did, is skipped, and a message whose only entries are skipped is unsigned")
	v1a := ed25519.Sign(main, []byte("msg_2f9Lk3."+tsS+"."+apply))
	v.WebhookSignature = "v1a," + base64.StdEncoding.EncodeToString(v1a)
	refused(v, ErrUnsigned)
	v = base("v1a entry beside a v2a entry", "a receiver skips an entry with another prefix and accepts the message on its v2a entry")
	v.WebhookSignature = "v1a," + base64.StdEncoding.EncodeToString(v1a) + " " + v.WebhookSignature
	valid(v)
	v = base("ed25519ph signature", "an Ed25519ph signature (RFC 8032, section 5.1) over the same 32 bytes, labelled v2a, is not a pure Ed25519 signature")
	d := SignedDigest(ConnID, "msg_2f9Lk3", tsS, body)
	h := sha512.Sum512(d[:])
	ph, err := main.Sign(nil, h[:], &ed25519.Options{Hash: crypto.SHA512})
	if err != nil {
		return nil, err
	}
	v.WebhookSignature = "v2a," + base64.StdEncoding.EncodeToString(ph)
	refused(v, ErrSignature)
	v = base("no entry", "a header with no entry")
	v.WebhookSignature = ""
	refused(v, ErrUnsigned)
	v = base("signature of another key", "an entry that verifies under no key of the list")
	v.PublicKeys = []string{strangerKey}
	refused(v, ErrSignature)
	v = base("body changed by one byte", "the body is not the signed body")
	v.Body = strings.Replace(apply, `"granted":true`, `"granted":fals`, 1)
	refused(v, ErrSignature)

	// An overlap of keys.
	two := base("two entries, receiver holds the new key", "during an overlap of keys a sender sends one entry for each key, and a receiver holding either key accepts it")
	two.WebhookSignature = SignV2a(old, ConnID, two.WebhookID, tsS, body) + " " + SignV2a(main, ConnID, two.WebhookID, tsS, body)
	valid(two)
	two.Name = "two entries, receiver holds the old key"
	two.PublicKeys = []string{oldKey}
	valid(two)
	two.Name = "two entries, receiver holds both keys"
	two.PublicKeys = []string{oldKey, mainKey}
	valid(two)
	two.Name = "two entries, receiver holds neither key"
	two.PublicKeys = []string{strangerKey}
	refused(two, ErrSignature)

	// The number of entries.
	v = base("eight entries", "a header holds at most eight entries, and a receiver accepts one of eight whose last entry verifies")
	v.WebhookSignature = strings.Repeat(SignV2a(old, ConnID, v.WebhookID, tsS, body)+" ", MaxEntries-1) + v.WebhookSignature
	valid(v)
	v = base("nine entries", "a header of more than eight entries is refused before any entry is verified, though its first entry verifies")
	v.WebhookSignature += strings.Repeat(" "+SignV2a(old, ConnID, v.WebhookID, tsS, body), MaxEntries)
	refused(v, ErrSignature)

	// The clock.
	v = base("timestamp six minutes old", "a timestamp more than five minutes before the verifier's clock")
	v.VerifierClock = ts + 360
	refused(v, ErrTimestamp)
	v = base("timestamp four minutes ahead", "a timestamp inside the tolerance, ahead of the verifier's clock")
	v.VerifierClock = ts - 240
	valid(v)
	v = base("timestamp five minutes old", "exactly five minutes is not more than five minutes")
	v.VerifierClock = ts + 300
	valid(v)
	v = base("timestamp 301 seconds old", "a second past the tolerance")
	v.VerifierClock = ts + 301
	refused(v, ErrTimestamp)
	v = base("timestamp 301 seconds ahead", "a second past the tolerance, ahead")
	v.VerifierClock = ts - 301
	refused(v, ErrTimestamp)

	// The identifier.
	v = base("webhook-id with a full stop", "a webhook-id holds no full stop")
	v.WebhookID = "msg.1"
	v.WebhookSignature = SignV2a(main, ConnID, v.WebhookID, tsS, body)
	refused(v, ErrWebhookID)
	v = base("webhook-id msg_1", "a webhook-id of letters, digits, hyphens and underscores")
	v.WebhookID = "msg_1"
	v.WebhookSignature = SignV2a(main, ConnID, v.WebhookID, tsS, body)
	valid(v)

	// Content coding.
	zipped, err := storedGzip(body)
	if err != nil {
		return nil, err
	}
	v = base("gzipped body signed over its uncoded bytes", "the signature covers the bytes before any content coding, and a receiver removes the coding before it verifies")
	v.Body, v.ContentEncoding, v.BodyBase64 = "", "gzip", base64.StdEncoding.EncodeToString(zipped)
	valid(v)
	v.Name = "gzipped body signed over its coded bytes"
	v.Reason = "a signature over the gzipped bytes does not cover the uncoded body"
	dz := SignedDigest(ConnID, v.WebhookID, tsS, zipped)
	v.WebhookSignature = "v2a," + base64.StdEncoding.EncodeToString(ed25519.Sign(main, dz[:]))
	refused(v, ErrSignature)
	last := &f.Vectors[len(f.Vectors)-1]
	last.SignedString, last.DigestHex = "", hex.EncodeToString(dz[:])

	// The published vector's pieces are checked by the test: the digest.
	if got := SignedDigest(swEndpoint, swMessageID, swTimestamp, []byte(swBody)); base64.StdEncoding.EncodeToString(got[:]) != swDigest {
		return nil, fmt.Errorf("the Standard Webhooks digest does not reproduce")
	}
	return f, nil
}

func keyB64(k []byte) string { b, _ := KeyForms(k); return b }

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// decodedBody is the body of a vector as the signature covers it.
func decodedBody(v sigVector) []byte {
	if v.ContentEncoding == "gzip" {
		raw, _ := base64.StdEncoding.DecodeString(v.BodyBase64)
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil
		}
		var out bytes.Buffer
		_, _ = out.ReadFrom(zr)
		return out.Bytes()
	}
	return []byte(v.Body)
}

// storedGzip returns data as one gzip member (RFC 1952) holding one final stored
// block (RFC 1951, section 3.2.4), written by hand so that the vector's bytes are
// the same under every Go release: compress/gzip frames even uncompressed data
// differently from one release, or one go line, to another. data is at most 65535
// bytes, the most one stored block holds.
func storedGzip(data []byte) ([]byte, error) {
	if len(data) > 0xffff {
		return nil, fmt.Errorf("vectors: a stored block holds at most 65535 bytes, not %d", len(data))
	}
	// ID1, ID2, CM deflate, no flags, no modification time, no extra flags, OS unknown.
	out := []byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff}
	n := uint16(len(data))
	out = append(out, 1) // BFINAL 1, BTYPE 00: the last block, stored.
	out = binary.LittleEndian.AppendUint16(out, n)
	out = binary.LittleEndian.AppendUint16(out, ^n)
	out = append(out, data...)
	out = binary.LittleEndian.AppendUint32(out, crc32.ChecksumIEEE(data))
	return binary.LittleEndian.AppendUint32(out, uint32(len(data))), nil
}
