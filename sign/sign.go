// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Tolerance is the largest difference, in either direction, between a message's
// timestamp and the receiver's clock that a receiver accepts. A difference of
// exactly Tolerance is accepted.
const Tolerance = 5 * time.Minute

// MaxBodyBytes is the bound on every body of the protocol, a request or an answer,
// in either direction: 1 MiB, counted after any content coding is removed
// (spec/transports.md). A longer body is refused whole with ErrTooLarge and never
// read cut short at the bound, and a small coded body cannot be made to fill memory.
const MaxBodyBytes = 1 << 20

// Prefix begins every entry of the `webhook-signature` header that this package
// reads or writes.
const Prefix = "v2a,"

// MaxEntries is the most entries a `webhook-signature` header carries. Each entry costs
// a receiver a verification, so a header with more is refused, as one whose entries do
// not verify is, before any is verified.
const MaxEntries = 8

// The reasons Verify gives. Each names the check that refuses, as the vectors'
// `refusal` member does.
var (
	ErrWebhookID  = errors.New("sign: webhook-id is outside its shape")
	ErrTimestamp  = errors.New("sign: webhook-timestamp is not whole seconds in decimal, or is more than five minutes from the clock")
	ErrUnsigned   = errors.New("sign: no v2a entry: the message is unsigned")
	ErrSignature  = errors.New("sign: no v2a entry verifies under a key of the list")
	ErrCoding     = errors.New("sign: the body's content coding cannot be removed")
	ErrTooLarge   = errors.New("sign: the body is larger than 1 MiB")
	ErrKey        = errors.New("sign: a public key is 32 bytes written as 43 characters of unpadded base64url")
	ErrNoSigners  = errors.New("sign: at least one key is needed to sign")
	ErrEntries    = fmt.Errorf("%w: the header carries more than 8 entries", ErrSignature)
	errWhpkPrefix = errors.New("sign: a whpk_ key starts with whpk_")
)

var webhookID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

// ValidWebhookID reports whether s is a message identifier: 1 to 256 characters
// from A-Z, a-z, 0-9, `-` and `_`. It holds no full stop, because the signed
// string joins its parts with full stops.
func ValidWebhookID(s string) bool { return webhookID.MatchString(s) }

// Digest returns the 32 bytes a signature covers: the SHA-256 hash of
// `<connection identifier>.<webhook-id>.<webhook-timestamp>.<body>`, each part as
// sent and the body as its bytes before any content coding.
func Digest(connectionID, webhookID, timestamp string, body []byte) [32]byte {
	var b bytes.Buffer
	b.Grow(len(connectionID) + len(webhookID) + len(timestamp) + len(body) + 3)
	b.WriteString(connectionID)
	b.WriteByte('.')
	b.WriteString(webhookID)
	b.WriteByte('.')
	b.WriteString(timestamp)
	b.WriteByte('.')
	b.Write(body)
	return sha256.Sum256(b.Bytes())
}

// Timestamp writes a time as the header carries it: whole seconds since the Unix
// epoch, in decimal.
func Timestamp(t time.Time) string { return strconv.FormatInt(t.Unix(), 10) }

// Sign returns the signature of one message: pure Ed25519 (RFC 8032, section 5.1)
// over Digest. It is the 64 signature bytes and not a header entry; Entry writes
// one.
func Sign(key ed25519.PrivateKey, connectionID, webhookID, timestamp string, body []byte) ([]byte, error) {
	if !ValidWebhookID(webhookID) {
		return nil, ErrWebhookID
	}
	if _, ok := parseTimestamp(timestamp); !ok {
		return nil, ErrTimestamp
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, ErrKey
	}
	d := Digest(connectionID, webhookID, timestamp, body)
	return ed25519.Sign(key, d[:]), nil
}

// Entry writes one header entry: `v2a,` and the standard base64 alphabet with
// padding (RFC 4648, section 4) of the 64 signature bytes.
func Entry(signature []byte) string {
	return Prefix + base64.StdEncoding.EncodeToString(signature)
}

// Headers are the three headers every message carries.
type Headers struct {
	ID        string // webhook-id
	Timestamp string // webhook-timestamp
	Signature string // webhook-signature
}

// SignMessage signs a message with each key given and returns its three headers.
// The header holds one entry for each key, separated by single spaces: one key
// outside an overlap and two during it. The body is signed as the bytes that will
// be sent, before any content coding, and the request is sent with no
// Content-Encoding header.
func SignMessage(keys []ed25519.PrivateKey, connectionID, webhookID string, at time.Time, body []byte) (Headers, error) {
	if len(keys) == 0 {
		return Headers{}, ErrNoSigners
	}
	if len(keys) > MaxEntries {
		return Headers{}, ErrEntries
	}
	ts := Timestamp(at)
	entries := make([]string, 0, len(keys))
	for _, k := range keys {
		sig, err := Sign(k, connectionID, webhookID, ts, body)
		if err != nil {
			return Headers{}, err
		}
		entries = append(entries, Entry(sig))
	}
	return Headers{ID: webhookID, Timestamp: ts, Signature: strings.Join(entries, " ")}, nil
}

// ParseHeader reads a `webhook-signature` header: entries separated by single
// spaces. It returns the signatures of the entries that begin `v2a,` and decode to
// 64 bytes, and skips every other entry, whatever its prefix (`v1`, `v1a` or a
// prefix not yet defined). sawV2a reports whether any entry began `v2a,`, so that a
// message whose only entries are skipped can be told from one whose entries do not
// verify.
func ParseHeader(header string) (signatures [][]byte, sawV2a bool) {
	for _, entry := range strings.Split(header, " ") {
		enc, ok := strings.CutPrefix(entry, Prefix)
		if !ok {
			continue
		}
		sawV2a = true
		sig, err := base64.StdEncoding.DecodeString(enc)
		if err != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		signatures = append(signatures, sig)
	}
	return signatures, sawV2a
}

// Message is a message as a receiver holds it.
type Message struct {
	// ConnectionID is the identifier of the connection whose keys the receiver
	// holds. It is never read from the request.
	ConnectionID string
	// WebhookID, Timestamp and Signature are the three headers as received.
	WebhookID, Timestamp, Signature string
	// Body is the body as received, and ContentEncoding the request's or answer's
	// Content-Encoding header, if any.
	Body            []byte
	ContentEncoding string
}

// Keys is a receiver's list of public keys for one connection. A message is
// accepted when any `v2a` entry verifies under any key of the list.
type Keys []ed25519.PublicKey

// CheckHeaders makes the first checks of `spec/signatures.md`, which need no body: the
// three headers are present, the identifier is in its shape, and the timestamp is within
// the tolerance of now. A receiver makes them before it reads the body, so that a body
// above the bound whose headers fail is refused for its headers.
func CheckHeaders(webhookID, timestamp, signature string, now time.Time) error {
	if !ValidWebhookID(webhookID) {
		return ErrWebhookID
	}
	ts, ok := parseTimestamp(timestamp)
	if !ok {
		return ErrTimestamp
	}
	if d := now.Unix() - ts; d > int64(Tolerance/time.Second) || d < -int64(Tolerance/time.Second) {
		return ErrTimestamp
	}
	if signature == "" {
		return ErrUnsigned
	}
	return nil
}

// Verify checks a message as every receiver does, in the order of
// `spec/signatures.md`: the headers' presence, the identifier's shape and the
// timestamp's tolerance against now (CheckHeaders), the removal of the content coding
// within the bound, and then, once a header of more than MaxEntries entries is refused
// unread, each `v2a` entry under each key, over the decoded body. It does not refuse a
// message whose webhook-id it has seen.
func (k Keys) Verify(m Message, now time.Time) error {
	if err := CheckHeaders(m.WebhookID, m.Timestamp, m.Signature, now); err != nil {
		return err
	}
	body, err := DecodeBody(m.ContentEncoding, m.Body)
	if err != nil {
		return err
	}
	if strings.Count(m.Signature, " ")+1 > MaxEntries {
		return ErrEntries
	}
	sigs, saw := ParseHeader(m.Signature)
	if !saw {
		return ErrUnsigned
	}
	digest := Digest(m.ConnectionID, m.WebhookID, m.Timestamp, body)
	for _, sig := range sigs {
		for _, key := range k {
			if len(key) == ed25519.PublicKeySize && ed25519.Verify(key, digest[:], sig) {
				return nil
			}
		}
	}
	return ErrSignature
}

// Verify is Keys.Verify.
func Verify(m Message, keys []ed25519.PublicKey, now time.Time) error {
	return Keys(keys).Verify(m, now)
}

// parseTimestamp reads whole seconds in decimal and nothing else: no sign, no
// leading zero, no space.
func parseTimestamp(s string) (int64, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || strconv.FormatInt(n, 10) != s {
		return 0, false
	}
	return n, true
}

// DecodeBody removes a content coding: none, `identity`, `gzip`, `deflate` or
// their `x-` spellings. Any other coding and a stacked one fail with ErrCoding, and a
// body that is longer than MaxBodyBytes once decoded fails with ErrTooLarge: the
// decoder stops reading one byte past the bound.
func DecodeBody(contentEncoding string, body []byte) ([]byte, error) {
	return ReadBody(bytes.NewReader(body), contentEncoding)
}

// ReadBody reads a body as it came and removes its content coding as DecodeBody does,
// and returns the decoded bytes. It stops reading once the decoded bytes pass
// MaxBodyBytes and refuses the body whole with ErrTooLarge, never returning one cut
// short, so a body of exactly the bound is read whatever its coded size, and a small
// coded body cannot make it hold more. Only the decoded bytes are bounded: a coded
// body may be longer than the bound, and any number of its bytes may carry no decoded
// byte, as a run of empty gzip blocks does. A reader that is given a stream which does
// not end bounds it by its deadline, the request's.
func ReadBody(r io.Reader, contentEncoding string) ([]byte, error) {
	c := coding(contentEncoding)
	if c == "" {
		b, err := io.ReadAll(io.LimitReader(r, MaxBodyBytes+1))
		if err != nil {
			return nil, err
		}
		if len(b) > MaxBodyBytes {
			return nil, ErrTooLarge
		}
		return b, nil
	}
	if c == "?" {
		return nil, ErrCoding
	}
	src := &failing{r: r}
	dec, err := decoder(c, src)
	if err != nil {
		return nil, codingErr(src, err)
	}
	out, err := io.ReadAll(io.LimitReader(dec, MaxBodyBytes+1))
	switch {
	case len(out) > MaxBodyBytes:
		return nil, ErrTooLarge
	case err != nil:
		return nil, codingErr(src, err)
	}
	return out, nil
}

// failing remembers the error, other than the end, that the body's own reader gave, so
// that a body which could not be read is told from a body that is not in its coding.
type failing struct {
	r   io.Reader
	err error
}

func (f *failing) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if err != nil && err != io.EOF && f.err == nil {
		f.err = err
	}
	return n, err
}

// codingErr is the error of a body the decoder could not read: the reader's own error
// when the body could not be read, such as one that passed its deadline, and ErrCoding
// when the bytes read are no stream of the coding.
func codingErr(src *failing, err error) error {
	if src.err != nil {
		return src.err
	}
	return fmt.Errorf("%w: %v", ErrCoding, err)
}

// coding names a body's content coding: "" for none, "gzip" or "deflate", or "?" for
// any other and for a stacked one.
func coding(contentEncoding string) string {
	switch strings.ToLower(strings.TrimSpace(contentEncoding)) {
	case "", "identity":
		return ""
	case "gzip", "x-gzip":
		return "gzip"
	case "deflate", "x-deflate":
		return "deflate"
	}
	return "?"
}

// decoder reads r through the decoder of a coding. RFC 9110, section 8.4.1.2, means
// zlib by `deflate`, and some senders write raw deflate: a body whose first two bytes
// are no zlib header is read as raw deflate.
func decoder(c string, r io.Reader) (io.Reader, error) {
	if c == "gzip" {
		return gzip.NewReader(r)
	}
	br := bufio.NewReader(r)
	if h, err := br.Peek(2); err == nil && h[0]&0x0f == 8 && (uint16(h[0])<<8|uint16(h[1]))%31 == 0 {
		return zlib.NewReader(br)
	}
	return flate.NewReader(br), nil
}

// EncodeKey writes a public key as the pull code's `k` does: unpadded base64url
// (RFC 4648, section 5) of its 32 bytes, 43 characters.
func EncodeKey(pub ed25519.PublicKey) string {
	return base64.RawURLEncoding.EncodeToString(pub)
}

// DecodeKey reads a public key written as EncodeKey writes it. A padded value, a
// value in the standard alphabet, a `whpk_` value and a value that does not decode
// to 32 bytes are refused.
func DecodeKey(s string) (ed25519.PublicKey, error) {
	if len(s) != 43 {
		return nil, ErrKey
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, ErrKey
	}
	return ed25519.PublicKey(b), nil
}

// Whpk writes a public key in the form Standard Webhooks' libraries read: `whpk_`
// and the standard base64 alphabet with padding. No signed input and no proof of the
// protocol uses it.
func Whpk(pub ed25519.PublicKey) string {
	return "whpk_" + base64.StdEncoding.EncodeToString(pub)
}

// WhpkFromKey converts a public key written as unpadded base64url to the padded
// `whpk_` form.
func WhpkFromKey(b64url string) (string, error) {
	pub, err := DecodeKey(b64url)
	if err != nil {
		return "", err
	}
	return Whpk(pub), nil
}

// KeyFromWhpk converts the `whpk_` form to unpadded base64url.
func KeyFromWhpk(whpk string) (string, error) {
	rest, ok := strings.CutPrefix(whpk, "whpk_")
	if !ok {
		return "", errWhpkPrefix
	}
	b, err := base64.StdEncoding.DecodeString(rest)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return "", ErrKey
	}
	return EncodeKey(b), nil
}
