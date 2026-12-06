// SPDX-License-Identifier: Apache-2.0

package vectors

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// Tolerance is the difference, in seconds, between a message's timestamp and the
// receiver's clock beyond which the message is refused.
const Tolerance = 300

// MaxEntries is the most entries a `webhook-signature` header holds; a header with more
// is refused as one whose signature does not verify, before any entry is verified.
const MaxEntries = 8

// The reasons Verify gives, which the vectors name as the verdict's refusal.
var (
	ErrWebhookID  = errors.New("webhook-id is outside its shape")
	ErrTimestamp  = errors.New("webhook-timestamp is not whole seconds in decimal, or is more than five minutes from the clock")
	ErrUnsigned   = errors.New("no v2a entry: the message is unsigned")
	ErrSignature  = errors.New("no v2a entry verifies under a key of the list")
	ErrBodyCoding = errors.New("the body's content coding cannot be removed")
)

var webhookID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

// SignedDigest is the 32 bytes a v2a signature covers: the SHA-256 hash of the
// string `<connection identifier>.<webhook-id>.<webhook-timestamp>.<body>`, the
// body as its bytes before any content coding.
func SignedDigest(connectionID, id, timestamp string, body []byte) [32]byte {
	var b bytes.Buffer
	b.WriteString(connectionID)
	b.WriteByte('.')
	b.WriteString(id)
	b.WriteByte('.')
	b.WriteString(timestamp)
	b.WriteByte('.')
	b.Write(body)
	return sha256.Sum256(b.Bytes())
}

// SignV2a returns the header entry `v2a,<signature>`: a pure Ed25519 signature
// over SignedDigest, in standard base64.
func SignV2a(priv ed25519.PrivateKey, connectionID, id, timestamp string, body []byte) string {
	d := SignedDigest(connectionID, id, timestamp, body)
	return "v2a," + base64.StdEncoding.EncodeToString(ed25519.Sign(priv, d[:]))
}

// Check is what a receiver holds when it verifies a message.
type Check struct {
	// ConnectionID is the identifier of the connection whose keys the receiver
	// holds.
	ConnectionID string
	// Headers of the message.
	WebhookID, Timestamp, Signature string
	// Body is the body as received, and ContentEncoding its content coding, if any.
	Body            []byte
	ContentEncoding string
	// Keys is the receiver's list of keys for the connection.
	Keys []ed25519.PublicKey
	// Now is the receiver's clock, in whole seconds since the Unix epoch.
	Now int64
}

// Verify checks a message as every receiver does: the identifier's shape, the
// timestamp's tolerance, the removal of the body's coding, the number of the header's
// entries, then each `v2a,` entry of the header under each key, over the body with its
// coding removed. It skips every entry with another prefix, so a message whose only
// entries are skipped is unsigned.
func Verify(c Check) error {
	if !webhookID.MatchString(c.WebhookID) {
		return ErrWebhookID
	}
	ts, err := strconv.ParseInt(c.Timestamp, 10, 64)
	if err != nil || strconv.FormatInt(ts, 10) != c.Timestamp {
		return ErrTimestamp
	}
	if d := c.Now - ts; d > Tolerance || d < -Tolerance {
		return ErrTimestamp
	}
	body := c.Body
	switch c.ContentEncoding {
	case "":
	case "gzip":
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("%w: %v", ErrBodyCoding, err)
		}
		if body, err = io.ReadAll(zr); err != nil {
			return fmt.Errorf("%w: %v", ErrBodyCoding, err)
		}
	default:
		return ErrBodyCoding
	}
	entries := strings.Split(c.Signature, " ")
	if len(entries) > MaxEntries {
		return ErrSignature
	}
	digest := SignedDigest(c.ConnectionID, c.WebhookID, c.Timestamp, body)
	any := false
	for _, entry := range entries {
		enc, ok := strings.CutPrefix(entry, "v2a,")
		if !ok {
			continue
		}
		any = true
		sig, err := base64.StdEncoding.DecodeString(enc)
		if err != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		for _, k := range c.Keys {
			if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, digest[:], sig) {
				return nil
			}
		}
	}
	if !any {
		return ErrUnsigned
	}
	return ErrSignature
}

// KeyForms returns a public key as the pull code writes it (unpadded base64url
// of its 32 bytes) and as Standard Webhooks' libraries read it (`whpk_` and the
// padded standard base64).
func KeyForms(pub []byte) (b64url, whpk string) {
	return base64.RawURLEncoding.EncodeToString(pub), "whpk_" + base64.StdEncoding.EncodeToString(pub)
}

// DecodeKey reads a public key in either form.
func DecodeKey(s string) (ed25519.PublicKey, error) {
	var raw []byte
	var err error
	if rest, ok := strings.CutPrefix(s, "whpk_"); ok {
		raw, err = base64.StdEncoding.DecodeString(rest)
	} else {
		raw, err = base64.RawURLEncoding.DecodeString(s)
	}
	if err != nil {
		return nil, err
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("a key is 32 bytes, got %d", len(raw))
	}
	return raw, nil
}
