// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"membcons.dev/connector/sign"
)

// forgedMsg is a message the suite signs, or fails to sign, as a case needs: the
// pieces of a signed message that a receiver checks, each of which a case may
// change. Honest, it is a message of the console under the console's key.
type forgedMsg struct {
	// Real is the identifier of the connection the receiver holds.
	Real string
	// Conn is the identifier the signature is made under.
	Conn string
	ID   string
	At   time.Time
	Keys []ed25519.PrivateKey
	// Body is the body before any content coding.
	Body []byte
	// Signed is the body the signature covers, Body when nil.
	Signed []byte
	// Encoding is the content coding the body is sent in, `gzip` or none, and
	// SignCoded makes the signature cover the coded bytes.
	Encoding  string
	SignCoded bool
	// Hollow, with the gzip coding, writes empty stored blocks, which carry no byte,
	// before the body until the coded body is at least this many bytes long.
	Hollow int
	// Entries makes the signature entries from the digest, one `v2a` entry for each
	// key when nil.
	Entries func(digest []byte, keys []ed25519.PrivateKey) []string
	// Tamper changes the headers after they were made.
	Tamper func(h *sign.Headers)
}

// newForged is an honest message of the console, ready to be changed.
func newForged(connection, id string, key ed25519.PrivateKey, body []byte) *forgedMsg {
	return &forgedMsg{
		Real: connection, Conn: connection, ID: id, At: time.Now(),
		Keys: []ed25519.PrivateKey{key}, Body: body,
	}
}

// Wire is the body as it is put on the wire.
func (m *forgedMsg) Wire() []byte {
	if m.Encoding != "gzip" {
		return m.Body
	}
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if m.Hollow > 0 {
		zw, _ = gzip.NewWriterLevel(&b, gzip.NoCompression)
		for b.Len() < m.Hollow {
			_ = zw.Flush() // a buffer takes every write
		}
	}
	_, _ = zw.Write(m.Body) // a buffer takes every write
	_ = zw.Close()
	return b.Bytes()
}

// Headers signs the message as it now stands.
func (m *forgedMsg) Headers() (sign.Headers, error) {
	ts := sign.Timestamp(m.At)
	signed := m.Signed
	if signed == nil {
		signed = m.Body
	}
	if m.SignCoded {
		signed = m.Wire()
	}
	digest := sign.Digest(m.Conn, m.ID, ts, signed)
	var entries []string
	if m.Entries != nil {
		entries = m.Entries(digest[:], m.Keys)
	} else {
		for _, k := range m.Keys {
			entries = append(entries, sign.Entry(ed25519.Sign(k, digest[:])))
		}
	}
	h := sign.Headers{ID: m.ID, Timestamp: ts, Signature: strings.Join(entries, " ")}
	if m.Tamper != nil {
		m.Tamper(&h)
	}
	return h, nil
}

// SetMember sets a top-level member of the body to a JSON value, keeping the order of
// the members and adding a member that is absent at the end.
func (m *forgedMsg) SetMember(name, value string) {
	m.Body = setMember(m.Body, name, value)
}

// setMember returns body with the top-level member name set to the raw JSON value.
func setMember(body []byte, name, value string) []byte {
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil {
		return body
	}
	order := orderOf(body)
	if _, ok := top[name]; !ok {
		order = append(order, name)
	}
	top[name] = json.RawMessage(value)
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range order {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		b.Write(kb)
		b.WriteByte(':')
		b.Write(top[k])
	}
	b.WriteByte('}')
	return b.Bytes()
}

func quotedJSON(s string) string { return quoted(s) }

// ---------------------------------------------------------------- the forgeries

// forgery is one way a message differs from a message the receiver must accept, or,
// where accept is true, from the plainest message though one it must accept as well.
type forgery struct {
	// name is the case's name.
	name string
	// what is what the message does wrong, in the words of a failure.
	what   string
	accept bool
	edit   func(m *forgedMsg)
	// status and code, when set, are the HTTP status and the Connect `code` that a push
	// receiver answers the message with (spec/signatures.md, "The answer to a refused
	// request"); a message left at zero is held to a refusal and no more.
	status int
	code   string
}

func flipSignature(h *sign.Headers) {
	sigs, _ := sign.ParseHeader(h.Signature)
	if len(sigs) == 0 {
		return
	}
	sigs[0][len(sigs[0])-1] ^= 0x01
	h.Signature = sign.Entry(sigs[0])
}

func randomEntry() string {
	sig := make([]byte, ed25519.SignatureSize)
	_, _ = rand.Read(sig)
	return sign.Entry(sig)
}

// withEntries makes a header of n entries: the console key's, which verifies, and then
// entries of random signatures.
func withEntries(n int) func(m *forgedMsg) {
	return func(m *forgedMsg) {
		m.Entries = func(digest []byte, keys []ed25519.PrivateKey) []string {
			out := []string{sign.Entry(ed25519.Sign(keys[0], digest))}
			for len(out) < n {
				out = append(out, randomEntry())
			}
			return out
		}
	}
}

// paddedTo makes the body n bytes long with white space after its opening brace.
func paddedTo(n int) func(m *forgedMsg) {
	return func(m *forgedMsg) {
		if len(m.Body) < 2 || m.Body[0] != '{' || n < len(m.Body) {
			return
		}
		m.Body = append([]byte("{"+strings.Repeat(" ", n-len(m.Body))), m.Body[1:]...)
	}
}

// refusedForgeries are the messages a receiver refuses, each by the check that
// refuses it (spec/signatures.md).
var refusedForgeries = []forgery{
	{name: "nine-entries-refused", what: "a webhook-signature header of nine entries, the first of which verifies", edit: withEntries(sign.MaxEntries + 1)},
	{
		name: "body-past-the-bound-refused", what: "a body of 1,048,577 bytes", edit: paddedTo(sign.MaxBodyBytes + 1),
		status: http.StatusRequestEntityTooLarge, code: "resource_exhausted",
	},
	{
		name: "gzipped-body-past-the-bound-refused", what: "a gzipped body of 1,048,577 bytes decoded, a few hundred coded",
		edit: func(m *forgedMsg) {
			paddedTo(sign.MaxBodyBytes + 1)(m)
			m.Encoding = "gzip"
		},
		status: http.StatusRequestEntityTooLarge, code: "resource_exhausted",
	},
	{name: "bad-signature-refused", what: "a signature that does not verify", edit: func(m *forgedMsg) {
		m.Tamper = flipSignature
	}},
	{name: "old-timestamp-refused", what: "a timestamp six minutes old", edit: func(m *forgedMsg) {
		m.At = m.At.Add(-6 * time.Minute)
	}},
	{name: "future-timestamp-refused", what: "a timestamp six minutes ahead", edit: func(m *forgedMsg) {
		m.At = m.At.Add(6 * time.Minute)
	}},
	{name: "other-connection-signature-refused", what: "a signature made under another connection's identifier", edit: func(m *forgedMsg) {
		m.Conn = newUUID()
	}},
	{name: "other-connection-in-body-refused", what: "a body that names another connection", edit: func(m *forgedMsg) {
		m.SetMember("connection_id", quotedJSON(newUUID()))
	}},
	{name: "uppercase-connection-identifier-refused", what: "an upper-cased connection identifier", edit: func(m *forgedMsg) {
		m.Conn = strings.ToUpper(m.Real)
		m.SetMember("connection_id", quotedJSON(strings.ToUpper(m.Real)))
	}},
	{name: "other-major-refused", what: "a body that names another major version", edit: func(m *forgedMsg) {
		m.SetMember("protocol_version", quotedJSON("1.0"))
	}},
	{name: "unknown-key-refused", what: "a signature by a key the connection never had", edit: func(m *forgedMsg) {
		m.Keys = []ed25519.PrivateKey{randomKey()}
	}},
	{name: "v1a-entry-alone-refused", what: "a v1a entry alone", edit: func(m *forgedMsg) {
		m.Tamper = func(h *sign.Headers) { h.Signature = strings.Replace(h.Signature, sign.Prefix, "v1a,", 1) }
	}},
	{name: "no-entry-refused", what: "a webhook-signature header with no entry", edit: func(m *forgedMsg) {
		m.Tamper = func(h *sign.Headers) { h.Signature = "" }
	}},
	{name: "ed25519ph-signature-refused", what: "an Ed25519ph signature labelled v2a", edit: func(m *forgedMsg) {
		m.Entries = func(digest []byte, keys []ed25519.PrivateKey) []string {
			var out []string
			for _, k := range keys {
				// Ed25519ph signs the SHA-512 hash of the message it is given, here the
				// 32 bytes of the digest every signature of this protocol covers.
				h := sha512.Sum512(digest)
				sig, err := k.Sign(nil, h[:], &ed25519.Options{Hash: crypto.SHA512})
				if err != nil {
					panic("suite: Ed25519ph does not sign: " + err.Error())
				}
				out = append(out, sign.Entry(sig))
			}
			return out
		}
	}},
	{name: "body-changed-after-signing-refused", what: "a body changed by one byte after it was signed", edit: func(m *forgedMsg) {
		m.Signed = append([]byte(nil), m.Body...)
		n := bytes.LastIndexByte(m.Body, '}')
		m.Body = append(append(append([]byte(nil), m.Body[:n]...), ' '), m.Body[n:]...)
	}},
	{name: "signature-over-coded-body-refused", what: "a gzipped body signed over its coded bytes", edit: func(m *forgedMsg) {
		m.Encoding, m.SignCoded = "gzip", true
	}},
	{name: "unsafe-webhook-id-refused", what: "a webhook-id that holds a full stop", edit: func(m *forgedMsg) {
		m.ID = "msg.1"
	}},
}

// acceptedForgeries are messages that differ from the plainest one and a receiver
// accepts all the same.
var acceptedForgeries = []forgery{
	{name: "v1a-entry-beside-v2a-accepted", what: "a v1a entry beside a v2a entry that verifies", accept: true, edit: func(m *forgedMsg) {
		m.Entries = func(digest []byte, keys []ed25519.PrivateKey) []string {
			out := []string{randomEntry()}
			out[0] = strings.Replace(out[0], sign.Prefix, "v1a,", 1)
			for _, k := range keys {
				out = append(out, sign.Entry(ed25519.Sign(k, digest)))
			}
			return out
		}
	}},
	{name: "two-entries-one-key-accepted", what: "an entry of another key beside the entry of the console's key", accept: true, edit: func(m *forgedMsg) {
		m.Entries = func(digest []byte, keys []ed25519.PrivateKey) []string {
			out := []string{sign.Entry(ed25519.Sign(randomKey(), digest))}
			for _, k := range keys {
				out = append(out, sign.Entry(ed25519.Sign(k, digest)))
			}
			return out
		}
	}},
	{name: "gzipped-body-signed-uncoded-accepted", what: "a gzipped body signed over its uncoded bytes", accept: true, edit: func(m *forgedMsg) {
		m.Encoding = "gzip"
	}},
	{name: "gzipped-body-of-1-mib-in-3-mib-accepted", what: "a gzipped body of exactly 1,048,576 bytes decoded, 3 MiB coded in empty blocks", accept: true, edit: func(m *forgedMsg) {
		paddedTo(sign.MaxBodyBytes)(m)
		m.Encoding, m.Hollow = "gzip", 3<<20
	}},
	{name: "gzipped-body-of-1-mib-accepted", what: "a gzipped body of exactly 1,048,576 bytes decoded, a few hundred coded", accept: true, edit: func(m *forgedMsg) {
		paddedTo(sign.MaxBodyBytes)(m)
		m.Encoding = "gzip"
	}},
	{name: "timestamp-four-minutes-old-accepted", what: "a timestamp four minutes old", accept: true, edit: func(m *forgedMsg) {
		m.At = m.At.Add(-4 * time.Minute)
	}},
	{name: "timestamp-four-minutes-ahead-accepted", what: "a timestamp four minutes ahead", accept: true, edit: func(m *forgedMsg) {
		m.At = m.At.Add(4 * time.Minute)
	}},
	{name: "eight-entries-accepted", what: "a webhook-signature header of eight entries, the first of which verifies", accept: true, edit: withEntries(sign.MaxEntries)},
	{name: "body-of-1-mib-accepted", what: "a body of exactly 1,048,576 bytes", accept: true, edit: paddedTo(sign.MaxBodyBytes)},
}

// ---------------------------------------------------------------- the vectors

type sigVector struct {
	Name            string   `json:"name"`
	ConnectionID    string   `json:"connection_id"`
	WebhookID       string   `json:"webhook_id"`
	WebhookTS       string   `json:"webhook_timestamp"`
	Body            string   `json:"body"`
	BodyBase64      string   `json:"body_base64"`
	ContentEncoding string   `json:"content_encoding"`
	Signature       string   `json:"webhook_signature"`
	PublicKeys      []string `json:"public_keys"`
	Clock           int64    `json:"verifier_clock"`
	Verdict         string   `json:"verdict"`
}

// verifyVector reads a vector the way every receiver does and says whether it is
// accepted.
func verifyVector(v sigVector) (bool, error) {
	var keys []ed25519.PublicKey
	for _, k := range v.PublicKeys {
		pub, err := sign.DecodeKey(k)
		if err != nil {
			return false, fmt.Errorf("the vector %q names a key that is no key: %v", v.Name, err)
		}
		keys = append(keys, pub)
	}
	body := []byte(v.Body)
	if v.BodyBase64 != "" {
		b, err := base64.StdEncoding.DecodeString(v.BodyBase64)
		if err != nil {
			return false, fmt.Errorf("the vector %q: body_base64 is not base64: %v", v.Name, err)
		}
		body = b
	}
	err := sign.Verify(sign.Message{
		ConnectionID: v.ConnectionID, WebhookID: v.WebhookID, Timestamp: v.WebhookTS,
		Signature: v.Signature, Body: body, ContentEncoding: v.ContentEncoding,
	}, keys, time.Unix(v.Clock, 0))
	return err == nil, nil
}
