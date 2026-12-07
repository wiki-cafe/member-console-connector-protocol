// SPDX-License-Identifier: Apache-2.0

package pairing

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"membcons.dev/connector/sign"
)

// Iterations is the PBKDF2 iteration count that stretches a secret.
const Iterations = 100000

// MalformedStatus is the HTTP status of the refusal of a malformed `pair`, answered
// with no body.
const MalformedStatus = 400

// ErrMalformed is the refusal of a `pair` whose identifier is not 36 lowercase ASCII
// characters in the 8-4-4-4-12 form, whose `caller_key` or `proof` does not decode to
// 32 bytes, or, sent to a push connector, whose `console_base` does not have the
// scheme `https`. It is made before the secret is stretched and spends no attempt. The
// answer is HTTP status 400 with no body, and the caller reads it as not paired and
// does not send that call again.
var ErrMalformed = errors.New("pairing: malformed pair")

var connectionID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ValidConnectionID reports whether s is a connection identifier as the specification
// writes it: 36 lowercase ASCII characters in the 8-4-4-4-12 form.
func ValidConnectionID(s string) bool { return connectionID.MatchString(s) }

// Salt is `membcons pair salt v1`, one zero byte and the identifier as its 36 ASCII
// characters: 58 bytes.
func Salt(id string) []byte {
	return append([]byte("membcons pair salt v1\x00"), id...)
}

// DeriveKey is the key K: PBKDF2 with HMAC-SHA-256 (RFC 8018, section 5.2) over the
// secret's ten ASCII bytes, with Salt, at Iterations iterations, 32 bytes long. The
// secret is the one NormaliseSecret returns.
func DeriveKey(secret, id string) ([]byte, error) {
	return pbkdf2.Key(sha256.New, secret, Salt(id), Iterations, 32)
}

// CallerInput is what the caller's proof covers: `membcons pair caller v1`, one zero
// byte, the caller's key as 32 bytes and the identifier: 92 bytes.
func CallerInput(callerKey ed25519.PublicKey, id string) []byte {
	b := append([]byte("membcons pair caller v1\x00"), callerKey...)
	return append(b, id...)
}

// AnswerInput is what the answerer's proof covers: `membcons pair answer v1`, one
// zero byte, the caller's key, the answerer's key and the identifier: 124 bytes.
func AnswerInput(callerKey, answerKey ed25519.PublicKey, id string) []byte {
	b := append([]byte("membcons pair answer v1\x00"), callerKey...)
	b = append(b, answerKey...)
	return append(b, id...)
}

func mac(k, input []byte) []byte {
	m := hmac.New(sha256.New, k)
	m.Write(input)
	return m.Sum(nil)
}

// CallerProof is the caller's proof, unpadded base64url of its 32 bytes.
func CallerProof(k []byte, callerKey ed25519.PublicKey, id string) string {
	return base64.RawURLEncoding.EncodeToString(mac(k, CallerInput(callerKey, id)))
}

// AnswerProof is the answerer's proof, unpadded base64url of its 32 bytes.
func AnswerProof(k []byte, callerKey, answerKey ed25519.PublicKey, id string) string {
	return base64.RawURLEncoding.EncodeToString(mac(k, AnswerInput(callerKey, answerKey, id)))
}

// VerifyCallerProof compares a caller's proof with the expected one in constant
// time. A proof that is not unpadded base64url of 32 bytes does not verify.
func VerifyCallerProof(k []byte, callerKey ed25519.PublicKey, id, proof string) bool {
	return verify(k, CallerInput(callerKey, id), proof)
}

// VerifyAnswerProof compares an answerer's proof with the expected one in constant
// time.
func VerifyAnswerProof(k []byte, callerKey, answerKey ed25519.PublicKey, id, proof string) bool {
	return verify(k, AnswerInput(callerKey, answerKey, id), proof)
}

func verify(k, input []byte, proof string) bool {
	got, err := decode32(proof)
	if err != nil {
		return false
	}
	return hmac.Equal(got, mac(k, input))
}

func decode32(s string) ([]byte, error) {
	if len(s) != 43 {
		return nil, ErrMalformed
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, ErrMalformed
	}
	return b, nil
}

// Call is a `pair` whose members are in their forms.
type Call struct {
	ConnectionID string
	CallerKey    ed25519.PublicKey
	Proof        []byte
}

// CheckPair is a receiver's first check of a `pair`, made before it stretches the
// secret and without spending an attempt. It returns ErrMalformed for an identifier
// that is not lowercase 8-4-4-4-12 and for a `caller_key` or `proof` that does not
// decode to 32 bytes: a padded value, a value in the standard alphabet, a `whpk_`
// value, and a value of 31 or 33 bytes.
func CheckPair(connectionID, callerKey, proof string) (Call, error) {
	if !ValidConnectionID(connectionID) {
		return Call{}, ErrMalformed
	}
	key, err := sign.DecodeKey(callerKey)
	if err != nil {
		return Call{}, ErrMalformed
	}
	p, err := decode32(proof)
	if err != nil {
		return Call{}, ErrMalformed
	}
	return Call{ConnectionID: connectionID, CallerKey: key, Proof: p}, nil
}

// CheckConsoleBase is a push connector's check of the `console_base` of a `pair`,
// made before it stretches the secret and without spending an attempt. It returns
// ErrMalformed for a base that is not an `https` URL with a host and with no user
// information, query, fragment or trailing slash, or whose port is not from 1 to 65535
// or is a colon with none: a connector sends its
// announcements and full reads under that base, every call to the console is HTTPS,
// and a path appended to a base with a query or a fragment lands in the query or is
// never sent. A bare `?` is a query and a bare `#` a fragment. It keeps a path, which
// a console may serve under, and reads the scheme as a pull code's is read, so
// `HTTPS://` is `https`.
func CheckConsoleBase(base string) error {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return ErrMalformed
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		strings.ContainsAny(base, "?#") || strings.HasSuffix(base, "/") {
		return ErrMalformed
	}
	// A port is a number from 1 to 65535: the parser lets a colon with no port, and a
	// number past the range, through, and a connector cannot dial either.
	if strings.HasSuffix(u.Host, ":") {
		return ErrMalformed
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return ErrMalformed
		}
	}
	return nil
}

// EncodeKey writes a public key as the pull code's `k` does: unpadded base64url of
// its 32 bytes.
func EncodeKey(pub ed25519.PublicKey) string { return sign.EncodeKey(pub) }

// DecodeKey reads a public key written as EncodeKey writes it, and refuses a padded
// value, a value in the standard alphabet, a `whpk_` value and a value that does not
// decode to 32 bytes.
func DecodeKey(s string) (ed25519.PublicKey, error) {
	k, err := sign.DecodeKey(s)
	if err != nil {
		return nil, ErrMalformed
	}
	return k, nil
}
