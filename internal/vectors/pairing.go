// SPDX-License-Identifier: Apache-2.0

package vectors

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Iterations is the PBKDF2 iteration count that stretches a pairing secret.
const Iterations = 100000

var connectionID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ValidConnectionID reports whether s is a connection identifier as the
// specification writes it: 36 lowercase ASCII characters in the 8-4-4-4-12 form.
func ValidConnectionID(s string) bool { return connectionID.MatchString(s) }

// NormaliseSecret applies the entry normalisation to what a person typed: it
// removes every character that is not an ASCII letter or digit, makes the
// letters capitals by ASCII rules alone, reads `O` as `0` and `I` and `L` as `1`,
// takes the first ten characters left and ignores what follows. It refuses a
// secret shorter than ten characters or holding a `U`.
func NormaliseSecret(entered string) (string, error) {
	var out []byte
	// Bytes, not runes: every byte of a multi-byte character is above 0x7f, so
	// none is an ASCII letter or digit and none is kept.
	for i := 0; i < len(entered) && len(out) < 10; i++ {
		c := entered[i]
		switch {
		case c >= 'a' && c <= 'z':
			c -= 'a' - 'A'
		case c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		default:
			continue
		}
		switch c {
		case 'O':
			c = '0'
		case 'I', 'L':
			c = '1'
		}
		out = append(out, c)
	}
	if len(out) < 10 {
		return "", errors.New("a secret is ten characters")
	}
	if strings.ContainsRune(string(out), 'U') {
		return "", errors.New("a secret holds no U")
	}
	return string(out), nil
}

// Salt is `membcons pair salt v1`, one zero byte and the connection identifier
// as its 36 ASCII characters: 58 bytes.
func Salt(id string) []byte {
	return append([]byte("membcons pair salt v1\x00"), id...)
}

// StretchKey is the proof's key K: PBKDF2 with HMAC-SHA-256 (RFC 8018, section
// 5.2) over the secret's ten ASCII bytes under Salt, at Iterations iterations,
// 32 bytes long.
func StretchKey(secret, id string) ([]byte, error) {
	return pbkdf2.Key(sha256.New, secret, Salt(id), Iterations, 32)
}

// CallerInput is what the caller's proof covers: `membcons pair caller v1`, one
// zero byte, the caller's key as 32 bytes and the identifier (92 bytes).
func CallerInput(callerKey []byte, id string) []byte {
	b := append([]byte("membcons pair caller v1\x00"), callerKey...)
	return append(b, id...)
}

// AnswerInput is what the answer's proof covers: `membcons pair answer v1`, one
// zero byte, the caller's key, the answerer's key and the identifier (124 bytes).
func AnswerInput(callerKey, answerKey []byte, id string) []byte {
	b := append([]byte("membcons pair answer v1\x00"), callerKey...)
	b = append(b, answerKey...)
	return append(b, id...)
}

// Proof is HMAC-SHA-256 under k over input, in unpadded base64url.
func Proof(k, input []byte) string {
	m := hmac.New(sha256.New, k)
	m.Write(input)
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// VerifyProof compares a proof with the expected one in constant time.
func VerifyProof(k, input []byte, proof string) bool {
	got, err := decode32(proof)
	if err != nil {
		return false
	}
	m := hmac.New(sha256.New, k)
	m.Write(input)
	return hmac.Equal(got, m.Sum(nil))
}

// decode32 reads 32 bytes written as unpadded base64url, which is 43 characters.
func decode32(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("decodes to %d bytes, not 32", len(b))
	}
	return b, nil
}

// PairShape is a receiver's check of a `pair`, made before it stretches the
// secret and without spending an attempt: the connection identifier is in its
// form and the caller's key and the proof each decode to 32 bytes. A pair that
// fails it is answered with HTTP status 400 and no body.
func PairShape(id, callerKey, proof string) error {
	if !ValidConnectionID(id) {
		return errors.New("connection_id is not in the 8-4-4-4-12 lowercase form")
	}
	if _, err := decode32(callerKey); err != nil {
		return fmt.Errorf("caller_key %w", err)
	}
	if _, err := decode32(proof); err != nil {
		return fmt.Errorf("proof %w", err)
	}
	return nil
}

// ConsoleBaseShape is the check a push connector makes of a `pair`'s `console_base`,
// in the same place as PairShape: the base is an `https` URL with a host and with no
// user information, query, fragment or trailing slash, a port, if any, from 1 to 65535, and
// it may carry a path. A bare
// `?` is a query and a bare `#` a fragment. A pair that fails it is answered with HTTP
// status 400 and no body.
func ConsoleBaseShape(base string) error {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return errors.New("console_base is not an https URL with a host")
	}
	if u.User != nil {
		return errors.New("console_base has user information")
	}
	if u.RawQuery != "" || u.ForceQuery || strings.Contains(base, "?") {
		return errors.New("console_base has a query")
	}
	if u.Fragment != "" || strings.Contains(base, "#") {
		return errors.New("console_base has a fragment")
	}
	if strings.HasSuffix(base, "/") {
		return errors.New("console_base has a trailing slash")
	}
	if strings.HasSuffix(u.Host, ":") {
		return errors.New("console_base has a colon and no port")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return errors.New("console_base has a port outside 1 to 65535")
		}
	}
	return nil
}

// PullCode is what a connector reads from a pull code.
type PullCode struct {
	Base         string
	ConnectionID string
	Key          []byte
	Secret       string
}

// ParsePullCode reads `<base>/connectors/pair/<identifier>#k=<key>&s=<secret>`.
// A code is malformed when its scheme is not https, its path does not end in
// `/connectors/pair/<identifier>` with a lowercase UUID, it has no fragment, `k`
// is absent or is not 43 unpadded base64url characters that decode to 32 bytes,
// or `s` is absent or fails the entry normalisation. A parameter it does not
// know is ignored.
func ParsePullCode(code string) (PullCode, error) {
	var pc PullCode
	addr, frag, hasFrag := strings.Cut(code, "#")
	u, err := url.Parse(addr)
	if err != nil {
		return pc, err
	}
	if u.Scheme != "https" || u.Host == "" {
		return pc, errors.New("the scheme is not https")
	}
	const marker = "/connectors/pair/"
	i := strings.LastIndex(addr, marker)
	if i < 0 || !ValidConnectionID(addr[i+len(marker):]) {
		return pc, errors.New("the path does not end in /connectors/pair/<identifier>")
	}
	if !hasFrag || frag == "" {
		return pc, errors.New("the code has no fragment")
	}
	pc.Base = addr[:i]
	pc.ConnectionID = addr[i+len(marker):]
	params := map[string]string{}
	for _, part := range strings.Split(frag, "&") {
		name, value, _ := strings.Cut(part, "=")
		if _, seen := params[name]; !seen {
			params[name] = value
		}
	}
	k, ok := params["k"]
	if !ok {
		return pc, errors.New("k is absent")
	}
	if pc.Key, err = decode32(k); err != nil {
		return pc, fmt.Errorf("k %w", err)
	}
	s, ok := params["s"]
	if !ok {
		return pc, errors.New("s is absent")
	}
	if pc.Secret, err = NormaliseSecret(s); err != nil {
		return pc, err
	}
	return pc, nil
}
