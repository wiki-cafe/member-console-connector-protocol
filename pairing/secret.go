// SPDX-License-Identifier: Apache-2.0

package pairing

import (
	"crypto/rand"
	"errors"
	"strings"
)

// Alphabet is Crockford's base32 alphabet, the characters a secret is made of.
const Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// SecretLength is the number of characters of a secret.
const SecretLength = 10

// ErrSecret is the refusal of a secret that is shorter than ten characters after
// normalisation, or holds a `U` among its ten. It is made before any call: no proof
// is sent and no attempt is spent.
var ErrSecret = errors.New("pairing: a secret is ten characters of Crockford's alphabet and holds no U")

// NormaliseSecret reads what a person typed or a pull code carried. It removes every
// character that is not an ASCII letter or digit, makes the letters capitals by ASCII
// rules alone (so `i` is `I` in every locale and never `İ`), reads `O` as `0` and `I`
// and `L` as `1`, takes the first ten characters left and ignores what follows. It
// refuses fewer than ten and a `U` among the ten.
func NormaliseSecret(entered string) (string, error) {
	out := make([]byte, 0, SecretLength)
	// Bytes and not runes: every byte of a multi-byte character is above 0x7f, so
	// none is an ASCII letter or digit and none is kept.
	for i := 0; i < len(entered) && len(out) < SecretLength; i++ {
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
	if len(out) < SecretLength || strings.IndexByte(string(out), 'U') >= 0 {
		return "", ErrSecret
	}
	return string(out), nil
}

// GenerateSecret makes a secret: ten characters of Crockford's alphabet from the
// operating system's cryptographic random generator. The entry normalisation leaves
// it unchanged.
func GenerateSecret() (string, error) {
	var b [SecretLength]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	// The alphabet has 32 characters, so the low five bits of a random byte are
	// uniform.
	for i := range b {
		b[i] = Alphabet[b[i]&31]
	}
	return string(b[:]), nil
}

// ShowSecret writes a secret as two groups of five, such as `A0CDE-1GHJK`. It
// returns s unchanged when s is not ten characters.
func ShowSecret(s string) string {
	if len(s) != SecretLength {
		return s
	}
	return s[:5] + "-" + s[5:]
}
