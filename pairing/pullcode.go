// SPDX-License-Identifier: Apache-2.0

package pairing

import (
	"crypto/ed25519"
	"errors"
	"net/url"
	"strings"
)

const pairPath = "/connectors/pair/"

// ErrPullCode is the refusal of a malformed pull code.
var ErrPullCode = errors.New("pairing: malformed pull code")

// PullCode is what a pull connector takes from the code a console shows.
type PullCode struct {
	// Base is the console's base: the code without its fragment and without its
	// final `/connectors/pair/<connection identifier>`. Every later console path is
	// sent after it.
	Base string
	// ConnectionID is the connection's identifier, a lowercase UUID.
	ConnectionID string
	// ConsoleKey is the console's public key for the connection, taken only from
	// the code.
	ConsoleKey ed25519.PublicKey
	// Secret is the ten characters after the entry normalisation.
	Secret string
}

// ParsePullCode reads `<base>/connectors/pair/<identifier>#k=<key>&s=<secret>`. The
// code is malformed when its scheme is not `https`, its path does not end in
// `/connectors/pair/<identifier>` with a lowercase UUID, it has no fragment, `k` is
// absent or is not 43 unpadded base64url characters that decode to 32 bytes, or `s` is
// absent or fails the entry normalisation. A part of the fragment it does not know is
// ignored. White space around the code is ignored.
func ParsePullCode(code string) (PullCode, error) {
	code = strings.TrimSpace(code)
	head, frag, found := strings.Cut(code, "#")
	if !found || frag == "" {
		return PullCode{}, ErrPullCode
	}
	u, err := url.Parse(head)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.ForceQuery {
		return PullCode{}, ErrPullCode
	}
	i := strings.LastIndex(head, pairPath)
	if i < 0 {
		return PullCode{}, ErrPullCode
	}
	id := head[i+len(pairPath):]
	if !ValidConnectionID(id) {
		return PullCode{}, ErrPullCode
	}
	base := head[:i]
	if b, err := url.Parse(base); err != nil || b.Host == "" {
		return PullCode{}, ErrPullCode
	}
	var k, s string
	var haveK, haveS bool
	for _, part := range strings.Split(frag, "&") {
		name, value, _ := strings.Cut(part, "=")
		switch name {
		case "k":
			if !haveK {
				k, haveK = value, true
			}
		case "s":
			if !haveS {
				s, haveS = value, true
			}
		}
	}
	if !haveK || !haveS {
		return PullCode{}, ErrPullCode
	}
	key, err := DecodeKey(k)
	if err != nil {
		return PullCode{}, ErrPullCode
	}
	secret, err := NormaliseSecret(s)
	if err != nil {
		return PullCode{}, ErrPullCode
	}
	return PullCode{Base: base, ConnectionID: id, ConsoleKey: key, Secret: secret}, nil
}

// FormatPullCode writes a pull code from the console's base without a trailing
// slash, the connection's identifier, the console's key and the secret, shown as two
// groups of five.
func FormatPullCode(base, connectionID string, consoleKey ed25519.PublicKey, secret string) string {
	return base + pairPath + connectionID + "#k=" + EncodeKey(consoleKey) + "&s=" + ShowSecret(secret)
}
