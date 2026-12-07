// SPDX-License-Identifier: Apache-2.0

package vectors

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// The connection and the code the pairing vectors and the message vectors share.
const (
	// ConnID is the connection identifier of every vector.
	ConnID = "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"
	// OtherConnID is another connection's.
	OtherConnID = "6f2e9d41-87ab-4c35-b0e8-5a1d3c7f9e24"

	codeSecretShown = "A0CDE-1GHJK"
	codeSecret      = "A0CDE1GHJK"
	consoleBase     = "https://console.example.org"
)

// seedFor derives a vector's key from its name. The seeds are published in the
// vectors: they are test keys and protect nothing.
func seedFor(name string) []byte {
	s := sha256.Sum256([]byte("membcons test vector key: " + name))
	return s[:]
}

func keyFor(name string) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(seedFor(name)) }

func pub(k ed25519.PrivateKey) []byte { return k.Public().(ed25519.PublicKey) }

type keyVector struct {
	SeedHex string `json:"seed_hex"`
	Key     string `json:"key"`
	Whpk    string `json:"whpk"`
}

func newKeyVector(name string) (keyVector, ed25519.PrivateKey) {
	k := keyFor(name)
	b64, whpk := KeyForms(pub(k))
	return keyVector{SeedHex: hex.EncodeToString(k.Seed()), Key: b64, Whpk: whpk}, k
}

type proofVector struct {
	InputHex    string `json:"input_hex"`
	InputLength int    `json:"input_length"`
	Proof       string `json:"proof"`
}

func newProofVector(k, input []byte) proofVector {
	return proofVector{InputHex: hex.EncodeToString(input), InputLength: len(input), Proof: Proof(k, input)}
}

type codeVector struct {
	ConnectionID string `json:"connection_id"`
	Shown        string `json:"shown"`
	Secret       string `json:"secret"`
	SaltHex      string `json:"salt_hex"`
	SaltLength   int    `json:"salt_length"`
	KHex         string `json:"k_hex"`
	Iterations   int    `json:"iterations"`
	Caller       struct {
		keyVector
		proofVector
	} `json:"caller"`
	Answerer keyVector   `json:"answerer"`
	Answer   proofVector `json:"answer"`
}

type secretForm struct {
	Name    string `json:"name"`
	Shown   string `json:"shown"`
	Entered string `json:"entered"`
	Secret  string `json:"secret,omitempty"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason,omitempty"`
}

type wrongProof struct {
	Name    string `json:"name"`
	Whose   string `json:"whose"`
	Reason  string `json:"reason"`
	Input   string `json:"input_hex"`
	Length  int    `json:"input_length"`
	Proof   string `json:"proof"`
	Verdict string `json:"verdict"`
}

type pairShapeVector struct {
	Name   string  `json:"name"`
	Reason string  `json:"reason"`
	Body   rawJSON `json:"body"`
	Answer any     `json:"answer"`
}

type pullCodeVector struct {
	Name    string `json:"name"`
	Code    string `json:"code"`
	Verdict string `json:"verdict"`
	Base    string `json:"base,omitempty"`
	ID      string `json:"connection_id,omitempty"`
	KeyHex  string `json:"key_hex,omitempty"`
	Secret  string `json:"secret,omitempty"`
	Rule    string `json:"rule,omitempty"`
}

type keyForms struct {
	Name      string `json:"name"`
	KeyHex    string `json:"key_hex"`
	Base64URL string `json:"base64url"`
	Whpk      string `json:"whpk"`
}

type pairingFile struct {
	Description string            `json:"description"`
	Version     string            `json:"protocol_version"`
	SecretForms []secretForm      `json:"secret_forms"`
	Code        codeVector        `json:"code"`
	WrongProofs []wrongProof      `json:"proofs_that_do_not_verify"`
	Pairs       []pairShapeVector `json:"pairs"`
	PullCodes   []pullCodeVector  `json:"pull_codes"`
	KeyForms    []keyForms        `json:"key_forms"`
}

// pairingData is what the pairing vectors compute, and the message vectors reuse.
type pairingData struct {
	file          pairingFile
	callerKey     []byte
	answerKey     []byte
	callerProof   string
	answerProof   string
	callerPrivate ed25519.PrivateKey
	answerPrivate ed25519.PrivateKey
}

func buildPairing() (*pairingData, error) {
	d := &pairingData{}
	f := &d.file
	f.Description = "Pairing vectors of protocol 0.1: the secret's entry forms, one code with its salt, key K and both proofs, proofs that do not verify, pair messages refused before any stretching, pull codes and the two spellings of a public key."
	f.Version = "0.1"

	var callerKV, answerKV keyVector
	callerKV, d.callerPrivate = newKeyVector("pairing caller")
	answerKV, d.answerPrivate = newKeyVector("pairing answerer")
	d.callerKey, d.answerKey = pub(d.callerPrivate), pub(d.answerPrivate)

	k, err := StretchKey(codeSecret, ConnID)
	if err != nil {
		return nil, err
	}
	salt := Salt(ConnID)
	f.Code = codeVector{ConnectionID: ConnID, Shown: codeSecretShown, Secret: codeSecret,
		SaltHex: hex.EncodeToString(salt), SaltLength: len(salt), KHex: hex.EncodeToString(k), Iterations: Iterations}
	f.Code.Caller.keyVector = callerKV
	f.Code.Caller.proofVector = newProofVector(k, CallerInput(d.callerKey, ConnID))
	f.Code.Answerer = answerKV
	f.Code.Answer = newProofVector(k, AnswerInput(d.callerKey, d.answerKey, ConnID))
	d.callerProof, d.answerProof = f.Code.Caller.Proof, f.Code.Answer.Proof

	// The secret forms.
	verifies := func(name, entered string) {
		f.SecretForms = append(f.SecretForms, secretForm{Name: name, Shown: codeSecretShown, Entered: entered, Secret: codeSecret, Verdict: "verifies"})
	}
	verifies("as shown", "A0CDE-1GHJK")
	verifies("lower case", "a0cde1ghjk")
	verifies("a dash in another place", "A0-CDE1GHJK")
	verifies("a space", "A0CDE 1GHJK")
	verifies("a tab", "A0CDE\t1GHJK")
	verifies("a non-breaking space", "A0CDE 1GHJK")
	verifies("a trailing newline", "A0CDE-1GHJK\n")
	verifies("lower case with a dash", "a0cde-1ghjk")
	verifies("O for 0", "AOCDE-1GHJK")
	verifies("I for 1", "A0CDE-IGHJK")
	verifies("L for 1", "A0CDE-LGHJK")
	verifies("l in lower case for 1", "a0cde-lghjk")
	verifies("characters after the tenth", "A0CDE-1GHJK-X9Z")
	verifies("a U after the tenth", "A0CDE-1GHJK-UUU")
	verifies("i in lower case for 1", "a0cde-ighjk")
	verifies("a non-ASCII letter after the tenth", "A0CDE-1GHJK\u0130")
	refuse := func(name, entered, reason string) {
		f.SecretForms = append(f.SecretForms, secretForm{Name: name, Shown: codeSecretShown, Entered: entered, Verdict: "refused", Reason: reason})
	}
	refuse("nine characters", "A0CDE-1GHJ", "fewer than ten characters: refused with no proof sent and no attempt spent")
	refuse("a U among the ten", "A0CDE-1GHJU", "a U: refused with no proof sent and no attempt spent")
	refuse("nine characters and a non-ASCII letter", "A0CDE-1GHJİ", "a non-ASCII letter is removed, which leaves nine characters")

	// Proofs made over the wrong bytes.
	callerWhpk := "whpk_" + base64.StdEncoding.EncodeToString(d.callerKey)
	answerWhpk := "whpk_" + base64.StdEncoding.EncodeToString(d.answerKey)
	id16, err := hex.DecodeString(strings.ReplaceAll(ConnID, "-", ""))
	if err != nil {
		return nil, err
	}
	label := func(s string) []byte { return []byte("membcons pair " + s + " v1\x00") }
	cat := func(parts ...[]byte) []byte {
		var out []byte
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	wrong := func(name, whose, reason string, input []byte) {
		f.WrongProofs = append(f.WrongProofs, wrongProof{Name: name, Whose: whose, Reason: reason,
			Input: hex.EncodeToString(input), Length: len(input), Proof: Proof(k, input), Verdict: "does_not_verify"})
	}
	up := []byte(strings.ToUpper(ConnID))
	wrong("caller, identifier as 16 bytes", "caller", "the identifier enters as its 16 bytes and not its 36 ASCII characters", cat(label("caller"), d.callerKey, id16))
	wrong("caller, identifier upper-case", "caller", "the identifier enters in upper case", cat(label("caller"), d.callerKey, up))
	wrong("caller, key as whpk_", "caller", "the caller's key enters in its whpk_ form and not as its 32 bytes", cat(label("caller"), []byte(callerWhpk), []byte(ConnID)))
	wrong("answer, identifier as 16 bytes", "answerer", "the identifier enters as its 16 bytes", cat(label("answer"), d.callerKey, d.answerKey, id16))
	wrong("answer, identifier upper-case", "answerer", "the identifier enters in upper case", cat(label("answer"), d.callerKey, d.answerKey, up))
	wrong("answer, keys as whpk_", "answerer", "the keys enter in their whpk_ form", cat(label("answer"), []byte(callerWhpk), []byte(answerWhpk), []byte(ConnID)))
	wrong("caller's input under the answer's label", "answerer", "an answer's proof over the caller's bytes: the labels keep a proof for one purpose from passing for another", cat(label("caller"), d.callerKey, d.answerKey, []byte(ConnID)))

	// A pair refused before any stretching: HTTP status 400 and no body.
	pairBodyOf := func(id, callerKey, proof, base string) rawJSON {
		return rawJSON(fmt.Sprintf(`{"protocol_version":"0.1","connection_id":%q,"op":"pair","caller_key":%q,"proof":%q,"console_base":%q}`, id, callerKey, proof, base))
	}
	pairBody := func(id, callerKey, proof string) rawJSON { return pairBodyOf(id, callerKey, proof, consoleBase) }
	good := pairBody(ConnID, f.Code.Caller.Key, d.callerProof)
	short := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b[:31]) }
	refusedAnswer := map[string]any{"http_status": 400, "body": nil, "stretches_secret": false, "spends_attempt": false}
	f.Pairs = []pairShapeVector{
		{Name: "well formed", Reason: "a pair whose identifier, key and proof are in their forms is answered after the proof is checked", Body: good,
			Answer: map[string]any{"shape": "accepted"}},
		{Name: "caller_key of 31 bytes", Reason: "the key decodes to 31 bytes", Body: pairBody(ConnID, short(d.callerKey), d.callerProof), Answer: refusedAnswer},
		{Name: "proof of 31 bytes", Reason: "the proof decodes to 31 bytes", Body: pairBody(ConnID, f.Code.Caller.Key, short(mustDecode(d.callerProof))), Answer: refusedAnswer},
		{Name: "upper-case identifier", Reason: "the identifier is not in the lowercase 8-4-4-4-12 form, though its proof is right for the lowercase one", Body: pairBody(strings.ToUpper(ConnID), f.Code.Caller.Key, d.callerProof), Answer: refusedAnswer},
		{Name: "padded caller_key", Reason: "a key travels as unpadded base64url", Body: pairBody(ConnID, f.Code.Caller.Key+"=", d.callerProof), Answer: refusedAnswer},
		{Name: "caller_key in its whpk_ form", Reason: "a key travels as unpadded base64url of its 32 bytes, never in its whpk_ form", Body: pairBody(ConnID, f.Code.Caller.Whpk, d.callerProof), Answer: refusedAnswer},
		{Name: "console_base with the scheme http", Reason: "under push, the console's base has the scheme http and not https, though the identifier, the key and the proof are right",
			Body: pairBodyOf(ConnID, f.Code.Caller.Key, d.callerProof, "http://console.example.org"), Answer: refusedAnswer},
		{Name: "console_base with a trailing slash", Reason: "under push, the console's base ends in a slash, which the console's base-url never does: a path written after it would begin with two slashes",
			Body: pairBodyOf(ConnID, f.Code.Caller.Key, d.callerProof, "https://console.example.org/"), Answer: refusedAnswer},
		{Name: "console_base with a path and a trailing slash", Reason: "under push, the console's base ends in a slash after a path",
			Body: pairBodyOf(ConnID, f.Code.Caller.Key, d.callerProof, "https://console.example.org/forum/"), Answer: refusedAnswer},
		{Name: "console_base with a query", Reason: "under push, the console's base carries a query, and a path written after it would land in the query",
			Body: pairBodyOf(ConnID, f.Code.Caller.Key, d.callerProof, "https://console.example.org?x=1"), Answer: refusedAnswer},
		{Name: "console_base with an empty query", Reason: "under push, the console's base ends in a question mark with nothing after it, which is still a query",
			Body: pairBodyOf(ConnID, f.Code.Caller.Key, d.callerProof, "https://console.example.org?"), Answer: refusedAnswer},
		{Name: "console_base with a fragment", Reason: "under push, the console's base carries a fragment, which is never sent, so a path written after it would be lost",
			Body: pairBodyOf(ConnID, f.Code.Caller.Key, d.callerProof, "https://console.example.org#f"), Answer: refusedAnswer},
		{Name: "console_base with an empty fragment", Reason: "under push, the console's base ends in a number sign with nothing after it, which is still a fragment",
			Body: pairBodyOf(ConnID, f.Code.Caller.Key, d.callerProof, "https://console.example.org#"), Answer: refusedAnswer},
		{Name: "console_base with user information", Reason: "under push, the console's base carries a user name and a password before its host",
			Body: pairBodyOf(ConnID, f.Code.Caller.Key, d.callerProof, "https://user:secret@console.example.org"), Answer: refusedAnswer},
		{Name: "console_base with a port past 65535", Reason: "under push, the console's base names the port 65536, which no connection can reach",
			Body: pairBodyOf(ConnID, f.Code.Caller.Key, d.callerProof, "https://console.example.org:65536"), Answer: refusedAnswer},
		{Name: "console_base with a colon and no port", Reason: "under push, the console's base ends its host in a colon with no port after it",
			Body: pairBodyOf(ConnID, f.Code.Caller.Key, d.callerProof, "https://console.example.org:"), Answer: refusedAnswer},
		{Name: "console_base with a port", Reason: "under push, the console's base may name a port from 1 to 65535: the pair is answered after the proof is checked",
			Body: pairBodyOf(ConnID, f.Code.Caller.Key, d.callerProof, "https://console.example.org:8443"), Answer: map[string]any{"shape": "accepted"}},
		{Name: "console_base with a path", Reason: "under push, the console's base may carry a path, as a console served under one has: the pair is answered after the proof is checked",
			Body: pairBodyOf(ConnID, f.Code.Caller.Key, d.callerProof, "https://console.example.org/forum"), Answer: map[string]any{"shape": "accepted"}},
		{Name: "console_base with an upper-case scheme", Reason: "under push, the scheme is read as a pull code's is, so HTTPS is https: the pair is answered after the proof is checked",
			Body: pairBodyOf(ConnID, f.Code.Caller.Key, d.callerProof, "HTTPS://console.example.org"), Answer: map[string]any{"shape": "accepted"}},
		{Name: "identifier without hyphens", Reason: "the identifier is not in the 8-4-4-4-12 form", Body: pairBody(strings.ReplaceAll(ConnID, "-", ""), f.Code.Caller.Key, d.callerProof), Answer: refusedAnswer},
	}

	// Pull codes.
	kHex := hex.EncodeToString(d.answerKey)
	frag := "#k=" + f.Code.Answerer.Key + "&s=" + codeSecretShown
	code := func(base string) string { return base + "/connectors/pair/" + ConnID + frag }
	ok := func(name, c, base string) {
		f.PullCodes = append(f.PullCodes, pullCodeVector{Name: name, Code: c, Verdict: "read", Base: base, ID: ConnID, KeyHex: kHex, Secret: codeSecret})
	}
	ok("every part", code(consoleBase), consoleBase)
	ok("parts it does not know", consoleBase+"/connectors/pair/"+ConnID+"#v=2&k="+f.Code.Answerer.Key+"&x=1&s="+codeSecretShown+"&flag", consoleBase)
	ok("a base that carries a path", "https://coop.example/console/connectors/pair/"+ConnID+frag, "https://coop.example/console")
	ok("the secret in lower case", consoleBase+"/connectors/pair/"+ConnID+"#s=a0cde1ghjk&k="+f.Code.Answerer.Key, consoleBase)
	bad := func(name, c, rule string) {
		f.PullCodes = append(f.PullCodes, pullCodeVector{Name: name, Code: c, Verdict: "malformed", Rule: rule})
	}
	kk := f.Code.Answerer.Key
	bad("scheme http", "http://console.example.org/connectors/pair/"+ConnID+frag, "the scheme is not https")
	bad("no scheme", "console.example.org/connectors/pair/"+ConnID+frag, "the scheme is not https")
	bad("path does not end in the pairing path", consoleBase+"/connectors/pairing/"+ConnID+frag, "the path does not end in /connectors/pair/<identifier>")
	bad("trailing slash after the identifier", consoleBase+"/connectors/pair/"+ConnID+"/"+frag, "the path does not end in /connectors/pair/<identifier>")
	bad("upper-case identifier", consoleBase+"/connectors/pair/"+strings.ToUpper(ConnID)+frag, "the identifier is not a lowercase UUID")
	bad("identifier that is not a UUID", consoleBase+"/connectors/pair/123"+frag, "the identifier is not a lowercase UUID")
	bad("no fragment", consoleBase+"/connectors/pair/"+ConnID, "the code has no fragment")
	bad("an empty fragment", consoleBase+"/connectors/pair/"+ConnID+"#", "the code has no fragment")
	bad("k absent", consoleBase+"/connectors/pair/"+ConnID+"#s="+codeSecretShown, "k is absent")
	bad("k of 42 characters", consoleBase+"/connectors/pair/"+ConnID+"#k="+kk[:42]+"&s="+codeSecretShown, "k is not 43 unpadded base64url characters that decode to 32 bytes")
	bad("k of 44 characters, padded", consoleBase+"/connectors/pair/"+ConnID+"#k="+kk+"=&s="+codeSecretShown, "k is not 43 unpadded base64url characters that decode to 32 bytes")
	bad("k in the standard alphabet", consoleBase+"/connectors/pair/"+ConnID+"#k="+"+"+kk[1:]+"&s="+codeSecretShown, "k is not 43 unpadded base64url characters that decode to 32 bytes")
	bad("s absent", consoleBase+"/connectors/pair/"+ConnID+"#k="+kk, "s is absent")
	bad("s of nine characters", consoleBase+"/connectors/pair/"+ConnID+"#k="+kk+"&s=A0CDE-1GHJ", "s fails the entry normalisation: fewer than ten characters")
	bad("s with a U", consoleBase+"/connectors/pair/"+ConnID+"#k="+kk+"&s=A0CDE-1GHJU", "s fails the entry normalisation: a U")

	// A public key in its two spellings.
	for _, kv := range []struct {
		name string
		key  []byte
	}{{"the caller's key of the code above", d.callerKey}, {"the answerer's key of the code above", d.answerKey}, {"Standard Webhooks' public key", swPublic()}} {
		b64, w := KeyForms(kv.key)
		f.KeyForms = append(f.KeyForms, keyForms{Name: kv.name, KeyHex: hex.EncodeToString(kv.key), Base64URL: b64, Whpk: w})
	}
	return d, nil
}

func mustDecode(s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}
