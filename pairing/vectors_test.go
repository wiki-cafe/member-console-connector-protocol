// SPDX-License-Identifier: Apache-2.0

package pairing_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"membcons.dev/connector/pairing"
	"membcons.dev/connector/sign"
)

type vectorFile struct {
	SecretForms []struct {
		Name    string `json:"name"`
		Entered string `json:"entered"`
		Secret  string `json:"secret"`
		Verdict string `json:"verdict"`
	} `json:"secret_forms"`
	Code struct {
		ConnectionID string `json:"connection_id"`
		Shown        string `json:"shown"`
		Secret       string `json:"secret"`
		SaltHex      string `json:"salt_hex"`
		KHex         string `json:"k_hex"`
		Caller       struct {
			SeedHex  string `json:"seed_hex"`
			Key      string `json:"key"`
			Whpk     string `json:"whpk"`
			InputHex string `json:"input_hex"`
			Proof    string `json:"proof"`
		} `json:"caller"`
		Answerer struct {
			SeedHex string `json:"seed_hex"`
			Key     string `json:"key"`
		} `json:"answerer"`
		Answer struct {
			InputHex string `json:"input_hex"`
			Proof    string `json:"proof"`
		} `json:"answer"`
	} `json:"code"`
	Bad []struct {
		Name     string `json:"name"`
		Whose    string `json:"whose"`
		InputHex string `json:"input_hex"`
		Proof    string `json:"proof"`
		Verdict  string `json:"verdict"`
	} `json:"proofs_that_do_not_verify"`
	Pairs []struct {
		Name string `json:"name"`
		Body struct {
			ConnectionID string `json:"connection_id"`
			CallerKey    string `json:"caller_key"`
			Proof        string `json:"proof"`
			ConsoleBase  string `json:"console_base"`
		} `json:"body"`
		Answer struct {
			Shape      string `json:"shape"`
			HTTPStatus int    `json:"http_status"`
		} `json:"answer"`
	} `json:"pairs"`
	PullCodes []struct {
		Name         string `json:"name"`
		Code         string `json:"code"`
		Verdict      string `json:"verdict"`
		Base         string `json:"base"`
		ConnectionID string `json:"connection_id"`
		KeyHex       string `json:"key_hex"`
		Secret       string `json:"secret"`
	} `json:"pull_codes"`
	KeyForms []struct {
		Name      string `json:"name"`
		KeyHex    string `json:"key_hex"`
		Base64URL string `json:"base64url"`
		Whpk      string `json:"whpk"`
	} `json:"key_forms"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	b, err := os.ReadFile("../vectors/0.1/pairing.json")
	if err != nil {
		t.Fatal(err)
	}
	var f vectorFile
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSecretEntryForms(t *testing.T) {
	for _, c := range loadVectors(t).SecretForms {
		got, err := pairing.NormaliseSecret(c.Entered)
		switch c.Verdict {
		case "verifies":
			if err != nil || got != c.Secret {
				t.Errorf("%s: %q, %v", c.Name, got, err)
			}
		case "refused":
			if err == nil {
				t.Errorf("%s: read as %q", c.Name, got)
			}
		default:
			t.Fatalf("verdict %q", c.Verdict)
		}
	}
}

func TestTheCodeOfTheVectors(t *testing.T) {
	c := loadVectors(t).Code
	if got := hex.EncodeToString(pairing.Salt(c.ConnectionID)); got != c.SaltHex || len(pairing.Salt(c.ConnectionID)) != 58 {
		t.Errorf("salt %s", got)
	}
	k, err := pairing.DeriveKey(c.Secret, c.ConnectionID)
	if err != nil || hex.EncodeToString(k) != c.KHex {
		t.Fatalf("K %x, %v", k, err)
	}
	if pairing.ShowSecret(c.Secret) != c.Shown {
		t.Errorf("shown %q", pairing.ShowSecret(c.Secret))
	}
	caller := ed25519.NewKeyFromSeed(unhex(t, c.Caller.SeedHex)).Public().(ed25519.PublicKey)
	answerer := ed25519.NewKeyFromSeed(unhex(t, c.Answerer.SeedHex)).Public().(ed25519.PublicKey)
	if pairing.EncodeKey(caller) != c.Caller.Key || pairing.EncodeKey(answerer) != c.Answerer.Key {
		t.Fatal("keys of the seeds")
	}
	ci := pairing.CallerInput(caller, c.ConnectionID)
	if hex.EncodeToString(ci) != c.Caller.InputHex || len(ci) != 92 {
		t.Errorf("caller input")
	}
	ai := pairing.AnswerInput(caller, answerer, c.ConnectionID)
	if hex.EncodeToString(ai) != c.Answer.InputHex || len(ai) != 124 {
		t.Errorf("answer input")
	}
	if got := pairing.CallerProof(k, caller, c.ConnectionID); got != c.Caller.Proof {
		t.Errorf("caller proof %s", got)
	}
	if got := pairing.AnswerProof(k, caller, answerer, c.ConnectionID); got != c.Answer.Proof {
		t.Errorf("answer proof %s", got)
	}
	if !pairing.VerifyCallerProof(k, caller, c.ConnectionID, c.Caller.Proof) ||
		!pairing.VerifyAnswerProof(k, caller, answerer, c.ConnectionID, c.Answer.Proof) {
		t.Error("the vector's proofs do not verify")
	}
	// A proof for one purpose never passes for another.
	if pairing.VerifyAnswerProof(k, caller, answerer, c.ConnectionID, c.Caller.Proof) ||
		pairing.VerifyCallerProof(k, caller, c.ConnectionID, c.Answer.Proof) {
		t.Error("a proof passed for the other purpose")
	}
	// Another secret, another identifier and another key do not verify.
	k2, _ := pairing.DeriveKey("A0CDE1GHJM", c.ConnectionID)
	if pairing.VerifyCallerProof(k2, caller, c.ConnectionID, c.Caller.Proof) {
		t.Error("another secret verified")
	}
	if pairing.VerifyCallerProof(k, answerer, c.ConnectionID, c.Caller.Proof) {
		t.Error("another key verified")
	}
	// Non-forms of a proof do not verify: padded, standard alphabet, short, empty.
	for _, p := range []string{c.Caller.Proof + "=", "", c.Caller.Proof[:42], c.Caller.Proof + "A"} {
		if pairing.VerifyCallerProof(k, caller, c.ConnectionID, p) {
			t.Errorf("proof %q verified", p)
		}
	}
}

func TestProofsThatDoNotVerify(t *testing.T) {
	v := loadVectors(t)
	c := v.Code
	k, _ := pairing.DeriveKey(c.Secret, c.ConnectionID)
	caller := ed25519.NewKeyFromSeed(unhex(t, c.Caller.SeedHex)).Public().(ed25519.PublicKey)
	answerer := ed25519.NewKeyFromSeed(unhex(t, c.Answerer.SeedHex)).Public().(ed25519.PublicKey)
	for _, b := range v.Bad {
		var ok bool
		switch b.Whose {
		case "caller":
			ok = pairing.VerifyCallerProof(k, caller, c.ConnectionID, b.Proof)
		case "answerer":
			ok = pairing.VerifyAnswerProof(k, caller, answerer, c.ConnectionID, b.Proof)
		default:
			t.Fatalf("whose %q", b.Whose)
		}
		if ok || b.Verdict != "does_not_verify" {
			t.Errorf("%s verified", b.Name)
		}
	}
}

// A `pair` that is not in its forms is refused with no stretching; the vector says
// HTTP 400 and no body.
func TestMalformedPairs(t *testing.T) {
	for _, p := range loadVectors(t).Pairs {
		call, err := pairing.CheckPair(p.Body.ConnectionID, p.Body.CallerKey, p.Body.Proof)
		if err == nil {
			err = pairing.CheckConsoleBase(p.Body.ConsoleBase)
		}
		if p.Answer.HTTPStatus == 400 {
			if err == nil {
				t.Errorf("%s: accepted", p.Name)
			}
			continue
		}
		if err != nil || len(call.CallerKey) != 32 || len(call.Proof) != 32 {
			t.Errorf("%s: %v", p.Name, err)
		}
	}
	if pairing.MalformedStatus != 400 {
		t.Error("status")
	}
}

func TestPullCodes(t *testing.T) {
	for _, c := range loadVectors(t).PullCodes {
		got, err := pairing.ParsePullCode(c.Code)
		switch c.Verdict {
		case "read":
			if err != nil {
				t.Errorf("%s: %v", c.Name, err)
				continue
			}
			if got.Base != c.Base || got.ConnectionID != c.ConnectionID || got.Secret != c.Secret ||
				hex.EncodeToString(got.ConsoleKey) != c.KeyHex {
				t.Errorf("%s: read %+v", c.Name, got)
			}
		case "malformed":
			if err == nil {
				t.Errorf("%s: read as %+v", c.Name, got)
			}
		default:
			t.Fatalf("verdict %q", c.Verdict)
		}
	}
}

func TestKeyForms(t *testing.T) {
	for _, k := range loadVectors(t).KeyForms {
		raw := unhex(t, k.KeyHex)
		if got := pairing.EncodeKey(raw); got != k.Base64URL {
			t.Errorf("%s: %s", k.Name, got)
		}
		back, err := pairing.DecodeKey(k.Base64URL)
		if err != nil || hex.EncodeToString(back) != k.KeyHex {
			t.Errorf("%s: %v", k.Name, err)
		}
		if _, err := pairing.DecodeKey(k.Whpk); err == nil {
			t.Errorf("%s: whpk_ form accepted as a key", k.Name)
		}
		if got, err := sign.WhpkFromKey(k.Base64URL); err != nil || got != k.Whpk {
			t.Errorf("%s: %s, %v", k.Name, got, err)
		}
	}
}

// Each generated secret is ten characters of Crockford's alphabet, and the entry
// normalisation leaves it unchanged, shown or not.
func TestGeneratedSecrets(t *testing.T) {
	seen := map[string]bool{}
	hist := map[rune]int{}
	for i := 0; i < 2000; i++ {
		s, err := pairing.GenerateSecret()
		if err != nil {
			t.Fatal(err)
		}
		if len(s) != 10 {
			t.Fatalf("%q", s)
		}
		for _, c := range s {
			if !containsRune(pairing.Alphabet, c) {
				t.Fatalf("%q holds %q", s, c)
			}
			hist[c]++
		}
		for _, in := range []string{s, pairing.ShowSecret(s)} {
			if got, err := pairing.NormaliseSecret(in); err != nil || got != s {
				t.Fatalf("%q normalised to %q, %v", in, got, err)
			}
		}
		seen[s] = true
	}
	if len(seen) < 1990 {
		t.Errorf("%d distinct secrets in 2000", len(seen))
	}
	if len(hist) != 32 {
		t.Errorf("%d distinct characters used", len(hist))
	}
	if got := pairing.ShowSecret("A0CDE1GHJK"); got != "A0CDE-1GHJK" {
		t.Errorf("shown %q", got)
	}
}

func containsRune(s string, r rune) bool {
	for _, c := range s {
		if c == r {
			return true
		}
	}
	return false
}
