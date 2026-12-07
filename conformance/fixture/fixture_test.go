// SPDX-License-Identifier: Apache-2.0

package fixture

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
	"membcons.dev/connector/sign"
)

// The reference manifest decodes strictly, and each of its keys carries the provider's
// prefix, a holder and a kind.
func TestTheReferenceManifestDeclaresKeysWithTheProvidersPrefix(t *testing.T) {
	m := Manifest()
	if len(m.Keys) != 3 {
		t.Fatalf("%d keys", len(m.Keys))
	}
	for _, k := range m.Keys {
		if !strings.HasPrefix(k.Key, Provider+"_") || k.Recipient == "" || k.Kind == "" {
			t.Errorf("key %+v", k)
		}
	}
	if len(m.Classes) != 0 {
		t.Errorf("classes = %v, want none", m.Classes)
	}
}

func TestANewConnectorNeedsATransport(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Error("a connector with no transport was made")
	}
}

// The reference manifest is accepted by the repository's strict manifest reader, and each of its limits carries a unit.
func TestTheReferenceManifestIsAcceptedAndEveryLimitCarriesAUnit(t *testing.T) {
	if _, err := decode.Manifest([]byte(manifestJSON)); err != nil {
		t.Fatalf("the strict reading refuses the manifest: %v", err)
	}
	limits := 0
	for _, k := range Manifest().Keys {
		if k.Kind != decode.KindLimit {
			continue
		}
		limits++
		if k.Unit == "" {
			t.Errorf("the limit %s carries no unit", k.Key)
		}
	}
	if limits == 0 {
		t.Error("the manifest declares no limit")
	}
}

// postPair sends a signed `pair` to a push connector and returns the answer's status and
// body. member is the text that follows the proof in the body: a `console_base` member,
// or nothing.
func postPair(t *testing.T, c *Connector, path, member string) (int, []byte, error) {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(c.CAPEM())
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}, Timeout: 10 * time.Second}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const id = "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"
	b64 := base64.RawURLEncoding.EncodeToString
	body := []byte(`{"protocol_version":"` + v0_1.Version + `","connection_id":"` + id + `","op":"pair","caller_key":"` + b64(pub) +
		`","proof":"` + b64(make([]byte, 32)) + `"` + member + `}`)
	h, err := sign.SignMessage([]ed25519.PrivateKey{priv}, id, "msg_pair", time.Now(), body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, c.Address()+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("webhook-id", h.ID)
	req.Header.Set("webhook-timestamp", h.Timestamp)
	req.Header.Set("webhook-signature", h.Signature)
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	got, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, got, nil
}

// The connector that pairs to any console base answers a base with no scheme, as it
// answers one that is not https, by leaving it to the envelope's refusal: HTTP status
// 400 and no body, and never a failure of its own.
func TestTheFaultOfPairingToAnyConsoleBaseLeavesABaseWithNoSchemeToTheEnvelope(t *testing.T) {
	c, err := New(Options{Transport: Push, Faults: Faults{PairsToAnyConsoleBase: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, base := range []string{"", "x", "ab", "console.example.org", "://"} {
		status, got, err := postPair(t, c, v0_1.PathPair, `,"console_base":"`+base+`"`)
		if err != nil {
			t.Errorf("console_base %q: %v", base, err)
			continue
		}
		if status != http.StatusBadRequest || len(got) != 0 {
			t.Errorf("console_base %q: status %d, body %q", base, status, got)
		}
	}
}

// A `pair` sent to a push connector at the pull route, `/connectors/pair/<identifier>`,
// is refused for its console_base as one sent at the push route is: HTTP status 400 and
// no body.
func TestAPairAtThePullRouteOfAPushConnectorIsCheckedForItsConsoleBase(t *testing.T) {
	c, err := New(Options{Transport: Push})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const pullRoute = "/connectors/pair/0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"
	for name, member := range map[string]string{
		"no base": ``, "http": `,"console_base":"http://console.example.org"`, "a trailing slash": `,"console_base":"https://console.example.org/"`,
	} {
		for _, path := range []string{v0_1.PathPair, pullRoute} {
			status, got, err := postPair(t, c, path, member)
			if err != nil || status != http.StatusBadRequest || len(got) != 0 {
				t.Errorf("%s at %s: status %d, body %q, %v", name, path, status, got, err)
			}
		}
	}
}
