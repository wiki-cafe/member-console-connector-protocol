// SPDX-License-Identifier: Apache-2.0

package localapi_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"membcons.dev/connector/sidecar/internal/localapi"
	"membcons.dev/connector/sidecar/internal/pair"
)

type fake struct{ made int }

func (f *fake) View() pair.View { return pair.View{State: pair.StateEnded, Ended: pair.NoneMade} }
func (f *fake) MakeCode() (pair.View, error) {
	f.made++
	return pair.View{State: pair.StateLive, Code: "A0CDE-1GHJK", LapsesAt: "2026-11-27T13:00:00Z"}, nil
}

type failing struct{ fake }

func (failing) MakeCode() (pair.View, error) { return pair.View{}, errors.New("no randomness") }

func do(h http.Handler, method, path, contentType, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = "127.0.0.1:8080"
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func isJSON(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("%d answered %q: %s", w.Code, ct, w.Body.String())
	}
	var v any
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Errorf("%d answered a body that is not JSON: %q", w.Code, w.Body.String())
	}
}

func TestEveryAnswerIsJSON(t *testing.T) {
	f := &fake{}
	h := localapi.Handler(localapi.Config{Pairing: f})
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{http.MethodGet, "/pairing", 200}, {http.MethodPost, "/pairing", 200},
		{http.MethodGet, "/records", 404}, {http.MethodPost, "/connectors/pair", 404},
		{http.MethodDelete, "/pairing", 405},
	} {
		w := do(h, tc.method, tc.path, "", "")
		if w.Code != tc.status {
			t.Errorf("%s %s: %d", tc.method, tc.path, w.Code)
		}
		isJSON(t, w)
	}
}

func TestARequestThatIsNotJSONIsRefused(t *testing.T) {
	h := localapi.Handler(localapi.Config{Pairing: &fake{}})
	w := do(h, http.MethodPost, "/pairing", "text/plain", "make a code")
	if w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("%d", w.Code)
	}
	isJSON(t, w)
	if w := do(h, http.MethodPost, "/pairing", "application/json", "{}"); w.Code != 200 {
		t.Errorf("a JSON body: %d", w.Code)
	}
}

func TestPairingIsServedUnderPushOnly(t *testing.T) {
	h := localapi.Handler(localapi.Config{})
	w := do(h, http.MethodPost, "/pairing", "", "")
	if w.Code != http.StatusNotFound {
		t.Errorf("%d", w.Code)
	}
	isJSON(t, w)
}

func TestAFailureToMakeACodeAnswersWithNoSecret(t *testing.T) {
	h := localapi.Handler(localapi.Config{Pairing: &failing{}})
	w := do(h, http.MethodPost, "/pairing", "", "")
	body := w.Body.String()
	if w.Code != 500 || strings.Contains(body, "A0CDE") || strings.Contains(body, "no randomness") {
		t.Errorf("%d %s", w.Code, body)
	}
	isJSON(t, w)
}

func TestARequestThatNamesAnotherHostOrCarriesAnOriginIsRefusedAndShowsNoCode(t *testing.T) {
	f := &fake{}
	h := localapi.Handler(localapi.Config{Pairing: f})
	for _, host := range []string{"attacker.example", "attacker.example:8080", "10.0.0.1", "127.0.0.1.attacker.example", "[2001:db8::1]:80"} {
		r := httptest.NewRequest(http.MethodGet, "/pairing", nil)
		r.Host = host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "A0CDE") {
			t.Errorf("%s: %d %s", host, w.Code, w.Body.String())
		}
		isJSON(t, w)
	}
	r := httptest.NewRequest(http.MethodPost, "/pairing", nil)
	r.Host = "127.0.0.1:8080"
	r.Header.Set("Origin", "https://attacker.example")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || f.made != 0 {
		t.Errorf("an Origin: %d, %d codes made", w.Code, f.made)
	}
	for _, host := range []string{"127.0.0.1", "127.0.0.1:1", "localhost:8080", "LOCALHOST", "[::1]:8080", "[::1]", "127.0.0.2:9"} {
		r := httptest.NewRequest(http.MethodGet, "/pairing", nil)
		r.Host = host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Errorf("%s: %d", host, w.Code)
		}
	}
}

// shown is a push sidecar with a code live.
type shown struct{ fake }

func (shown) View() pair.View {
	return pair.View{State: pair.StateLive, Code: "A0CDE-1GHJK", LapsesAt: "2026-11-27T13:00:00Z"}
}

// A program on the sidecar's machine that fetches an address for a visitor makes a `GET`, so
// that `GET` says how the pairing stands and never shows the code; `POST` shows it.
func TestOnlyPostShowsTheLiveCode(t *testing.T) {
	h := localapi.Handler(localapi.Config{Pairing: &shown{}})
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		w := do(h, method, "/pairing", "", "")
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "A0CDE") || strings.Contains(w.Body.String(), `"code"`) {
			t.Errorf("%s: %d %s", method, w.Code, w.Body.String())
		}
	}
	w := do(h, http.MethodGet, "/pairing", "", "")
	for _, want := range []string{`"state":"live"`, `"lapses_at":"2026-11-27T13:00:00Z"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("GET says %s, want %s", w.Body.String(), want)
		}
	}
	if w := do(h, http.MethodPost, "/pairing", "", ""); !strings.Contains(w.Body.String(), "A0CDE-1GHJK") {
		t.Errorf("POST: %s", w.Body.String())
	}
}
