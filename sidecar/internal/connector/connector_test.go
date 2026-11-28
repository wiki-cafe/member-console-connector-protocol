// SPDX-License-Identifier: Apache-2.0

package connector_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/sidecar/internal/connector"
)

func manifest(classes ...string) *v0_1.Manifest { return &v0_1.Manifest{Classes: classes} }

func TestARecordReachesTheCodeAsJSONWithTheGenerationAsAStringAndNoEnvelope(t *testing.T) {
	var body, contentType string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body, contentType = string(raw), r.Header.Get("Content-Type")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"recipient":{"kind":"person","id":"p1"},"applied_generation":"9007199254740993"}`))
	}))
	defer srv.Close()
	c := &connector.Client{Base: srv.URL}
	var out v0_1.ApplyResult
	err := c.Post(context.Background(), "/records", &v0_1.Apply{
		ProtocolVersion: "0.1", ConnectionId: "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12", Op: "apply",
		Record: &v0_1.Record{Generation: 9007199254740993, Recipient: &v0_1.Recipient{Kind: "person", Id: "p1"}},
	}, &out)
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "application/json" || !strings.Contains(body, `"generation":"9007199254740993"`) {
		t.Errorf("%q %s", contentType, body)
	}
	for _, name := range []string{"protocol_version", "connection_id", `"op"`, "in_reply_to"} {
		if strings.Contains(body, name) {
			t.Errorf("%s reached the connector's code: %s", name, body)
		}
	}
	if out.AppliedGeneration != 9007199254740993 {
		t.Errorf("%+v", &out)
	}
}

func TestAnAnswerThatIsNoJSONOrNo200IsAnErrorThatCarriesNoBody(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"status": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(500)
			_, _ = w.Write([]byte("secret@example.org"))
		},
		"type": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(`secret@example.org`))
		},
		"body": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"applied_generation":5, "email":"secret@example.org"}`))
		},
	} {
		srv := httptest.NewServer(h)
		err := (&connector.Client{Base: srv.URL}).Post(context.Background(), "/records", &v0_1.Apply{}, &v0_1.ApplyResult{})
		srv.Close()
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		if strings.Contains(err.Error(), "secret@example.org") {
			t.Errorf("%s: the error carries the body: %v", name, err)
		}
	}
}

func TestAClassTheManifestDoesNotDeclareIsNeverCalled(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	c := &connector.Client{Base: srv.URL, Manifest: func() *v0_1.Manifest { return manifest() }}
	err := c.PostClass(context.Background(), "usage", "/usage", &v0_1.Apply{}, &v0_1.ApplyResult{})
	if !errors.Is(err, connector.ErrUndeclared) || hits.Load() != 0 {
		t.Errorf("%v, %d calls", err, hits.Load())
	}
	// A manifest that declares it is called.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv2.Close()
	c = &connector.Client{Base: srv2.URL, Manifest: func() *v0_1.Manifest { return manifest("usage") }}
	if err := c.PostClass(context.Background(), "usage", "/usage", &v0_1.Apply{}, &v0_1.ApplyResult{}); err != nil || hits.Load() != 1 {
		t.Errorf("%v, %d calls", err, hits.Load())
	}
}
