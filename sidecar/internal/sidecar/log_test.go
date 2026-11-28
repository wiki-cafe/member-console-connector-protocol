// SPDX-License-Identifier: Apache-2.0

package sidecar_test

import (
	"net/http"
	"strings"
	"testing"

	"membcons.dev/connector/pairing"
	"membcons.dev/connector/sidecar/internal/flags"
)

// A log line names the connection, the operation, the outcome and the generation, and
// holds no identity item, no text of a record, no secret and no key.
func TestALogLineNamesTheConnectionTheOperationTheOutcomeAndTheGenerationAndNothingSecret(t *testing.T) {
	r := newRig(t)
	code := newStub(t)
	sc := r.start(r.args(flags.Push, "--connector", code.address())...)
	_, v, _ := getJSON(t, http.MethodPost, localURL(sc, "/pairing"))
	k := r.pairPush(sc)

	const marker = "marker-identity-4471"
	if status, res := r.push(sc, k, connID, switchRecord(marker, 5)); status != http.StatusOK || res.Outcome != "applied" {
		t.Fatalf("%d %+v", status, res)
	}
	if status, res := r.push(sc, k, connID, switchRecord(marker, 4)); status != http.StatusOK || res.Outcome != "stale" {
		t.Fatalf("%d %+v", status, res)
	}
	sc.Close()

	out := r.logged.all() + "\n" + r.shown.all()
	for _, want := range []string{
		"connection=" + connID + " op=pair outcome=paired",
		"connection=" + connID + " op=apply outcome=applied generation=5",
		"connection=" + connID + " op=apply outcome=stale generation=4",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no line %q in\n%s", want, out)
		}
	}
	if !strings.Contains(code.posted()[0], marker) {
		t.Fatal("the marker identity did not reach the connector's code, so the test checks nothing")
	}
	secret := strings.ReplaceAll(v.Code, "-", "")
	for what, text := range map[string]string{
		"the identity marker": marker, "the push code": v.Code, "the push code's secret": secret,
		"the console's key": pairing.EncodeKey(k.pub), "the record's text": "refapp_editing",
	} {
		if strings.Contains(out, text) {
			t.Errorf("the log holds %s", what)
		}
	}
}
