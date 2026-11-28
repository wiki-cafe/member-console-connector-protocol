// SPDX-License-Identifier: Apache-2.0

package sidecar_test

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"

	"membcons.dev/connector/sidecar/internal/flags"
	"membcons.dev/connector/sidecar/internal/sidecar"
)

func TestTheCodeCommandShowsTwoGroupsOfFiveAndTheLapseTime(t *testing.T) {
	r := newRig(t)
	sc := r.start(r.args(flags.Push)...)
	var out bytes.Buffer
	live, err := sidecar.ShowCode(context.Background(), sc.LocalAddrs[0], &out)
	if err != nil || !live {
		t.Fatalf("%v %v %q", live, err, out.String())
	}
	if !strings.HasPrefix(out.String(), "A0CDE-1GHJK\n") || !strings.Contains(out.String(), "lapses at "+r.now.Add(60*60*1e9).Format("2006-01-02T15:04:05Z")) {
		t.Errorf("%q", out.String())
	}
	// A second run shows the same code.
	var again bytes.Buffer
	_, _ = sidecar.ShowCode(context.Background(), sc.LocalAddrs[0], &again)
	if again.String() != out.String() {
		t.Errorf("%q", again.String())
	}
}

func TestTheCodeCommandSaysWhyThereIsNoCode(t *testing.T) {
	r := newRig(t)
	sc := r.start(r.args(flags.Push)...)
	r.pairPush(sc)
	sc.Close()
	sc = r.start(r.args(flags.Push)...)
	var out bytes.Buffer
	live, err := sidecar.ShowCode(context.Background(), sc.LocalAddrs[0], &out)
	if err != nil || live || !strings.Contains(out.String(), "--repair") {
		t.Errorf("%v %v %q", live, err, out.String())
	}
	if strings.Contains(out.String(), "A0CDE") {
		t.Error("a secret")
	}
}

func TestTheCodeCommandRefusesANonLoopbackAddressAndReportsNoSidecar(t *testing.T) {
	var out bytes.Buffer
	if _, err := sidecar.ShowCode(context.Background(), "10.0.0.5:8470", &out); err == nil {
		t.Error("a non-loopback address was called")
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	if _, err := sidecar.ShowCode(context.Background(), addr, &out); err == nil {
		t.Error("no error without a sidecar")
	}
}
