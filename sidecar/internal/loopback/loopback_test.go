// SPDX-License-Identifier: Apache-2.0

package loopback_test

import (
	"errors"
	"net"
	"testing"

	"membcons.dev/connector/sidecar/internal/loopback"
)

func TestHost(t *testing.T) {
	for host, want := range map[string]bool{
		"127.0.0.1": true, "::1": true, "localhost": true, "127.0.0.2": true, "LOCALHOST.": true,
		"0.0.0.0": false, "::": false, "10.0.0.5": false, "203.0.113.7": false, "example.org": false, "": false,
	} {
		if got := loopback.Host(host); got != want {
			t.Errorf("Host(%q) = %v", host, got)
		}
	}
}

func TestHostPortRefusesNonLoopbackAndBadPorts(t *testing.T) {
	if _, _, err := loopback.HostPort("0.0.0.0:8470"); !errors.Is(err, loopback.ErrNotLoopback) {
		t.Errorf("0.0.0.0: %v", err)
	}
	for _, bad := range []string{"127.0.0.1", "127.0.0.1:x", "127.0.0.1:70000", ":8470"} {
		if _, _, err := loopback.HostPort(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if h, p, err := loopback.HostPort("[::1]:8470"); err != nil || h != "::1" || p != "8470" {
		t.Errorf("[::1]:8470: %q %q %v", h, p, err)
	}
}

func TestBaseURL(t *testing.T) {
	for in, want := range map[string]string{
		"127.0.0.1:9000":             "http://127.0.0.1:9000",
		"http://localhost:9000/":     "http://localhost:9000",
		"http://[::1]:9000/sidecar/": "http://[::1]:9000/sidecar",
		"http://127.0.0.1:9000/a/b":  "http://127.0.0.1:9000/a/b",
	} {
		got, err := loopback.BaseURL(in)
		if err != nil || got != want {
			t.Errorf("BaseURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{
		"example.org:9000", "http://10.0.0.5:9000", "http://0.0.0.0:9000", "https://127.0.0.1:9000",
		"http://127.0.0.1", "http://u:p@127.0.0.1:9000", "http://127.0.0.1:9000?x=1",
	} {
		if _, err := loopback.BaseURL(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestListenBindsLoopbackOnly(t *testing.T) {
	lns, err := loopback.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, l := range lns {
			l.Close()
		}
	}()
	if len(lns) == 0 {
		t.Fatal("nothing bound")
	}
	for _, l := range lns {
		ip := l.Addr().(*net.TCPAddr).IP
		if !ip.IsLoopback() {
			t.Errorf("bound %v", ip)
		}
	}
	if _, err := loopback.Listen("0.0.0.0:0"); !errors.Is(err, loopback.ErrNotLoopback) {
		t.Errorf("0.0.0.0: %v", err)
	}
}
