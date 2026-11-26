// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"io"
	"testing"
)

func TestParseArgs(t *testing.T) {
	tests := []struct {
		name   string
		args   []string
		ok     bool
		listen string
		addr   string
	}{
		{"push", []string{"--transport", "push", "--address", "https://c.example", "--code", "AB0CD-1GHJK", "--public-url", "https://console.example:8443"}, true, "console.example:8443", "https://c.example"},
		{"push address with a path and a trailing slash", []string{"--transport", "push", "--address", "https://c.example/wp-json/membcons/", "--code", "x", "--public-url", "https://console.example"}, true, "console.example:443", "https://c.example/wp-json/membcons"},
		{"explicit listen", []string{"--transport", "pull", "--listen", "0.0.0.0:9000", "--public-url", "https://console.example/base"}, true, "0.0.0.0:9000", ""},
		{"pull", []string{"--transport", "pull", "--public-url", "https://console.example"}, true, "console.example:443", ""},
		{"no transport", []string{"--public-url", "https://console.example"}, false, "", ""},
		{"push without a code", []string{"--transport", "push", "--address", "https://c.example", "--public-url", "https://console.example"}, false, "", ""},
		{"push without an address", []string{"--transport", "push", "--code", "x", "--public-url", "https://console.example"}, false, "", ""},
		{"pull with a code", []string{"--transport", "pull", "--code", "x", "--public-url", "https://console.example"}, false, "", ""},
		{"plain http address", []string{"--transport", "push", "--address", "http://c.example", "--code", "x", "--public-url", "https://console.example"}, false, "", ""},
		{"address with a query", []string{"--transport", "push", "--address", "https://c.example/?a=1", "--code", "x", "--public-url", "https://console.example"}, false, "", ""},
		{"address with user information", []string{"--transport", "push", "--address", "https://u:p@c.example", "--code", "x", "--public-url", "https://console.example"}, false, "", ""},
		{"public URL with a fragment", []string{"--transport", "pull", "--public-url", "https://console.example/#x"}, false, "", ""},
		{"no public URL", []string{"--transport", "pull"}, false, "", ""},
		{"a stray argument", []string{"--transport", "pull", "--public-url", "https://console.example", "extra"}, false, "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := ParseArgs(tc.args, io.Discard)
			if (err == nil) != tc.ok {
				t.Fatalf("ParseArgs() error = %v, want ok=%v", err, tc.ok)
			}
			if !tc.ok {
				return
			}
			if c.Listen != tc.listen {
				t.Errorf("Listen = %q, want %q", c.Listen, tc.listen)
			}
			if c.Address != tc.addr {
				t.Errorf("Address = %q, want %q", c.Address, tc.addr)
			}
		})
	}
}
