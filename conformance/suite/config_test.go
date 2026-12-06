// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"context"
	"io"
	"runtime"
	"strings"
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
		{"push", []string{"--transport", "push", "--address", "https://c.example", "--code", "AB0CD-1GHJK", "--public-url", "https://console.localhost:8443"}, true, "console.localhost:8443", "https://c.example"},
		{"push address with a path and a trailing slash", []string{"--transport", "push", "--address", "https://c.example/wp-json/membcons/", "--code", "x", "--public-url", "https://console.localhost"}, true, "console.localhost:443", "https://c.example/wp-json/membcons"},
		{"explicit listen", []string{"--transport", "pull", "--listen", "0.0.0.0:9000", "--public-url", "https://console.localhost/base"}, true, "0.0.0.0:9000", ""},
		{"pull", []string{"--transport", "pull", "--public-url", "https://console.localhost"}, true, "console.localhost:443", ""},
		{"no transport", []string{"--public-url", "https://console.localhost"}, false, "", ""},
		{"push without a code", []string{"--transport", "push", "--address", "https://c.example", "--public-url", "https://console.localhost"}, false, "", ""},
		{"push without an address", []string{"--transport", "push", "--code", "x", "--public-url", "https://console.localhost"}, false, "", ""},
		{"pull with a code", []string{"--transport", "pull", "--code", "x", "--public-url", "https://console.localhost"}, false, "", ""},
		{"plain http address", []string{"--transport", "push", "--address", "http://c.example", "--code", "x", "--public-url", "https://console.localhost"}, false, "", ""},
		{"address with a query", []string{"--transport", "push", "--address", "https://c.example/?a=1", "--code", "x", "--public-url", "https://console.localhost"}, false, "", ""},
		{"address with user information", []string{"--transport", "push", "--address", "https://u:p@c.example", "--code", "x", "--public-url", "https://console.localhost"}, false, "", ""},
		{"public URL with a fragment", []string{"--transport", "pull", "--public-url", "https://console.localhost/#x"}, false, "", ""},
		{"no public URL", []string{"--transport", "pull"}, false, "", ""},
		{"a stray argument", []string{"--transport", "pull", "--public-url", "https://console.localhost", "extra"}, false, "", ""},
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

// The console's name is the name its certificate carries, and the lasting authority
// signs the permitted names alone.
func TestParseArgsRefusesAPublicURLOutsideThePermittedNames(t *testing.T) {
	for _, host := range []string{"console.example", "10.0.0.5:8443", "localhost.example.com"} {
		_, err := ParseArgs([]string{"--transport", "pull", "--public-url", "https://" + host, "--ca-dir", t.TempDir()}, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "outside the names the test authority permits") {
			t.Errorf("%s: %v", host, err)
		}
	}
	for _, host := range []string{"localhost:8443", "127.0.0.1:9", "[::1]:9", "console.localhost", "host.docker.internal:8443"} {
		if _, err := ParseArgs([]string{"--transport", "pull", "--public-url", "https://" + host, "--ca-dir", t.TempDir()}, io.Discard); err != nil {
			t.Errorf("%s: %v", host, err)
		}
	}
}

func TestParseArgsKeepsTheAuthorityInTheNamedDirectoryOrTheUsersDataDirectory(t *testing.T) {
	c, err := ParseArgs([]string{"--transport", "pull", "--public-url", "https://localhost", "--ca-dir", "/some/dir"}, io.Discard)
	if err != nil || c.CADir != "/some/dir" {
		t.Fatalf("CADir = %q, %v", c.CADir, err)
	}
	if runtime.GOOS == "linux" {
		t.Setenv("XDG_DATA_HOME", "/home/author/.local/share")
		c, err := ParseArgs([]string{"--transport", "pull", "--public-url", "https://localhost"}, io.Discard)
		if err != nil || c.CADir != "/home/author/.local/share/membcons-conformance" {
			t.Fatalf("CADir = %q, %v", c.CADir, err)
		}
	}
}

// --per-run-authority is the explicit way to the authority of one run: the console's
// name is then not limited to the permitted names, and nothing is kept in a directory.
func TestParseArgsPerRunAuthorityLeavesTheDirectoryEmptyAndTheNameFree(t *testing.T) {
	c, err := ParseArgs([]string{"--transport", "pull", "--public-url", "https://console.example.test:8443", "--per-run-authority"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if c.CADir != "" {
		t.Errorf("CADir = %q: the run's own authority keeps nothing in a directory", c.CADir)
	}
	// Without the flag the same name is refused, so a mistyped local name is not
	// quietly given the authority that signs any name.
	_, err = ParseArgs([]string{"--transport", "pull", "--public-url", "https://console.example.test:8443"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "outside the names the test authority permits") {
		t.Errorf("without the flag: %v", err)
	}
}

func TestParseArgsPerRunAuthorityWithADirectoryOrSystemRootsIsAFlagError(t *testing.T) {
	for _, extra := range [][]string{
		{"--ca-dir", t.TempDir()},
		{"--system-roots", "/etc/ssl/cert.pem"},
		{"--ca-dir", t.TempDir(), "--system-roots", "/etc/ssl/cert.pem"},
	} {
		args := append([]string{"--transport", "pull", "--public-url", "https://localhost", "--per-run-authority"}, extra...)
		_, err := ParseArgs(args, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "--per-run-authority and --") || !strings.Contains(err.Error(), "exclusive") {
			t.Errorf("%v: err = %v", extra, err)
		}
		// Through the command, a flag error is exit status 2 with nothing on standard output.
		var out, errOut bytes.Buffer
		if code := runMain(context.Background(), args, Options{Stdout: &out, Stderr: &errOut}); code != 2 || out.Len() != 0 || !strings.Contains(errOut.String(), "--per-run-authority") {
			t.Errorf("%v: exit status %d, stdout %q, stderr %q", extra, code, out.String(), errOut.String())
		}
	}
}
