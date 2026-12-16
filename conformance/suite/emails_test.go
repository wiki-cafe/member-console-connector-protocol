// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A person's default email address and subject are made at random for the run, so that a
// connector cannot make either from the recipient's identifier and fake a lookup of the
// account by it.
func TestADefaultEmailIsNotDerivedFromTheRecipientsIdentifier(t *testing.T) {
	first, second := newPullPeer(t).c, newPullPeer(t).c
	tc := &T{Console: first}
	seen := map[string]bool{}
	for i := 0; i < 5; i++ {
		r := tc.recipient("person")
		email := tc.record(r, 1, onSwitch("app_editing")).Email
		local, domain, ok := strings.Cut(email, "@")
		if !ok || domain != "conformance.invalid" {
			t.Fatalf("the default email of %s is %q, not an address under conformance.invalid", r.Id, email)
		}
		// Nothing of the identifier or of its tag is in the address.
		for _, part := range append(strings.Split(r.Id, "-"), r.Id, first.Tag()) {
			if len(part) >= 4 && strings.Contains(local, part) {
				t.Errorf("the default email %q of %s holds %q, which a connector can read from the identifier", email, r.Id, part)
			}
		}
		if seen[email] {
			t.Errorf("the default email %q was given to two recipients", email)
		}
		seen[email] = true
		// The same within the run.
		if again := tc.record(r, 2, onSwitch("app_editing")).Email; again != email {
			t.Errorf("the default email of %s is %q and then %q in one run", r.Id, email, again)
		}
		if _, sub := first.IdentityOf(r.Id); sub == r.Id || strings.Contains(sub, r.Id) {
			t.Errorf("the default subject %q of %s is made from the identifier", sub, r.Id)
		}
	}
	// Another run gives the same identifier another address.
	if a, _ := first.IdentityOf("pr-x-1"); a == "" {
		t.Fatal("no address")
	} else if b, _ := second.IdentityOf("pr-x-1"); a == b {
		t.Errorf("two runs gave the identifier the same address %q", a)
	}
	if a, b := first.Token(), first.Token(); a == b {
		t.Errorf("two tokens are both %q", a)
	}
}

// No case of the suite writes an address or a subject from an identifier: the form was how
// a connector fell back to a guess.
func TestNoCaseMakesAnEmailFromAnIdentifier(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fromID := regexp.MustCompile(`(?i)\bid\s*\+\s*"@|Sprintf\("[^"]*%s@[^"]*"[^)]*\bId\b`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(src), "\n") {
			if fromID.MatchString(line) {
				t.Errorf("%s:%d makes an address from an identifier: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}
