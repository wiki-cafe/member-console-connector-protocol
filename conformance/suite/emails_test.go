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
		_, sub := first.IdentityOf(r.Id)
		if sub == r.Id || strings.Contains(sub, r.Id) {
			t.Errorf("the default subject %q of %s is made from the identifier", sub, r.Id)
		}
		// The subject is not the address's random part, so that one does not give the other.
		if strings.Contains(local, strings.TrimPrefix(sub, "s")) {
			t.Errorf("the default subject %q of %s is made from the same random part as its address %q", sub, r.Id, email)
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

var (
	identityLine = regexp.MustCompile(`(?i)email|subject|issuer|@[a-z.]*invalid|\bsub\b[^(]|"sub-`)
	derivedForm  = regexp.MustCompile(`Tag\(\)|NextSeq|\btag\b|\bseq\b|\bId\b|GetId|%[sdv]`)
)

// No case of the suite writes an address, a subject or an issuer from an identifier, a tag, a
// sequence number or a format: each was a way for a connector to work the identity out and fake
// the lookup. A line that mentions an identity and any of those is a finding, except the call
// that looks a random identity up by the identifier.
func TestNoCaseMakesAnIdentityFromAnIdentifierATagOrANumber(t *testing.T) {
	files, err := filepath.Glob("cases_*.go")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, "console.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(src), "\n") {
			code := line
			if c := strings.Index(code, "//"); c >= 0 {
				code = code[:c]
			}
			if strings.Contains(code, "IdentityOf(") || !identityLine.MatchString(code) {
				continue
			}
			if derivedForm.MatchString(code) {
				t.Errorf("%s:%d may make an identity from an identifier, a tag or a number: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}

// The scan above finds each form the suite used to have.
func TestTheScanOfIdentitiesFindsTheFormsTheSuiteHad(t *testing.T) {
	for _, old := range []string{
		`rec.Email = fmt.Sprintf("%s@conformance.invalid", r.Id)`,
		`identityRecord(m, &identity, r.Id+"@conformance.invalid", "https://issuer.conformance.invalid", r.Id)`,
		`email := fmt.Sprintf("same-%s-%d@conformance.invalid", tag, n)`,
		`iss, sub := "https://issuer-"+tag+".conformance.invalid", fmt.Sprintf("sub-%s-%d", tag, n)`,
		`fmt.Sprintf("marker-email-%s-%d", tag, seq),`,
		`identityRecord(m, rec, rec.GetRecipient().GetId()+"@conformance.invalid", iss, sub)`,
	} {
		if !identityLine.MatchString(old) || !derivedForm.MatchString(old) {
			t.Errorf("the scan does not find %s", old)
		}
	}
}
