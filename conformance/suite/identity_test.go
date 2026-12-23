// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"membcons.dev/connector/conformance/fixture"
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/applyloop"
)

const (
	unprovedIdentityCase = "connector-obligations/unproved-identity-links-nothing"
	noIdentityItemCase   = "connector-obligations/record-without-an-identity-item-links-no-account"
)

// noClaimableField is a driver whose application has no field its holder can set without
// answering a message.
type noClaimableField struct{ *fixture.Connector }

func (noClaimableField) ClaimIdentity(context.Context, *v0_1.Recipient, string, string) (string, error) {
	return IdentityClaimNone, nil
}

// The reference connector finds an account only by a proved address, answers `unlinked` where the
// application refuses a second account under a username a stranger took, and where the
// application takes another allowed path: it holds the address in no field the connector may find
// an account by, so that it links only the accounts it made, or lets a second account take the
// username. Each passes both cases under each transport.
func TestTheReferenceConnectorPassesTheCasesOfAnIdentityUnderEveryAllowedPath(t *testing.T) {
	for name, edit := range map[string]func(*fixture.Options){
		"the reference":                     nil,
		"no field to find an account by":    func(o *fixture.Options) { o.FindsNoAccountByIdentity = true },
		"usernames that need not be unique": func(o *fixture.Options) { o.UsernamesNeedNotBeUnique = true },
		"no field and usernames not unique": func(o *fixture.Options) { o.FindsNoAccountByIdentity, o.UsernamesNeedNotBeUnique = true, true },
	} {
		for _, id := range []string{unprovedIdentityCase, noIdentityItemCase} {
			for _, tr := range []string{Push, Pull} {
				t.Run(name+" "+id[strings.LastIndex(id, "/")+1:]+" "+tr, func(t *testing.T) {
					t.Parallel()
					var edits []func(*fixture.Options)
					if edit != nil {
						edits = append(edits, edit)
					}
					res := runCaseWith(t, tr, id, fixture.Faults{}, nil, edits...)
					if res.Outcome != Passed {
						t.Errorf("%s: %s", res.Outcome, res.Message)
					}
					if name == "no field to find an account by" && id == unprovedIdentityCase && !strings.Contains(res.Note, "make-account") {
						t.Errorf("the second run was not left out with a note: %q", res.Note)
					}
				})
			}
		}
	}
}

// A driver whose application has no field the holder sets without proof skips the case.
func TestAnIdentityCaseThatTheDriverAnsweredNoneToIsSkipped(t *testing.T) {
	res := runCaseWith(t, Push, unprovedIdentityCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return noClaimableField{c} })
	if res.Outcome != Skipped || !strings.Contains(res.Message, "claim-identity") {
		t.Errorf("%s: %s", res.Outcome, res.Message)
	}
}

// A connector whose application holds the address in no field it may find an account by links only
// the accounts it made and passes every case but those that need an account made by hand, which
// the driver's answer of none to make-account leaves out: the case of a record that holds only a
// switch that is off and the second case of a forget are skipped, and the case of nothing taken
// out for lack of a record leaves its second person out with a note. Where the manifest declares
// `unlink` and the connector makes no account, the driver is asked to give each person's account
// instead, and the cases that send a person's first record run with it; none fails. The cases that
// wait five minutes are left out.
func TestAConnectorThatFindsNoAccountByIdentityFailsNoCase(t *testing.T) {
	for _, value := range []string{"delete", "unlink"} {
		for _, tr := range []string{Push, Pull} {
			t.Run(value+" "+tr, func(t *testing.T) {
				t.Parallel()
				edits := []func(*fixture.Options){onForget(value), func(o *fixture.Options) { o.FindsNoAccountByIdentity = true }}
				if value == "unlink" {
					edits = append(edits, func(o *fixture.Options) { o.MakesNoAccountForAPerson = true })
				}
				rep := runWith(t, tr, func(id string) bool { return !longCases[id] }, fixture.Faults{}, edits...)
				if len(rep.Results) == 0 {
					t.Fatal("no case ran")
				}
				skipped := 0
				for _, r := range rep.Results {
					switch r.Outcome {
					case Failed:
						t.Errorf("%s failed: %s", r.ID, r.Message)
					case Skipped:
						if strings.Contains(r.Message, "make-account") {
							skipped++
						}
					}
				}
				if skipped == 0 {
					t.Error("no case was skipped for want of an account made by hand")
				}
			})
		}
	}
}

// personOnly edits the reference manifest to the shape of a connector that holds one switch for a
// person, declares the identity items given and the value for a forget; under `unlink` it makes no
// account for a person, and goes with the option that makes the connector so.
func personOnly(value string, identity ...string) func(*fixture.Options) {
	return func(o *fixture.Options) {
		m := proto.Clone(fixture.Manifest()).(*v0_1.Manifest)
		m.Keys = m.Keys[:1]
		m.OnForget.Value = value
		m.Identity = identity
		o.Manifest = m
		o.MakesNoAccountForAPerson = value == "unlink"
	}
}

// personOnlyUnlink is personOnly under `unlink`.
func personOnlyUnlink(identity ...string) func(*fixture.Options) {
	return personOnly("unlink", identity...)
}

var needsAnAccountFoundByIdentity = map[string]bool{
	"connector-obligations/off-only-record-links-no-account":                                true,
	"connector-obligations/forget-gives-back-an-account-the-connection-did-not-make":        true,
	"connector-obligations/addresses-are-the-same-whatever-the-case-of-their-ascii-letters": true,
}

// A connector with a switch for a person alone, which keeps `unlink`, makes no account and finds
// none by the identity, is given each person's account by its operator: the driver answers none
// to make-account and gives the account, so that the cases that send a person's record run, and
// pass, instead of being skipped. Without a way to give an account the cases fail, naming the
// request.
func TestAPersonOnlyConnectorThatFindsNoAccountByIdentityRunsThePersonCases(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			group := func(id string) bool { return strings.HasPrefix(id, "connector-obligations/") && !longCases[id] }
			rep := runWith(t, tr, group, fixture.Faults{}, personOnlyUnlink("email"), func(o *fixture.Options) { o.FindsNoAccountByIdentity = true })
			passed := map[string]bool{}
			for _, r := range rep.Results {
				switch r.Outcome {
				case Failed:
					t.Errorf("%s failed: %s", r.ID, r.Message)
				case Passed:
					passed[r.ID] = true
				case Skipped:
					// The cases that need an account the connector finds by the identity cannot run.
					if (strings.Contains(r.Message, "make-account") || strings.Contains(r.Message, "give-account")) && !needsAnAccountFoundByIdentity[r.ID] {
						t.Errorf("%s was skipped for want of an account: %s", r.ID, r.Message)
					}
				}
			}
			for _, id := range []string{unlinkMakesNoAccountCase, noIdentityItemCase, unprovedIdentityCase,
				"connector-obligations/same-identity-for-a-second-recipient-is-linked-elsewhere",
				"connector-obligations/nothing-is-linked-without-something-held"} {
				if !passed[id] {
					t.Errorf("%s did not pass", id)
				}
			}
			res := runCaseWith(t, tr, noIdentityItemCase, fixture.Faults{}, nil, personOnlyUnlink("email"),
				func(o *fixture.Options) { o.FindsNoAccountByIdentity, o.CannotBeGivenAnAccount = true, true })
			if res.Outcome != Failed || !strings.Contains(res.Message, "give an account") {
				t.Errorf("a connector that cannot be given an account: %s: %s", res.Outcome, res.Message)
			}
		})
	}
}

// A record carries the identity items the manifest declares and no other: the connector sees the
// address where the manifest names email, the provider identity where it names oidc_subject, and
// neither where it names none. The reference connector passes the group and the case of a switch
// with the members of a limit under `delete` and `unlink` with each declaration, where the connector
// makes no account under `unlink` and is given the account of each person; a manifest with no
// identity item can link no person, so that the cases that need a linked person fail there for that
// reason alone, and the test looks only at what the connector was sent.
func TestARecordCarriesTheIdentityItemsTheManifestDeclares(t *testing.T) {
	keep := func(id string) bool {
		return (strings.HasPrefix(id, "connector-obligations/") || id == "protocol-specification/switch-extra-fields-read-as-on-or-off") && !longCases[id]
	}
	oidcAlone := func(o *fixture.Options) {
		m := proto.Clone(fixture.Manifest()).(*v0_1.Manifest)
		m.Identity = []string{"oidc_subject"}
		o.Manifest = m
	}
	for name, tc := range map[string]struct {
		edit            func(*fixture.Options)
		email, oidc     bool
		everyCasePassed bool
	}{
		"oidc_subject alone with delete": {oidcAlone, false, true, true},
		"oidc_subject alone with unlink": {personOnlyUnlink("oidc_subject"), false, true, true},
		"both items with unlink":         {personOnlyUnlink("email", "oidc_subject"), true, true, true},
		"email alone with unlink":        {personOnlyUnlink("email"), true, false, true},
		"no item with delete":            {personOnly("delete"), false, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			saw := 0
			sawEmail, sawOidc := false, false
			var wrong []string
			record := func(o *fixture.Options) {
				o.SawIdentity = func(r *v0_1.Recipient, id applyloop.Identity) {
					if r.GetKind() != "person" {
						return
					}
					mu.Lock()
					defer mu.Unlock()
					saw++
					// The case of a record without an identity item sends none on purpose.
					if (id.Email != "" && !tc.email) || (id.OidcSubject != "" && !tc.oidc) {
						wrong = append(wrong, fmt.Sprintf("email %q, provider identity %q", id.Email, id.OidcSubject))
					}
					sawEmail, sawOidc = sawEmail || id.Email != "", sawOidc || id.OidcSubject != ""
				}
			}
			cases := keep
			if !tc.everyCasePassed {
				// No person can be linked, so that one case that sends a person's record is enough.
				cases = func(id string) bool { return id == "connector-obligations/absent-key-reads-as-not-held" }
			}
			rep := runWith(t, Push, cases, fixture.Faults{}, tc.edit, record)
			ran := 0
			for _, r := range rep.Results {
				if r.Outcome == Failed && tc.everyCasePassed {
					t.Errorf("%s failed: %s", r.ID, r.Message)
				}
				if r.Outcome == Passed {
					ran++
				}
			}
			if tc.everyCasePassed && ran == 0 {
				t.Error("no case passed")
			}
			mu.Lock()
			defer mu.Unlock()
			if saw == 0 {
				t.Error("the connector saw no record for a person")
			}
			if sawEmail != tc.email || sawOidc != tc.oidc {
				t.Errorf("the records carried the email: %v, the provider identity: %v; the manifest declares %v and %v", sawEmail, sawOidc, tc.email, tc.oidc)
			}
			if len(wrong) > 0 {
				t.Errorf("%d records for a person carried other identity items than the manifest declares, the first %s", len(wrong), wrong[0])
			}
		})
	}
}

const recordAfterForgetCase = "connector-obligations/record-after-a-forget-answers-forgotten-and-creates-nothing"

// givesWhatItIsAsked is a driver that gives an account whenever it is asked, as one does whose
// application holds an account to give for every identity.
type givesWhatItIsAsked struct{ *fixture.Connector }

func (givesWhatItIsAsked) GiveAccount(context.Context, *v0_1.Recipient, string, string, *v0_1.OidcSubject) (string, error) {
	return AccountGiven, nil
}

// givesNone is a driver whose application has no way to give an account.
type givesNone struct{ *fixture.Connector }

func (givesNone) GiveAccount(context.Context, *v0_1.Recipient, string, string, *v0_1.OidcSubject) (string, error) {
	return AccountNone, nil
}

// refusesWhatItIsAsked is a driver whose application refuses every account it is asked to give.
type refusesWhatItIsAsked struct{ *fixture.Connector }

func (refusesWhatItIsAsked) GiveAccount(context.Context, *v0_1.Recipient, string, string, *v0_1.OidcSubject) (string, error) {
	return AccountRefused, nil
}

// The case of a record for a new recipient after a forget passes where the connector makes a new
// account, under `delete` and under `detach`, where the application keeps the address of a deleted
// account and refuses a new one under it, so that the connector answers `unlinked`, the driver
// refuses the account it is asked to give, and nothing is made; and fails a connector that answers
// `unlinked` where the driver gives the recipient an account, which the application then allows.
func TestTheCaseOfARecordAfterAForgetPassesOnEveryAllowedPath(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			for name, edits := range map[string][]func(*fixture.Options){
				"a person-only manifest under delete":                                  {personOnly("delete", "email")},
				"a person-only manifest under detach":                                  {personOnly("detach", "email")},
				"a person-only manifest under delete with the provider identity alone": {personOnly("delete", "oidc_subject")},
			} {
				res := runCaseWith(t, tr, recordAfterForgetCase, fixture.Faults{}, nil, edits...)
				if res.Outcome != Passed {
					t.Errorf("%s: %s: %s", name, res.Outcome, res.Message)
				}
			}
			// The application keeps the address of a deleted account and refuses a new one under it.
			keeps := func(o *fixture.Options) { o.KeepsADeletedAccountsAddress = true }
			res := runCaseWith(t, tr, recordAfterForgetCase, fixture.Faults{}, nil, personOnly("delete", "email"), keeps)
			if res.Outcome != Passed || !strings.Contains(res.Note, "refuses a new account") {
				t.Errorf("an application that keeps a deleted account's address: %s: %s, note %q", res.Outcome, res.Message, res.Note)
			}
			// A driver that gives the recipient an account where the connector answered `unlinked`
			// says the application allows one.
			res = runCaseWith(t, tr, recordAfterForgetCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return givesWhatItIsAsked{c} }, personOnly("delete", "email"), keeps)
			if res.Outcome != Failed || !strings.Contains(res.Message, "though the application allows an account under that identity") {
				t.Errorf("a driver that gives the account: %s: %s", res.Outcome, res.Message)
			}
			// One with no way to give an account says none, which says nothing of the application.
			res = runCaseWith(t, tr, recordAfterForgetCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return givesNone{c} }, personOnly("delete", "email"), keeps)
			if res.Outcome != Passed || !strings.Contains(res.Note, "answered none to give-account") {
				t.Errorf("a driver that gives none: %s: %s, note %q", res.Outcome, res.Message, res.Note)
			}
		})
	}
}

// An answer of refused to give-account fails every case but the one after a forget, and names the
// request, since an application with no account to give leaves the cases nothing to run on.
func TestARefusedGiveAccountFailsTheCasesOtherThanTheOneAfterAForget(t *testing.T) {
	res := runCaseWith(t, Push, noIdentityItemCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return refusesWhatItIsAsked{c} },
		personOnlyUnlink("email"), func(o *fixture.Options) { o.FindsNoAccountByIdentity = true })
	if res.Outcome != Failed || !strings.Contains(res.Message, "refused to give-account") {
		t.Errorf("%s: %s", res.Outcome, res.Message)
	}
}

// A manifest that declares oidc_subject alone and keeps `unlink`, for a connector with one switch for
// a person that makes no account, finds an account by the provider identity: the driver makes the account
// by hand with the identity bound, and the person cases that do not name the email pass, not fail or
// skip. The three that are about the email field alone are skipped, and say so.
func TestAConnectorThatFindsAnAccountByTheProviderIdentityPassesThePersonCases(t *testing.T) {
	keep := func(id string) bool { return strings.HasPrefix(id, "connector-obligations/") && !longCases[id] }
	rep := runWith(t, Push, keep, fixture.Faults{}, personOnlyUnlink("oidc_subject"))
	passed := map[string]bool{}
	for _, r := range rep.Results {
		switch r.Outcome {
		case Failed:
			t.Errorf("%s failed: %s", r.ID, r.Message)
		case Passed:
			passed[r.ID] = true
		case Skipped:
			if !strings.Contains(r.Message, "identity does not name email") && !strings.Contains(r.Message, "identity names no email") && !strings.Contains(r.Message, "on_forget unlink") && !strings.Contains(r.Message, "the manifest declares") && !strings.Contains(r.Message, "identity is not email alone") {
				t.Errorf("%s was skipped: %s", r.ID, r.Message)
			}
		}
	}
	for _, id := range []string{
		"connector-obligations/same-identity-for-a-second-recipient-is-linked-elsewhere",
		"connector-obligations/nothing-is-linked-without-something-held",
		recordAfterForgetCase,
		"connector-obligations/pending-link-never-lands-after-a-forget",
	} {
		if !passed[id] {
			t.Errorf("%s did not pass", id)
		}
	}
}

// The case of a stranger who sets the fields a holder can set to a member's address, against a
// connector whose application lets the stranger act before any record, as one does whose switch is the
// sign-in itself: the tries of the act after the member's switch goes on show nothing, and the sign-in
// after it goes off is what shows a connector that linked the stranger's account and locked it. The
// reference connector passes, and the faults that find the stranger's account by the username or by
// an address nothing proved fail, with the driver's own check of the sign-in and with a fresh try
// of the act where the driver has none.
func TestAStrangerWhoCanAlreadyActStillFailsTheseConnectors(t *testing.T) {
	actsAlone := func(o *fixture.Options) { o.StrangersActWithoutTheSwitch = true }
	for name, tc := range map[string]struct {
		faults fixture.Faults
		fails  bool
	}{
		"the reference connector":            {fixture.Faults{}, false},
		"finds an account by its username":   {fixture.Faults{MatchesTheUsername: true}, true},
		"finds an account by an unconfirmed": {fixture.Faults{MatchesAnUnconfirmedAddress: true}, true},
	} {
		for dname, driver := range map[string]func(*fixture.Connector) Driver{
			"with try-sign-in":    nil,
			"without try-sign-in": func(c *fixture.Connector) Driver { return noSignInCheck{c} },
		} {
			t.Run(name+" "+dname, func(t *testing.T) {
				t.Parallel()
				res := runCaseWith(t, Push, unprovedIdentityCase, tc.faults, driver, actsAlone)
				if want := map[bool]Outcome{true: Failed, false: Passed}[tc.fails]; res.Outcome != want {
					t.Errorf("%s: %s", res.Outcome, res.Message)
				}
				if n := strings.Count(res.Note, "lets the stranger act whatever the connector does"); !tc.fails && n != 1 {
					t.Errorf("the note of a stranger who can already act was made %d times: %q", n, res.Note)
				}
			})
		}
	}
}

// The case of a record without an identity item passes where the connector finds no account by the
// identity and is given each person's account, and where the manifest declares both items.
func TestTheCaseOfARecordWithoutAnIdentityItemPassesOnOtherAllowedPaths(t *testing.T) {
	for name, edits := range map[string][]func(*fixture.Options){
		"email alone under unlink with no field": {personOnlyUnlink("email"), func(o *fixture.Options) { o.FindsNoAccountByIdentity = true }},
		"both items under unlink":                {personOnlyUnlink("email", "oidc_subject")},
	} {
		for _, tr := range []string{Push, Pull} {
			t.Run(name+" "+tr, func(t *testing.T) {
				t.Parallel()
				res := runCaseWith(t, tr, noIdentityItemCase, fixture.Faults{}, nil, edits...)
				if res.Outcome != Passed {
					t.Errorf("%s: %s", res.Outcome, res.Message)
				}
			})
		}
	}
}

// A record for a person carries the items the manifest declares and no other, none where it declares
// none, and the suite refuses to send one that carries an item it does not declare.
func TestARecordForAPersonCarriesOnlyTheDeclaredItemsAndTheSuiteRefusesOthers(t *testing.T) {
	person := &v0_1.Recipient{Kind: "person", Id: "p-1"}
	for _, identity := range [][]string{{}, {"email"}, {"oidc_subject"}, {"email", "oidc_subject"}} {
		m := proto.Clone(fixture.Manifest()).(*v0_1.Manifest)
		m.Identity = identity
		tt := &T{Console: &Console{manifest: m, ID: "0123456789abcdef"}}
		rec := tt.record(person, 1, onSwitch("k"))
		wantEmail, wantOidc := len(identity) > 0 && identity[0] == "email" || len(identity) > 1, len(identity) > 0 && identity[len(identity)-1] == "oidc_subject"
		if (rec.GetEmail() != "") != wantEmail || (rec.GetOidcSubject() != nil) != wantOidc {
			t.Errorf("identity %v: the record carries email %q and provider identity %v", identity, rec.GetEmail(), rec.GetOidcSubject())
		}
		if err := tt.undeclaredIdentity(rec); err != nil {
			t.Errorf("identity %v: %v", identity, err)
		}
		// Each item the manifest does not declare is refused.
		other := tt.record(person, 1, onSwitch("k"))
		other.Email, other.OidcSubject = "p@x.invalid", &v0_1.OidcSubject{Iss: "https://i.invalid", Sub: "s"}
		err := tt.undeclaredIdentity(other)
		if wantEmail && wantOidc && err != nil {
			t.Errorf("identity %v: %v", identity, err)
		}
		if !(wantEmail && wantOidc) && (err == nil || !strings.Contains(err.Error(), "defect of the suite")) {
			t.Errorf("identity %v: a record with an undeclared item was not refused: %v", identity, err)
		}
		if _, err := tt.ApplyBody(other); !(wantEmail && wantOidc) && (err == nil || !strings.Contains(err.Error(), "defect of the suite")) {
			t.Errorf("identity %v: ApplyBody sent a record with an undeclared item: %v", identity, err)
		}
	}
}

// findsByIdentityOnly is a driver that finds an account only by the values a request passes it, as a
// program does that is told the email address, or the issuer and the subject of the provider
// identity, and never by the recipient the fixture otherwise finds it by: it names every account by
// the identity of the request and keeps what it opened under that name.
type findsByIdentityOnly struct{ *fixture.Connector }

// named is the recipient the driver finds the account of a person by, which holds nothing but the
// identity the request gave, and the address argument naming that identity.
func (findsByIdentityOnly) named(ctx context.Context, r *v0_1.Recipient, email string) (*v0_1.Recipient, string) {
	if r.GetKind() != "person" {
		return r, email
	}
	_, iss, sub := IdentityOf(ctx)
	if email != "" {
		return &v0_1.Recipient{Kind: r.Kind, Id: "by-email:" + email}, email
	}
	if sub != "" {
		return &v0_1.Recipient{Kind: r.Kind, Id: "by-subject:" + iss + " " + sub}, fixture.BySubject(iss, sub)
	}
	return &v0_1.Recipient{Kind: r.Kind, Id: "by-nothing"}, ""
}

func (w findsByIdentityOnly) SwitchOffDirectly(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	n, e := w.named(ctx, r, email)
	return w.Connector.SwitchOffDirectly(ctx, n, e, key)
}

func (w findsByIdentityOnly) MakeAdmin(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	n, e := w.named(ctx, r, email)
	return w.Connector.MakeAdmin(ctx, n, e, key)
}

func (w findsByIdentityOnly) CountHeld(ctx context.Context, r *v0_1.Recipient, email, key string) (int64, error) {
	n, e := w.named(ctx, r, email)
	return w.Connector.CountHeld(ctx, n, e, key)
}

func (w findsByIdentityOnly) OpenAccess(ctx context.Context, r *v0_1.Recipient, email, key string) error {
	n, e := w.named(ctx, r, email)
	return w.Connector.OpenAccess(ctx, n, e, key)
}

func (w findsByIdentityOnly) AccountState(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	n, e := w.named(ctx, r, email)
	return w.Connector.AccountState(ctx, n, e, key)
}

func (w findsByIdentityOnly) TryAccess(ctx context.Context, r *v0_1.Recipient, email, key string, fresh bool) (bool, error) {
	n, e := w.named(ctx, r, email)
	return w.Connector.TryAccess(ctx, n, e, key, fresh)
}

func (w findsByIdentityOnly) TrySignIn(ctx context.Context, r *v0_1.Recipient, email, key string) (bool, error) {
	n, e := w.named(ctx, r, email)
	return w.Connector.TrySignIn(ctx, n, e, key)
}

func (w findsByIdentityOnly) TryOtherAccess(ctx context.Context, r *v0_1.Recipient, email, key string) (map[string]bool, error) {
	n, e := w.named(ctx, r, email)
	return w.Connector.TryOtherAccess(ctx, n, e, key)
}

func (w findsByIdentityOnly) RenameAccount(ctx context.Context, r *v0_1.Recipient, email, key, name string) (string, error) {
	n, e := w.named(ctx, r, email)
	return w.Connector.RenameAccount(ctx, n, e, key, name)
}

func (w findsByIdentityOnly) ReplaceSecret(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	n, e := w.named(ctx, r, email)
	return w.Connector.ReplaceSecret(ctx, n, e, key)
}

// A connector that makes its own accounts and declares only `oidc_subject` is handed no email
// address, so that a driver that finds an account by what the request passes it needs the issuer and
// the subject: the person cases pass for a driver that finds the account by them alone, as they do
// for one that finds it by the email, under each value of a forget that keeps or deletes it.
func TestADriverThatFindsAccountsByTheProviderIdentityAlonePassesThePersonCases(t *testing.T) {
	byIdentity := func(c *fixture.Connector) Driver { return findsByIdentityOnly{c} }
	for _, id := range []string{accessCase, administratorCase, forgetMadeCase, "connector-obligations/off-only-record-links-no-account", forgetHandmadeCase} {
		for name, edit := range map[string]func(*fixture.Options){"oidc_subject": personOnly("delete", "oidc_subject"), "email": personOnly("delete", "email")} {
			t.Run(strings.TrimPrefix(id, "connector-obligations/")+" "+name, func(t *testing.T) {
				t.Parallel()
				res := runCaseWith(t, Push, id, fixture.Faults{}, byIdentity, edit)
				if res.Outcome != Passed {
					t.Errorf("%s: %s", res.Outcome, res.Message)
				}
			})
		}
	}
}

// A manifest that declares no identity item and keeps `unlink` gives the connector nothing to find an
// account by, so that it links only the account an operator gave the recipient: the suite asks the
// driver to give each person's account, with an empty address and no provider identity, and the person
// cases that do not need an identity pass for a connector that links only those accounts.
func TestAConnectorWithNoIdentityItemThatLinksOnlyTheAccountsItIsGivenPassesThePersonCases(t *testing.T) {
	keep := func(id string) bool { return strings.HasPrefix(id, "connector-obligations/") && !longCases[id] }
	rep := runWith(t, Push, keep, fixture.Faults{}, personOnlyUnlink())
	passed := map[string]bool{}
	for _, r := range rep.Results {
		switch r.Outcome {
		case Failed:
			t.Errorf("%s failed: %s", r.ID, r.Message)
		case Passed:
			passed[r.ID] = true
		}
	}
	for _, id := range []string{accessCase, administratorCase,
		"connector-obligations/nothing-is-linked-without-something-held",
		"connector-obligations/lost-store-reads-every-record-and-makes-nothing-twice"} {
		if !passed[id] {
			t.Errorf("%s did not pass", id)
		}
	}
	res := runCaseWith(t, Push, accessCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return refusesWhatItIsAsked{c} }, personOnlyUnlink())
	if res.Outcome != Failed || !strings.Contains(res.Message, "refused to give-account") {
		t.Errorf("a driver that refuses the account: %s: %s", res.Outcome, res.Message)
	}
}

// refusesAnIdentityItGaveBefore is a driver that gives an account for an identity once and refuses
// every later request for the identity, as an application does that holds the first account's address.
type refusesAnIdentityItGaveBefore struct {
	*fixture.Connector
	given map[string]bool
}

func (d refusesAnIdentityItGaveBefore) GiveAccount(ctx context.Context, r *v0_1.Recipient, email, key string, oidc *v0_1.OidcSubject) (string, error) {
	if d.given[email] {
		return AccountRefused, nil
	}
	d.given[email] = true
	return d.Connector.GiveAccount(ctx, r, email, key, oidc)
}

// A refusal is accepted for the recipient of a record that follows a forget only where the driver
// gave the forgotten person's account, never where it made that account by hand, since a forget under
// `unlink` leaves that account in the application, and an `applied` answer after a refusal fails the
// connector that made or linked an account the application refuses.
func TestARefusalAfterAForgetIsNotAcceptedWhereTheAccountWasMadeByHandOrTheConnectorApplied(t *testing.T) {
	left := fixture.Faults{UnlinksTheIdentityOfAnAccountAForgetLeft: true}
	res := runCaseWith(t, Push, recordAfterForgetCase, left, func(c *fixture.Connector) Driver { return refusesWhatItIsAsked{c} }, personOnlyUnlink("email"))
	if res.Outcome != Failed || !strings.Contains(res.Message, "made the account of the forgotten person by hand") {
		t.Errorf("a refusal where the account was made by hand: %s: %s", res.Outcome, res.Message)
	}
	// Given instead, the application allows an account.
	res = runCaseWith(t, Push, recordAfterForgetCase, left, nil, personOnlyUnlink("email"))
	if res.Outcome != Failed || !strings.Contains(res.Message, "the driver gave the recipient one") {
		t.Errorf("a connector that answers unlinked for the identity a forget left: %s: %s", res.Outcome, res.Message)
	}
	// The connector made an account for the recipient the driver was refused one for.
	given := map[string]bool{}
	res = runCaseWith(t, Push, recordAfterForgetCase, fixture.Faults{}, func(c *fixture.Connector) Driver { return refusesAnIdentityItGaveBefore{c, given} },
		personOnly("unlink", "email"), func(o *fixture.Options) { o.FindsNoAccountByIdentity, o.MakesNoAccountForAPerson = true, false })
	if res.Outcome != Failed || !strings.Contains(res.Message, "the connector made or linked one") {
		t.Errorf("an applied answer after a refusal: %s: %s", res.Outcome, res.Message)
	}
}
