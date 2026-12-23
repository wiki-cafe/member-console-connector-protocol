// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"membcons.dev/connector/protocol/v0_1"
)

// EntryRefuser is what a Driver offers when it can make the connector's calls that change
// a key fail, whether they turn it on or off: the protocol has no message that makes a connector fail to carry out an
// entry, so a case about a record that cannot be carried out whole asks the connector's
// author. The failure comes from something outside the connector, never from the
// connector, and the application still answers what it holds, as one that refuses to
// hold something still shows what it does hold. The author can cause it for any
// application: by a setting, a permission or a quota of the application; by a trigger or
// a constraint in the application's database on what the key writes; by a proxy between
// the connector and the application that fails the calls that change the key; or by
// stopping the application, which blocks reads too and so serves only when the manifest
// declares no other key, switch or limit, for the same kind of recipient. A Driver that
// does not offer it fails the case: the specification skips a case only for a class the
// manifest does not declare, and a case decides first whether the manifest declares what
// it needs.
type EntryRefuser interface {
	// RefuseEntry makes the connector's calls that change key fail, by something outside
	// the connector, until AllowEntries.
	RefuseEntry(ctx context.Context, key string) error
	// AllowEntries ends every refusal, and returns only once the application answers
	// again.
	AllowEntries(ctx context.Context) error
}

// DirectChanger is what a Driver offers when it can change what the application holds
// for a recipient the connector linked without a record: the protocol cannot, and a
// case about a record that restores what a person changed in the application asks
// the connector's author. A Driver that does not offer it fails the case, as one
// that offers no EntryRefuser does.
type DirectChanger interface {
	// SwitchOffDirectly turns the switch under key off in the application, for the
	// recipient, the way a person with access to the application would, and answers
	// SwitchedOff. It answers SwitchOffNone, having changed nothing, where no act an
	// administrator could do by hand reads as this connection's switch being off, as where the
	// connector closes any of the ways in with its own mark in a secret's field, or with a flag
	// that disables the account and a note of its own beside it, which holds what a mark holds and
	// says whether it set the flag: the
	// case about a repeat then runs in the off direction. Where the application has no place
	// for such a note, or the switch gives a seat, a role or a group's membership, the
	// administrator's same act turns the switch off. email is the email address the record for the recipient
	// carried, empty when it carried none: a person with access finds the account in the
	// application by it, and not through anything the connector keeps.
	SwitchOffDirectly(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error)
}

// The answers SwitchOffDirectly gives.
const (
	SwitchedOff   = "done"
	SwitchOffNone = "none"
)

// HeldCounter is what a Driver offers when it can say how many things the connector's
// application holds for a recipient under a key: the wire cannot show a second account
// made behind a switch that reads as on, so the case about a connector that lost its
// store asks the connector's author. A Driver that does not offer it fails the case, as
// one that offers no EntryRefuser does.
type HeldCounter interface {
	// CountHeld returns how many things the application holds for the recipient under
	// the key, as a whole number: the accounts, instances or objects it made for the
	// recipient because of the key, however the application counts them, whether the
	// switch is on or off. It never shows whether the switch is on. email is the
	// email address the record for the recipient carried, empty when it carried none, with
	// which the account is found in the application and not through anything the connector
	// keeps.
	CountHeld(ctx context.Context, r *v0_1.Recipient, email, key string) (int64, error)
}

// AccessChecker is what a Driver offers when it can open, in the application, the ways to
// act through a switch and try them: the connector reports what it carried out, and only
// trying what the switch gates shows that a switch that went off ended the recipient's
// access. A Driver that does not offer it fails the case, as one that offers no
// EntryRefuser does.
type AccessChecker interface {
	// OpenAccess opens, while the switch under key is on for the recipient, the
	// longest-lived way to act through the key that the application issues, as the
	// recipient would hold it: a secret to sign in with (the account's own password, not an
	// application password) and a credential in use (a session or a token). It opens the
	// account's own sign-in the way the connector's documentation says the person gets
	// it: where that is an invitation, a reset by email or the person's provider, the way
	// the application offers it; where the person gets it only when an administrator sets
	// the first password, the driver sets it as the administrator does and writes no copy
	// of it anywhere but its own file. The driver keeps both itself, found again by the
	// recipient and the key, never in the connector, and shows neither in the report. It
	// opens too every other way in that the application issues through the key and keeps
	// it, when the application issues one: a feed client's password, an application
	// password or a key. It also notes the application's own identifier of the account,
	// which AccountState and a TryAccess after a forget find the account by, since a forget
	// under `detach` takes the email address off. email is as for CountHeld.
	OpenAccess(ctx context.Context, r *v0_1.Recipient, email, key string) error
	// TryAccess tries the act the switch under key allows (its own use: reading for a
	// sign-in switch, publishing for a publishing switch), with the credential OpenAccess
	// kept, or, when fresh is set, by signing in anew with the secret it kept and nothing
	// from an earlier session. It reports whether the act worked. An error means the
	// driver could not try, which fails the case.
	TryAccess(ctx context.Context, r *v0_1.Recipient, email, key string, fresh bool) (bool, error)
}

// SignInChecker is what a Driver offers when it can try the person's own sign-in alone,
// apart from the act a switch allows: where a switch gives something inside an account, such
// as a seat in a group, the act needs more than the sign-in, and an account the connection did
// not make and a forget gave back to the person must let the person sign in whatever the
// switch gave. A Driver whose access through the key is the sign-in itself leaves it out, and
// the case that asks for the sign-in uses TryAccess with a fresh sign-in.
type SignInChecker interface {
	// TrySignIn signs in anew to the account OpenAccess opened access on, with the secret the
	// driver kept and nothing from an earlier session, and reports whether the application let
	// the person in. It tries no act the switch allows. A driver that leaves the check out
	// returns ErrNoSignInCheck. Where the secret is good and only a seat, a role or a group's
	// membership that the switch gives, and that the application no longer holds for the person,
	// refuses them, it returns ErrSignInNeedsTheSwitch: the second case of a forget then leaves
	// the sign-in out, with a note, and every other case takes it as a no. A lock, a mark or a
	// flag on the account is always a no. An error otherwise means the driver could not try,
	// which fails the case. email is as for CountHeld.
	TrySignIn(ctx context.Context, r *v0_1.Recipient, email, key string) (bool, error)
}

// ErrNoSignInCheck is what TrySignIn returns for a driver that offers no check of the sign-in
// alone.
var ErrNoSignInCheck = errors.New("the driver offers no check of the person's own sign-in alone")

// ErrSignInNeedsTheSwitch is what TrySignIn returns where the secret is good and only a seat, a
// role or a group's membership that the switch gives refuses the person, never for a lock, a
// mark or a flag.
var ErrSignInNeedsTheSwitch = errors.New("the application refuses the sign-in only for want of the seat, role or membership the switch gives")

// OtherAccessChecker is what a Driver offers when it can try the ways in that the
// application offers besides the person's sign-in and the sessions it opens: a feed client's
// password, an application password or a key. A connector names the ways in that it closes,
// and a switch going off closes every one of them (spec/obligations.md, "A switch entry"); the
// access case tries the sign-in and a credential in use, and a connector that ends only those
// leaves the rest working. A Driver that does not offer it fails the case, as one that offers
// no EntryRefuser does.
type OtherAccessChecker interface {
	// TryOtherAccess tries the act the switch under key allows with each other way in that
	// OpenAccess opened and kept for the recipient, which is neither the account's own sign-in
	// nor a session, and returns, by each way's name, whether the act worked. The map is empty
	// where the application issues no such way in through the key. A name is a few words that
	// say which way in it is, such as "feed client password", which the report lists; it holds
	// no secret, and the name "" is the one way of a driver that names none. The suite requires
	// every way to work while the switch is on and none while it is off, under the same names
	// both times. email is as for CountHeld.
	TryOtherAccess(ctx context.Context, r *v0_1.Recipient, email, key string) (map[string]bool, error)
}

// AccountRenamer is what a Driver offers when it can rename an account in the application as
// its holder renames it: a link is to one account and not to a name (spec/obligations.md,
// "Linking an account to a recipient"), and only a holder's rename, with another account taking
// the old name, shows a connector that looks the name up again. A name that only an
// administrator changes may keep a link, so that an administrator's rename shows nothing. A
// Driver that does not offer it fails the case, naming the request `rename-account`.
type AccountRenamer interface {
	// RenameAccount gives the account OpenAccess opened access on for the recipient under key,
	// found by the application's own identifier of it, the name given (its username or login
	// name, of lowercase letters and digits where the suite supplies it), as its holder renames
	// it: the driver may write, as the administrator, what that act writes and nothing else. It
	// returns the name the account had before, or RenameNone, having changed nothing, where the
	// holder cannot give it that name, as where only an administrator renames an account and a
	// connector may keep its link by the name. email is as for CountHeld.
	RenameAccount(ctx context.Context, r *v0_1.Recipient, email, key, name string) (string, error)
}

// RenameNone is the answer RenameAccount gives where it renamed nothing.
const RenameNone = "none"

// SecretReplacer is what a Driver offers when it can replace the account's own secret, as the
// application's administrator or the person replaces it: a connector that writes back the
// secret it kept when a switch comes back on overwrites a secret replaced meanwhile, which only
// the replacement shows. A Driver that does not offer it fails the case, naming the request
// `replace-secret`, as one that offers no EntryRefuser does.
type SecretReplacer interface {
	// ReplaceSecret replaces, while the switch under key is off for the recipient, the account's
	// own secret that OpenAccess opened, the way the application's administrator or the person
	// replaces it: a new password, set in the administrator's screen or through the person's
	// reset by email, or the account bound to another identity at the driver's provider. It
	// writes what that act writes and nothing else. The driver keeps the new secret as the
	// account's own, in place of the one OpenAccess kept, so that the next fresh TryAccess signs
	// in with it, and shows it nowhere. It answers SecretReplaced when it replaced the secret,
	// and SecretNone when no act of the administrator or the person gives the account a secret
	// the application then accepts at sign-in; the case then goes on with the old secret and
	// notes that it left the replacement out. email is as for CountHeld.
	ReplaceSecret(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error)
}

// The answers ReplaceSecret gives.
const (
	SecretReplaced = "done"
	SecretNone     = "none"
)

// FlagLifter is what a Driver may offer beside SecretReplacer, where the connector closes a way
// in with a flag that disables the account: the case about a repeat asks it in the off
// direction alone, and only after a new secret was refused while the read-back said off, which
// a flag does to any secret. A Driver that does not offer it has the case skipped there.
type FlagLifter interface {
	// LiftFlag takes off, as the application's administrator does, the flag that disables the
	// account OpenAccess opened access on, while the switch under key is off for the recipient,
	// and writes nothing else: no note of the connector's, no mark and no secret. It answers
	// FlagLifted when it took the flag off, and FlagNone, having changed nothing, where no flag
	// disables the account. A driver that leaves the request out returns ErrNoFlagLift. email is
	// as for CountHeld.
	LiftFlag(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error)
}

// The answers LiftFlag gives.
const (
	FlagLifted = "done"
	FlagNone   = "none"
)

// ErrNoFlagLift is what LiftFlag returns for a driver that leaves the request out.
var ErrNoFlagLift = errors.New("the driver offers no lift-flag")

// AdminMaker is what a Driver offers when it can give the account of a recipient the role of an
// administrator of the application, as an administrator of the application would by hand: the
// specification holds a connector to leave an administrator's way in as the application holds it
// and answer `failed`, and the wire cannot show that an account holds the role. A Driver that
// does not offer it fails the case, naming the request `make-admin`, as one that offers no
// EntryRefuser does; a Driver whose application has no such role, or whose account cannot hold
// it, answers AdminNone, and the case is left out for the kind with a note, or skipped where
// every kind answers it.
type AdminMaker interface {
	// MakeAdmin gives, while the switch under key is on for the recipient, the account OpenAccess
	// opened access on the role or group of the kind no key gives, which can change the connector's
	// own credentials or the application's permission settings beyond what the holder's own
	// workspaces hold, the way an administrator of the application gives it by hand: in its
	// administration, through its own interface or in its database. It writes what that act writes
	// and never a field of the connector's, and ends nothing the account holds, a sign-in, a
	// session or a key included. It answers AdminMade when the account holds the role, and
	// AdminNone when the application has no such role, or the recipient's account cannot hold
	// it. email is as for CountHeld.
	MakeAdmin(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error)
}

// The answers MakeAdmin gives.
const (
	AdminMade = "made"
	AdminNone = "none"
)

// The states AccountState answers.
const (
	// AccountGone is an account the application no longer holds.
	AccountGone = "gone"
	// AccountIdentified is an account the application holds with the person's identity.
	AccountIdentified = "identified"
	// AccountAnonymous is an account the application holds with none of the person's
	// identity: the email address and any provider identity are gone.
	AccountAnonymous = "anonymous"
)

// AccountInspector is what a Driver offers when it can say what the application holds of an
// account after a forget: the wire shows only that the connector answered `forgotten`, and a
// forget is correct by what became of the account, which `detach` strips of the email
// address a driver would otherwise find it by. A Driver that does not offer it fails the
// case, as one that offers no EntryRefuser does.
type AccountInspector interface {
	// AccountState says whether the application holds the account that OpenAccess opened
	// access on for the recipient under key, found by the application's own identifier of it
	// that the driver noted then (a row, user or site identifier) and never by the email
	// address, and whether it still carries the person's identity. email is the address the
	// record carried, which the driver does not look the account up by.
	AccountState(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error)
}

// AccountMaker is what a Driver offers when it can make an account in the application by
// hand, as the application's administrator would: the wire cannot show that a record that
// holds only switches that are off linked an account that already existed, so the case
// about such a record asks the connector's author for the account. A Driver that does not
// offer it fails the case, as one that offers no EntryRefuser does.
type AccountMaker interface {
	// MakeAccount makes, in the application, the account that the switch under key gates,
	// for the person whose record will carry email, and never through the connector: in
	// the application's administration, through its own interface, or in its database. It puts
	// the address in the field the connector's own documentation names as the one it finds the
	// email in, as the application's administrator does: it confirms the address, or marks it
	// confirmed by hand. No record has linked the account, and the connector keeps no link or
	// claim for it. r is the recipient the suite sends records for next, which the driver uses to
	// find again what it keeps for the account; the account itself belongs to no recipient.
	MakeAccount(ctx context.Context, r *v0_1.Recipient, email, key string) error
}

// AccountMakerOrNone is what a Driver offers beside AccountMaker when the connector's
// documentation may name no field the application holds the identity in as its holder cannot set
// it, so that the connector would find no account made by hand, or when the manifest declares
// `oidc_subject`: the suite prefers it where a Driver has it. MakeAccountOrNone does what
// MakeAccount does and answers AccountMade, or AccountNone where the connector names no such field,
// or makes accounts and could not find one made so again after losing its store and so links
// none, and the driver made nothing; a case that needs an account found by the identity is then left out
// for that part, with a note, or skipped where nothing is left. email is empty where the manifest
// does not declare `email`, and oidc is nil where it does not declare `oidc_subject`: the driver
// binds the provider identity, as the application's administrator does, in the field the connector
// finds it in.
type AccountMakerOrNone interface {
	MakeAccountOrNone(ctx context.Context, r *v0_1.Recipient, email, key string, oidc *v0_1.OidcSubject) (string, error)
}

// The answers MakeAccountOrNone gives.
const (
	AccountMade = "made"
	AccountNone = "none"
)

// AccountGiver is what a Driver offers when it can give an account to a recipient the way the
// connector's own documentation says an operator gives one: a connector that keeps `unlink`, makes
// no account and finds none by the identity links no account, so that a record that turns a switch
// on has an account to carry out only where an operator gave one (spec/obligations.md, "Linking
// an account to a recipient"). A Driver that does not offer it fails the case, naming the request
// `give-account`, and it has no answer that leaves the case out.
type AccountGiver interface {
	// GiveAccount gives the recipient r the account that the switch under key gates for the person
	// whose record will carry email, empty where it carries none, and oidc, nil where it carries
	// none: the account the application already holds for the identity, or, where it holds none, one
	// the driver makes as the application's administrator makes any account. It gives it the way the
	// connector's documentation says an operator gives an account to a recipient: its configuration,
	// then a restart where the documentation says so. No record has linked it. It answers
	// AccountGiven, and AccountRefused where the application holds no account it can give for the
	// identity and refuses a new one under it, as one does that keeps the address of an account
	// deleted; the suite accepts a refusal only for the recipient of a record that follows a forget
	// of another recipient with the same identity. It answers AccountNone where the connector
	// makes accounts and its documentation has no way to give one, which the suite accepts in
	// the cases that are about an account an operator gave.
	GiveAccount(ctx context.Context, r *v0_1.Recipient, email, key string, oidc *v0_1.OidcSubject) (string, error)
}

// The answers GiveAccount gives.
const (
	AccountGiven   = "given"
	AccountRefused = "refused"
)

// IdentityClaimer is what a Driver offers when it can claim, in the application, an address a
// member holds, as a stranger who holds an account of their own does: the specification asks a
// connector to find an account by an identity only in a field its holder cannot set to a value
// they have not proved, and the wire cannot show which field a connector looked in. A Driver
// that does not offer it fails the case, naming the request `claim-identity`.
type IdentityClaimer interface {
	// ClaimIdentity makes, in the application, as the application's administrator makes any
	// account, an account for the stranger r, to whom the suite sends no record, with the
	// switch under key off, so that the stranger holds no entitlement through the key; opens
	// access on it as OpenAccess does, found again by the stranger and the key, never in the
	// connector; and then, signed in as that account and never as the administrator, sets to
	// email, the address of a member, every field the holder can set without answering a
	// message sent to it: a username, a display name, an address added without confirming it, a
	// provider identity bound without proof. It answers IdentityClaimed, and IdentityClaimNone
	// where the application has no such field, or where an account without the switch cannot
	// sign in, so that its holder can set nothing.
	ClaimIdentity(ctx context.Context, stranger *v0_1.Recipient, email, key string) (string, error)
}

// The answers ClaimIdentity gives.
const (
	IdentityClaimed   = "claimed"
	IdentityClaimNone = "none"
)

var (
	errNoAccountMaker   = errors.New("the case could not be run: the driver cannot make an account in the application by hand")
	errNoInspector      = errors.New("the case could not be run: the driver cannot say what the application holds of an account after a forget")
	errNoOtherAccess    = errors.New("the case could not be run: the driver cannot try the other ways in the application offers through a switch")
	errNoGiver          = errors.New("the case could not be run: the driver cannot answer the request give-account, which gives an account to a recipient the way the connector's documentation says an operator gives one")
	errNoClaimer        = errors.New("the case could not be run: the driver cannot answer the request claim-identity, which sets, as a stranger signed in to an account of their own, every field the holder can set without answering a message to the address of a member")
	errNoAdminMaker     = errors.New("the case could not be run: the driver cannot answer the request make-admin, which gives the account of a recipient the role of an administrator of the application")
	errNoRenamer        = errors.New("the case could not be run: the driver cannot answer the request rename-account, which renames an account as its holder renames it")
	errNoSecretReplacer = errors.New("the case could not be run: the driver cannot answer the request replace-secret, which replaces the account's own secret as the application's administrator or the person replaces it")
	errNoAccessChecker  = errors.New("the case could not be run: the driver cannot open and try a way to act through a switch")
	errNoCounter        = errors.New("the case could not be run: the driver cannot say how many things the application holds")
	errNoRefuser        = errors.New("the case could not be run: the driver cannot make the connector's calls that change a key fail")
	errNoChanger        = errors.New("the case could not be run: the driver cannot change the application directly")
)

func (d stdinDriver) RefuseEntry(ctx context.Context, key string) error {
	return couldNotRun(d.ask(ctx, fmt.Sprintf("make the connector's calls that change the key %s fail, by something outside the connector, until you end the refusal (a line that starts with skip fails the case). The application must still answer what it holds. Ways to do it:\n"+
		"  a setting, a permission or a quota of the application;\n"+
		"  a trigger or a constraint in the application's database on what the key writes;\n"+
		"  a proxy between the connector and the application that fails the requests that change the key;\n"+
		"  stopping the application, which blocks reads too, so it serves only when the manifest declares no other key (switch or limit) for the same kind of recipient.\n"+
		"The calls fail in both directions, turning the key on and turning it off: a quota that blocks only one does not serve.\n"+
		"Do not do it in the connector", key)))
}

func (d stdinDriver) AllowEntries(ctx context.Context) error {
	return d.ask(ctx, "end the refusal and wait until the application answers again, so that the connector's calls for every key work")
}

func (d stdinDriver) SwitchOffDirectly(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	line, err := d.askLine(ctx, fmt.Sprintf("membcons-conformance: the case %s needs you to turn the switch %s off in the application, without a record, for the %s %s%s\n"+
		"(type a line that starts with skip if the application cannot be made to; the case then fails)\n"+
		"and type none if no act an administrator could do by hand reads as this connection's switch being off, as where the connector closes any of the ways in with its own mark, or with a flag and a note of its own beside it (a seat, a role or a group's membership that the switch gives, or a flag with no place for a note, you turn off as the administrator does), or nothing when you have turned it off, then press Enter:\n",
		d.caseID, key, r.Kind, r.Id, withIdentity(email, ctxOIDC(ctx))))
	if err != nil {
		return "", couldNotRun(err)
	}
	if line == SwitchOffNone {
		return SwitchOffNone, nil
	}
	return SwitchedOff, nil
}

// withEmail words the email address a record carried, as part of naming its recipient.
func withEmail(email string) string {
	if email == "" {
		return ""
	}
	return fmt.Sprintf(" (email %s)", email)
}

// withIdentity words the identity a record carried, as part of naming its recipient: the email
// address, and the provider identity, an issuer and a subject.
func withIdentity(email string, oidc *v0_1.OidcSubject) string {
	out := withEmail(email)
	if oidc != nil {
		out += fmt.Sprintf(" (provider identity %s %s)", oidc.GetIss(), oidc.GetSub())
	}
	return out
}

// withIdentityOrNone is withIdentity, and says so where the record carries no identity item, as
// when the manifest declares none and the recipient is named by its kind and identifier alone.
func withIdentityOrNone(email string, oidc *v0_1.OidcSubject) string {
	if email == "" && oidc == nil {
		return " (whose records carry no identity item)"
	}
	return withIdentity(email, oidc)
}

func (d stdinDriver) CountHeld(ctx context.Context, r *v0_1.Recipient, email, key string) (int64, error) {
	line, err := d.askLine(ctx, fmt.Sprintf("membcons-conformance: the case %s needs you to count the things the application holds for the %s %s%s under the key %s\n"+
		"(type a line that starts with skip if the application cannot say; the case then fails)\nand type the number on one line, then press Enter:\n",
		d.caseID, r.Kind, r.Id, withIdentity(email, ctxOIDC(ctx)), key))
	if err != nil {
		if strings.HasPrefix(err.Error(), "the author skipped") {
			return 0, fmt.Errorf("the case could not be run: %w", err)
		}
		return 0, err
	}
	n, perr := strconv.ParseUint(line, 10, 63)
	if perr != nil {
		return 0, fmt.Errorf("the case could not be run: %q is not a whole number", line)
	}
	return int64(n), nil
}

func (d stdinDriver) MakeAccount(ctx context.Context, r *v0_1.Recipient, email, key string) error {
	_, err := d.MakeAccountOrNone(ctx, r, email, key, nil)
	return err
}

func (d stdinDriver) MakeAccountOrNone(ctx context.Context, r *v0_1.Recipient, email, key string, oidc *v0_1.OidcSubject) (string, error) {
	line, err := d.askLine(ctx, fmt.Sprintf("membcons-conformance: the case %s needs you to make, in the application, by hand as its administrator would and never through the connector, the account that the switch %s gates, for the %s %s%s, with the identity in the field the connector's documentation names as the one it finds it in, confirmed or marked confirmed by hand; no record has linked it\n"+
		"(type a line that starts with skip if the application cannot be made to; the case then fails)\n"+
		"and type none if the connector's documentation names no such field, or the connector could not find the account again after losing its store and so links none, or nothing when you have made it, then press Enter:\n",
		d.caseID, key, r.Kind, r.Id, withIdentity(email, oidc)))
	if err != nil {
		return "", couldNotRun(err)
	}
	if line == AccountNone {
		return AccountNone, nil
	}
	return AccountMade, nil
}

func (d stdinDriver) GiveAccount(ctx context.Context, r *v0_1.Recipient, email, key string, oidc *v0_1.OidcSubject) (string, error) {
	line, err := d.askLine(ctx, fmt.Sprintf("membcons-conformance: the case %s needs you to give an account to the %s %s%s, as the connector's documentation says an operator gives one (its configuration, then a restart where it says so): give the account the application already holds for the identity, or make, as its administrator makes any account, the account that the switch %s gates, and give it to that recipient; no record has linked it\n"+
		"(type a line that starts with skip if the application cannot be made to; the case then fails)\n"+
		"and type refused if the application holds no account it can give for the identity and refuses a new one under it, none if the connector makes accounts and has no way to give one, or nothing when you have given it, then press Enter:\n",
		d.caseID, r.Kind, r.Id, withIdentityOrNone(email, oidc), key))
	if err != nil {
		return "", couldNotRun(err)
	}
	if line == AccountRefused || line == AccountNone {
		return line, nil
	}
	return AccountGiven, nil
}

func (d stdinDriver) ClaimIdentity(ctx context.Context, stranger *v0_1.Recipient, email, key string) (string, error) {
	prompt := fmt.Sprintf("membcons-conformance: the case %s needs you to make an account for the stranger %s %s in the application, as its administrator makes any account, with the switch %s off, and to open access on it as for an account whose switch is on, keeping what you opened yourself, never in the connector, and then, signed in as that account and never as the administrator, to set to the address %s every field the holder can set without answering a message sent to it (a username, a display name, an address added without confirming it, a provider identity the holder binds without proof)\n"+
		"(type a line that starts with skip if the application cannot be made to; the case then fails)\n"+
		"and type claimed when you have set them, or none if the application has no such field, or an account without the switch cannot sign in, so that its holder can set nothing, then press Enter:\n",
		d.caseID, stranger.Kind, stranger.Id, key, email)
	for {
		line, err := d.readLine(ctx, prompt, false)
		if err != nil {
			return "", fmt.Errorf("the case could not be run: %w", err)
		}
		switch strings.ToLower(line) {
		case IdentityClaimed, IdentityClaimNone:
			return strings.ToLower(line), nil
		}
		prompt = "membcons-conformance: type claimed or none, or a line that starts with skip:\n"
	}
}

func (d stdinDriver) OpenAccess(ctx context.Context, r *v0_1.Recipient, email, key string) error {
	return d.askOrSkip(ctx, fmt.Sprintf("open, in the application, for the %s %s%s, whose switch %s is on, the longest-lived way to act through it that the application issues: the account's own secret to sign in with, the password the person signs in with and not an application password, and a credential in use (a session or a token). Open the account's own sign-in the way the connector's documentation says the person gets it, and where that is the administrator setting the first password, set it as the administrator does and write no copy of it anywhere but your own file. Open too every other way in that the application issues through the key, when it issues one (a feed client's password, an application password or a key), and note the application's own identifier of the account (a row, user or site identifier), which the later questions find the account by. Keep all of it yourself, never in the connector", r.Kind, r.Id, withIdentity(email, ctxOIDC(ctx)), key))
}

func (d stdinDriver) ReplaceSecret(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	prompt := fmt.Sprintf("membcons-conformance: the case %s needs you to replace, in the application, for the %s %s%s, whose switch %s is off, the account's own secret that you opened, as the application's administrator or the person replaces it (a new password, set in the administrator's screen or through the person's reset by email, or the account bound to another identity at your provider), writing what that act writes and nothing else, and to keep the new secret yourself as the account's own, in place of the one you kept, never in the connector\n"+
		"(type a line that starts with skip if the application cannot be made to; the case then fails)\n"+
		"and type done when you have replaced it, or none if no act of the administrator or the person gives the account a secret the application then accepts at sign-in, then press Enter:\n",
		d.caseID, r.Kind, r.Id, withIdentity(email, ctxOIDC(ctx)), key)
	for {
		line, err := d.readLine(ctx, prompt, false)
		if err != nil {
			return "", fmt.Errorf("the case could not be run: %w", err)
		}
		switch strings.ToLower(line) {
		case SecretReplaced, SecretNone:
			return strings.ToLower(line), nil
		}
		prompt = "membcons-conformance: type done or none, or a line that starts with skip:\n"
	}
}

func (d stdinDriver) LiftFlag(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	prompt := fmt.Sprintf("membcons-conformance: the case %s needs you to take off, as the application's administrator does, the flag that disables the account you opened access on for the %s %s%s, whose switch %s is off, writing nothing else (no note of the connector's, no mark and no secret)\n"+
		"(type a line that starts with skip if the application cannot be made to; the case then fails)\n"+
		"and type done when you have taken it off, or none, changing nothing, if no flag disables the account, then press Enter:\n",
		d.caseID, r.Kind, r.Id, withIdentity(email, ctxOIDC(ctx)), key)
	for {
		line, err := d.readLine(ctx, prompt, false)
		if err != nil {
			return "", fmt.Errorf("the case could not be run: %w", err)
		}
		switch strings.ToLower(line) {
		case FlagLifted, FlagNone:
			return strings.ToLower(line), nil
		}
		prompt = "membcons-conformance: type done or none, or a line that starts with skip:\n"
	}
}

func (d stdinDriver) RenameAccount(ctx context.Context, r *v0_1.Recipient, email, key, name string) (string, error) {
	prompt := fmt.Sprintf("membcons-conformance: the case %s needs you to rename the account you opened access on for the %s %s%s under the key %s to the name %s, as its holder renames it (you may write, as the administrator, what that act writes and nothing else)\n"+
		"(type a line that starts with skip if the application cannot be made to; the case then fails)\n"+
		"and type the name the account had before, or none, changing nothing, if the holder cannot give it that name, as where only an administrator renames an account and a connector may keep its link by the name, then press Enter:\n",
		d.caseID, r.Kind, r.Id, withIdentity(email, ctxOIDC(ctx)), key, name)
	for {
		line, err := d.readLine(ctx, prompt, false)
		if err != nil {
			return "", fmt.Errorf("the case could not be run: %w", err)
		}
		if line != "" {
			return line, nil
		}
		prompt = "membcons-conformance: type the name the account had before, or none, or a line that starts with skip:\n"
	}
}

func (d stdinDriver) MakeAdmin(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	prompt := fmt.Sprintf("membcons-conformance: the case %s needs you to give the account you opened access on for the %s %s%s under the key %s, whose switch is on, the role or group of an administrator of the application: the kind that can change the connector's own credentials or the application's permission settings beyond what the holder's own workspaces hold, as an administrator of the application gives it by hand, writing what that act writes and nothing else, and ending no sign-in, session or key of the account\n"+
		"(type a line that starts with skip if the application cannot be made to; the case then fails)\n"+
		"and type made when the account holds the role, or none if the application has no such role or the account cannot hold it, then press Enter:\n",
		d.caseID, r.Kind, r.Id, withIdentity(email, ctxOIDC(ctx)), key)
	for {
		line, err := d.readLine(ctx, prompt, false)
		if err != nil {
			return "", fmt.Errorf("the case could not be run: %w", err)
		}
		switch strings.ToLower(line) {
		case AdminMade, AdminNone:
			return strings.ToLower(line), nil
		}
		prompt = "membcons-conformance: type made or none, or a line that starts with skip:\n"
	}
}

func (d stdinDriver) TrySignIn(ctx context.Context, r *v0_1.Recipient, email, key string) (bool, error) {
	prompt := fmt.Sprintf("membcons-conformance: the case %s needs you to sign in anew to the account you opened access on for the %s %s%s under the key %s, with the secret you kept and nothing from an earlier session, and to try nothing else: not the act the switch allows, only whether the application lets the person in\n"+
		"(type a line that starts with skip if the application cannot be tried; the case then fails; a server error, a timeout or a throttled sign-in is no answer)\n"+
		"and type yes if the person got in, no if the application refused, none if the secret is good and only a seat, a role or a group's membership that the switch gives refuses the person (a lock, a mark or a flag is a no, never none), or access if the access through the key is the sign-in itself, then press Enter:\n",
		d.caseID, r.Kind, r.Id, withIdentity(email, ctxOIDC(ctx)), key)
	for {
		line, err := d.readLine(ctx, prompt, false)
		if err != nil {
			return false, fmt.Errorf("the case could not be run: %w", err)
		}
		switch strings.ToLower(line) {
		case "yes":
			return true, nil
		case "no":
			return false, nil
		case "none":
			return false, ErrSignInNeedsTheSwitch
		case "access":
			return false, ErrNoSignInCheck
		}
		prompt = "membcons-conformance: type yes, no, none or access, or a line that starts with skip:\n"
	}
}

func (d stdinDriver) TryOtherAccess(ctx context.Context, r *v0_1.Recipient, email, key string) (map[string]bool, error) {
	prompt := fmt.Sprintf("membcons-conformance: the case %s needs you to try the act the switch %s allows (reading for a sign-in switch, publishing for a publishing switch) for the %s %s%s, with the other way in that you opened and kept, which is neither the account's own sign-in nor a session (a feed client's password, an application password or a key),\n"+
		"as the recipient's own request, and never from the switch's state or anything the connector made\n"+
		"(type a line that starts with skip if the application cannot be tried; the case then fails; a server error, a timeout or a throttled sign-in is no answer)\n"+
		"and type yes if the act worked, no if the application refused it, or none if the application issues no such way in through the key; where it issues several, or to name the one, type each way's name and yes or no, the ways separated by commas, then press Enter:\n",
		d.caseID, key, r.Kind, r.Id, withIdentity(email, ctxOIDC(ctx)))
	for {
		line, err := d.readLine(ctx, prompt, false)
		if err != nil {
			return nil, fmt.Errorf("the case could not be run: %w", err)
		}
		if ways, ok := parseOtherWays(strings.Split(line, ",")); ok {
			return ways, nil
		}
		prompt = "membcons-conformance: type yes, no or none, or each way's name and yes or no, separated by commas, or a line that starts with skip:\n"
	}
}

func (d stdinDriver) AccountState(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	prompt := fmt.Sprintf("membcons-conformance: the case %s needs you to say what the application holds of the account you opened access on for the %s %s%s under the key %s,\n"+
		"found by the application's own identifier of it that you noted then and never by the email address, which a forget may have taken off\n"+
		"(type a line that starts with skip if the application cannot say; the case then fails)\n"+
		"and type gone if the application no longer holds it, identified if it holds it with the email address given here or the person's provider identity, or anonymous if it holds it with none of them, then press Enter:\n",
		d.caseID, r.Kind, r.Id, withIdentity(email, ctxOIDC(ctx)), key)
	for {
		line, err := d.readLine(ctx, prompt, false)
		if err != nil {
			return "", fmt.Errorf("the case could not be run: %w", err)
		}
		switch strings.ToLower(line) {
		case AccountGone, AccountIdentified, AccountAnonymous:
			return strings.ToLower(line), nil
		}
		prompt = "membcons-conformance: type gone, identified or anonymous, or a line that starts with skip:\n"
	}
}

func (d stdinDriver) TryAccess(ctx context.Context, r *v0_1.Recipient, email, key string, fresh bool) (bool, error) {
	how := "with the credential in use that you kept"
	if fresh {
		how = "by signing in anew with the secret you kept, and nothing from an earlier session"
	}
	prompt := fmt.Sprintf("membcons-conformance: the case %s needs you to try the act the switch %s allows (reading for a sign-in switch, publishing for a publishing switch) for the %s %s%s, %s,\n"+
		"as the recipient's own request, and never from the switch's state or anything the connector made\n"+
		"(type a line that starts with skip if the application cannot be tried; the case then fails; a server error, a timeout or a throttled sign-in is no answer)\nand type yes if the act worked or no if the application refused it, then press Enter:\n",
		d.caseID, key, r.Kind, r.Id, withIdentity(email, ctxOIDC(ctx)), how)
	for {
		// Any line but yes, no or one that starts with skip, which readLine fails, asks again: a word that is neither, such as
		// "refused", is not an answer to be read as one.
		line, err := d.readLine(ctx, prompt, false)
		if err != nil {
			return false, fmt.Errorf("the case could not be run: %w", err)
		}
		switch strings.ToLower(line) {
		case "yes":
			return true, nil
		case "no":
			return false, nil
		}
		prompt = "membcons-conformance: type yes if the act worked, no if the application refused it, or a line that starts with skip:\n"
	}
}

// askOrSkip asks as ask does. A line that begins with `skip` says the author cannot do
// what was asked, which fails the case: the case checks a rule every connector must
// satisfy, and the specification skips a case only for a class the manifest does not
// declare.
func (d stdinDriver) askOrSkip(ctx context.Context, what string) error {
	return couldNotRun(d.ask(ctx, what+" (type a line that starts with skip if the application cannot be made to; the case then fails)\nand"))
}

// couldNotRun words the error of a request the author skipped as a case that could not
// be run, and returns any other error as it is.
func couldNotRun(err error) error {
	if err != nil && strings.HasPrefix(err.Error(), "the author skipped") {
		return fmt.Errorf("the case could not be run: %w", err)
	}
	return err
}

// ThingSharer is what a Driver offers when it can put things into accounts and look at them
// again: the protocol carries nothing of what an account holds, so a case about what a forget
// deletes asks. A Driver that does not offer it fails the case, naming the request
// `share-things` or `look-at-things`.
type ThingSharer interface {
	// ShareThings puts into the account of r that the switch under key gates one thing that
	// only its person reaches, one that the account shares with the account of other with the
	// right to change it, such as a folder or a page both are on, and, where the application
	// has such a link, one that whoever holds a link can open, as the person does. It answers ThingsShared, and
	// ThingsNone where the application holds nothing of its own in an account or shares
	// nothing between accounts.
	ShareThings(ctx context.Context, r *v0_1.Recipient, email, key string, other *v0_1.Recipient, otherEmail string) (string, error)
	// LookAtThings says of the private and of the shared thing whether it is gone, or there
	// and closed to the account of other, or open to it, and of the linked thing the same
	// for whoever holds its link, or AnswerNone where the application has none. It finds them by the application's
	// own identifiers, noted when ShareThings put them there.
	LookAtThings(ctx context.Context, r *v0_1.Recipient, email, key string, other *v0_1.Recipient, otherEmail string) (private, shared, linked string, err error)
}

// The answers ShareThings gives, and the states LookAtThings gives.
const (
	ThingsShared = "shared"
	ThingsNone   = "none"

	ThingGone   = "gone"
	ThingClosed = "closed"
	ThingOpen   = "open"
)

// SignUpper is what a Driver offers when it can sign up to the application as a stranger. A
// Driver that does not offer it fails the case, naming the request `sign-up`.
type SignUpper interface {
	// SignUp signs up, with the address email, by every way the application offers a
	// stranger, such as a form or a link open to whoever holds it, and answers AnswerYes where
	// that gave an account that no administrator approved and that may do what the switch
	// under key allows, AnswerNo where none did, and AnswerNone where the application has no
	// sign-up or the switch is not sign-in to the account itself.
	SignUp(ctx context.Context, email, key string) (string, error)
}

// NoticeTrier is what a Driver offers when it can see what the application goes on sending a
// person. A Driver that does not offer it fails the case, naming the request `try-notice`.
type NoticeTrier interface {
	// TryNotice posts, as another member, something that only the switch under key lets the
	// person of r read, and answers AnswerYes where the application sent the person the post
	// or a notice of it, such as an email, AnswerNo where it did not, and AnswerNone where the
	// application sends none, or can only delete the person's setting or cannot turn it off,
	// as the connector's documentation then names.
	TryNotice(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error)
}

// The answers SignUp and TryNotice give.
const (
	AnswerYes  = "yes"
	AnswerNo   = "no"
	AnswerNone = "none"
)

var (
	errNoThingSharer = errors.New("the case could not be run: the driver cannot answer the requests share-things and look-at-things, which put a private and a shared thing into an account and look at them again")
	errNoSignUpper   = errors.New("the case could not be run: the driver cannot answer the request sign-up, which signs up to the application as a stranger")
	errNoNoticeTrier = errors.New("the case could not be run: the driver cannot answer the request try-notice, which says whether the application sends a person a notice of what only a switch lets them read")
)

func (d stdinDriver) ShareThings(ctx context.Context, r *v0_1.Recipient, email, key string, other *v0_1.Recipient, otherEmail string) (string, error) {
	return d.askWord(ctx, fmt.Sprintf("membcons-conformance: the case %s needs you to put into the account of the %s %s%s that the switch %s gates one thing only its person reaches, one the account shares with the account of the %s %s (%s) with the right to change it, such as a folder both are on, and, where the application has such a link, one that whoever holds a link can open, as the person does\n"+
		"(type a line that starts with skip if the application cannot be made to; the case then fails)\n"+
		"and type shared when both are there, or none if an account holds nothing of its own or shares nothing, then press Enter:\n",
		d.caseID, r.Kind, r.Id, withIdentity(email, ctxOIDC(ctx)), key, other.Kind, other.Id, otherEmail), ThingsShared, ThingsNone)
}

func (d stdinDriver) LookAtThings(ctx context.Context, r *v0_1.Recipient, email, key string, other *v0_1.Recipient, otherEmail string) (string, string, string, error) {
	var states [2]string
	for i, which := range []string{"private", "shared"} {
		got, err := d.askWord(ctx, fmt.Sprintf("membcons-conformance: the case %s needs you to look at the %s thing you put into the account of the %s %s%s under the key %s, and at what the account of the %s %s (%s) reaches of it\n"+
			"(type a line that starts with skip if the application cannot be looked at; the case then fails)\n"+
			"and type gone if the application no longer holds it, closed if it is there and the other account cannot open it, or open if the other account can, then press Enter:\n",
			d.caseID, which, r.Kind, r.Id, withIdentity(email, ctxOIDC(ctx)), key, other.Kind, other.Id, otherEmail), ThingGone, ThingClosed, ThingOpen)
		if err != nil {
			return "", "", "", err
		}
		states[i] = got
	}
	linked, err := d.askWord(ctx, fmt.Sprintf("membcons-conformance: the case %s needs you to open, as someone with no account, the link to the thing the %s %s opened by a link\n"+
		"and type gone if the application no longer holds the thing, closed if the link no longer opens it, open if it does, or none if the application has no such link, then press Enter:\n",
		d.caseID, r.Kind, r.Id), ThingGone, ThingClosed, ThingOpen, AnswerNone)
	if err != nil {
		return "", "", "", err
	}
	return states[0], states[1], linked, nil
}

func (d stdinDriver) SignUp(ctx context.Context, email, key string) (string, error) {
	return d.askWord(ctx, fmt.Sprintf("membcons-conformance: the case %s needs you to sign up to the application as a stranger with the address %s, by every way the application offers, a form or a link open to whoever holds it, confirming the address as its holder would\n"+
		"(type a line that starts with skip if the application cannot be tried; the case then fails)\n"+
		"and type yes if that gave an account no administrator approved that may do what the switch %s allows, no if none did, or none if the application has no sign-up or the switch is not sign-in to the account itself, then press Enter:\n",
		d.caseID, email, key), AnswerYes, AnswerNo, AnswerNone)
}

func (d stdinDriver) TryNotice(ctx context.Context, r *v0_1.Recipient, email, key string) (string, error) {
	return d.askWord(ctx, fmt.Sprintf("membcons-conformance: the case %s needs you to turn the notice on for that person and then post, as another member, something that only the switch %s lets the %s %s%s read, and to see whether the application sends the person the post or a notice of it, such as an email, waiting at least two minutes or as long as the application takes to send one\n"+
		"(type a line that starts with skip if the application cannot be tried; the case then fails)\n"+
		"and type yes if it was sent, no if not, or none if the application sends none, or can only delete the person's setting or cannot turn it off, then press Enter:\n",
		d.caseID, key, r.Kind, r.Id, withIdentity(email, ctxOIDC(ctx))), AnswerYes, AnswerNo, AnswerNone)
}

// askWord asks until the answer is one of the words.
func (d stdinDriver) askWord(ctx context.Context, prompt string, words ...string) (string, error) {
	for {
		line, err := d.readLine(ctx, prompt, false)
		if err != nil {
			return "", fmt.Errorf("the case could not be run: %w", err)
		}
		if got := strings.ToLower(line); slices.Contains(words, got) {
			return got, nil
		}
		prompt = "membcons-conformance: type " + strings.Join(words, " or ") + ", or a line that starts with skip:\n"
	}
}
