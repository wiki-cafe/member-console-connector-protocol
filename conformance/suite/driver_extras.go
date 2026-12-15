// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"membcons.dev/connector/protocol/v0_1"
)

// EntryRefuser is what a Driver offers when it can make the connector's application
// refuse to hold an entry: the protocol has no message that makes a connector fail to
// carry out an entry, so a case about a record that cannot be carried out whole asks
// the connector's author. A Driver that does not offer it fails the case: the
// specification skips a case only for a class the manifest does not declare.
type EntryRefuser interface {
	// RefuseEntry makes the application refuse to hold any entry under key, until
	// AllowEntries.
	RefuseEntry(ctx context.Context, key string) error
	// AllowEntries ends every refusal.
	AllowEntries(ctx context.Context) error
}

// DirectChanger is what a Driver offers when it can change what the application holds
// for a recipient the connector linked without a record: the protocol cannot, and a
// case about a record that restores what a person changed in the application asks
// the connector's author. A Driver that does not offer it fails the case, as one
// that offers no EntryRefuser does.
type DirectChanger interface {
	// SwitchOffDirectly turns the switch under key off in the application, for the
	// recipient, the way a person with access to the application would. email is the
	// email address the record for the recipient carried, empty when it carried none: a
	// person with access finds the account in the application by it, and not through
	// anything the connector keeps.
	SwitchOffDirectly(ctx context.Context, r *v0_1.Recipient, email, key string) error
}

// HeldCounter is what a Driver offers when it can say how many things the connector's
// application holds for a recipient under a key: the wire cannot show a second account
// made behind a switch that reads as on, so the case about a connector that lost its
// store asks the connector's author. A Driver that does not offer it fails the case, as
// one that offers no EntryRefuser does.
type HeldCounter interface {
	// CountHeld returns how many things the application holds for the recipient under
	// the key, as a whole number: the accounts, instances or objects it made for the
	// recipient because of the key, however the application counts them. email is the
	// email address the record for the recipient carried, empty when it carried none, with
	// which the account is found in the application and not through anything the connector
	// keeps.
	CountHeld(ctx context.Context, r *v0_1.Recipient, email, key string) (int64, error)
}

var (
	errNoCounter = errors.New("the case could not be run: the driver cannot say how many things the application holds")
	errNoRefuser = errors.New("the case could not be run: the driver cannot make the application refuse an entry")
	errNoChanger = errors.New("the case could not be run: the driver cannot change the application directly")
)

func (d stdinDriver) RefuseEntry(ctx context.Context, key string) error {
	return d.askOrSkip(ctx, fmt.Sprintf("make the application refuse to hold any entry under the key %s, so that a record that lists it cannot be carried out", key))
}

func (d stdinDriver) AllowEntries(ctx context.Context) error {
	return d.ask(ctx, "end the refusal, so that the application holds every entry again")
}

func (d stdinDriver) SwitchOffDirectly(ctx context.Context, r *v0_1.Recipient, email, key string) error {
	return d.askOrSkip(ctx, fmt.Sprintf("turn the switch %s off in the application, without a record, for the %s %s%s", key, r.Kind, r.Id, withEmail(email)))
}

// withEmail words the email address a record carried, as part of naming its recipient.
func withEmail(email string) string {
	if email == "" {
		return ""
	}
	return fmt.Sprintf(" (email %s)", email)
}

func (d stdinDriver) CountHeld(ctx context.Context, r *v0_1.Recipient, email, key string) (int64, error) {
	line, err := d.askLine(ctx, fmt.Sprintf("membcons-conformance: the case %s needs you to count the things the application holds for the %s %s%s under the key %s\n"+
		"(type a line that starts with skip if the application cannot say; the case then fails)\nand type the number on one line, then press Enter:\n",
		d.caseID, r.Kind, r.Id, withEmail(email), key))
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

// askOrSkip asks as ask does. A line that begins with `skip` says the author cannot do
// what was asked, which fails the case: the case checks a rule every connector must
// satisfy, and the specification skips a case only for a class the manifest does not
// declare.
func (d stdinDriver) askOrSkip(ctx context.Context, what string) error {
	err := d.ask(ctx, what+" (type a line that starts with skip if the application cannot be made to; the case then fails)\nand")
	if err != nil && strings.HasPrefix(err.Error(), "the author skipped") {
		return fmt.Errorf("the case could not be run: %w", err)
	}
	return err
}
