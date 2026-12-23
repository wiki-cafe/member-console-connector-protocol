// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"fmt"
	"net/http"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

func init() {
	Register(Case{ID: "connector-pairing/pairing-again-ends-the-consoles-old-key", Group: ConnectorPairing, Run: pairingAgainEndsTheOldKey})
}

// pairingAgainEndsTheOldKey pairs a push connector again with a new key of the console and
// sends it a record signed with the old one, which it refuses with 401 and carries out
// nothing of.
func pairingAgainEndsTheOldKey(t *T) error {
	if err := only(t, Push); err != nil {
		return err
	}
	_, _, kind, key, err := holderOf(t)
	if err != nil {
		return err
	}
	rec, _, err := appliedRecord(t)
	if err != nil {
		return err
	}
	old := t.Console.PrivateKey()
	if err := t.Console.Rekey(); err != nil {
		return err
	}
	if err := pairAgain(t); err != nil {
		return err
	}
	// A record of a new recipient, signed with the old key.
	r := t.recipient(kind)
	on := t.record(r, 1, onSwitch(key))
	body, err := t.ApplyBody(on)
	if err != nil {
		return err
	}
	resp, err := t.Push.SendRawAs(t.Ctx, v0_1.PathApply, recordID(on), body, old)
	if err != nil {
		return err
	}
	if resp.Status != http.StatusUnauthorized {
		return &Failure{Message: fmt.Sprintf("after the connector was paired again with a new key of the console, it answered a record signed with the old key with HTTP status %d, not %d: a pairing again drops every other console key held for the connection", resp.Status, http.StatusUnauthorized), Sent: resp.Exchange.Sent, Received: resp.Exchange.Received}
	}
	item, last, err := readBackOf(t, r)
	if err != nil {
		return err
	}
	if item != nil {
		return t.fail(last, "the connector refused a record signed with the console's old key and carried it out: the read-back lists %s", bookKey(r))
	}
	// The new key is the one in use.
	rep, err := t.Apply(t.record(rec.GetRecipient(), rec.GetGeneration()+1, onSwitch(key)))
	if err != nil {
		return err
	}
	if err := t.wantOutcome(rep, decode.OutcomeApplied, "a record signed with the console's new key"); err != nil {
		return err
	}
	// A console may sign with the old key beside the new one, and the new one verifies.
	both := t.record(rec.GetRecipient(), rec.GetGeneration()+2, onSwitch(key))
	if body, err = t.ApplyBody(both); err != nil {
		return err
	}
	if resp, err = t.Push.sendSigned(t.Ctx, v0_1.PathApply, recordID(both), body, old, t.Console.PrivateKey()); err != nil {
		return err
	}
	if resp.Status != http.StatusOK {
		return &Failure{Message: fmt.Sprintf("the connector answered a record signed with both the console's old key and its new one with HTTP status %d, not 200: one entry that verifies is enough", resp.Status), Sent: resp.Exchange.Sent, Received: resp.Exchange.Received}
	}
	return nil
}
