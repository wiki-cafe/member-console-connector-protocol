// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"time"

	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// pullServesWaitingItems stops the connector, gives the feed a read-back item and a forget
// item that wait for their answers, and pairs the connector again, so that it reads every
// record: the connector reads the feed from the `feed_position` of the first page, which the
// console gives before the first of the items, and answers both. A connector that takes what
// the feed held before the read for carried out by the read never answers them.
func pullServesWaitingItems(t *T) error {
	if err := only(t, Pull); err != nil {
		return err
	}
	if err := bookRecipients(t, 1); err != nil {
		return err
	}
	if err := t.Driver.LoseStore(t.Ctx); err != nil {
		return err
	}
	rec, _, err := freshApply(t)
	if err != nil {
		return err
	}
	readBack, err := decode.Marshal(&v0_1.ReadBack{
		ProtocolVersion: v0_1.Version, ConnectionId: t.Console.ConnectionID(), Op: decode.OpReadBack,
		Limit: int32(t.Console.ReadBackLimit()),
	})
	if err != nil {
		return err
	}
	forget, err := decode.Marshal(&v0_1.Forget{
		ProtocolVersion: v0_1.Version, ConnectionId: t.Console.ConnectionID(), Op: decode.OpForget, Recipient: rec.Recipient,
	})
	if err != nil {
		return err
	}
	type waiting struct {
		what, op string
		id       string
		raw      []byte
		reply    <-chan FeedReply
	}
	items := []*waiting{{what: "read-back", op: decode.OpReadBack}, {what: "forget", op: decode.OpForget}}
	for _, it := range items {
		body := readBack
		if it.op == decode.OpForget {
			body = forget
		}
		it.id = newID()
		raw, version, err := pullItem(it.op, it.id, body)
		if err != nil {
			return err
		}
		it.raw = raw
		it.reply = t.Console.Offer(&v0_1.FeedItem{Id: it.id, Op: it.op}, raw, version)
		defer t.Console.Withdraw(it.id)
	}
	if err := pairAgain(t); err != nil {
		return err
	}
	for _, it := range items {
		select {
		case r := <-it.reply:
			t.Record(it.raw, r.Raw)
		case <-time.After(patience):
			return &Failure{
				Message: "the connector did not answer a " + it.what + " item that waited in the feed for its answer while it read every record: the first page of its full read gave a feed_position before the item, and a connector reads the feed from it and answers each item it is served, whatever the read carried out",
				Sent:    it.raw,
			}
		case <-t.Ctx.Done():
			return t.Ctx.Err()
		}
	}
	return nil
}
