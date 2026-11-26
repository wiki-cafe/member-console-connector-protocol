// SPDX-License-Identifier: Apache-2.0

package options_test

import (
	"testing"

	"google.golang.org/protobuf/proto"

	"membcons.dev/connector/protocol/options"
	v0_1 "membcons.dev/connector/protocol/v0_1"
)

func TestClearPersonalData(t *testing.T) {
	rec := &v0_1.Record{
		Recipient:   &v0_1.Recipient{Kind: "person", Id: "p1"},
		Generation:  3,
		ContentHash: "ab",
		Email:       "someone@example.test",
		OidcSubject: &v0_1.OidcSubject{Iss: "https://issuer.example.test", Sub: "s"},
	}
	msg := &v0_1.Apply{Record: rec}
	cp := proto.Clone(msg).(*v0_1.Apply)
	options.ClearPersonalData(cp)
	if cp.Record.Email != "" || cp.Record.OidcSubject != nil {
		t.Errorf("marked fields kept: %v", cp.Record)
	}
	if cp.Record.Generation != 3 || cp.Record.Recipient.GetId() != "p1" {
		t.Errorf("unmarked fields lost: %v", cp.Record)
	}
	if msg.Record.Email == "" {
		t.Errorf("the original was changed")
	}
}

// The lists a console would log hold personal data too: the records of a full-read
// page and the records inside the items of a feed.
func TestClearPersonalDataDescendsIntoRepeatedMessages(t *testing.T) {
	record := func(id, email string) *v0_1.Record {
		return &v0_1.Record{
			Recipient:   &v0_1.Recipient{Kind: "person", Id: id},
			Generation:  4,
			Email:       email,
			OidcSubject: &v0_1.OidcSubject{Iss: "https://issuer.example.test", Sub: "s-" + id},
		}
	}
	page := &v0_1.FullReadPage{Records: []*v0_1.Record{record("p1", "a@example.test"), record("p2", "b@example.test")}}
	feed := &v0_1.FeedItems{Items: []*v0_1.FeedItem{{Id: "i1", Op: "apply", Record: record("p3", "c@example.test")}}}
	options.ClearPersonalData(page)
	options.ClearPersonalData(feed)
	records := append(append([]*v0_1.Record{}, page.Records...), feed.Items[0].Record)
	for _, r := range records {
		if r.Email != "" || r.OidcSubject != nil {
			t.Errorf("marked fields kept in %v", r)
		}
		if r.Generation != 4 || r.Recipient.GetId() == "" {
			t.Errorf("unmarked fields lost in %v", r)
		}
	}
	if feed.Items[0].Id != "i1" {
		t.Errorf("an unmarked field of the item was lost: %v", feed.Items[0])
	}
}

func TestMaskListsTheMarkedFields(t *testing.T) {
	got := v0_1.PersonalDataMasks
	if len(got["membcons.connector.v0_1.Record"]) != 2 || len(got["membcons.connector.v0_1.OidcSubject"]) != 2 {
		t.Errorf("mask: %v", got)
	}
}
