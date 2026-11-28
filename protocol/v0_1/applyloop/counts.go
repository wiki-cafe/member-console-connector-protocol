// SPDX-License-Identifier: Apache-2.0

package applyloop

import (
	"google.golang.org/protobuf/proto"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// EntryCounts is what a connector reports of one key of a recipient.
type EntryCounts struct {
	Key  string
	Kind string
	// Granted is a switch's state.
	Granted bool
	// Limit is the limit the connector carried out for a limit key.
	Limit int64
	// Held counts what the connector attributes to the holder, restricted and locked
	// included; BeforeDelete counts what waits in the manifest's before_delete state
	// and is in no other count; Moved counts what the connector moved, on an apply
	// answer only.
	Held, Restricted, Locked, BeforeDelete, Moved int64
	// Reported, when set, is what the application reported for the key, with each
	// count present only where the application knew it. BuildCounts writes it as it
	// stands, so that a count the application left out stays out of the answer and
	// is never 0. The other fields are ignored then. A connector whose application
	// always knows every count leaves it nil.
	Reported *v0_1.ReportedEntry
}

// BuildCounts builds, in one place, the counts of an apply answer (answer true) and
// of a read-back item (answer false). A switch entry carries `granted` with
// presence, false included. A limit entry carries `limit`, `held`, `restricted`,
// `locked` and `before_delete`, each present when 0, and an answer also `moved`.
func BuildCounts(counts []EntryCounts, answer bool) []*v0_1.ReportedEntry {
	out := make([]*v0_1.ReportedEntry, 0, len(counts))
	for _, c := range counts {
		if c.Reported != nil {
			e := proto.Clone(c.Reported).(*v0_1.ReportedEntry)
			e.Key = c.Key
			if !answer {
				e.Moved = nil
			}
			out = append(out, e)
			continue
		}
		e := &v0_1.ReportedEntry{Key: c.Key}
		if c.Kind == decode.KindSwitch {
			g := c.Granted
			e.Granted = &g
			out = append(out, e)
			continue
		}
		limit, held, restricted, locked, before := c.Limit, c.Held, c.Restricted, c.Locked, c.BeforeDelete
		e.Limit, e.Held, e.Restricted, e.Locked, e.BeforeDelete = &limit, &held, &restricted, &locked, &before
		if answer {
			moved := c.Moved
			e.Moved = &moved
		}
		out = append(out, e)
	}
	return out
}
