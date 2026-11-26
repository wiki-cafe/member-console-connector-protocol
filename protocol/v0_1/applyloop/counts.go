// SPDX-License-Identifier: Apache-2.0

package applyloop

import (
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
}

// BuildCounts builds, in one place, the counts of an apply answer (answer true) and
// of a read-back item (answer false). A switch entry carries `granted` with
// presence, false included. A limit entry carries `limit`, `held`, `restricted`,
// `locked` and `before_delete`, each present when 0, and an answer also `moved`.
func BuildCounts(counts []EntryCounts, answer bool) []*v0_1.ReportedEntry {
	out := make([]*v0_1.ReportedEntry, 0, len(counts))
	for _, c := range counts {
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
