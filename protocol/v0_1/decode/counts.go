// SPDX-License-Identifier: Apache-2.0

package decode

import v0_1 "membcons.dev/connector/protocol/v0_1"

// Count is a count of a read-back item or an apply answer as the console stores it.
// A count that is absent, `null` or below 0 changes nothing the console stores, so
// it is not Present.
type Count struct {
	N       int64
	Present bool
}

// ReadCount reads a count written with presence.
func ReadCount(c *int64) Count {
	if c == nil || *c < 0 {
		return Count{}
	}
	return Count{N: *c, Present: true}
}

// Reported is a ReportedEntry as a receiver reads it.
type Reported struct {
	Key string
	// Granted is Reported-able: Granted.Present is false when the entry does not
	// report it, which the console stores as not reported.
	Granted                                       GrantedReading
	Limit, Held, Restricted, Locked, BeforeDelete Count
	// Moved is written on an apply answer only; a read-back item's moved is not stored.
	Moved Count
}

// GrantedReading is a `granted` of a read-back item or an apply answer: Present is
// false when it is not reported.
type GrantedReading struct {
	Value   bool
	Present bool
}

// ReadReported reads one entry of an apply answer or a read-back item.
func ReadReported(e *v0_1.ReportedEntry) Reported {
	r := Reported{
		Key:          e.GetKey(),
		Limit:        ReadCount(e.Limit),
		Held:         ReadCount(e.Held),
		Restricted:   ReadCount(e.Restricted),
		Locked:       ReadCount(e.Locked),
		BeforeDelete: ReadCount(e.BeforeDelete),
		Moved:        ReadCount(e.Moved),
	}
	if e.Granted != nil {
		r.Granted = GrantedReading{Value: *e.Granted, Present: true}
	}
	return r
}
