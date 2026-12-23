// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"membcons.dev/connector/conformance/fixture"
	"membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/decode"
)

const (
	zeroCase       = "connector-obligations/answer-before-any-applied-generation-carries-zero"
	leavesOthers   = "connector-obligations/failed-entry-leaves-the-others-carried-out"
	carriesNoText  = "protocol-personal-data/failed-carries-no-reason-or-text"
	refusalNotOver = "the refusal could not be ended"
)

func TestABegunGenerationOfAFailedRecordIsTheOnePushedOrNothingBegun(t *testing.T) {
	for _, tc := range []struct {
		begun int64
		ok    bool
	}{{0, true}, {1, false}, {3, false}, {4, true}, {9, true}} {
		if got := begunOrNotYet(tc.begun, 0, 4); got != tc.ok {
			t.Errorf("begunOrNotYet(%d, 0, 4) = %v, want %v", tc.begun, got, tc.ok)
		}
	}
}

// A connector whose application fails every call, its lookup of the account included,
// answers `failed` before it begins the generation, as the Go helpers do: the begun
// generation stays 0 and nothing is applied. The case passes it, whether the read-back
// that follows the answer, while the application is stopped, is answered or not. A
// connector that reads the generation it began as the one it carried out, where the
// application fails one entry, fails it at the read-back while the refusal holds.
func TestTheZeroCaseAcceptsAFailureThatCameBeforeTheConnectorBegan(t *testing.T) {
	only := func(got string) bool { return got == zeroCase }
	rep := runWith(t, Push, only, fixture.Faults{}, func(o *fixture.Options) { o.StoppedWhileRefusing = true })
	if len(rep.Results) != 1 || rep.Results[0].Outcome != Passed {
		t.Fatalf("a connector that failed before it began: %+v", rep.Results)
	}
	rep = runWith(t, Push, only, fixture.Faults{ReadsAppliedAsBegun: true})
	if len(rep.Results) != 1 || rep.Results[0].Outcome != Failed {
		t.Fatalf("a connector that names a generation it did not carry out as applied: %+v", rep.Results)
	}
}

// An account the suite asks the driver for is made before the refusal starts, with its switch on,
// so that a connector that writes nothing the application holds already answers `applied` to the
// record that turns it on. The cases pass it, on the record that turns the switch off under the
// same refusal, and fail a connector that ignores the refusal there too.
func TestARecordThatChangesNothingIsAcceptedAndTheOffRecordMustFail(t *testing.T) {
	in := func(got string) bool { return got == zeroCase || got == leavesOthers || got == carriesNoText }
	// Two switches for a person and no other key, so that the cases refuse a person's.
	given := func(o *fixture.Options) {
		m := proto.Clone(fixture.Manifest()).(*v0_1.Manifest)
		second := proto.Clone(m.Keys[0]).(*v0_1.ManifestKey)
		second.Key = "refapp_publishing"
		m.Keys = []*v0_1.ManifestKey{m.Keys[0], second}
		m.OnForget.Value = "unlink"
		o.Manifest = m
		o.MakesNoAccountForAPerson, o.LeavesWhatIsHeldAlone = true, true
	}
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			t.Parallel()
			rep := runWith(t, tr, in, fixture.Faults{}, given)
			for _, r := range rep.Results {
				if r.Outcome != Passed {
					t.Errorf("%s: %s %s", r.ID, r.Outcome, r.Message)
				}
			}
			rep = runWith(t, tr, func(got string) bool { return got == zeroCase }, fixture.Faults{AppliesHalfARecord: true, ReadsAsOffWhatItCouldNotTurnOff: true}, given)
			if len(rep.Results) != 1 || rep.Results[0].Outcome != Failed || !strings.Contains(rep.Results[0].Message, "off while the refusal holds") {
				t.Errorf("a connector that ignores refusals: %+v", rep.Results)
			}
		})
	}
}

// The author who cannot end a refusal fails the case, and no read-back is blamed on the
// connector.
type endFails struct{ *fixture.Connector }

func (endFails) AllowEntries(context.Context) error { return errors.New("the proxy did not answer") }

func TestAnAuthorWhoCannotEndTheRefusalFailsTheCase(t *testing.T) {
	for _, id := range []string{zeroCase, leavesOthers, carriesNoText} {
		t.Run(id, func(t *testing.T) {
			cfg, o, conn := startReference(t, Push, func(got string) bool { return got == id }, fixture.Faults{})
			o.Driver = endFails{conn}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			rep, err := Run(ctx, cfg, o)
			if err != nil {
				t.Fatal(err)
			}
			if len(rep.Results) != 1 || rep.Results[0].Outcome != Failed || !strings.Contains(rep.Results[0].Message, refusalNotOver) {
				t.Fatalf("results = %+v, want the one case failed for the refusal that did not end", rep.Results)
			}
		})
	}
}

// A manifest that declares no second key for the kind of recipient that holds the
// switch gets the two cases of a failed record with another entry skipped, whatever the
// driver offers: a driver without EntryRefuser does not turn a case that does not apply
// into a failure.
func TestACaseThatDoesNotApplyIsSkippedWhateverTheDriverOffers(t *testing.T) {
	m, err := decode.Manifest([]byte(`{"protocol_version":"0.1","provider":"oneapp","display_name":"One","classes":[],
		"max_read_back_page":50,"identity":["email"],
		"keys":[{"key":"oneapp_editing","display_name":"Editing","recipient":"person","kind":"switch","while_off":"Read only."}],
		"on_forget":{"value":"detach","sentence":"The account stays."}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{leavesOthers, carriesNoText} {
		c, ok := Default.Lookup(id)
		if !ok {
			t.Fatalf("%s is not registered", id)
		}
		err := c.Run(&T{Driver: plainDriver{}, Console: &Console{manifest: m}})
		if !errors.Is(err, ErrNotApplicable) {
			t.Errorf("%s: %v, want the case skipped as not applicable", id, err)
		}
	}
}

// The entry a failed-record case has refused is one the connector must write: a second
// switch on, or the limit of 1 when the kind has no second switch.
func TestTheRefusedEntryIsOneTheConnectorMustWrite(t *testing.T) {
	m := fixture.Manifest()
	if e := secondEntryToCarry(m, decode.RecipientPerson, fixture.PersonSwitch); e != nil {
		t.Errorf("a person has one key, got %+v", e)
	}
	e := secondEntryToCarry(m, decode.RecipientWorkspace, fixture.WorkspaceSwitch)
	if e == nil || e.Kind != decode.KindLimit || e.Key != fixture.WorkspaceLimit || e.Limit == nil || *e.Limit != 1 {
		t.Errorf("the workspace's second key = %+v, want its limit of 1", e)
	}
	two, err := decode.Manifest([]byte(`{"protocol_version":"0.1","provider":"twoapp","display_name":"Two","classes":[],
		"max_read_back_page":50,"identity":["email"],
		"keys":[{"key":"twoapp_a","display_name":"A","recipient":"person","kind":"switch","while_off":"Read only."},
		{"key":"twoapp_b","display_name":"B","recipient":"person","kind":"switch","while_off":"Read only."}],
		"on_forget":{"value":"detach","sentence":"The account stays."}}`))
	if err != nil {
		t.Fatal(err)
	}
	if e := secondEntryToCarry(two, decode.RecipientPerson, "twoapp_a"); e == nil || e.Key != "twoapp_b" || e.Granted == nil || !*e.Granted {
		t.Errorf("the second switch = %+v, want it on", e)
	}
	if e := secondEntry(two, decode.RecipientPerson, "twoapp_a"); e == nil || e.Granted == nil || *e.Granted {
		t.Errorf("secondEntry = %+v, want the switch off for its other callers", e)
	}
}

// twoSwitches gives the reference connector a second switch for a workspace, so that the
// three cases that refuse an entry of a record meet a second switch and not the limit.
func twoSwitches(o *fixture.Options) {
	o.Manifest = proto.Clone(fixture.Manifest()).(*v0_1.Manifest)
	o.Manifest.Keys = append(o.Manifest.Keys, &v0_1.ManifestKey{
		Key: "refapp_backups", DisplayName: "Backups", Recipient: "workspace", Kind: "switch",
		WhileOff: "No backup is made.",
	})
}

// The cases refuse the second switch turned on. A connector may make no call at all for a
// switch that is off on an account it has just made, so no refusal outside the connector
// could make that entry fail: the connector that makes no such call passes the three
// cases only when the refused entry is a switch that is on.
func TestTheCasesOfAFailedRecordMeetASecondSwitchTurnedOn(t *testing.T) {
	ids := []string{zeroCase, leavesOthers, carriesNoText}
	in := func(got string) bool { return got == zeroCase || got == leavesOthers || got == carriesNoText }
	for name, edit := range map[string]func(*fixture.Options){
		"a connector that calls for every switch": twoSwitches,
		"a connector that makes no call for a switch that is off": func(o *fixture.Options) {
			twoSwitches(o)
			o.LeavesOffSwitchesAlone = true
		},
	} {
		t.Run(name, func(t *testing.T) {
			rep := runWith(t, Push, in, fixture.Faults{}, edit)
			if len(rep.Results) != len(ids) {
				t.Fatalf("results = %+v", rep.Results)
			}
			for _, r := range rep.Results {
				if r.Outcome != Passed {
					t.Errorf("%s: %s %s", r.ID, r.Outcome, r.Message)
				}
			}
		})
	}
}

// With a second switch to refuse, a connector that stops at the first refused entry fails
// the case about the others, and a connector that answers `applied` for half a record
// fails all three.
func TestTheCasesOfAFailedRecordFailTheConnectorsThatBreakTheirRules(t *testing.T) {
	in := func(got string) bool { return got == zeroCase || got == leavesOthers || got == carriesNoText }
	for _, tc := range []struct {
		name   string
		faults fixture.Faults
		want   []string
	}{
		{"stops at the first refused entry", fixture.Faults{StopsAtTheFirstRefusal: true}, []string{leavesOthers}},
		{"answers applied for half a record", fixture.Faults{AppliesHalfARecord: true}, []string{zeroCase, leavesOthers, carriesNoText}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep := runWith(t, Push, in, tc.faults, twoSwitches)
			var got []string
			for _, r := range rep.Results {
				if r.Outcome == Failed {
					got = append(got, r.ID)
				}
			}
			sort.Strings(got)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("failed %v, want %v", got, tc.want)
			}
		})
	}
}

// A refusal that cannot be ended is part of the failure of a case that failed for another
// reason too, so that the next case does not run against a key that is still refused.
func TestARefusalThatCannotBeEndedIsReportedWithTheFailureThatCameFirst(t *testing.T) {
	cfg, o, conn := startReference(t, Push, func(got string) bool { return got == zeroCase }, fixture.Faults{AppliesHalfARecord: true})
	o.Driver = endFails{conn}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	rep, err := Run(ctx, cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != 1 || rep.Results[0].Outcome != Failed {
		t.Fatalf("results = %+v, want the one case failed", rep.Results)
	}
	if msg := rep.Results[0].Message; !strings.Contains(msg, refusalNotOver) || !strings.Contains(msg, "was answered") {
		t.Errorf("the failure %q names the refusal that did not end and the answer that was wrong", msg)
	}
}

// A connector whose read-back names the generation it began as the one it carried out
// fails the two cases that read back while the refusal holds, under each transport, every
// time: nothing was carried out then, so no race with the connector's own read arises.
func TestAReadBackThatNamesAFailedRecordAsCarriedOutFailsTheCases(t *testing.T) {
	in := func(got string) bool { return got == zeroCase || got == leavesOthers }
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			rep := runWith(t, tr, in, fixture.Faults{ReadsAppliedAsBegun: true})
			var got []string
			for _, r := range rep.Results {
				if r.Outcome == Failed {
					got = append(got, r.ID)
				}
			}
			sort.Strings(got)
			if want := []string{zeroCase, leavesOthers}; !reflect.DeepEqual(got, want) {
				t.Errorf("failed %v, want %v", got, want)
			}
		})
	}
}

// The refusal fails only the calls that change the key: a connector whose application also
// fails every read while the refusal holds gives no `failed` answer count and no read-back,
// and the case fails with a message that blames the refusal, not the connector.
func TestARefusalThatTakesAwayWhatTheApplicationShowsFailsTheCaseOfTheOtherEntries(t *testing.T) {
	rep := runWith(t, Push, func(got string) bool { return got == leavesOthers }, fixture.Faults{}, twoSwitches,
		func(o *fixture.Options) { o.UnreadableWhileRefusing = true })
	if len(rep.Results) != 1 || rep.Results[0].Outcome != Failed || !strings.Contains(rep.Results[0].Message, "leave the application readable") {
		t.Fatalf("results = %+v, want the case failed for a refusal that leaves the application unreadable", rep.Results)
	}
}

// A connector that drops the counts from every `failed` answer fails the case of the other
// entries when the application could be read, under each transport, and the message blames
// the connector: the read-back is no substitute for the answer's counts.
func TestAFailedAnswerWithoutCountsFailsTheCaseOfTheOtherEntriesWhenTheApplicationCanBeRead(t *testing.T) {
	for _, tr := range []string{Push, Pull} {
		t.Run(tr, func(t *testing.T) {
			rep := runWith(t, tr, func(got string) bool { return got == leavesOthers }, fixture.Faults{LeavesOutTheCountsOfAFailedAnswer: true})
			if len(rep.Results) != 1 || rep.Results[0].Outcome != Failed || !strings.Contains(rep.Results[0].Message, "though the application can be read") {
				t.Fatalf("results = %+v, want the case failed against the connector", rep.Results)
			}
		})
	}
}

// A read-back that is answered while the refusal holds and is wrong, here by a body that is
// no signed message, fails the case as it would anywhere: only a read-back that is not
// answered at all is not held against the connector.
func TestAnAnsweredButWrongReadBackWhileTheRefusalHoldsFailsTheCase(t *testing.T) {
	for _, id := range []string{zeroCase, leavesOthers} {
		t.Run(id, func(t *testing.T) {
			rep := runWith(t, Push, func(got string) bool { return got == id },
				fixture.Faults{AnswersAReadBackWithABodyItCannotSignWhileRefused: true})
			if len(rep.Results) != 1 || rep.Results[0].Outcome != Failed || !strings.Contains(rep.Results[0].Message, "check of every answer") {
				t.Fatalf("results = %+v, want the case failed for the answer that fails a check", rep.Results)
			}
		})
	}
}
