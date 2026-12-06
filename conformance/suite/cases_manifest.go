// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"membcons.dev/connector/protocol/v0_1/decode"
)

// The cases of the group connector-manifest (spec/manifest.md): the manifest the
// connector announces is complete, each key declares what a key declares, a declared
// class carries its members, and the connector announces the same manifest again after
// a restart.
func init() {
	for _, c := range []Case{
		{ID: "connector-manifest/announced-manifest-complete", Group: ConnectorManifest, Run: manifestComplete},
		{ID: "connector-manifest/keys-declare-prefix-holder-and-kind", Group: ConnectorManifest, Run: keysDeclare},
		{ID: "connector-manifest/declared-classes-carry-their-members", Group: ConnectorManifest, Run: classesCarryMembers},
		{ID: "connector-manifest/announces-again-after-a-restart", Group: ConnectorManifest, Run: announcesAfterRestart},
		{ID: "connector-manifest/manifest-after-a-restart-unchanged", Group: ConnectorManifest, Run: manifestUnchangedAfterRestart},
	} {
		Register(c)
	}
}

// manifestRawMembers returns the top-level members of the announced manifest as written.
func manifestRawMembers(t *T) (map[string]json.RawMessage, []byte, error) {
	raw := t.Console.ManifestRaw()
	if raw == nil {
		return nil, nil, errors.New("the connector announced no manifest")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, raw, &Failure{Message: "the announced manifest is not a JSON object: " + err.Error(), Sent: raw}
	}
	return top, raw, nil
}

var providerShape = regexp.MustCompile(`^[a-z0-9]+$`)

func manifestComplete(t *T) error {
	// The reading the suite checks with agrees with the manifest vectors first.
	valid, refused, err := loadManifestVectors()
	if err != nil {
		return err
	}
	for _, v := range valid {
		if _, err := decode.Manifest(v.Manifest); err != nil {
			return fmt.Errorf("the suite's reading refuses the manifest vector %q that every console reads: %v", v.Name, err)
		}
	}
	for _, v := range refused {
		// The strict reading refuses a field the version does not define; the rules
		// between declarations are the console's own checks.
		_, err := decode.Manifest(v.Manifest)
		var me *decode.ManifestError
		switch {
		case v.Problem != decode.ProblemUnknownField && v.Problem != decode.ProblemUnknownValue:
			// The console refuses a version it does not speak, and the faults between
			// declarations, before it reads a field; those are not this reading's.
		case errors.As(err, &me) && me.Problem != v.Problem:
			return fmt.Errorf("the suite's reading refuses the manifest vector %q with the problem %s, and the vectors say %s", v.Name, me.Problem, v.Problem)
		case err == nil && v.Problem == decode.ProblemUnknownField:
			return fmt.Errorf("the suite's reading does not refuse the manifest vector %q with the problem %s", v.Name, v.Problem)
		}
	}
	top, raw, err := manifestRawMembers(t)
	if err != nil {
		return err
	}
	if _, err := decode.Manifest(raw); err != nil {
		return &Failure{Message: "the announced manifest does not decode under the manifest vectors' reading: " + err.Error(), Sent: raw}
	}
	for _, name := range []string{"protocol_version", "provider", "display_name", "classes", "max_read_back_page", "identity", "keys", "on_forget"} {
		v, ok := top[name]
		if !ok || strings.TrimSpace(string(v)) == "null" {
			return &Failure{Message: fmt.Sprintf("the announced manifest carries no `%s`, which every manifest carries", name), Sent: raw}
		}
	}
	m := t.Console.Manifest()
	switch {
	case !providerShape.MatchString(m.Provider):
		return &Failure{Message: fmt.Sprintf("the manifest's provider %q does not match ^[a-z0-9]+$", m.Provider), Sent: raw}
	case strings.TrimSpace(m.DisplayName) == "":
		return &Failure{Message: "the manifest's display_name is empty", Sent: raw}
	case decode.LongerThan(m.DisplayName, decode.MaxDisplayName):
		return &Failure{Message: fmt.Sprintf("the manifest's display_name is %d characters, and the most is %d", utf8.RuneCountInString(m.DisplayName), decode.MaxDisplayName), Sent: raw}
	case m.MaxReadBackPage < 1:
		return &Failure{Message: "the manifest's max_read_back_page is not a whole number of 1 or more", Sent: raw}
	case len(m.Keys) == 0:
		return &Failure{Message: "the manifest declares no key", Sent: raw}
	case m.OnForget == nil || m.OnForget.Value == "" || m.OnForget.Sentence == "":
		return &Failure{Message: "the manifest says nothing of what a forget does", Sent: raw}
	}
	var members struct {
		Max json.Number `json:"max_read_back_page"`
	}
	if err := json.Unmarshal(raw, &members); err != nil || strings.ContainsAny(members.Max.String(), ".eE\"") {
		return &Failure{Message: fmt.Sprintf("max_read_back_page is written %s, not as a whole JSON number", members.Max), Sent: raw}
	}
	return nil
}

func keysDeclare(t *T) error {
	_, raw, err := manifestRawMembers(t)
	if err != nil {
		return err
	}
	m := t.Console.Manifest()
	seen := map[string]bool{}
	for _, k := range m.Keys {
		fail := func(format string, args ...any) error {
			return &Failure{Message: fmt.Sprintf("the key %q ", k.Key) + fmt.Sprintf(format, args...), Sent: raw}
		}
		switch {
		case !strings.HasPrefix(k.Key, m.Provider+"_") || len(k.Key) == len(m.Provider)+1:
			return fail("does not carry the provider's prefix %q", m.Provider+"_")
		case !decode.ValidKey(m.Provider, k.Key):
			return fail("is not the prefix and then lowercase ASCII letters, digits and _, at most %d characters in all", decode.MaxKey)
		case decode.LongerThan(k.DisplayName, decode.MaxDisplayName):
			return fail("has a display_name of %d characters, and the most is %d", utf8.RuneCountInString(k.DisplayName), decode.MaxDisplayName)
		case decode.LongerThan(k.Unit, decode.MaxUnit):
			return fail("has a unit of %d characters, and the most is %d", utf8.RuneCountInString(k.Unit), decode.MaxUnit)
		case seen[k.Key]:
			return fail("is declared twice")
		case k.Recipient != decode.RecipientPerson && k.Recipient != decode.RecipientWorkspace:
			return fail("has the holder %q, which is a person or a workspace", k.Recipient)
		case k.Kind != decode.KindSwitch && k.Kind != decode.KindLimit:
			return fail("has the kind %q, which is a switch or a limit", k.Kind)
		case k.Kind == decode.KindSwitch && strings.TrimSpace(k.WhileOff) == "":
			return fail("is a switch with no while_off")
		case k.Kind == decode.KindLimit && k.WhileOff != "":
			return fail("is a limit and carries a while_off")
		case k.Kind == decode.KindSwitch && (k.Unit != "" || len(k.Steps) > 0 || k.EnforcedBy != "" || k.Order != ""):
			return fail("is a switch and declares the words of a limit")
		}
		seen[k.Key] = true
	}
	return nil
}

func classesCarryMembers(t *T) error {
	top, raw, err := manifestRawMembers(t)
	if err != nil {
		return err
	}
	m := t.Console.Manifest()
	fail := func(format string, args ...any) error {
		return &Failure{Message: fmt.Sprintf(format, args...), Sent: raw}
	}
	has := func(class string) bool { return contains(m.Classes, class) }
	seen := map[string]bool{}
	for _, c := range m.Classes {
		if seen[c] {
			return fail("the manifest lists the class %q twice", c)
		}
		seen[c] = true
		if !contains(decode.Lists["classes"], c) {
			return fail("the manifest lists the class %q, which is no class", c)
		}
	}
	if has("lifecycle") {
		if len(m.Operations) == 0 {
			return fail("the manifest declares the class lifecycle and no operations")
		}
		if contains(m.Operations, "set_status") != (len(m.States) > 0) {
			return fail("the manifest's states are non-empty exactly when its operations hold set_status, and these are not")
		}
	} else {
		for _, name := range []string{"operations", "states", "before_delete"} {
			if _, ok := top[name]; ok {
				return fail("the manifest carries `%s` without declaring the class lifecycle", name)
			}
		}
	}
	named := false
	for _, k := range m.Keys {
		named = named || len(k.Names) > 0
	}
	if has("names") && !named {
		return fail("the manifest declares the class names and no key carries names")
	}
	if named && !has("names") {
		return fail("a key carries names and the manifest does not declare the class names")
	}
	return nil
}

// restartAnnouncement restarts the connector and returns the announcement it sends
// and the manifest the console held before.
func restartAnnouncement(t *T) (Event, error) {
	n := t.Console.EventCount()
	if err := t.Driver.Restart(t.Ctx); err != nil {
		return Event{}, err
	}
	if !t.Console.Await(t.Ctx, 20*time.Second, func([]Event) bool { return len(announcesAfter(t, n)) > 0 }) {
		return Event{}, errors.New("the connector did not announce its manifest again after it was restarted")
	}
	return announcesAfter(t, n)[0], nil
}

func announcesAfterRestart(t *T) error {
	_, err := restartAnnouncement(t)
	return err
}

func manifestUnchangedAfterRestart(t *T) error {
	before := t.Console.Manifest()
	if before == nil {
		return errors.New("the connector announced no manifest")
	}
	outcomes := len(t.Console.AnnounceOutcomes())
	e, err := restartAnnouncement(t)
	if err != nil {
		return err
	}
	after := t.Console.Manifest()
	if !sameManifest(before, after) {
		return &Failure{Message: "the manifest the connector announced after a restart is not the manifest it announced before, so the console would stage a change", Sent: e.Body}
	}
	t.Console.Await(t.Ctx, 5*time.Second, func([]Event) bool { return len(t.Console.AnnounceOutcomes()) > outcomes })
	got := t.Console.AnnounceOutcomes()
	if len(got) <= outcomes || got[len(got)-1] != decode.AnnounceUnchanged {
		return &Failure{Message: fmt.Sprintf("the console's answer to the manifest announced after a restart was %v, not unchanged", got[min(outcomes, len(got)):]), Sent: e.Body}
	}
	return nil
}
