// SPDX-License-Identifier: Apache-2.0

package vectors

import (
	"bytes"
	"encoding/json"
	"strings"
)

// ConsoleVersions are the protocol versions the vectors' console speaks.
var ConsoleVersions = []string{"0.1"}

type validManifest struct {
	Name     string  `json:"name"`
	Note     string  `json:"note,omitempty"`
	Manifest rawJSON `json:"manifest"`
}

type refusedManifest struct {
	Name     string  `json:"name"`
	Note     string  `json:"note,omitempty"`
	Manifest rawJSON `json:"manifest,omitempty"`
	// ManifestText is the manifest's exact bytes, where a JSON parser does not keep
	// its spelling (a member given twice, a number with an exponent or a fraction).
	ManifestText string   `json:"manifest_text,omitempty"`
	Problem      string   `json:"problem"`
	Field        string   `json:"field"`
	Versions     []string `json:"versions,omitempty"`
}

type validManifestsFile struct {
	Description     string          `json:"description"`
	Version         string          `json:"protocol_version"`
	ConsoleVersions []string        `json:"console_versions"`
	Manifests       []validManifest `json:"manifests"`
}

type refusedManifestsFile struct {
	Description     string            `json:"description"`
	Version         string            `json:"protocol_version"`
	ConsoleVersions []string          `json:"console_versions"`
	Refused         []refusedManifest `json:"refused"`
}

// clone copies a manifest, numbers kept as written.
func clone(o obj) obj {
	b, err := json.Marshal(o)
	if err != nil {
		panic(err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var out obj
	if err := dec.Decode(&out); err != nil {
		panic(err)
	}
	return out
}

func switchKey() obj {
	return obj{"key": "wikifarm_editing", "display_name": "Editing", "recipient": "person", "kind": "switch",
		"while_off": "The person's sites stay online and read-only."}
}

func hostingKey() obj {
	return obj{"key": "wikifarm_hosting", "display_name": "Hosting", "recipient": "workspace", "kind": "switch",
		"while_off": "Nothing the workspace made public stays reachable."}
}

func sitesKey() obj {
	return obj{"key": "wikifarm_sites", "display_name": "Sites", "recipient": "workspace", "kind": "limit", "unit": "sites",
		"enforced_by": "application", "order": "least_recently_used", "through": "wikifarm_editing",
		"steps": []any{
			obj{"id": "read_only", "does": "restrict", "sentence": "A site stays online and can no longer be edited."},
			obj{"id": "archived", "does": "reclaim", "after": "2592000s", "delete_after": "2592000s",
				"sentence": "A site goes offline and is deleted after the delay unless the holder restores it."},
		}}
}

func seatsKey() obj {
	return obj{"key": "wikifarm_seats", "display_name": "Seats", "recipient": "person", "kind": "limit", "unit": "seats",
		"enforced_by": "application", "order": "oldest",
		"steps": []any{obj{"id": "read_only", "does": "restrict", "sentence": "A seat stays and can no longer be used to edit."}}}
}

func manifestOf(keys ...obj) obj {
	ks := make([]any, len(keys))
	for i, k := range keys {
		ks[i] = k
	}
	return obj{"protocol_version": "0.1", "provider": "wikifarm", "display_name": "Wiki farm", "classes": []any{},
		"max_read_back_page": 500, "identity": []any{"email"}, "keys": ks,
		"on_forget": obj{"value": "detach", "sentence": "The account and what other people can reach in it stay without the person's name and email address, and what only the person could reach is deleted."}}
}

// base is the manifest each refused vector starts from: a person's switch, then a
// workspace's limit that is reached through it. A refused vector changes one
// thing in it.
func base() obj { return manifestOf(switchKey(), sitesKey()) }

func key(m obj, i int) obj     { return m["keys"].([]any)[i].(obj) }
func step(m obj, k, s int) obj { return key(m, k)["steps"].([]any)[s].(obj) }

// withNames declares the class that carries names and one host on the limit.
func withNames(m obj) {
	m["classes"] = []any{"lifecycle", "names"}
	m["operations"] = []any{"create", "delete"}
	m["states"] = []any{}
	key(m, 1)["names"] = []any{obj{"kind": "host", "required": true}}
}

func withLifecycle(m obj, ops []any, states []any) {
	m["classes"] = []any{"lifecycle"}
	m["operations"] = ops
	m["states"] = states
}

func buildValidManifests(sample []byte) *validManifestsFile {
	f := &validManifestsFile{Version: "0.1", ConsoleVersions: ConsoleVersions}
	f.Description = "Manifests a console of protocol 0.1 reads whole. The first is vectors/0.1/manifest/sample.json."
	add := func(name, note string, m any) {
		b, err := json.Marshal(m)
		if err != nil {
			panic(err)
		}
		f.Manifests = append(f.Manifests, validManifest{Name: name, Note: note, Manifest: b})
	}
	var s any
	if err := json.Unmarshal(sample, &s); err != nil {
		panic(err)
	}
	add("sample manifest", "a lifecycle class with create and delete", s)

	min := manifestOf(hostingKey())
	min["identity"] = []any{}
	add("minimal", `"classes": [] and "identity": [] with one switch for workspaces: the minimum connector declares no optional class and no identity`, min)

	lim := manifestOf(switchKey(), sitesKey())
	add("limited key with its steps", "a limit the application enforces, with a restrict step and a reclaim step, reached through a switch", lim)

	bd := manifestOf(switchKey())
	withLifecycle(bd, []any{"create", "set_status", "delete"}, []any{"archived"})
	bd["before_delete"] = "archived"
	add("lifecycle with before_delete", "before_delete names a declared state, and set_status and delete are both declared", bd)

	nm := manifestOf(switchKey(), sitesKey())
	withNames(nm)
	key(nm, 1)["names"] = []any{obj{"kind": "host", "required": true}, obj{"kind": "domain", "required": false}}
	key(nm, 1)["rename"] = true
	add("a key with names and rename", "a required host, an optional domain with required false present, and rename", nm)

	ns := manifestOf(switchKey(), sitesKey())
	delete(key(ns, 1), "steps")
	add("a limit with no steps", "steps left out: the limit restricts nothing that exists, and its connector refuses new use on every path it gates", ns)

	es := manifestOf(switchKey(), sitesKey())
	key(es, 1)["steps"] = []any{}
	add("a limit with an empty steps list", "an empty list means the same as steps left out", es)

	pl := manifestOf(switchKey(), seatsKey())
	add("a person's limit the application enforces", "read and staged; the console refuses its approval in this version, which is not a refusal of the manifest", pl)

	two := manifestOf(switchKey(), hostingKey(), sitesKey(), seatsKey())
	two["classes"] = []any{"reports", "usage"}
	add("two classes and four keys", "", two)

	at := atTheirLengths()
	add("every name at its length", "a display_name of 255 characters, a key of 100, a key's display_name of 255 and a unit of 50, counted in Unicode code points: each é is one character and two bytes", at)
	return f
}

// atTheirLengths is the base manifest with every name at its length (spec/manifest.md,
// "Lengths"), the display names and the unit written with a character of two bytes, so
// that a reading that counts bytes refuses it.
func atTheirLengths() obj {
	m := base()
	m["display_name"] = strings.Repeat("\u00e9", 255)
	key(m, 0)["display_name"] = strings.Repeat("\u00e9", 255)
	key(m, 1)["key"] = "wikifarm_" + strings.Repeat("s", 91)
	key(m, 1)["unit"] = strings.Repeat("\u00e9", 50)
	return m
}

func buildRefusedManifests() *refusedManifestsFile {
	f := &refusedManifestsFile{Version: "0.1", ConsoleVersions: ConsoleVersions}
	f.Description = "Manifests a console of protocol 0.1 refuses, each with the `problem` and the `field` (an RFC 6901 JSON Pointer) the console answers. Every manifest differs from a readable one by the one fault the vector names; the console names one fault where there are several, and no connector relies on which."
	add := func(name, problem, field string, mutate func(m obj)) {
		m := base()
		mutate(m)
		b, err := json.Marshal(m)
		if err != nil {
			panic(err)
		}
		f.Refused = append(f.Refused, refusedManifest{Name: name, Manifest: b, Problem: problem, Field: field})
	}

	// The version, checked first.
	add("protocol_version above the console's", UnsupportedVersion, "/protocol_version", func(m obj) { m["protocol_version"] = "0.2" })
	add("protocol_version of another major", UnsupportedVersion, "/protocol_version", func(m obj) { m["protocol_version"] = "1.0" })
	add("protocol_version above the console's with another fault", UnsupportedVersion, "/protocol_version", func(m obj) {
		m["protocol_version"] = "0.2"
		m["colour"] = "blue"
	})
	for i := range f.Refused {
		if strings.HasPrefix(f.Refused[i].Name, "protocol_version") {
			f.Refused[i].Versions = ConsoleVersions
		}
	}
	add("protocol_version absent", Missing, "/protocol_version", func(m obj) { delete(m, "protocol_version") })

	// A field the version does not define, at any depth: the holder is named.
	add("unknown field at the top", UnknownField, "", func(m obj) { m["colour"] = "blue" })
	add("a lowerCamelCase name at the top", UnknownField, "", func(m obj) {
		m["displayName"] = m["display_name"]
		delete(m, "display_name")
	})
	add("unknown field in a key", UnknownField, "/keys/0", func(m obj) { key(m, 0)["colour"] = "blue" })
	add("unknown field in a step", UnknownField, "/keys/1/steps/0", func(m obj) { step(m, 1, 0)["colour"] = "blue" })
	add("unknown field in on_forget", UnknownField, "/on_forget", func(m obj) { m["on_forget"].(obj)["colour"] = "blue" })
	add("unknown field in a names entry", UnknownField, "/keys/1/names/0", func(m obj) {
		withNames(m)
		key(m, 1)["names"].([]any)[0].(obj)["colour"] = "blue"
	})

	// A value outside a list.
	add("class outside the list", UnknownValue, "/classes/0", func(m obj) { m["classes"] = []any{"targets"} })
	add("forget among the classes", UnknownValue, "/classes/0", func(m obj) { m["classes"] = []any{"forget"} })
	add("export among the classes", UnknownValue, "/classes/1", func(m obj) { m["classes"] = []any{"reports", "export"} })
	add("identity item outside the list", UnknownValue, "/identity/0", func(m obj) { m["identity"] = []any{"phone"} })
	add("operation outside the list", UnknownValue, "/operations/1", func(m obj) {
		withLifecycle(m, []any{"create", "rename"}, []any{})
	})
	add("list among the operations", UnknownValue, "/operations/1", func(m obj) {
		withLifecycle(m, []any{"create", "list"}, []any{})
	})
	add("describe among the operations", UnknownValue, "/operations/0", func(m obj) {
		withLifecycle(m, []any{"describe"}, []any{})
	})
	add("key kind outside the list", UnknownValue, "/keys/0/kind", func(m obj) { key(m, 0)["kind"] = "allowance" })
	add("key kind in another case", UnknownValue, "/keys/0/kind", func(m obj) { key(m, 0)["kind"] = "Switch" })
	add("key recipient outside the list", UnknownValue, "/keys/0/recipient", func(m obj) { key(m, 0)["recipient"] = "organization" })
	add("enforced_by outside the list", UnknownValue, "/keys/1/enforced_by", func(m obj) { key(m, 1)["enforced_by"] = "both" })
	add("order outside the list", UnknownValue, "/keys/1/order", func(m obj) { key(m, 1)["order"] = "random" })
	add("step does outside the list", UnknownValue, "/keys/1/steps/0/does", func(m obj) { step(m, 1, 0)["does"] = "pause" })
	add("on_forget value outside the list", UnknownValue, "/on_forget/value", func(m obj) { m["on_forget"].(obj)["value"] = "anonymize" })
	add("names kind outside the list", UnknownValue, "/keys/1/names/0/kind", func(m obj) {
		withNames(m)
		key(m, 1)["names"].([]any)[0].(obj)["kind"] = "mail"
	})
	add("through naming a key the manifest does not declare", UnknownValue, "/keys/1/through", func(m obj) { key(m, 1)["through"] = "wikifarm_missing" })
	add("before_delete naming an undeclared state", UnknownValue, "/before_delete", func(m obj) {
		withLifecycle(m, []any{"create", "set_status", "delete"}, []any{"readonly"})
		m["before_delete"] = "archived"
	})

	// A value repeated.
	add("a class twice", Duplicate, "/classes/1", func(m obj) {
		m["classes"] = []any{"lifecycle", "lifecycle"}
		m["operations"] = []any{"create"}
		m["states"] = []any{}
	})
	add("an identity item twice", Duplicate, "/identity/1", func(m obj) { m["identity"] = []any{"email", "email"} })
	add("an operation twice", Duplicate, "/operations/1", func(m obj) { withLifecycle(m, []any{"create", "create"}, []any{}) })
	add("a state twice", Duplicate, "/states/1", func(m obj) { withLifecycle(m, []any{"set_status"}, []any{"archived", "archived"}) })
	add("a key declared twice", Duplicate, "/keys/2/key", func(m obj) { m["keys"] = append(m["keys"].([]any), switchKey()) })
	add("a step id declared twice in one key", Duplicate, "/keys/1/steps/1/id", func(m obj) { step(m, 1, 1)["id"] = "read_only" })
	add("two reclaim steps", Duplicate, "/keys/1/steps/2/does", func(m obj) {
		key(m, 1)["steps"] = append(key(m, 1)["steps"].([]any), obj{"id": "gone", "does": "reclaim", "after": "86400s", "delete_after": "86400s", "sentence": "A site is deleted."})
	})
	add("a kind of names twice", Duplicate, "/keys/1/names/1/kind", func(m obj) {
		withNames(m)
		key(m, 1)["names"] = []any{obj{"kind": "host", "required": true}, obj{"kind": "host", "required": false}}
	})

	// A required field absent, null or empty.
	add("no classes", Missing, "/classes", func(m obj) { delete(m, "classes") })
	add("no identity", Missing, "/identity", func(m obj) { delete(m, "identity") })
	add("no provider", Missing, "/provider", func(m obj) { delete(m, "provider") })
	add("no display_name", Missing, "/display_name", func(m obj) { delete(m, "display_name") })
	add("no max_read_back_page", Missing, "/max_read_back_page", func(m obj) { delete(m, "max_read_back_page") })
	add("empty keys", Missing, "/keys", func(m obj) { m["keys"] = []any{} })
	add("no keys", Missing, "/keys", func(m obj) { delete(m, "keys") })
	add("no on_forget", Missing, "/on_forget", func(m obj) { delete(m, "on_forget") })
	add("on_forget without a sentence", Missing, "/on_forget/sentence", func(m obj) { delete(m["on_forget"].(obj), "sentence") })
	add("on_forget with an empty sentence", Missing, "/on_forget/sentence", func(m obj) { m["on_forget"].(obj)["sentence"] = "" })
	add("on_forget without a value", Missing, "/on_forget/value", func(m obj) { delete(m["on_forget"].(obj), "value") })
	add("set_status without a state", Missing, "/states", func(m obj) { withLifecycle(m, []any{"set_status"}, []any{}) })
	add("lifecycle without an operation", Missing, "/operations", func(m obj) {
		m["classes"] = []any{"lifecycle"}
	})
	add("a switch without while_off", Missing, "/keys/0/while_off", func(m obj) { delete(key(m, 0), "while_off") })
	add("a switch with an empty while_off", Missing, "/keys/0/while_off", func(m obj) { key(m, 0)["while_off"] = "" })
	add("a limit without a unit", Missing, "/keys/1/unit", func(m obj) { delete(key(m, 1), "unit") })
	add("a limit without enforced_by", Missing, "/keys/1/enforced_by", func(m obj) { delete(key(m, 1), "enforced_by") })
	add("a limit without order", Missing, "/keys/1/order", func(m obj) { delete(key(m, 1), "order") })
	add("a limit whose steps is null", InvalidValue, "/keys/1/steps", func(m obj) { key(m, 1)["steps"] = nil })
	add("a limit whose steps is an object", InvalidValue, "/keys/1/steps", func(m obj) { key(m, 1)["steps"] = obj{} })
	add("a limit whose steps is a string", InvalidValue, "/keys/1/steps", func(m obj) { key(m, 1)["steps"] = "x" })
	add("a limit whose steps holds a null", InvalidValue, "/keys/1/steps/0", func(m obj) { key(m, 1)["steps"] = []any{nil} })
	add("a later step without after", Missing, "/keys/1/steps/1/after", func(m obj) { delete(step(m, 1, 1), "after") })
	add("a reclaim without delete_after", Missing, "/keys/1/steps/1/delete_after", func(m obj) { delete(step(m, 1, 1), "delete_after") })
	add("a step without a sentence", Missing, "/keys/1/steps/0/sentence", func(m obj) { delete(step(m, 1, 0), "sentence") })
	add("a step without does", Missing, "/keys/1/steps/0/does", func(m obj) { delete(step(m, 1, 0), "does") })
	add("a names entry without required", Missing, "/keys/1/names/0/required", func(m obj) {
		withNames(m)
		delete(key(m, 1)["names"].([]any)[0].(obj), "required")
	})
	add("a names entry whose required is null", Missing, "/keys/1/names/0/required", func(m obj) {
		withNames(m)
		key(m, 1)["names"].([]any)[0].(obj)["required"] = nil
	})
	add("an empty names", Missing, "/keys/1/names", func(m obj) {
		withNames(m)
		key(m, 1)["names"] = []any{}
	})

	// A known field or value that another declaration forbids.
	add("operations without the class lifecycle", NotAllowed, "/operations", func(m obj) { m["operations"] = []any{"create"} })
	add("states without the class lifecycle", NotAllowed, "/states", func(m obj) { m["states"] = []any{"archived"} })
	add("before_delete without the class lifecycle", NotAllowed, "/before_delete", func(m obj) { m["before_delete"] = "archived" })
	add("states without set_status", NotAllowed, "/states", func(m obj) { withLifecycle(m, []any{"create"}, []any{"archived"}) })
	add("before_delete without delete among the operations", NotAllowed, "/before_delete", func(m obj) {
		withLifecycle(m, []any{"create", "set_status"}, []any{"archived"})
		m["before_delete"] = "archived"
	})
	add("a person's limit the console counts", NotAllowed, "/keys/2/enforced_by", func(m obj) {
		k := seatsKey()
		k["enforced_by"] = "console"
		m["keys"] = append(m["keys"].([]any), k)
	})
	add("names on a person's key", NotAllowed, "/keys/2/names", func(m obj) {
		withNames(m)
		k := seatsKey()
		k["names"] = []any{obj{"kind": "host", "required": true}}
		m["keys"] = append(m["keys"].([]any), k)
	})
	add("rename on a person's key", NotAllowed, "/keys/2/rename", func(m obj) {
		withNames(m)
		k := seatsKey()
		k["rename"] = true
		m["keys"] = append(m["keys"].([]any), k)
	})
	add("a person's limit through a workspace's key", NotAllowed, "/keys/3/through", func(m obj) {
		k := seatsKey()
		k["through"] = "wikifarm_hosting"
		m["keys"] = append(m["keys"].([]any), hostingKey(), k)
		// The seats key sits at index 3, after the hosting switch at 2.
	})
	add("a limit with while_off", NotAllowed, "/keys/1/while_off", func(m obj) { key(m, 1)["while_off"] = "Nothing stays." })
	add("a through that names a limit", NotAllowed, "/keys/1/through", func(m obj) { key(m, 1)["through"] = "wikifarm_sites" })
	for _, n := range []string{"unit", "enforced_by", "order", "through", "steps", "names", "rename"} {
		n := n
		add("a switch with "+n, NotAllowed, "/keys/0/"+n, func(m obj) {
			if n == "names" || n == "rename" {
				withNames(m)
			}
			switch n {
			case "unit":
				key(m, 0)[n] = "sites"
			case "enforced_by":
				key(m, 0)[n] = "application"
			case "order":
				key(m, 0)[n] = "oldest"
			case "through":
				key(m, 0)[n] = "wikifarm_editing"
			case "steps":
				key(m, 0)[n] = key(m, 1)["steps"]
			case "names":
				key(m, 0)[n] = []any{obj{"kind": "host", "required": true}}
			case "rename":
				key(m, 0)[n] = true
			}
		})
	}
	add("after on the first step", NotAllowed, "/keys/1/steps/0/after", func(m obj) { step(m, 1, 0)["after"] = "86400s" })
	add("delete_after on a restrict step", NotAllowed, "/keys/1/steps/0/delete_after", func(m obj) { step(m, 1, 0)["delete_after"] = "86400s" })
	add("a restrict step after a reclaim", NotAllowed, "/keys/1/steps/1/does", func(m obj) {
		key(m, 1)["steps"] = []any{
			obj{"id": "archived", "does": "reclaim", "delete_after": "2592000s", "sentence": "A site goes offline and is deleted after the delay."},
			obj{"id": "read_only", "does": "restrict", "after": "86400s", "sentence": "A site can no longer be edited."},
		}
	})
	add("names without the class names or lifecycle", NotAllowed, "/keys/1/names", func(m obj) {
		key(m, 1)["names"] = []any{obj{"kind": "host", "required": true}}
	})
	add("names with the class lifecycle only", NotAllowed, "/keys/1/names", func(m obj) {
		withLifecycle(m, []any{"create", "delete"}, []any{})
		key(m, 1)["names"] = []any{obj{"kind": "host", "required": true}}
	})
	add("names with the class names only", NotAllowed, "/keys/1/names", func(m obj) {
		m["classes"] = []any{"names"}
		key(m, 1)["names"] = []any{obj{"kind": "host", "required": true}}
	})
	add("the class names with no key that carries names", NotAllowed, "/classes/0", func(m obj) { m["classes"] = []any{"names"} })
	add("rename true without names", NotAllowed, "/keys/1/rename", func(m obj) { key(m, 1)["rename"] = true })

	// A value that breaks its own form.
	add("a key outside the provider's prefix", InvalidValue, "/keys/1/key", func(m obj) {
		key(m, 1)["key"] = "storage_bytes"
		key(m, 1)["through"] = "wikifarm_editing"
	})
	add("a key with a character outside its set", InvalidValue, "/keys/1/key", func(m obj) { key(m, 1)["key"] = "wikifarm_sites-old" })
	// One character past each length; the manifest is otherwise every name at its length.
	addAt := func(name, field string, mutate func(m obj)) {
		add(name, InvalidValue, field, func(m obj) {
			for k, v := range atTheirLengths() {
				m[k] = v
			}
			mutate(m)
		})
	}
	addAt("a display_name of 256 characters", "/display_name", func(m obj) { m["display_name"] = m["display_name"].(string) + "e" })
	addAt("a key of 101 characters", "/keys/1/key", func(m obj) { key(m, 1)["key"] = key(m, 1)["key"].(string) + "s" })
	addAt("a key's display_name of 256 characters", "/keys/0/display_name", func(m obj) { key(m, 0)["display_name"] = key(m, 0)["display_name"].(string) + "e" })
	addAt("a unit of 51 characters", "/keys/1/unit", func(m obj) { key(m, 1)["unit"] = key(m, 1)["unit"].(string) + "e" })
	add("a display_name holding U+0000", InvalidValue, "/display_name", func(m obj) { m["display_name"] = m["display_name"].(string) + "\u0000" })
	add("a step's sentence holding U+0000", InvalidValue, "/keys/1/steps/0/sentence", func(m obj) {
		step(m, 1, 0)["sentence"] = "\u0000" + step(m, 1, 0)["sentence"].(string)
	})
	add("max_read_back_page of 0", InvalidValue, "/max_read_back_page", func(m obj) { m["max_read_back_page"] = 0 })
	add("max_read_back_page as a string", InvalidValue, "/max_read_back_page", func(m obj) { m["max_read_back_page"] = "500" })
	addText := func(name, problem, field string, mutate func(text string) string) {
		b, err := json.Marshal(base())
		if err != nil {
			panic(err)
		}
		text := mutate(string(b))
		if text == string(b) {
			panic("the vector " + name + " changes nothing")
		}
		f.Refused = append(f.Refused, refusedManifest{Name: name, ManifestText: text, Problem: problem, Field: field})
	}
	// The spellings a JSON parser does not keep. A manifest is read from its bytes
	// as written (spec/manifest.md), and the repeat is named by `field`.
	addText("a member given twice", Duplicate, "/provider", func(t string) string {
		return `{"provider":` + string(mustJSON(base()["provider"])) + `,` + t[1:]
	})
	addText("max_read_back_page with an exponent", InvalidValue, "/max_read_back_page", func(t string) string {
		return strings.Replace(t, `"max_read_back_page":500`, `"max_read_back_page":5e2`, 1)
	})
	addText("max_read_back_page with a fraction", InvalidValue, "/max_read_back_page", func(t string) string {
		return strings.Replace(t, `"max_read_back_page":500`, `"max_read_back_page":500.0`, 1)
	})
	add("a provider outside its form", InvalidValue, "/provider", func(m obj) { m["provider"] = "Wiki-Farm" })
	for _, id := range []string{"keep", "null", "undefined", "constructor", "Read_Only", "1st", "read-only", strings.Repeat("a", 65)} {
		id := id
		name := id
		if len(id) > 20 {
			name = "65 bytes"
		}
		add("a step id of "+name, InvalidValue, "/keys/1/steps/0/id", func(m obj) { step(m, 1, 0)["id"] = id })
	}
	add("a step length of 0", InvalidValue, "/keys/1/steps/1/after", func(m obj) { step(m, 1, 1)["after"] = "0s" })
	add("a delete_after of 0", InvalidValue, "/keys/1/steps/1/delete_after", func(m obj) { step(m, 1, 1)["delete_after"] = "0s" })
	add("a step length without the unit", InvalidValue, "/keys/1/steps/1/after", func(m obj) { step(m, 1, 1)["after"] = "2592000" })
	return f
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
