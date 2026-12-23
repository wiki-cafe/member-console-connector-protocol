<!-- SPDX-License-Identifier: Community-Spec-1.0 -->

# The limit entry

No console approves a limited key at 0.1 (`manifest.md`, "Staging and approval"),
and the version whose consoles first approve one may change any rule on limits
(`versions.md`, "Below 1.0").

A record lists its keys as entries. Every entry carries `kind`, which is `switch`
for an on/off key and `limit` for a limited key. `allowance` and `balance` are
reserved as entry kinds for later versions, and no version before one that
defines them sends either. A connector that meets an entry whose `kind` is absent,
empty, `null` or unknown applies nothing of that record and answers with an error.

## A switch entry

A switch entry carries `kind`, `key` and `granted`, and nothing else: no `limit`,
`over_limit`, `step`, `delete_after` or `coming_steps`. An absent or `null`
`granted` reads off.

```json
{"kind": "switch", "key": "wikifarm_editing", "granted": true}
```

## A limit entry

A limit entry carries `kind`, `key`, a `limit` of 0 or more, `over_limit`, and
`step` exactly when `over_limit` is `step`. It carries no `granted`. It also
carries, where they apply, `delete_after` and `coming_steps`.

```json
{"kind": "limit", "key": "wikifarm_sites", "limit": "1", "over_limit": "keep", "delete_after": "2592000s"}
{"kind": "limit", "key": "wikifarm_sites", "limit": "1", "over_limit": "step", "step": "read_only", "delete_after": "2592000s"}
```

A `limit` that is absent, `null` or below 0 reads as a limit of 0 with no step.
A limit of 0 is written as `"limit": "0"`.

## The word and the step

`over_limit` holds only the console's words. In this version they are:

- `keep`, meaning no step; and
- `step`, meaning that the step named in `step` is to be applied.

`step` holds, beside the word `step` and only there, the id of the step to apply as
its key declared it. A later version that adds a word carries that word's data in
a field of its own, never in `step`.

A connector applies the named step only when the word is `step` and its key
declares that id. It applies no step:

- on `keep`;
- on an absent, empty or `null` word;
- on a word it does not know;
- under `step` with an absent, empty, `null` or undeclared id.

A connector never refuses a record because the two fields disagree. A record whose
limit entry carries `keep` with a `step` is applied: the connector applies no step
and applies every other entry.

### The step id

A step id is 1 to 64 bytes of lowercase ASCII letters, digits and `_`, begins with
a letter, is never `keep`, `null`, `undefined` or `constructor`, and is compared
byte for byte. The console refuses a manifest that declares an id outside this
grammar.

## The length before destruction

Every limit entry of a key whose steps end in a `reclaim` carries `delete_after`,
the length before destruction that the console holds for that key, a duration of at
least 30 days, under any word. `keep` carries it too.

Under a step that does `reclaim`, a connector that reads `delete_after` as absent,
or as not above 0 (`"0s"` included), applies no step and destroys nothing. A step
that does `restrict` does not depend on it.

## The coming steps

While its holder's clock counts or is paused, a limit entry carries
`coming_steps`: one element for each step still to come, in the order of the key's
declared steps, each with `id`, the step's id, and `starts_at`, the moment the step
is due. While the clock is paused each element carries its `id` and no
`starts_at`. An entry with no step to come carries no `coming_steps`. No change brings
forward a date the console has shown.

```json
{"id": "archived", "starts_at": "2027-03-01T00:00:00Z"}
{"id": "archived"}
```

A date is never a trigger: a connector acts on the word and the step it is given
and never on a date in `coming_steps`.
