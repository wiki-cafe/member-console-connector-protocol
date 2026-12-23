<!-- SPDX-License-Identifier: Community-Spec-1.0 -->

# The manifest

A manifest is the one message in which a connector declares what it offers: its
version, its provider, the keys it can carry out, how it forgets, and the optional
classes it implements. `sample-manifest.json` is a complete manifest, and
`vectors/0.1/manifest/` holds manifests a console reads and manifests it refuses. The
key words MUST, MUST NOT, SHOULD and MAY are used as RFC 2119 and RFC 8174 use them.

A connector announces its manifest as the `manifest` member of an `announce` message,
and sends it as `manifest` in its pairing exchange (`transports.md`, `pairing.md`).
Field names are snake_case and no other spelling is read (`json-spelling.md`), durations are Protobuf Durations
written as decimal seconds with an `s`, and every closed list below is a list of
strings.

## The members

A manifest carries `protocol_version`, `provider`, `display_name`, `classes`,
`max_read_back_page`, `identity`, `keys` and `on_forget`, and, only with the class
`lifecycle`, `operations`, `states` and, where it names one, `before_delete`. Every
member but `operations`, `states` and `before_delete` is present, `classes` and
`identity` as empty lists when they hold nothing, and `keys` lists at least one key.

| Member | Holds |
| --- | --- |
| `protocol_version` | the version the declarations are written in, `"major.minor"` (`versions.md`) |
| `provider` | the provider key, matching `^[a-z0-9]+$`, and the provider of the connection the manifest is announced on |
| `display_name` | the provider's label, shown to operators and members |
| `classes` | the optional classes the connector implements |
| `max_read_back_page` | the largest read-back page it serves, a whole number of 1 or more, a JSON number |
| `identity` | the identity items it links a person's account by, possibly none |
| `keys` | the keys it declares |
| `on_forget` | what a forget does, once |
| `operations`, `states`, `before_delete` | with `lifecycle` only |

A manifest that names a provider other than the provider of the connection it is
announced on is refused.

```json
{
  "protocol_version": "0.1",
  "provider": "wikifarm",
  "display_name": "Wiki farm",
  "classes": ["lifecycle"],
  "max_read_back_page": 500,
  "identity": ["email"],
  "keys": [
    {"key": "wikifarm_editing", "display_name": "Editing", "recipient": "person", "kind": "switch", "while_off": "The person's sites stay online and read-only."}
  ],
  "on_forget": {"value": "detach", "sentence": "The account and what other people can reach in it stay without the person's name and email address, and what only the person could reach is deleted."},
  "operations": ["create", "delete"],
  "states": []
}
```

### Lengths

| Member | At most |
| --- | --- |
| the manifest's `display_name` | 255 characters |
| a key's `key` | 100 characters |
| a key's `display_name` | 255 characters |
| a limit's `unit` | 50 characters |

A character is a Unicode code point, not a byte. A key's `key` is the provider key,
`_`, and then one or more lowercase ASCII letters, digits and `_`. A manifest with a
member longer than its length, or a key with a character outside that set, is refused
with the problem `invalid_value` at the member's pointer, such as `/keys/1/unit`.

No string of a manifest holds the character U+0000. A manifest with a string that holds
it is refused with the problem `invalid_value` at the string's pointer, such as
`/keys/1/steps/0/sentence`.

### The closed lists

| Where | Values |
| --- | --- |
| `classes` | `reports`, `lifecycle`, `usage`, `names`, `regions`, `sign_on`, `observe_only`, `adoption` |
| `identity` | `email`, `oidc_subject` |
| a key's `recipient` | `person`, `workspace` |
| a key's `kind` | `switch`, `limit` |
| a key's `enforced_by` | `console`, `application` |
| a key's `order` | `least_recently_used`, `newest`, `oldest`, `everything` |
| a step's `does` | `restrict`, `reclaim` |
| a `names` entry's `kind` | `host`, `domain` |
| `on_forget.value` | `delete`, `detach`, `unlink` |
| `operations` | `create`, `set_status`, `delete` |
| the `problem` of a refusal | `unsupported_version`, `unknown_field`, `unknown_value`, `missing`, `not_allowed`, `duplicate`, `invalid_value` |

A value outside its list is a value the console refuses. `allowance` and `balance` are
reserved as key kinds for later versions, and a manifest that names one is refused. A
forget is not a class, because every connector carries it out. The `states` are the
application's own words and no closed list.

## The classes

`classes` lists the optional classes. A connector with no optional class declares
`"classes": []`, and the minimum connector (`obligations.md`) needs none. A console asks
a connector only for what it declared: it sends no request of a class the connector did
not list, and a request of an undeclared class that reaches a connector is a protocol
error. In this version the console acts on none of the classes. A manifest that lists a
class twice or a name outside the list is refused. Until a console pairs observers, it
refuses to approve a manifest that declares `observe_only`; the manifest stays staged
and the page names the class.

The class `lifecycle` carries:

- `operations`, a list of `create`, `set_status` and `delete`, with at least one, none
  twice;
- `states`, the non-`active` states the connector supports, non-empty exactly when
  `operations` holds `set_status`, none twice;
- optionally `before_delete`, naming one of `states` in which the thing still exists
  and nothing of its content shows at any of its names, and from which a `set_status`
  to `active` brings it back whole. A manifest whose `before_delete` names a state that
  `states` does not hold, or whose `operations` do not hold both `set_status` and
  `delete`, is refused.

A manifest that carries `operations`, `states` or `before_delete` without the class
`lifecycle`, or that lists `list` or `describe`, is refused: the read-back is the
connector's `list`, and every connector has one without declaring it.

## The keys

Each entry of `keys` carries `key`, `display_name`, `recipient` and `kind`.

- `key` is prefixed `<provider>_`, holds only the characters given under "Lengths",
  and is unique in the manifest. A key outside the provider's prefix is refused.
- `recipient` is the holder the key is delivered to through the connection: `person`
  or `workspace`. A workspace's record names none of its people: who may enter what a
  workspace holds is managed in the application.
- `kind` is `switch`, a key that is on or off, or `limit`, a whole number of zero or
  more, which no console approves at 0.1 ("Staging and approval").
- A `limit` carries `unit`, a short word the console shows beside its numbers, and a
  `switch` carries none.
- A `switch` carries `while_off`, one sentence saying what the recipient made public or
  shared stays reachable while the switch is off, or that nothing does. A `limit`
  carries none. The console shows a switch's `while_off` at approval, to a member
  before they buy, cancel or downgrade a plan that funds the switch, and on each
  cut-off confirmation.
- A manifest carries no unlimited value and no default value for a key.
- A key of recipient `person` that is a `limit` declares `enforced_by` `application`,
  because an acquire names a workspace. A key of recipient `person` carries no `names`
  and no `rename`, and a person's limit whose `through` names a key of recipient
  `workspace` is refused.

### A limited key's declarations

A key of kind `limit` carries `enforced_by` and `order`, `steps` unless it declares no
step (see "The steps"), and, where its things are reached only through a switch of the
same manifest, `through`. A key of kind `switch` carries none of them: it declares no
word and no steps, and an on/off key that goes off ends its use at once.

- `enforced_by` is `console`, when the connector asks the console to lease each unit of
  use, or `application`, when the application enforces the limit it receives in the
  record and reports absolute usage.
- `order` is the order in which the connector restricts things when a record requires
  it. `least_recently_used`, `newest` and `oldest` restrict things one by one.
  `everything` means everything the holder has: a step that does `restrict` restricts
  the holder's things together, so nothing is in use while the holder holds more than
  its limit, and room opens for them only when the whole holding fits within the
  limit. No record names a thing.
- `through` names a key of kind `switch` declared in the same manifest, and a limit's
  steps are judged with that access on. A `through` that names a limit, or a key the
  manifest does not declare, is refused.

### The steps

`steps` is a list, in the order the steps apply. A limit with no steps restricts
nothing that exists: its connector refuses new use on every path it gates, reports what
is held, and carries out switches, deletions and forgets as for any key. A thing its
holder comes to hold by a path the connector cannot gate stays in use. A key whose only
lever is its number declares no step, not a step with the order `everything`.

A limit with no steps leaves `steps` out or writes it as an empty list, and the two mean
the same. A `steps` written as `null` is neither, and is refused with the problem
`invalid_value` at its pointer, such as `/keys/1/steps`. Every limit entry of a key
with no steps carries `keep`, and no clock counts for it.

Each step carries `id`, `does` and `sentence`.

- `does` is `restrict` or `reclaim`. Any number of steps that do `restrict` come first,
  and at most one step that does `reclaim`, always the last.
- Every step but the first carries `after`, the application's proposed length of time
  after the step before.
- A step that does `reclaim` carries `delete_after`, the proposed length of time before
  its connector destroys what it took, and its sentence says how the holder gets a thing
  back until then. Neither field appears anywhere else.
- Each length is a Protobuf Duration above 0, such as `"2592000s"`. The manifest fixes
  no unit and no minimum; the lengths are the application's proposals, and the record's
  `delete_after` is at least 30 days (`limit-entry.md`).
- `sentence` is one sentence saying what the step means in the application and how it
  comes back.
- `id` is 1 to 64 bytes of lowercase ASCII letters, digits and `_`, begins with a
  letter, is never `keep`, `null`, `undefined` or `constructor`, and is compared byte for
  byte. A manifest that declares an identifier twice for a key is refused.
- A `restrict` step leaves each thing readable and deletable by its holder and brings it
  back as room opens. A state that cannot do that is declared as a `reclaim`.

```json
{"key": "wikifarm_sites", "display_name": "Sites", "recipient": "workspace", "kind": "limit", "unit": "sites",
 "enforced_by": "application", "order": "least_recently_used", "through": "wikifarm_editing",
 "steps": [
   {"id": "read_only", "does": "restrict", "sentence": "A site stays online and can no longer be edited."},
   {"id": "archived", "does": "reclaim", "after": "2592000s", "delete_after": "2592000s",
    "sentence": "A site goes offline and is deleted after the delay unless the holder restores it."}
 ]}
```

A manifest with a `reclaim` before a `restrict`, two `reclaim` steps, a later step
without `after`, a `reclaim` without `delete_after`, a `restrict` with one, an
identifier that is not allowed, or a length of `0s`, is refused.

### The names a key's things take

A key of kind `limit` whose things take names carries `names`, a list of one or two
entries, each with `kind` and `required`.

- `kind` is `host`, a name at which the thing is reached, or `domain`, a name the thing
  uses without being reached at it, such as a mail domain. No kind appears twice.
- `required` is present, `true` or `false`, saying whether every thing of the key takes a
  name of that kind. It has explicit presence: a `false` is written and is not a zero
  value the console refuses, and an entry whose `required` is absent or `null` is
  refused.
- A key that carries no `names` makes things that take no name. A key MAY carry
  `rename`, a boolean, and only `"rename": true` offers a move. `rename` on a key
  without `names` is refused.
- A manifest that carries `names` on a key while `classes` lacks `names` or
  `lifecycle`, whose `classes` hold `names` while no key carries `names`, or that
  carries `names` or `rename` on a key of kind `switch`, is refused.
- The manifest says nothing about where a name comes from. In this version the console
  stores the declaration and acts on none of it.

## The forget

`on_forget` carries `value` and `sentence`. The value governs the accounts the connection
made (`obligations.md`, "Linking an account to a recipient"):

- `delete`: the connector deletes each such account and what the application holds in
  the person's name, whichever limit counts it;
- `detach`: each such account stays, with every way into it closed, without the
  person's identity and personal data, and with what other people can reach in it or
  could before the connection closed it to them. What only the person reached, such as
  files, a mailbox or private repositories, is deleted;
- `unlink`: the connection makes no account, as where its switch gives a group's
  membership.

Under every value, any other account, one an operator gave and one whose note of who
made it was lost included, is the person's own. The connector lifts the connection's
locks on it, ends every membership, seat and role the connection gave, deletes what the
connector itself made there, and leaves the rest, except as the paragraph on an
administrator's account, below, says.

A forget deletes nothing that is shared with other accounts that can change it, such as
a committee's folder or a team's wiki, whichever limit counts it: where the application
would delete it with the account, the connector first gives it to one of them. What the
person wrote into a space other people share stays without the person, unless the
sentence says otherwise.

An account the connection made that is an administrator's (`obligations.md`, "An
administrator's account, and the connector's own") is changed by no value until a
person has taken the role off it or deleted it, and the forget is
answered then. An administrator's account that is the person's own keeps anything the
connection gave it whose end would close a way into it until a person has taken the role
off it, ended that thing or deleted the account, and the forget is answered then.

`sentence` is one sentence saying what the application keeps and what it deletes, and
naming any time during which the application can still restore what was deleted. A
missing or empty sentence is refused. The declaration is shown at approval and to the
operator who confirms an erasure. Both also say that accounts this connection did not
make stay with the person, which under `unlink` is every account. The page that
confirms the erasure adds that such an account opens again where this connection had
closed it.

## The identity items

`identity` lists the items a connector links a person's account by, from the list
`email` and `oidc_subject`, each at most once. A console refuses an item outside the
list, with the problem `unknown_value` and the `field` `/identity/0` for the first, and
a repeat, with the problem `duplicate` and the `field` naming it, such as `/identity/1`.

`oidc_subject` carries `iss` and `sub` as the console's issuer gave them to the
console's client. A connector declares it only where its application signs in through
that issuer and receives the same `sub`, under a public subject type or a pairwise one
for a sector both clients share; otherwise it declares `email` or nothing. OpenID
Connect Core 1.0 defines the types:

> "A Subject Identifier is a locally unique and never reassigned identifier within the Issuer for the End-User, which is intended to be consumed by the Client." (OpenID Connect Core 1.0, section 8)

A connector finds an account by either item only in a field `obligations.md` allows ("The
field an identity is found in"). A console sends as `email` only an address the person
proved to it, such as one its issuer gives with `email_verified` `true`, other than the
reserved person's address (`reservations.md`), and a record for a person whose address it
has not proved carries no `email`.

A record for a person carries the items the approved manifest declares, `email` only as
the paragraph above allows, and no other (`personal-data.md`).

## What a console refuses

A console refuses a manifest that holds a field it does not know at any depth, a value
outside its list in a field whose values come from a closed list, a `protocol_version`
above the versions it speaks, a missing or zero value where a field is required, a
number below its minimum, a `max_read_back_page` of 0 or less, a `classes` list that
holds a name outside the list or a name twice, a member longer than its length, a
string that holds U+0000, and every fault named above. It decodes a manifest strictly
even where its transport's decoder discards unknown fields, and a manifest is read
under the snake_case names only, so `displayName` is a field it does not know
(`json-spelling.md`).

A refused announcement stages nothing, leaves the approved manifest and any staged
manifest as they were, and is answered with a signed answer that carries `problem` and
`field` and never the value the connector sent. A pull connector's `pair` is refused the
same way by a `pair_result` whose outcome is `refused`. Under push, a manifest refused in
a `paired` answer is shown with its `problem` and `field` on the pairing page, and the
operator pairs with a new code once the connector's manifest changes.

### The problem classes

`problem` is one of:

| `problem` | Meaning |
| --- | --- |
| `unsupported_version` | the console does not speak the manifest's `protocol_version` |
| `unknown_field` | the version does not define the field, or the field is written under its lowerCamelCase name |
| `unknown_value` | a value outside its closed list, or a `through` or `before_delete` that names something the manifest does not declare |
| `missing` | a required field absent, `null` or empty, whether the version or another declaration requires it |
| `not_allowed` | a known field or value that another declaration, the connection, or another connection forbids in that place, such as a provider the console already has, whether a connection holds it or not |
| `duplicate` | a value repeated where values must be unique, `identity`, `operations` and `states` included, or a member given twice in one object that the version defines; `field` names the repeat |
| `invalid_value` | a value that breaks its own form: its grammar, its prefix, its length, its characters, its JSON type (a `max_read_back_page` written as a string, say) or its minimum |

A connector reads a class it does not know as a refusal it cannot correct by itself: it
shows `problem` and `field`, and announces again only after its manifest changes or after
it restarts (`versions.md`). The list's reserved test value is the one every closed list
reserves (`reservations.md`).

### The `field` pointer

`field` is an RFC 6901 JSON Pointer into the manifest, built only from field names the
version defines and list indices from 0, such as `/keys/1/steps/0/after`. RFC 6901
defines the syntax:

> "A JSON Pointer is a Unicode string (see [RFC4627], Section 3) containing a sequence of zero or more reference tokens, each prefixed by a '/' (%x2F) character." (RFC 6901, section 3)

- For an unknown field, `field` names the object that holds the field: the manifest's
  first key object that carries a field `colour` is refused with `unknown_field` and the
  `field` `/keys/0`.
- With `unsupported_version`, the `field` is `/protocol_version` and the answer also
  carries `versions`, the versions the console speaks (`versions.md`). The console checks
  the version first. Where there are other faults it names one, and a connector relies on
  no order among them. A refusal over the version costs no pairing attempt.
- The empty string names the whole manifest, and is written whenever `problem` is
  (`json-spelling.md`).

## Staging and approval

A console holds, for each connection, the approved manifest and at most one staged
manifest.

- A manifest the console reads whole and that differs from the approved one is staged
  and replaces any staged one. One equal to the approved manifest withdraws a staged
  one and is answered `unchanged`. One that waits for approval, staged now or before,
  is answered `staged`.
- The connection keeps acting on the approved manifest until an operator approves the
  staged one: the records it sends list the keys of the approved manifest's key list for
  the holder's kind, and no other. A connection with no approved manifest has no key
  list and receives no record. A first manifest on a paired connection waits for
  approval.
- While a staged manifest changes `on_forget`, value or sentence, the console neither
  pushes nor serves that connection a forget, and shows the operator that forgets wait
  for the approval.
- A console never judges an approved manifest again, so a console that later speaks
  fewer versions keeps the connection on what was approved.
- An operator's approval makes the staged manifest the approved one and registers the
  provider's operations, states and keys. Every approval changes the key list the
  records are built from, so every record lists the keys the new list names, and a
  record whose content the approval does not change keeps its generation.
- The approval page shows the manifest's version, `display_name` and classes, each
  key's name, holder and kind and a switch's `while_off`, and `on_forget` with its
  sentence. For a change it also shows each key added, each key left out, each key whose
  holder, kind or `while_off` changed, `on_forget` where its value or sentence changed,
  and, for each key left out, the number of recipients whose record at the connection
  holds it.
- On a connection that speaks 0.1, a console refuses approval of a manifest that
  declares a key of kind `limit`, because no console has run the rules on limits
  (`versions.md`, "Below 1.0"). The manifest stays staged and the page names each such
  key, and every record an outside connector receives carries entries of kind `switch`
  only.

## The probe

Approval runs the console's probe against the connection before the approval takes
effect, and a manifest is approved only when the probe passes. The probe sends only to
the recipients this specification reserves for tests (`reservations.md`), so it moves
nothing a member holds. A failed probe leaves the manifest staged and shows the case
that failed.

The cases for a switch key are:

1. a switch pushed on reads back held, and a record that omits it reads back not held;
2. an entry with `granted` absent, and then `null`, reads back off with `granted`
   present;
3. a record that carries the reserved test field is applied with the field discarded.

The probe's cases for a limited key come with the version whose consoles first approve
one. The probe runs again at each approval, and each probe sends generations above the
highest an earlier run sent the reserved recipients on the connection, so the connector
does not answer it `stale`. A connector that keeps an old grant, or that refuses the
reserved field, fails.
