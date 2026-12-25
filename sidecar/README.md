# The sidecar

`membcons-sidecar` carries the connector protocol for an application that cannot
serve it itself. It pairs with the console, signs and verifies every message, speaks
both transports, keeps the generation store, answers the read-back and carries out the
full read. The connector's own code, a program the author writes in any language, exchanges
plain JSON with it on the loopback interface and imports no signing or Protobuf code.

An author needs no Go toolchain: each `sidecar/vX.Y.Z` release attaches the program for
Linux and macOS on amd64 and arm64 and for Windows on amd64, named
`membcons-sidecar_<os>_<arch>` (`.exe` on Windows). The sidecar passes the conformance
suite's core (the root README's "The core and the command line") on each transport as a
connector whose own code does only what this page describes; `go test ./...` in this
directory runs the suite against it, with the test doubles in `internal/gate/`, which
are not a template for a connector's code (see "The gate's test doubles").

## What the connector's code does

The code writes a manifest file in the version the sidecar's build supports, as
`spec/manifest.md` says (`spec/sample-manifest.json` is a complete one), and replaces it
by writing a new file beside it and renaming that over it (a file written in place can be
read while it is empty). It serves three paths on the loopback address given by
`--connector`. Under push it also calls the sidecar's local interface on `--listen` for a
push code, which the operator enters in the console. The author passes the transport as
`--transport`: start with `pull`, which needs no address or certificate of the connector's
own, and use `push` only when the console can call an https address of it (the root README's
"Writing a connector", step 1). Every request and answer is JSON, every 64-bit number in it
is a JSON string, as on the wire, and a count the application does not know is left out,
never `0`.

| Call | Path | Body | Answer |
| --- | --- | --- | --- |
| the sidecar posts a record | `POST <connector>/records` | `recipient` (`kind`, `id` and, for a workspace, `organization_id`), `generation`, `entitlements` with an entry for each key the record lists and an off entry for each key an earlier record for that kind of holder listed and this one omits, and for a person the identity items the manifest declares (`email`, absent when the console has not proved the address; `oidc_subject` as `iss` and `sub`) | `outcome` (`applied`, `failed`, `unlinked` or `linked_elsewhere`) and, per entry, the counts the code knows |
| the sidecar asks what is held | `POST <connector>/counts` | `recipient` and `entitlements` naming the keys | the same shape with the counts the code knows |
| the sidecar forgets a recipient | `POST <connector>/forget` | `recipient` | `{"outcome": "forgotten"}` once the code has finished |
| the code asks for a push code | `POST /pairing` on `--listen` | none | the code, see below |
| the code or an operator asks how the pairing stands | `GET /pairing` on `--listen` | none | the same without the code |

A record reaches the code whole, one recipient at a time, in one call. The same generation
is posted again whenever the console sends the record again: until it is delivered
(`spec/transports.md`, "When a record is delivered"), and in every full read, which follows
each pairing (the one after a lost store included) and, under pull, a `position_lost`. The
code must make nothing twice. No field of the signed envelope reaches it in the body, and
the sidecar stores a generation as carried out only when the code answered `applied`. A
record for one of the two recipients the specification reserves for tests, a person and a
workspace (`spec/reservations.md`), is carried out in the sidecar's own store and never
posted. The sidecar never asks for an optional class the manifest does not declare.

`spec/obligations.md`, "What `applied` covers, and the other answers", says when the code
may answer `applied` and when it gives each other answer. A record that turns a switch off
must end what the recipient holds through it and leave no other way in; for an
administrator's account, the code leaves an entry whose carrying out would end a way in, and
a switch whose going off ends no way in still goes off (`spec/obligations.md`, "An
administrator's account, and the connector's own"). A record that turns it on again must
give the recipient's own sign-in back without an administrator ("A switch entry"); the
conformance suite tries both. The code's own documentation names the ways in it closes, and
the code refuses to start where it can tell that one it cannot close is turned on.

The local interface listens on `127.0.0.1` and `::1` only. `--listen` and `--connector`
refuse any address that is not a loopback address. Nothing in a call shows that the sidecar
made it: whoever reaches the `--connector` address can post a forget to the code, and
whoever reaches `--listen` can have a push code by `POST /pairing`. `GET /pairing` never
shows the code, so that a program on the machine that fetches any address for a visitor,
such as a proxy, hands none out; a request with an `Origin`, or whose `Host` is neither a
loopback address nor `localhost`, is refused. Run both where no other user or program can
reach them.

## The three calls to the connector's code

Each call is a `POST` with `Content-Type: application/json`, and the code answers HTTP
status 200 with `Content-Type: application/json` and a body of at most 1 MiB. The sidecar
follows no redirect and gives up on a call after 30 seconds. A call it gave up on may still
be running in the code, so the code carries out one call at a time for a recipient: while an
earlier one runs, `/records` and `/forget` change nothing and answer HTTP 503 at once. The
lock that tells it so ends with the process that holds it. Under push the console's own
bound is shorter: each call the console makes to the sidecar, an `apply` or a `read_back`
page, is bounded by the push timeout, ten seconds unless an operator set another
(`spec/transports.md`, "Under push, the console calls a path per operation"), and the
sidecar's calls to the code happen inside that one call. A read-back page calls `/counts`
once for each recipient it lists, one after another, so the code keeps `/counts` fast, or
declares a small `max_read_back_page` in its manifest (`spec/manifest.md`), so that a page
of calls fits in the push timeout. Under pull the conformance suite waits 15 seconds for a
page. Each body is a message of the protocol, written as
`spec/json-spelling.md` says: snake_case names, every 64-bit integer (a `generation`, a
`limit`, a count) a JSON string, a time as `"2027-03-01T00:00:00Z"`, a duration as
`"2592000s"`, and a `granted` written `false` and a count written `"0"` whenever they
apply. The body holds none of the signed envelope (`protocol_version`, `connection_id`,
`op`, `in_reply_to`), and the sidecar reads none of it back, so the code writes none. Every
call names the connection in the request header `Membcons-Connection-Id`, the identifier the
sidecar was paired to; a mark that locks a password names the connection by it
(`spec/obligations.md`, "A switch entry"), and never by a name the code made up, which would
be lost with its store, after which the code could lift none of its marks.
The definitions are in `proto/membcons/connector/v0_1/`.

A sidecar that gives up on a call, after those 30 seconds or because it was stopped, may
then post a newer record while the older one still waits in the code, so the code takes the
recipient's lock as soon as a call arrives and changes nothing for a call whose HTTP request
the sidecar has given up (in Go, `r.Context()` is done). That is not the connection
`Membcons-Connection-Id` names: a new value there means that the sidecar was paired to a new
connection. Its calls are carried out, and the links the code made under the former one do
not hold for it.

### `POST /records`

The body is a `Record` (`shared.proto`): `recipient`, `generation`, `entitlements` and, for
a person, the identity items the approved manifest declares, `email`, absent when the
console has not proved the address, and `oidc_subject` (as `iss` and `sub`). It carries no
`content_hash`. In the examples that follow, the manifest is `spec/sample-manifest.json`
with the key `wikifarm_sites` of `spec/manifest.md` added; that key is declared for a
workspace, so a person's record never lists it. No console approves a limited key at 0.1
(`spec/manifest.md`, "Staging and approval"), so the examples with a limit show the form
alone. An entry of `entitlements` is an `Entry`:

| Entry | Members |
| --- | --- |
| a switch | `kind` `"switch"`, `key`, `granted` |
| a limit | `kind` `"limit"`, `key`, `limit`, `over_limit` (`"keep"` or `"step"`), `step` only when a step applies, `delete_after` with it when the key's steps end in a `reclaim`, `coming_steps` (each with `id` and, unless the clock is paused, `starts_at`) while the holder's clock counts or is paused |

The sidecar has already read each entry as `spec/limit-entry.md` says, so the code does not
repeat that reading: it applies what it is given. A limit that was absent or below 0 in the
console's record arrives as `"limit": "0"` with `"over_limit": "keep"`, and a switch always
carries `granted`. `over_limit` is `"step"`, with `step` naming the step, only when the
key's manifest declares that step and, for a `reclaim`, `delete_after` is above 0;
otherwise it is `"keep"` and no step is named. `delete_after` is the console's length
before destruction, a duration.

<!-- example: records-person -->
```json
{
  "recipient": {"kind": "person", "id": "q7Jx2mVtR-9sLbK4wNcY8A"},
  "generation": "7",
  "email": "member@example.org",
  "entitlements": [
    {"kind": "switch", "key": "wikifarm_editing", "granted": true}
  ]
}
```

<!-- example: records-workspace -->
```json
{
  "recipient": {"kind": "workspace", "id": "H3pZ_d6FkQ1uTgW5rEoS0M", "organization_id": "mB8yXv4LhN2aCj7fRtPe9w"},
  "generation": "3",
  "entitlements": [
    {"kind": "limit", "key": "wikifarm_sites", "limit": "3", "over_limit": "step", "step": "read_only", "delete_after": "2592000s", "coming_steps": [{"id": "archived", "starts_at": "2027-03-01T00:00:00Z"}]}
  ]
}
```

The answer is an `ApplyResult` (`operations.proto`), and the code writes only `outcome`,
`next_action` and `entitlements`. It writes no `applied_generation`, `begun_generation`,
`applied_content_hash`, `recipient`, `in_reply_to` or other envelope member: the sidecar
decides the generations from its own store and ignores any it is given. The answer holds
an entry for each key of the record as it was posted, the off entries the sidecar added
included, and for no other key.

- `outcome` is `applied`, `failed`, `unlinked` or `linked_elsewhere`. Any other value,
  `stale`, `conflict` and `forgotten` included, is not believed: the sidecar answers the
  console `failed`.
- `next_action` is read on an `unlinked` answer alone, and the code writes none in this
  version: the sidecar passes on what the code writes, and the conformance suite fails an
  `unlinked` answer that carries one.
- `entitlements` has one `ReportedEntry` for each entry of the posted record, the off
  entries the sidecar added included. Its members are `key`; for a switch `granted`; for a limit `limit`, `held`,
  `restricted`, `locked`, `before_delete` and `moved`. `moved` counts what the code moved
  while carrying this record out, and only this answer carries it. The counts and what
  each one counts are in `spec/obligations.md`, "The counts every answer and read-back
  carries". A member the code does not know is left out and never written `"0"` or
  `false`: the sidecar passes on an absent count as absent.

<!-- example: applied-person -->
```json
{
  "outcome": "applied",
  "entitlements": [
    {"key": "wikifarm_editing", "granted": true}
  ]
}
```

<!-- example: applied-workspace -->
```json
{
  "outcome": "applied",
  "entitlements": [
    {"key": "wikifarm_sites", "limit": "3", "held": "5", "restricted": "2", "locked": "0", "before_delete": "0", "moved": "2"}
  ]
}
```

<!-- example: unlinked -->
```json
{"outcome": "unlinked"}
```

A record whose entries the code did not all carry out is answered `failed`, with the counts
the application holds in `entitlements` where the code can read them. For an administrator's
account, the code leaves an entry whose carrying out would end a way in, mark a secret or
delete the account, carries out the record's other entries and answers `failed`, and the
link and its note stay; a switch whose going off ends no way in, such as a group's
membership, still goes off (`spec/obligations.md`, "An administrator's account, and the
connector's own"). A request that was sent counts as handed to the code, whatever came back:
an HTTP status other than 200, a body that does not read, an outcome the code may not give,
or no answer within the time. The sidecar then answers the console `failed`, and a record
with an older generation that arrives next is answered `stale`.

### `POST /counts`

The body is a `ReadBackItem` (`operations.proto`) with the `recipient` and, in
`entitlements`, one object for each key the sidecar holds for it, each naming only `key`.
The sidecar sends no `applied_generation` or `begun_generation` in it.
The answer is a `ReadBackItem` too, and the code writes only `entitlements`, in the form of
the answer above without `moved`, which the sidecar drops from a read-back. The code
reports what the application holds for each key at that moment, read from the application,
the code's own mark or note there included, and never from the code's own store: an answer
that comes from the code's own state still says a switch is off after an administrator has
let the person in again. A switch that closes ways in reads off only as
`spec/obligations.md`, "A switch entry", says: while what the code closes them with is in
place and every way in its documentation names for the switch is closed. A switch of a
recipient with no linked account reads off.

<!-- example: counts-request -->
```json
{
  "recipient": {"kind": "workspace", "id": "H3pZ_d6FkQ1uTgW5rEoS0M", "organization_id": "mB8yXv4LhN2aCj7fRtPe9w"},
  "entitlements": [{"key": "wikifarm_sites"}]
}
```

<!-- example: counts-answer -->
```json
{
  "entitlements": [
    {"key": "wikifarm_sites", "limit": "3", "held": "5", "restricted": "2", "locked": "0", "before_delete": "0"}
  ]
}
```

### `POST /forget`

The body is a `Forget` (`operations.proto`) with the `recipient` alone, a person. A console
of this version forgets no workspace, but the conformance suite sends such a forget, and the
code carries it out as for a person. The answer is a `ForgetResult` whose `outcome` is
`"forgotten"`, written once the code has done what the manifest's `on_forget` value requires
(`spec/obligations.md`, "A forget, and what each side keeps"). Any other answer, and any
error, leaves the forget unanswered and the console sends it again, so the code carries it
out again each time. For an administrator's account the connection made, the code answers
each forget with anything but `forgotten`, an HTTP 503 for one, until the role is gone or
the account is deleted, and never holds the request open, which runs into the limits above;
it then carries out the value and answers `forgotten`. For an administrator's account that
is the person's own, the code leaves anything the connection gave whose end would close a
way in, such as a seat that sign-in requires, carries out the rest, and answers anything but
`forgotten` until a person has taken the role off the account, ended that thing or deleted
the account; it then ends what it left and answers `forgotten`. Until it answers
`forgotten`, the code keeps the link and the note of who made the account, so that the next
`/forget` finds the account. The value is still carried out on the recipient's other
accounts (`spec/obligations.md`, "A forget, and what each side keeps", and "An
administrator's account, and the connector's own"). After a lost store, or where it cannot
tell whether its store was lost, the code finds the recipient's accounts by the identifier
that a mark, or its note beside a flag, names (`spec/obligations.md`, "A switch entry"), or
by the identity in the records it has read, which it keeps from `/records`, because
`/forget` carries none. It carries the forget out on them. It answers `forgotten` for a
recipient for which it finds no account by any of these, as for one it never held, though an
account it can no longer name stays in the application until someone deletes it there.

<!-- example: forget-request -->
```json
{"recipient": {"kind": "person", "id": "q7Jx2mVtR-9sLbK4wNcY8A"}}
```

<!-- example: forget-answer -->
```json
{"outcome": "forgotten"}
```

## What the sidecar does without the code

The loop that carries records out is the repository's `applyloop`, and the sidecar gives it
the three calls above and its store. The code therefore does none of the following, and
needs no code for it:

- A recipient is forgotten once the sidecar has begun the forget: it keeps the identifier in
  its store, and from then on answers every record for it `forgotten` itself and posts
  nothing to `/records`. The identifier is listed in no read-back. A repeat of the forget
  posts to `/forget` again.
- The sidecar decides `stale` and `conflict`, and keeps the highest generation begun and the
  highest carried out whole for each recipient. It never posts a record below the highest
  begun.
- A read-back page calls `/counts` once for each recipient it lists, at the moment the page
  is asked for: the sidecar keeps no counts of its own, so the answer is whatever the
  application holds then. A recipient with no linked account is listed too.
- A record is posted with an off entry (a switch with `granted` `false`, or a limit of `"0"`
  with `"over_limit": "keep"`) for every key that an earlier record for that kind of holder,
  person or workspace, listed and this one omits, a key the manifest dropped included, so
  the code keeps what turns such a key off (`spec/obligations.md`, "A key a record does not
  list is not held"). Of what such a key gave, the code leaves what an entry that is on
  gives as well, and reports the key off. A key no record has listed is not posted.
- A record for either recipient the specification reserves for tests, the person and the
  workspace, is carried out in the sidecar's store and never posted, and a forget of one
  posts nothing.
- A record whose generation is absent or below 1, whose recipient's kind is not `person` or
  `workspace`, or that holds an entry whose kind is not `switch` or `limit`, is refused and
  never posted to `/records`. Under push the console is answered HTTP status 400 with the
  Connect error code `invalid_argument`. Under pull the sidecar leaves the feed item
  unanswered and writes the refusal to standard error; a record of a full read that is
  refused is written there the same way.

## How the code finds the account for a recipient

Only `/records` carries the identity (`email`, `oidc_subject`). `/counts` and `/forget` name
the recipient and nothing else, so the code makes the link from recipient to account when it
carries a record out, and reads it back when one of those two calls comes. What the
specification rules about that link:

- An account an operator gives to a recipient is linked to it from then on. The code links
  any other account only when the record holds a switch that is on or a limit above 0
  that names no `through` key. Even then, an account the code did not make is linked
  only by an identity the console sent for that recipient, found as the bullets below
  say (`spec/obligations.md`, "Linking an account to a recipient").
- The code looks for an account by the identity only for a recipient it holds no link for.
  Where it holds one, it carries the record out on the linked account, whatever the
  identity now resolves to: `linked_elsewhere`, and `unlinked` because of what an identity
  resolves to, answer only a recipient with no link.
- The code finds an account by an identity item only in a field of the application that
  the account's holder cannot set to a value they have not proved. For `email`, that is an
  address the application took only once the holder answered a message sent to it or a
  sign-in provider proved it, or one that only the administrator or the code can set; an
  address the administrator confirmed by hand, one at a time or in bulk, counts as one the
  administrator set, and an address the application marked confirmed by itself does not.
  For `oidc_subject`, that is the subject the application holds from the console's issuer,
  received when the person signed in through that issuer, or set by the administrator or
  the code. The proof holds for the value the field holds now: a value the holder changed
  after it was proved is not proved until it is proved again. A username, a display name,
  an address the holder can set or add without answering a message, and an address the
  application marks as confirmed without having sent it a message are not such fields.
- Two addresses are the same only when their bytes are equal once the ASCII letters are in
  lower case, and two provider identities only when their `sub` is equal byte for byte and
  from the same issuer. The code checks this itself on what the application returns
  (`spec/obligations.md`, "The field an identity is found in").
- Where the application holds an item in no such field, the code finds no account by it,
  looks in no other field, and links only the accounts it made and those an operator gave
  it. An operator gives an account to a recipient in the way the code's documentation names,
  such as its own configuration; this version of the protocol carries no message for it.
  Where it finds two or more accounts, even where one of them is linked to another
  recipient, it links none and answers `unlinked`. Where another account holds the identity
  in a field not allowed, such as a username, and the application refuses the code a second
  account under the same value, the code links no account, changes nothing of the account
  the application names, and answers `unlinked`, never `failed`; it makes no account through
  a call that would take over or merge into an existing account it may not find. A record
  may carry no `email`; where the manifest declares one or more identity items and the
  record carries none of them, the code answers `unlinked`, unless it already holds a link
  for the recipient, which it keeps and carries out. Its documentation names the field for
  each item, why the holder cannot set it and any setting this depends on, and the code
  refuses to start where it can tell that setting is off (`spec/obligations.md`, "The field
  an identity is found in").
- It keeps a link by a value that only the application, its administrator, its directory
  or the code can set, change or remove, such as the application's own identifier of the
  account, never by a name the holder can change. A file of accounts an operator gave
  holds such a value, and a command that takes another, such as a username, shows the
  account it found and gives it only once the operator confirms (`spec/obligations.md`,
  "Linking an account to a recipient" and "The field an identity is found in"). Where the
  code cannot read its links, it answers `/records` with `failed`, never `unlinked`, and
  `/counts` and `/forget` with an HTTP 503.
- It notes which accounts it made, where it keeps the link or, where that place cannot hold
  the note, in its store, and a forget deletes or detaches only those, never one an
  operator gave or one with no note (`spec/obligations.md`, "Linking an account to a
  recipient", and `spec/manifest.md`, "The forget").
- It finds each thing it made, and that thing's holder, by the identifiers the console
  sent, kept in the application where the application allows, so that the recipient's
  identifier written into a field, a note or a label the application keeps beside the
  account, one that only the application's administrator, its directory or the code can
  set, change or remove, is the link that survives a lost store (`spec/obligations.md`,
  "The store, and a loss of it"; `spec/pairing.md`, "The identifiers a connector keeps
  for good").
- It makes an account only where the application has such a place, for the recipient's
  identifier or the person's provider identity. An email address does not serve, and a
  table or a file the code made is part of its store, wherever it lies. Without such a
  place the code makes no account and an operator gives each one: with the link in its
  own store alone, code that lost the store would make a second account for a person who
  had renamed the first, and a switch going off would leave the first open
  (`spec/obligations.md`, "An account a connector makes"). Code that makes accounts
  links another account only where it can find that one again too, by either value in such
  a place or by an operator's file that names the account, and otherwise answers
  `unlinked`.
- On an account it made, other than an administrator's, the code replaces an address or a
  provider identity it wrote with the one a later record carries, before it carries out the
  record's entries. It notes what it wrote, and leaves a field that now holds neither that
  nor its marked form. Where the application refuses the new value, it carries out the
  entries and answers `failed` (`spec/obligations.md`, "An account a connector makes").
- Whatever the application has no place for, the code keeps in a store of its own, which a
  lost store takes with it. Code that makes no account may keep its links there alone. The
  sidecar then reads every record of the connection again and posts each to `/records`,
  where the code finds each account again and makes nothing twice. A link the code kept only
  there ends with the loss, and a link kept in a place the application offers survives it.
  For an account the code finds only by the identity, a record of switches that are all off
  is then answered `unlinked` and the code changes nothing of that account
  (`spec/obligations.md`, "Linking an account to a recipient"); a record that holds
  something links the account again where the code finds the account in
  an allowed field. Code that makes no account does not link again, after a loss, an
  account it finds neither by a mark or a note of its own nor in such a field, whether an
  operator gave it or the code had found it by the identity: it answers `unlinked`, the
  account keeps what it held until an operator gives it back to the recipient, a later
  forget finds nothing of it, and the code's documentation names this consequence
  (`spec/obligations.md`, "The store, and a loss of it").
- The code takes no account out because no record covers it, except one an operator named
  in a confirmed request, and never an administrator's account or an account its
  credentials belong to (`spec/obligations.md`, "Linking an account to a recipient", and
  "An administrator's account, and the connector's own"). That holds before and after a
  lost store alike.
- A record for a recipient with no link whose identity resolves to the account the code's
  own credentials belong to is answered `unlinked`: the code links no recipient to that
  account and ends any link it holds to it, and no record or forget changes anything of
  that account (`spec/obligations.md`, "An administrator's account, and the connector's
  own").
- An administrator's account is one that holds a role or group of the kind no key gives:
  one that can change the code's own credentials, or the application's permission settings
  beyond what the holder's own workspaces hold (`spec/obligations.md`, "An administrator's
  account, and the connector's own").
- The code reads an account's roles and groups from the application each time it carries
  out a record, a full read or a forget for it, counts an account whose roles it cannot read
  as an administrator's, and names the roles and groups it counts in its own documentation
  (`spec/obligations.md`, "An administrator's account, and the connector's own").
- Until it answers a forget `forgotten`, the code keeps the link and the note of who made
  the account, and the account stays linked to the forgotten identifier: a record for a
  recipient with no link whose identity resolves to it, where the code
  finds it in an allowed field, is answered `linked_elsewhere`, and otherwise `unlinked`. A
  new recipient gets an account once the forget is answered, where the application allows
  one under the same value. The sidecar keeps only the identifier (`spec/obligations.md`, "A
  forget, and what each side keeps", and "An administrator's account, and the connector's
  own").
- A link ends once a forget is answered, when the application no longer has the account,
  when an operator ends or moves it, when the code's own credentials belong to the account,
  or when a lost store takes a link the code kept nowhere else.

## Flags

```
membcons-sidecar --transport push|pull --manifest FILE --store FILE [flags] [PULL-CODE | -]
membcons-sidecar code [--listen HOST:PORT]
```

| Flag | Meaning |
| --- | --- |
| `--transport` | `push` or `pull` |
| `--listen` | the local interface, default `127.0.0.1:8470` |
| `--connector` | where the code is called, default `127.0.0.1:8471` |
| `--manifest` | the manifest file, announced after pairing, after each restart and whenever it changes |
| `--store` | the sidecar's store file |
| `--repair` | pair again, keeping the store of the same connection identifier |
| `--push-listen` | push only: where the console's endpoints are served, default `127.0.0.1:8443` |
| `--tls-cert`, `--tls-key` | push only: PEM files of the certificate chain and its private key, given together |

The sidecar refuses to start for a manifest above the version it supports, and for
`--push-listen`, `--tls-cert` or `--tls-key` under pull.

## Running under pull

Give the pull code the console shows as the one argument, once:

```
membcons-sidecar --transport pull --manifest manifest.json --store sidecar.store \
  'https://console.example.org/membcons/connectors/pair/<connection identifier>#k=<key>&s=<secret>'
```

A program that starts the sidecar gives `-` in place of the code and writes the code to the
sidecar's standard input as one line, because other processes can read a process's
arguments and not its standard input:

```
printf '%s\n' "$code" | membcons-sidecar --transport pull --manifest manifest.json --store sidecar.store -
```

The sidecar parses the console's address, the connection identifier and the console's
key from the code, pairs, and then polls the console's feed. A malformed code, and an empty
line on standard input, are refused before any request is sent, and the sidecar exits with
status 2. Once it has paired, start it without the code. To pair again, start it with
`--repair` and the new code, in either form; a sidecar that holds a pairing and is given a
code without `--repair` refuses to start.

## Running under push

Start the sidecar without a code. It serves the console's endpoints on `--push-listen`
and makes a secret on request while it is unpaired or was started with `--repair`:

```
membcons-sidecar --transport push --manifest manifest.json --store sidecar.store \
  --push-listen 0.0.0.0:8443 --tls-cert fullchain.pem --tls-key privkey.pem
membcons-sidecar code
```

`membcons-sidecar code`, and `POST /pairing` from the connector's code, show the code as
two groups of five and the time it lapses, or why the last one ended. The secret lives in
memory only, a restart ends it, and it is never logged. The operator enters it in the
console beside the address the console reaches the sidecar at.

The sidecar answers each operation at any request path that ends in
`/connectors/<operation>`, so the address given to the console may carry a path:
`https://example.org/forum` makes the console call `https://example.org/forum/connectors/apply`.

### HTTPS from certificate files

With `--tls-cert` and `--tls-key` the sidecar serves HTTPS. It reads both files again at
each TLS handshake that presents a certificate and serves the last pair that loaded until
a changed pair loads together, so a certificate renewed in place, key file and certificate
file written in either order, is served from the next handshake with no restart. A
connection already open keeps its pair. A certificate and key that do not match are
refused at start.

### Plain HTTP behind a TLS-terminating proxy

Without the two flags the sidecar serves plain HTTP and closes, before it reads a
request, any connection whose peer is not a loopback address, a private address under
RFC 1918 or RFC 4193, or a shared address under RFC 6598. The proxy must therefore reach
the sidecar from one of those. Bind `--push-listen` to the address the proxy connects to.

Caddy, keeping the path the console calls (the console's address is
`https://example.org/forum`):

```
example.org {
	handle /forum/connectors/* {
		reverse_proxy 127.0.0.1:8443
	}
}
```

Caddy, stripping it, so that the sidecar sees `/connectors/<operation>`:

```
example.org {
	handle_path /forum/* {
		reverse_proxy 127.0.0.1:8443
	}
}
```

`handle_path` removes `/forum`, so with the console's address `https://example.org/forum`
the request `/forum/connectors/apply` reaches the sidecar as `/connectors/apply`. The
sidecar answers either form, so stripping is a choice of the proxy's, not a need of the
sidecar's.

Traefik, file provider, keeping the path:

```yaml
http:
  routers:
    membcons:
      rule: "Host(`example.org`) && PathPrefix(`/forum/connectors`)"
      entryPoints: [websecure]
      tls: {}
      service: membcons
  services:
    membcons:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:8443"
```

Traefik, stripping `/forum`:

```yaml
http:
  routers:
    membcons:
      rule: "Host(`example.org`) && PathPrefix(`/forum/connectors`)"
      entryPoints: [websecure]
      tls: {}
      middlewares: [membcons-strip]
      service: membcons
  middlewares:
    membcons-strip:
      stripPrefix:
        prefixes: ["/forum"]
  services:
    membcons:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:8443"
```

## Trust: `SSL_CERT_FILE` and `SSL_CERT_DIR`

Under either transport the sidecar verifies the console's certificate against Go's
system pool and sends no request to a console whose certificate does not verify. The
released programs read `SSL_CERT_FILE` and `SSL_CERT_DIR` on every platform, so an author
can name an authority of their own. The conformance suite keeps one for development and
writes `trust.pem`, which holds the system's authorities and the suite's own. Every run
prints its path in the `SSL_CERT_FILE` line, and unless `--ca-dir` names another
directory it is in `$XDG_DATA_HOME/membcons-conformance`, when that variable is an
absolute path, or else `~/.local/share/membcons-conformance` on Linux and the BSDs,
`~/Library/Application Support/membcons-conformance` on macOS and
`%LocalAppData%\membcons-conformance` on Windows:

```
SSL_CERT_FILE=/home/you/.local/share/membcons-conformance/trust.pem membcons-sidecar ...
```

`membcons-conformance cert` issues the files `--tls-cert` and `--tls-key` take from that
authority. The README of the repository's root says how.

On Linux, `SSL_CERT_FILE` leaves the distribution's certificate directories loaded unless
`SSL_CERT_DIR` is set too. On Windows and macOS it replaces the platform's trust store:
only the authorities in the file are trusted.

## Running the conformance suite against a connector behind the sidecar

The root README's "What the suite asks of the author" lists what the suite asks while it
runs. Each request is carried out in the application, by the connector's code and the
sidecar together. When the suite asks to restart the connector, stop and start the
connector's own code as well as the sidecar. When it asks to restart with its key, its
pairing and its store deleted, stop the sidecar and the connector's code first, since code
that is still carrying out a record writes its store back; then delete whatever the connector's own programs made to keep
their own state, wherever it lives: the sidecar's `--store` file, which holds the sidecar's
key, its pairing and its generations, and every file or table the connector's code made,
such as a link from a recipient to an account or a copy of counts, including a table the
code made in the application's own database. The address and credentials the code reaches
the application with are its configuration, and stay. Leave everything else the
application holds as it is: the accounts, instances and objects the connector made for
recipients stay. This is the loss `spec/obligations.md` rules in "The store, and a loss of
it": the connector then reads every record of its connection again.

Under push, the driver's `show-code` runs `membcons-sidecar code` against the running
sidecar (with `--listen` when the sidecar does not listen on the default). The command
prints the code as two groups of five on its first line and `lapses at <time>` on its
second, and exits 0. When the sidecar answers and makes no code, it prints one line on
standard output saying why and exits 1; when no sidecar answers, it prints nothing there
and exits 1. `show-code` prints the first line when the command exits 0. A sidecar that
has paired makes no code until it is started again with `--repair` (a proof under a second
key also ends its pairing). The suite asks for a further code after the pairing it made, so
the command then says that the last code ended because it was `proved`, or later `lapsed`,
and exits 1. When the command exits 1 after printing a line, `show-code` stops the sidecar,
waits for it to exit, starts it again with its flags and `--repair`, and runs the command
again until a sidecar answers. The wait is needed because the store's lock refuses a second
sidecar at once, and the repeat because a sidecar started detached may not listen yet.
`show-code` exits 3 when the command still prints nothing and exits 1. A sidecar started
after `lose-store` is unpaired and needs no `--repair`.

Under pull, the driver's `give-code` reads the code from its standard input and starts the
sidecar, detached, with `-` as the code and the code written to the sidecar's standard
input, as "Running under pull" shows. It always starts it with `--repair`, which a store
with no pairing accepts too, because a store kept from an earlier run holds a pairing and
the sidecar refuses a code for it without `--repair`. A running sidecar is stopped first,
and `give-code` waits for it to exit. A code the sidecar cannot read makes it exit with
status 2 and write `the pull code is malformed` on standard error, before it binds an
address or sends anything. `give-code` therefore waits until the process exits or
`--listen` accepts a connection, and exits 4 when the process exited with status 2 and
that message. The sidecar exits with status 2 for other refusals at start as well, and
`give-code` exits 4 only for this message. A sidecar whose pairing call ends without a
pairing writes `the pairing was not made` on standard error and exits with status 1. That
is any outcome but `paired` and a refusal for the manifest (`proof_failed`, `no_code`,
`code_proved_twice` or one the sidecar does not know), HTTP status 400, a 200 answer whose
body does not decode, an answer signed by another key than the code's, and a `paired` answer
whose `answer_proof` does not verify. A call refused for the manifest waits for the file to
change. One answered with any other HTTP status, not answered, answered with an unsigned
message or a header or timestamp that fails its check, or answered for another request, is
sent again. A sidecar that ends without a pairing took the code and made its call, so
`give-code` exits 0 and not 3: a check of readiness made after the process has exited for
this reason does not fail the request, and the case reads from the console what the
connector did. `restart` starts the sidecar without a code and without `--repair`. A pull
sidecar with no pairing and no code refuses to start: it writes `the sidecar is not paired`
on standard error and exits with status 2. A store holds no pairing after `lose-store`, and
after a pairing call that ended without a pairing, as above. Under pull `lose-store`
therefore stops the sidecar and the connector's code and deletes the store, and the next
`give-code` starts both again: the connector's code first, so that it answers when the
sidecar calls it, and then the sidecar. A `restart` request under pull that finds the store without a pairing stops the
programs and starts the sidecar, which exits 2 at once, as above, because it is not paired.
The request itself exits 0, not 3, although the sidecar exits 2: the connector was started
as asked, it sends nothing while it holds no pairing, and the case reads from the console
what the connector did.

## The gate's test doubles

`internal/gate/stub.go` and `internal/gate/gate_test.go` are test doubles for the
sidecar's own gate. The stub is not an application: it holds accounts in memory, and the
driver the test gives the suite (`--driver`, the test binary run again) answers the suite's
requests from that memory. The driver a connector's author copies is
`conformance/driver/driver.sh`. A connector for a real application
neither copies them nor ports them; its code makes the application do what each record
says and reads what the application holds.

## The store

`--store` is one file for every connection the sidecar has paired to, with a lock file
beside it (`<store>.lock`). It holds, for each connection identifier, the console's key,
the sidecar's own key, the latest refused manifest, under push the console's base, the
highest generation begun and the highest carried out whole for each recipient, the
identifiers of forgotten recipients, and under pull the feed position reached. A restart
keeps all of it, and a pull sidecar's first poll after a restart names that position. A
restart announces the manifest again before any other request (`spec/obligations.md`, "The
store, and a loss of it"), whether or not the store holds the console's refusal of the
file: the console answers again, and a refusal is shown and kept again. A pairing again
clears the refusal, and an answer of the console to other content clears or replaces it,
so it holds back an announcement only when the file returns to the refused bytes before
the console answered other content. The store says a connection was read once the full
read has carried out its last record, not once the console has served its last page, so a
restart before that, which a slow application can make long, announces and then reads
every record again at once, under the key the sidecar still holds. The sidecar saves a
position only once it has answered every item before it, except an item whose `op` is
outside the list, which it answers nothing for, and an apply item that a later apply item
of the same record settles. An item that the code refused or did not finish, or whose
answer the console refused, stays unanswered and holds the position back until a later
answer settles it, a full read after `position_lost` ends, or the sidecar restarts. When
the first full read ends while an item is unanswered, the sidecar saves the position the
feed began from, not the one the read's last first page gave. Keep the file private: it
holds the sidecar's private key.

The sidecar holds an exclusive lock on the store while it runs, and a second sidecar on
the same store refuses to start. On an update, stop the old process and wait for it to
exit before starting the new one.

If the store is lost and the sidecar is paired again onto the same connection, it asks the
code for the held counts through `/counts`, reports them in the next read-back, takes
nothing out before the last page of the full read, and makes nothing twice. Paired to a
different connection identifier, it applies nothing from the first.

## Logging

The sidecar writes one line to standard error for each pairing, announcement, apply,
read-back and forget: the connection identifier, the operation, the outcome and, for an
apply, the generation.

```
membcons-sidecar: connection=0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12 op=apply outcome=applied generation=5
```

A line never holds an identity item, the text of a record or an answer, a secret or a
private key. What an operator needs to read of a refusal, such as the `problem` and
`field` of a refused manifest, is written apart from these lines and holds the same
promise.

## Building

```
go -C sidecar build ./cmd/membcons-sidecar
```

Go 1.27 or later is needed. The main package carries `//go:debug x509sslcertoverrideplatform=1`,
which is what makes `SSL_CERT_FILE` and `SSL_CERT_DIR` count on Windows and macOS.
