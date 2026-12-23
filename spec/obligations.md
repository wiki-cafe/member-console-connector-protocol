<!-- SPDX-License-Identifier: Community-Spec-1.0 -->

# What a connector does

This page fixes what a connector carries out, what it reports, and what it never
does. The key words MUST, MUST NOT, SHOULD and MAY are used as RFC 2119 and RFC 8174
use them. `limit-entry.md` fixes a limit entry's word and step, `json-spelling.md`
how a message is written, `signatures.md` the checks that run before any rule below,
and `transports.md` how a record arrives.

A connector complies only if it satisfies every rule of this page that applies to the
keys and the classes its manifest declares, whether or not a case checks it. The
conformance suite checks these rules against a connector, and the repository's README
names rules that have no case, or a case for part of them only. The suite of this version
checks a limit entry only for how it is read: it holds no case yet for the rules below on
steps, restriction and counts against a limit.

## The minimum connector

Every connector does six things:

1. declares a manifest (`manifest.md`);
2. pairs with the console (`pairing.md`);
3. signs what it sends and verifies what it receives (`signatures.md`);
4. applies the records it is sent;
5. answers the read-back; and
6. carries out a forget.

A connector that does these six things and declares `"classes": []` is a complete
connector. Everything else is an optional class that the manifest declares: `reports`,
`lifecycle`, `usage`, `names`, `regions`, `sign_on`, `observe_only` and `adoption`. A
connector is never asked for a class it did not declare, so a connector that does not
list `usage` is sent no acquire case and no commit. Protocol 0.1 defines
no usage message and no region data: they are published by the versions that first
send them (see "A connector that declares usage" below).

## A key a record does not list is not held

A record lists every key the connection's approved manifest declares for that kind of
holder. A connector treats a declared key that a record does not list as not held: a
switch is off and a limit is 0. It MUST NOT keep, and MUST NOT fall back to, the
application's own default for that key, and it MUST NOT keep what an earlier record
gave, except where an administrator's account keeps what the application holds ("An
administrator's account, and the connector's own"). A record at generation 4 that lists
`wikifarm_editing` on and a record at generation 5 that omits it leave editing off after
generation 5, and the read-back reports `granted` present and `false`; for an
administrator's account, where turning editing off would end a way into the account, the
application still holds editing and the read-back reports it so. A holder that held 3
things whose limit is omitted has a limit of 0, never the application's own quota.

A key counts as declared, for "not held", only once a record for that kind of holder
has listed it, and still does when a later manifest drops it, so the connector's code
keeps what turns such a key off. Of what an omitted key gave, the connector leaves what
a key that is on in the record gives as well, and the omitted key then reads off. A key
no record has listed is left alone: the connector changes nothing the application holds
under it.

## Every entry names its kind

Every entry of a record carries `kind`, `switch` or `limit`. `allowance` and `balance` are
reserved for later versions. A connector applies nothing of a record whose entry kind or
recipient kind is absent, empty, `null` or unknown to it, and answers with a protocol
error and not `applied` (`json-spelling.md`, "Errors"). It does not guess a kind from the
entry's other fields. A record that holds one valid switch entry and one entry whose
`kind` is `balance` has neither entry applied. The recipient kinds are `person` and
`workspace`.

## A switch entry

A switch entry carries `kind` `switch`, `key` and `granted`, and nothing else:

```json
{"kind": "switch", "key": "wikifarm_editing", "granted": false}
```

An entry whose `granted` is `true` is on. One whose `granted` is `false`, absent or
`null` is off, and the read-back then reports `granted` present and `false`, except as the
rule below on when a switch reads off, and "An administrator's account, and the connector's
own", say.

When a switch goes off the recipient can no longer act through it. On receipt the
connector, except as "An administrator's account, and the connector's own" says:

- ends the recipient's sign-in, open sessions and every token, key and application
  password the recipient holds through the switch;
- stops what would act later in the recipient's name through it, such as a scheduled
  post, an automatic reply or a forwarding of their mail, and what the application goes
  on sending them of what only the switch lets them read, such as notices of new posts
  by email. It turns each off in place, so that the person can turn it on again or the
  connector does when the switch comes back on; one the application can only delete, or
  cannot turn off, goes on, and the connector's documentation names it;
- ends use to publish or share, where that is the switch's own use;
- ends links the recipient made to what is not otherwise public, where the connector
  can turn them off and restore them.

The connector MUST NOT end publishing by an act the application cannot undo
completely, such as a suspension that purges data, or a change of visibility that
deletes stars or detaches forks. What the recipient made public stays reachable as the
key's `while_off` says (`manifest.md`). The connector answers `applied` only once the
application has ended these, other than what the second bullet lets go on. For an
administrator's account, an entry whose carrying out would end a sign-in, a session, a
token, a key or an application password of the account, close another way into it, mark a
secret of it or delete it is left as the application holds it, and the record is answered
`failed` ("An administrator's account, and the connector's own").

A session, a token, a key or an application password has ended while the application
refuses it, and may work again when the switch comes back on. One that ends only by
running out, such as a signed token a service checks alone, has ended once the last one
issued before the switch went off has run out, and until then the answer is `failed`.
Where deleting one would cost the person what they cannot get back, such as the keys to
their encrypted messages, the connector does not delete it if the application can refuse
it in another way, such as by locking the account.

A switch that goes off leaves the recipient no way in that the instance offers by which to
act through it, a way the person can use alone included, such as a reset by email, a
sign-in through another provider, a passkey or a feed client's password, other than for
an administrator's account ("An administrator's account, and the connector's own"). A
connector names, in its own documentation, the ways in that it closes, and refuses to
start where it can tell that a way in it cannot close is turned on. It names there, too,
what it leaves because it belongs to a thing other people share, such as a project's
deploy token, which is no way in of the recipient's. Where the connector
makes an account with no first password for the person ("An account a connector makes"),
its documentation says, beside those ways in, that the application's administrator sets
the first password.

Going off deletes or replaces nothing of the account but the sessions, tokens, keys and
application passwords it ends, and marks only as the next paragraph allows: the person's
own password, settings and integrations stay, though the connector may have turned some
off, as above.

Going off may lock a secret the person set, such as their password, a feed client's
password or the link to a provider's sign-in, by marking it in that secret's own field, in
place, on three conditions:

- the marked form lets nobody in: for a password, the field holds a one-way hash of what
  the person presents, never what the person presents or a form the application can turn
  back into it, and for a provider link, the provider issues no identifier of the marked
  form;
- the mark is one the application gives no meaning to, and it names the connection, the
  recipient's identifier and whether the connection made the account, so that it is told
  apart from an administrator's own lock and from another connection's mark. It names
  the connection by a value that no other connection has and that a lost store does not
  change, such as its connection identifier; and
- the connector can lift the mark from what the application holds alone.

Where the application has no such form for a way in, the connector closes that way in
another way or does not declare the switch.

Coming back on lifts what going off put in place, so that the recipient's own sign-in
works again without an administrator. Before it takes off a mark, or a note beside a flag,
it copies from it into its link whether the connection made the account. Then it takes off
what the connector itself put in place, as the rule below tells it apart, and nothing
else: any other lock stays. The sessions, tokens, keys and application passwords going off
ended need not come back. What coming back on needs is kept in the application, so that a
lost store does not leave the recipient locked out, unless the connector can no longer find
the account ("The store, and a loss of it").

A switch of a recipient with no linked account reads off. With an account linked, a
switch that closes ways in reads off while what the connector closes them with is in
place and every way in that the documentation names for that switch is closed, whether or
not it was open when the switch went off. Otherwise it reads on, and a record with the
switch off closes what is open and puts back what was undone, except for an
administrator's account. Whose act counts depends on what the connector itself writes in
the application, and never on a log:

- Where the connector closes a way in with a mark in a secret's field, or with a flag
  that disables the account and a note of its own beside it, only what the mark or the
  note names as the connector's counts. The note holds what a mark holds, and says
  whether the connector set the flag or found it set. A flag the connector set is never
  left without its note: the connector writes the note before the flag, or with it, and
  takes it off after the flag, or with it. Any other lock is another's: an
  administrator's, another connection's or the person's own. It does not read as off, so
  going off adds the mark or the note even where every way in was already locked, and
  that lock stays when the switch comes back on. A connector that uses a flag writes
  such a note wherever the application has a place for it that only the application's
  administrator, its directory or the connector can set, change or remove.
- Where the application has no such place, the flag counts whoever set it, and a record
  with the switch on, or a forget that lifts the connection's locks, takes it off. The
  connector's documentation names the flag and says that an administrator's own use of it
  is not sure to last.
- A seat or a role that the switch gives and that sign-in requires counts as the
  application holds it, whoever gave it or took it away.

The ban that is sure to last, with a note or without one, is the switch turned off at
the console: an administrator who sets a flag the connector has already set leaves no
trace the connector can read.

A switch that closes no way in, such as a group's membership, reads as the application
holds it, whether given to the account itself or through a group, another role or a
default. While another source still gives it, a record that turns it off is answered
`failed`.

Nothing held through the switch is taken or destroyed because it went off. A thing its
holder cannot reach because the access is off, other than one in the state the
manifest names as `before_delete`, stays held, counts toward every limit that counts
it, and is reported as `locked`. A switch that goes off for a holder with 3 things
behind it and none in use leaves `held` 3, `restricted` 0 and `locked` 3. The things
come back when the access does, as far as their limit allows. A switch that is on does
not undo a limit's step.

## A limit entry and its word

No console approves a limited key at 0.1 (`manifest.md`, "Staging and approval"), so a
connector for 0.1 declares none, and the four sections after this one do not concern it.

A limit entry carries `kind` `limit`, `key`, `limit`, `over_limit` and, under the word
`step`, `step` (`limit-entry.md`). `limit` is a whole number of 0 or more, written as a
string, with explicit presence.

- A connector applies the named step only when `over_limit` is `step` and its key
  declares the identifier.
- On `keep`, on a missing, empty or `null` word, on a word it does not know, and under
  `step` with a missing, empty, `null` or undeclared identifier, it applies no step.
- A limit that is absent, `null` or below 0 is read as a limit of 0 with no step.
- A connector does not refuse a record because `over_limit` and `step` disagree, and
  does not keep what an earlier record gave.
- Of the values a record may lack, only its generation makes the connector refuse it:
  a record whose generation is absent or below 1 is refused and nothing of it is
  applied. An entry or recipient kind the connector does not know is refused as above.

## Restricting only the number a step requires

Under a step that does `restrict`, a connector whose key restricts things one by one,
in the order `least_recently_used`, `newest` or `oldest`, keeps in use the smaller of
the limit and what is held, restricts the excess in that order, and brings things back
in that order as room opens. Under the order `everything` the step restricts the
holder's things together: nothing is in use while the holder holds more than its limit,
and room opens only when the whole holding fits within the limit, when everything comes
back together (`manifest.md`). Under any order the connector moves as few things as the
record requires and changes nothing else.

- A repeat of a record, a new generation with the same entry, and a member's own choice
  of what is in use are never undone. When a member changes which thing is in use, the
  member names both the one brought in and the one set aside.
- A connector does not add up a holder's siblings: a workspace's limit is that
  workspace's own number.
- A `restrict` step leaves each thing readable and deletable by its holder.
- Under an order that restricts things one by one, a holder with 8 things in use that
  receives a limit of 3 under a restricting step has 3 in use and 5 restricted, and all
  8 held. Under the order `everything` the same holder has none in use and 8
  restricted, and all 8 held. The same record pushed twice after `applied` reports
  `moved` 0 the second time. A thing added in the application between two pushes of a
  record, when the limit is already reached, is restricted by the second push, which
  reports `moved` 1.

## Under `keep`, nothing in use is restricted

Under `keep`, and under anything a connector reads as `keep`, a connector restricts
nothing that is in use. A holder with 8 things in use that receives a lowered limit of
3 with `over_limit` `keep` keeps all 8 in use.

A thing its holder comes to hold, while the holder holds as many things as its limit or
more, is put in the key's first step that does `restrict`, where the key has such a
step, unless the key's order is `everything`. A holder comes to hold a thing when the
thing is made, given, restored from a backup, moved in from another holder, or brought
out of the state the manifest names as `before_delete`. A connector that cannot gate
the path puts the new thing in that step, where the key has one.

A key that declares no steps has no such step (`manifest.md`). On a path it gates, its
connector refuses new use that would take what the holder holds above the limit,
counted in the limit's unit, or that would increase it while the holder already holds
more than the limit: with 4 GB held under a limit of 5 GB, an upload of 2 GB is
refused. A thing that comes by a path the connector cannot gate is not restricted by
the key and stays in use, though a switch can still end access to it ("A switch
entry").

Under any instruction, while fewer things are in use or locked than the limit, the
connector brings restricted things back as room opens, up to the limit. Under an order
that restricts things one by one, a raise to a number between those in use and held
brings back exactly the difference. Under the order `everything` room opens only when
the whole holding fits within the limit, so a raise to a number below what is held
brings nothing back and a raise to what is held or more brings everything back. It does
not bring a thing out of the `before_delete` state on its own, so a raised limit leaves
the thing in it and `before_delete` stays as it was.

Under `keep` the connector also brings back everything it restricted under a record
whose limit was 0, and it keeps, beside each restricted thing, whether a limit of 0
restricted it. A holder with a `keep` at limit 3 and 8 things held, that receives a
record with limit 0 and then a record with limit 3 under `keep`, ends with 8 things in
use.

A connector that learns of things only by reading compares each read with the one
before. After losing its store it compares its next read with its first.

## What a reclaim took is destroyed no sooner than the longest length and 30 days

A connector destroys what a `reclaim` step took at the moment it took the thing, plus
the longest length before destruction any record has carried for that holder and key
since then, and never sooner than 30 days after it took it, whatever a later record or
the manifest says.

- Every limit entry of a key whose steps end in a `reclaim` carries that length as
  `delete_after`, under any word, as a duration of 30 days or more.
- A record with a length of one second still waits 30 days. A later record with a
  longer length, under any word, moves the moment later. A shorter or absent length, or
  the next restricting record, moves nothing.
- A connector counts each thing from the moment it took it. A connector that cannot
  tell when it took a thing counts from when it finds it, and keeps what it took
  beyond the reach of any rule of its application that would destroy it sooner.
- What a `reclaim` took is not held.
- An explicit delete request, a forget and the holder's own deletion are not bound by
  this rule. A forget under `on_forget` `delete` destroys the things a `reclaim` took
  at once.

## A date is never a trigger

A connector applies the step a record gives, from whichever step it is in, and keeps
on an identifier it does not know. It never acts on a date. It MAY show the dates in
`coming_steps` where it can write to what the holder sees. A record that arrives after
the date it gave for a coming step is the only thing that moves a step. Where a member
region names a limited key, the console draws the date of the coming `reclaim`, or of
the next step when none is coming. A connector brings back, as room opens, things that
are in a step its manifest no longer declares. While a holder's clock is paused a record
carries no date.

## The counts every answer and read-back carries

Every apply answer, every feed answer to an apply and every read-back item names, as
`applied_generation`, the highest generation the connector carried out whole, and 0 when
it has carried out none, and, as `begun_generation`, the highest generation it has begun
for the recipient, carried out whole or not, never below `applied_generation`, and 0 when
it has begun none. Both are written on every one, `"0"` included. When a record it
carried out whole is sent again and is not carried out whole this time,
`applied_generation` falls to `"0"`, in that answer and in every read-back, until a
record is carried out whole again, and `begun_generation` stays.

For each limit entry the item and the answer carry `limit`, the limit the application
holds, and `held`, `restricted`, `locked` and `before_delete`, and the answer also `moved`,
each a whole number written as a string, present when 0. For each switch entry they carry
`granted` with presence. A count or a `granted` the connector cannot read is left out,
never written as `"0"` or `false`, and an answer that carried nothing out may leave out
every entry.

```json
{"key": "wikifarm_sites", "limit": "1", "held": "8", "restricted": "7", "locked": "0", "before_delete": "0"}
```

An answer and a read-back item take their counts from the application in the same way,
so that they agree.

`begun_generation` is the number the connector already keeps to decide `stale`. A
record restored at the console to a generation the application has gone past is what
it is for: the console reads `begun_generation` above its record's generation, raises
the record and sends it again.

- A `stale` answer's `begun_generation` is above the generation pushed. A `stale`
  answer whose `begun_generation` is at or below the pushed generation is a protocol
  error.
- A `failed` answer for a record the connector began and did not carry out whole
  carries the generation it began as `begun_generation`, above `applied_generation`.
- A read-back item whose `begun_generation` is above the generation the console holds
  for the recipient raises that record, whatever `applied_generation` says.

- A limit counts every thing the connector attributes to the holder, whoever made or
  gave it: what lies inside the holder's thing, and what was made for the holder, an
  administrator's act included. A thing that belongs to no recipient counts toward no
  limit.
- Held means in use, restricted or locked. A deleted thing, a thing a `reclaim` took,
  and a thing in the state the manifest names as `before_delete` with what lies inside
  it are not held. Bringing a thing back from an archive, or from that state, is coming
  to hold it.
- `before_delete` counts, in the limit's own unit, what the limit would count of the
  things in that state and inside them, however they came there. It is 0 when the
  manifest names no such state, and what it counts is in no other count. A holder with 3
  things under a limit of 3 whose one thing moves into that state reports `held` 2 and
  `before_delete` 1.
- A count that is absent, `null` or below 0 changes nothing the console stores.

## What `applied` covers, and the other answers

A connector answers `applied` at a generation only when the application holds every
entry of that record as the record says.

- It carries out every entry it can, whatever another entry does, and undoes none. A
  record of three entries whose second the application refuses has the first and third
  carried out, and is answered `failed`. An entry whose key the connector does not know
  is one it cannot carry out.
- It never carries out any part of a generation below the highest generation it has
  begun for that recipient, and answers such a record `stale` with that generation as
  `begun_generation`. A record it answered `unlinked` or `linked_elsewhere` counts as
  begun.
- A repeated push is carried out again, never answered from a stored result.
- `failed` is the answer for a record not carried out whole. It carries no reason and
  says nothing about whether a retry helps; the console decides when and how often to
  send again, and a connector does not rely on it (`transports.md`).
- A `failed` or `unlinked` answer that names the pushed generation or a higher one as
  applied is a protocol error.

The other answers are:

| Answer | When |
| --- | --- |
| `unlinked` | no account in the application is linked to the recipient yet, also when one exists under its identity and the record holds nothing that links it, when the connector may link no account it finds and cannot make one, or the record carries none of the identity items its manifest declares, where it declares any ("The field an identity is found in"), or when that account is one the connector's credentials belong to |
| `linked_elsewhere` | the connector holds no link for the recipient, and the identity the console sent for it resolves, in a field "The field an identity is found in" allows, to an account linked to another recipient |
| `conflict` | the connector carried the pushed generation out whole before, under another `content_hash` |
| `forgotten` | the recipient was forgotten (below) |

A connector that answers `unlinked` or `linked_elsewhere` for a recipient carries out
none of that recipient's entries, so neither answer comes with `failed`.

A connector that cannot read the links it keeps, for example because a file of them does
not parse, never answers `unlinked` for that reason. It answers `failed` to a record it
would otherwise carry out, or gives no answer where it cannot read its generations or
its key either, and it gives a read-back or a forget no answer until it can read its
links. A store that is gone is a lost store instead ("The store, and a loss of it",
below).

A connector of this version sends no `next_action` with an `unlinked` answer. The field
and its value `sign_in` stay in the wire format, and a later 0.y may allow the value
again. `next_action` is read only on an `unlinked` answer, a read-back item carries none,
and an absent, empty or `null` value, the reserved value and any value outside the list
mean none.

## Linking an account to a recipient

A connector changes what recipients hold and its own things at its connection, the
things it made there and those an operator gave it, and no other account or thing. It
changes the application's permission settings only when an operator asks.

- An account an operator gives to a recipient is linked to it from then on, whatever the
  recipient's record holds, and the next read-back reports what it holds. The connector
  links any other account only when the record holds a switch that is on or a limit
  above 0 that names no `through` key. Even then, an account the connector did not make
  is linked only by an identity the console sent for that recipient, found in a field
  that "The field an identity is found in" allows. A record that holds only switches
  that are off links no account.
- It looks for an account by the identity only for a recipient it holds no link for. Where
  it holds one, it carries the record out on the linked account, whatever the identity now
  resolves to, so that a person who proves an address another account still carries can be
  cut off. `linked_elsewhere`, and `unlinked` because of what an identity resolves to,
  answer only a recipient with no link.
- It notes which accounts it made, where it keeps the link or, where that place cannot
  hold the note, in its store ("The store, and a loss of it", below). An account with no
  note, one an operator gave and one whose note was lost with the store included, is the
  person's own.
- An account stays with the recipient it is linked to. Another recipient with no link,
  whose identity resolves to it in a field "The field an identity is found in" allows,
  gets nothing through it and is answered `linked_elsewhere`.
- A link is to one account, not to a name. It stays on that account whatever name or
  address its holder gives it, and never passes to an account whose holder takes the old
  one. A connector keeps a link by a value that only the application, its administrator,
  its directory or the connector can set, change or remove, such as the application's
  own identifier of the account, or by the recipient's identifier written on the account
  where only they can write. A name or an address counts only while the application lets
  nobody but its administrator or its directory change it; the connector's documentation
  names that setting, and the connector refuses to start where it can tell that it is
  off. A proved address the holder can change finds an account but keeps no link. Where
  the application offers neither, the connector links no account. Where the value can
  later belong to another account, as after a rename by an administrator or in the
  directory, an import, a deletion or a restore of the application from a backup, the
  connector's documentation tells the operator to move the link first, or to end it once
  the account is deleted; a link ended earlier is made again by the identity with the
  next record that holds something.
- A link ends with a forget, when the connector finds that the application no longer has
  the account, when an operator ends or moves it, when the credentials of the connector
  belong to the account ("An administrator's account, and the connector's own"), or when
  the connector loses its store and kept the link nowhere else ("The store, and a loss
  of it", below). An operator's file that names the account is such a place, and so is
  the connector's mark, or its note beside a flag, while it is there, so the link
  outlives the loss. After such a loss, a record that holds only switches that are off
  is answered `unlinked` for an account found only by the recipient's identity, and the
  connector changes nothing of that account. A record that holds something links the
  account again under the first rule above.
- A connector takes no account out because no record covers it, except those an
  operator named in a confirmed request, and never an administrator's account or an
  account its credentials belong to ("An administrator's account, and the connector's
  own"). Until it has read the last page of a full read after losing its
  store, it takes out no account because no record covers it.

### The field an identity is found in

A connector finds an account by a recipient's identity only in a field of the application
that the account's holder cannot set to a value they have not proved:

- for `email`, an address the application took only once the holder answered a message
  sent to it or a sign-in provider proved it, or one that only the application's
  administrator or the connector can set; and
- for `oidc_subject`, the subject the application holds from the console's issuer,
  received when the person signed in through it or set by the application's administrator
  or the connector.

The proof holds for the value the field holds now: a value the holder changed after it was
proved is not proved until it is proved again. A username, a display name, and an address
the holder can set or add without answering a message sent to it are not such fields.
Neither is an address the application marks as confirmed without having sent it a message,
as some applications do while their setting for confirmation is off.

Two addresses are the same only when their bytes are equal once the ASCII letters `A` to
`Z` are in lower case, and two provider identities only when their `sub` is equal byte
for byte and from the same issuer. The connector checks this itself on what the
application returns, because an application's own search may ignore accents or case.

Where the application holds an identity item in no such field, the connector finds no
account by that item, does not look for it in another field, and links only the accounts
it made and those an operator gave it. An operator gives an account to a recipient in
the way the connector's documentation names, such as its own configuration; this version
of the protocol carries no message for it. The operator names the account by a value
that a link may be kept by ("Linking an account to a recipient"), such as the
application's own identifier of the account. A command may take another value, such as a
username: it looks the value up once, shows the account it found, and gives the
recipient that one account only once the operator confirms it. No file or setting the
connector reads again gives a recipient an account by another value, because the value
may have passed to another account since. Where the identity items a record carries lead
to two or more accounts, even where one of them is linked to another recipient, it links
none of them and answers the record `unlinked`. Where another account holds the
recipient's identity in a field this section does not allow, such as a username, and the
application refuses the connector a second account under the same value, the connector
links no account, changes nothing of the account the application names, and answers the
record `unlinked`. It makes no account through a call that would take over or merge into
an existing account it may not find, such as a call that turns a staged user into the
new account. Where the manifest declares one or more identity items, a record for a
person that carries none of them is answered `unlinked`, unless the connector already
holds a link for the recipient, which it keeps and carries out.

A connector names, in its own documentation, the field it finds each identity item in, why
the account's holder cannot set it, and any setting of the application that this depends on,
and refuses to start where it can tell that such a setting is off. Where a field counts
only while a setting stops holders from changing it, the documentation has the
administrator check, before the connector first runs, the addresses the field held
already, because their holders may never have proved them. An address the
administrator confirmed by hand, one at a time or in bulk, counts as one the administrator
set; an address the application marked confirmed by itself does not. Where one flag records
both and the application sets it by itself under some setting, the field does not count.

### An account a connector makes

Where a switch is sign-in to the account itself, two things stay off, however the
connector makes accounts, because each gives an account whatever the switch says: the
application's own creation of an account at first sign-in, and every sign-up, by a form
or by a shared link, that gives an account no administrator approved. The connector's
documentation says so, and a connector that can tell that one is on refuses to start.
Where a switch gives something inside an account, such as a group, a seat or a role, the
application may make accounts at first sign-in. An account the application makes at a
person's first sign-in is the person's own, as an account made by hand is. An account
made when the person accepts an invitation or a reset link the connector sent counts as
made by the connection.

A connector makes an account for a recipient, itself or through an invitation or a reset
it sends, only where it can find that account again after it loses its store, whatever
the account's holder has done to it since. For that, as soon as the account exists, it
keeps the recipient's identifier or the person's provider identity on the account, or
elsewhere in the application, as in the name of a group that holds the account alone,
where only the application's administrator, its directory or the connector can set,
change or remove it. An email address does not serve, because the console sends another
once the person proves another. A table or a file the connector made is part of its
store, wherever it lies. With the link in its store alone, a connector that lost the
store would make a second account for a person who had renamed the first, and a switch
going off would leave the first open. The connector's documentation names any setting of
the application this depends on.

Where the application has no such place, the connector makes no account. A connector
that makes accounts links another account only where it can find that one again too, by
either value in such a place or by an operator's file that names the account. Otherwise
it answers `unlinked`, because after a loss it would make a second account for that
person too.

An account found again by the provider identity alone is found by the recipient's identity,
which does not show that the connector had linked it. Until a record that holds something
links it again, a record that holds only switches that are off is answered `unlinked` and
changes nothing of it ("Linking an account to a recipient").

A connector that makes an account for a person gets the person into it as follows.

- Where the application signs people in through the cooperative's provider and can make
  an account already bound to a provider identity, the connector makes the account bound
  to the person's and answers `applied`.
- Where the application has an invitation or a reset by email, the connector may use it
  and need not, and answers `unlinked` until the account exists. It sends none for a
  repeat of a generation, so that a record sent every day does not write to the person
  every day, and withdraws a pending one before it sends another. A pending invitation
  or reset link is a way in that going off closes ("A switch entry"): the connector
  withdraws it though no account is linked yet, and answers `failed` where it cannot.
- Otherwise the connector makes the account with a secret it keeps nowhere: not in a
  file, a log, its store or an answer. The application's administrator sets the first
  password through the application, and the connector's documentation says so beside the
  ways in it closes ("A switch entry"). The manifest has no field for it.

On an account it made, other than an administrator's, the connector replaces an address
or a provider identity it wrote with the one a later record carries, before it carries
out the record's entries, so that a switch that is off closes the new value too. It
notes what it wrote, and leaves a field that now holds neither that nor its marked form,
such as one the person has set since. Where the application refuses the new value, as
when another account holds it, the connector leaves that other account alone, carries
out the entries on the linked one and answers `failed`.

No message of a connector to the console carries a link or a secret by which a person
first signs in (`personal-data.md`, "What a connector may send").

### No key through a role that changes credentials

No key gives its holder a role or group that can change the connector's own
credentials, or the application's permission settings beyond what the holder's own
workspaces hold. A space of the application in which an account holds a role, such as a
site, a course, a project or a team, counts as one of the holder's own workspaces,
whoever gave the role, unless that space is the whole application. A connector refuses
configuration that would deliver a key through one, where it can tell. Application
administrators become so by hand or through the application's identity provider.

### An administrator's account, and the connector's own

An administrator's account is one that holds a role or group of the kind no key gives: one
that can change the connector's own credentials, or the application's permission settings
beyond what the holder's own workspaces hold. The connector reads the account's roles and
groups as the application holds them each time it carries out a record, a full read or a
forget for it. It names, in its own documentation, the roles and groups it counts, and
counts an account whose roles it cannot read as an administrator's.

Where the connector's credentials belong to an account of the application, the connector
links no recipient to that account and ends any link it holds to it. A record for a
recipient with no link whose identity resolves to that account is answered `unlinked`,
and no record or forget changes anything of that account.

Nothing a connector carries out for a record, a full read or a forget ends a sign-in, a
session, a token, a key or an application password of an administrator's account, closes
another way into it, marks a secret of it or deletes it. Where carrying out an entry
would do any of these, the connector leaves what the entry governs as the application
holds it for that account, carries out the record's other entries, and answers `failed`;
the link and its note stay. The answer's counts and the read-back report each such entry
as the application holds it, a switch left on with `granted` `true` ("The counts every
answer and read-back carries"). A switch whose going off ends no way in, such as
membership of a group, goes off for an administrator's account as for any other. Once
the account holds no such role, its records are carried out as any other account's. A
forget is carried out on it as "A forget, and what each side keeps" says.

## The store, and a loss of it

A connector keeps its store under the connection identifier it was paired to and uses it
for no other connection. After losing its store, restoring it from a backup or pairing
with an empty one, it reads every record of its connection (`transports.md`). As it
reads, it applies, by generation, what each record it has read or been sent gives or
takes away, finding the account as "The field an identity is found in" allows; a record
that holds only switches that are off changes nothing of an account found only by the
recipient's identity ("Linking an account to a recipient"). It finds each thing it made,
and that thing's holder, by identifiers the console sent, kept in the application where
the application allows, and makes nothing twice. A connector that makes accounts keeps
the link from a recipient to its account in the application, wherever the application
has a place for it that only the application's administrator, its directory or the
connector can set, change or remove, so that a lost store does not end the link ("An
account a connector makes"). One that makes no account may keep its links in its store
alone, and its documentation then says what a lost store leaves (below). A connector
paired to a second connection identifier applies nothing from the first.

A connector that keeps its note of which accounts it made only in its store, and loses
the store, restores an older one, or loses its own table of links, links such an account
again with no note. The account then counts as the person's own, a later forget gives it
back to the person, and after that forget nothing names it. Where the person is switched
off at the loss and a mark, or a note beside a flag, says who made the account, the note
is not lost: a forget goes by it, and coming back on copies it into the link.

A connector that makes no account, and loses its store, restores an older one, or loses
its own table of links, does not link again an account whose link was in the store alone
and which it can find neither by a mark or a note of its own nor as "The field an
identity is found in" allows, whether an operator gave the account or the connector had
found it by the identity. It answers `unlinked`, the account keeps what it held until an
operator gives it to the recipient again, and a later forget finds nothing of it and is
answered `forgotten` with the account untouched. The console tells the operator of such
an answer, an `unlinked` for a recipient the connection answered `applied` before.

A connector that restarts keeps its key and its store and announces its manifest again
before it sends any other request; under pull it also keeps its feed position
(`transports.md`, "Under pull, the connector reads a feed").

### One connector per connection

However many processes run a connector, its connection has one connector:

- one key at a time (`pairing.md`, "The first call and its answer");
- one store; and
- one recipient's records, and a forget of it, carried out one at a time across all of
  the processes, so that the rule on the highest generation begun holds across them. A
  process that receives a retried generation 17 for a recipient for which another has
  begun generation 18 answers `stale` and carries out nothing of 17.

Under push, every process knows which key proved the code, so that the code is not
ended as proved under a second key (`pairing.md`).

## A reserved test recipient

A connector reads a record for a recipient the specification reserves for tests
(`reservations.md`) as it reads any record, and keeps what it would carry out in its
own store instead of changing its application. For that recipient it makes no account,
links no identity and keeps none, and changes nothing in the application. It answers
that record, and reports that recipient in a read-back, from its store, as it would for
a recipient whose account holds what the store holds. Only the write to the application
and the read from it differ from an ordinary recipient's. The Go helpers and the sidecar
do this themselves, so that a connector built on them needs no code for it.

The conformance suite sends the same records to the reserved person and to an ordinary
recipient the connector has linked, and the two read-backs must match. A connector that
answers the reserved person before it reads the record fails the case
`connector-obligations/reserved-recipient-matches`.

## A forget, and what each side keeps

Every connector carries out a forget for a recipient identifier whatever it holds for
it, nothing included, and answers `forgotten` to the forget and to every repeat,
carrying it out again each time, except as the bullet on an administrator's account below
says and except while it cannot read the links it keeps. A forget of an identifier the
connector never held is answered `forgotten`. So is one for an identifier for which, after
it lost its store, it finds no account by a link, a mark or a note beside a flag, nor by
the identity in the records it has read since the loss.

- It answers `forgotten` only once what its `on_forget` value requires is done. Where
  the application offers no call for part of it, the connector answers once a person has
  done that part in the application, and until then gives no answer: under push it
  answers the forget with HTTP 503, and under pull it leaves the item unanswered and
  goes on with the next one, and the console sends the forget again.
- It removes the person's identity and every data item the console sent about them from
  everything it keeps, a workspace's things included, and keeps only the identifier and,
  until it answers the forget, the link and its note, by which a repeat finds the
  account. It lists the identifier in no read-back and names it in no later message but
  the answer to one that names it, with both generations `"0"` where it keeps none.
- It finds the recipient's accounts by the link it keeps and by the identifier that the
  connection's mark, or its note beside a flag, names ("A switch entry"). Where it lost
  its store or its table of links, or restored an older one, or cannot tell whether it
  did, it also looks by the identity in the records it has read, in the fields that "The
  field an identity is found in" allows. It carries the forget out on each, never
  counting among them an account linked to another recipient or one its credentials
  belong to ("An administrator's account, and the connector's own").
- It carries out its `on_forget` value on the accounts the connection made. Any other
  account is the person's own, whether an operator gave it, the connector found it by
  the identity or its note was lost, and no value deletes or closes it. `manifest.md`,
  "The forget", says what each value does, what ends on an account of the person's own,
  and what stays because other people share it. The connector touches nothing else the
  application holds in a workspace's name. Where the connector looks by the identity
  too, a membership, seat or role that a key gives counts as given by the connection.
- An administrator's account the connection made is changed by no value until a person
  has taken the role off it or deleted it. The connector then carries out its value on
  the account and answers the forget, and until then gives no answer, as for a part the
  application offers no call for. An administrator's account that is the person's own is
  handled as any other account of the person's own, except that the connector leaves
  anything the connection gave it whose end would close a way into it, such as a seat
  that sign-in requires, until a person has taken the role off the account, ended that
  thing or deleted the account. It carries out the rest of the forget at once and keeps
  the link; it then ends what it left and answers the forget, and until then gives no
  answer, as for a part the application offers no call for.
- A connector that makes accounts, itself or through an invitation or a reset it sends,
  declares `delete` or `detach`, not `unlink`. A connector that makes no account, such as
  one whose switch ends a group's membership, keeps `unlink`.
- It answers any later record, and any later request other than a lifecycle request,
  that names the identifier `forgotten`, with nothing applied. A new recipient with the
  same identity gets an account once the forget is answered, where the application allows
  one under the same value. Until then an account the forget still waits on stays linked
  to the forgotten identifier, and a record for a recipient with no link whose identity
  resolves to that account, where the connector finds it as "The field an identity is
  found in" allows, is answered `linked_elsewhere`, and otherwise `unlinked` ("Linking
  an account to a recipient").
- In a version that defines lifecycle requests, a lifecycle request that names the
  identifier as the person who acted, when the connector does not already hold that
  request by instance and generation, is answered `declined` with the reason
  `forgotten`, and nothing is carried out. A repeat of a request the connector holds,
  open while the answer is `working` or answered finally, is answered from what it
  holds, never `forgotten`.
- A running `reclaim` for that person is destroyed at once.
- A recipient whose identity is pending, because the answer was `unlinked`, never links
  once a forget arrives.
- A request of another operation posted to the forget endpoint is refused with nothing
  applied (`signatures.md`).

The console's side of a forget is this. When it erases a person it cuts the person off
everywhere at once. After the erasure's wait it sends a forget request for that person
to every connection that holds a record for them, a retired connection when it is paired
again, without waiting for any record to be applied, but none while a staged manifest
changes `on_forget` (`manifest.md`, "Staging and approval"). It sends it again until a
signed answer says `forgotten`. It keeps, per connection, only the identifier and when
the forget was sent and answered, sends no later record for that identifier, and answers
any read-back item that names it with the forget again. It deletes the region data of
the person's records. After the erasure's wait it may hold the forget back while an
operator settles an account that the connector may no longer know it made, because the
connector lost its store or restored an older one.

## Silence changes nothing

A connector does not end any access, take any account out or apply any step because it
has not heard from the console. However long it has not heard from the console, it
leaves every key as the last record gave, or, for an administrator's account whose entry it
answered `failed`, as the application holds it, and its read-back reports what the
application holds. A console that sends nothing for twice the read-back interval leaves
every key as the last record gave, or, for an administrator's account whose entry was
answered `failed`, as the application holds it, and nothing ended.

## A connector that declares usage

The acquire, its answer, the commit and the release are not defined in protocol 0.1.
The version that first sends them publishes them, and a connector that declares
`usage` has nothing to send under that class until then. That version starts from the
rules below and may change them, except as `personal-data.md`, "Commits, releases and
failures", says.

A connector that declares `usage` treats an acquire that gets no answer within its own
deadline, or an answer it does not act on, as a refusal, and sends that acquire no more.
A manifest declares nothing about a console that cannot be reached: every key the
console counts refuses while the console cannot answer. A `key_replaced` answer to an
acquire is a refusal too (`signatures.md`).

- A commit and a release name the lease the console granted, and no application
  identifier for a thing.
- On a key the console counts, a connector acquires before it brings a thing out of
  the state the manifest names as `before_delete`, through a path it gates.
- A connector that committed a lease for a thing sends its release when the thing moves
  into that state, or when it learns of the move, and not at the delete.
- No usage figure carries the field `period` in this version, and a usage report moves
  no count the console keeps.
