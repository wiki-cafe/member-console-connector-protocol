<!-- SPDX-License-Identifier: Community-Spec-1.0 -->

# Pairing

Pairing binds a connector to a connection: each side learns the other's public key,
and both have shown that they hold the same one-time code. This page fixes the
addresses a console may call, the two forms of the code, the secret, the `pair` call
and its answer, the proofs and their bytes, what each side does with an answer it
does not know, a code proved under a second key, pairing again, replaced keys,
suspension, and the identifiers a connector keeps for good.

The key words MUST, MUST NOT, SHOULD and MAY are used as RFC 2119 and RFC 8174 use
them. `signatures.md` fixes the signatures every message carries, `transports.md`
the paths, and `json-spelling.md` how a message is written.

## Who pairs with whom

A connection runs under one transport, `push` or `pull`, the one it was paired under
(`transports.md`).

- Under push, the connector serves an address and the console calls it. The
  connector makes the code and shows it, an operator enters it in the console with
  the address, and the console makes the first call.
- Under pull, the console makes the code and shows it as one address, an operator
  gives it to the connector, and the connector makes the first call.

In both, the side that makes the first call is the caller and the side that answers
is the answerer. A pair of keys is bound by the first call and the answer to it, and
nothing else binds a key.

## The origins a console may call

Everything in this section concerns a push connection, because only under push does
the console call an address.

A deployment keeps a list of connector origins in a setting that only whoever deploys
the console can change: no page edits it and nothing the console stores holds it. Each
entry is an `https` origin, written as a host with an optional port or as `*.`
followed by a domain.

- A port that is absent means 443.
- `*.example.org` matches any host with at least one label before `example.org`, and
  does not match `example.org` itself.
- The list is empty by default, so a deployment connects no push connector until it
  names one.

A console refuses, before any call, a push connection whose address is not an
`https` URL whose origin matches an entry, and holds an operator's edit of a
connection's address to the same rule. An address carries no user information, no
query and no fragment, and MAY carry a path. A console stores it without a trailing
`/` and sends every connector path after the whole address, so the address
`https://site.example.org/wp-json/membcons/` is stored as
`https://site.example.org/wp-json/membcons` and the pairing call goes to
`https://site.example.org/wp-json/membcons/connectors/pair`. Editing an address
changes the address alone: the connection keeps its key and its approval, and no
pairing happens.

### HTTPS and private connections

A console and a connector carry every call over HTTPS and verify the other side's
certificate, and neither skips verification for any connection. The hop from a
TLS-terminating proxy to the program behind it is not such a call.

- A connection's address MUST NOT resolve to a loopback, link-local or private
  address unless its origin matches an entry of a second deployment-only list, the
  private origins.
- An entry of that list is a pattern written as in the list of origins, which
  matches only origins an entry of the list of origins also matches. It MAY name a
  file of certificate authorities, which the console then trusts for the origins the
  pattern matches and for no other.
- A third deployment-only list holds the address ranges of the proxies whose
  forwarding header a console reads for the address a pairing proof came from. It is
  empty by default, and no path but the pairing confirmation reads a forwarding
  header.
- A connector or a console that makes a first call pairs with nothing whose
  certificate it cannot verify. A connector that cannot verify the console's
  certificate sends no proof and pins nothing. Under push the connector takes the first
  call, and it verifies the certificate of `console_base` on every call it makes there
  and sends nothing to a base whose certificate it cannot verify.

Boot validation of a console refuses, in one error that names each setting, an entry
that is not an `https` origin pattern, a private pattern that matches an origin no
entry of the list of origins matches, a file that cannot be read or holds no
certificate, and a range that does not parse.

## The secret

A code's secret is ten characters of Crockford's base32 alphabet,

```
0123456789ABCDEFGHJKMNPQRSTVWXYZ
```

chosen by a cryptographic random generator, and shown as two groups of five, such as
`A0CDE-1GHJK`. Crockford's text says what a decoder does with hyphens, and what an encoder does
with case:

> "Hyphens are ignored during decoding." (Douglas Crockford, Base 32, https://www.crockford.com/base32.html)

> "When encoding, only upper case letters are used." (Douglas Crockford, Base 32, https://www.crockford.com/base32.html)

The side that enters a code reads the secret as follows. This rule is this
protocol's own: it removes more than Crockford's decoding does, refuses a `U`, and is
the only entry rule.

1. Remove every character that is not an ASCII letter or digit.
2. Make the letters capitals by ASCII rules alone, so that the letter `i` is `I` in
   every locale and never `İ`.
3. Read `O` as `0` and `I` and `L` as `1`.
4. Take the first ten characters that remain, and ignore what follows.

A secret of fewer than ten characters after step 3, or one holding a `U` among its
ten, is refused before any call: the entering side sends no proof and spends no
attempt. The secret is therefore the same whether entered in lower case, with a dash,
a space, a tab, a no-break space or a trailing newline, or with `O` for `0`.
`vectors/0.1/pairing.json` lists the forms.

The field in which an operator types a code SHOULD turn off automatic correction,
automatic capitals and spell checking.

A code lapses one hour after it is made. Five failed proofs end a code that no proof
has verified; a proved code is checked until it lapses.

## The pull code

Under pull, a console shows the code as one address:

```
<base>/connectors/pair/<connection identifier>#k=<key>&s=<secret>
```

- `<base>` is the console's HTTPS base URL without a trailing slash. An operator
  never types it.
- `<connection identifier>` is the connection's identifier, a lowercase UUID in the
  8-4-4-4-12 form.
- `<key>` is the console's 32-byte Ed25519 public key for the connection in
  unpadded base64url (RFC 4648, section 5).
- `<secret>` is the ten characters, shown as two groups of five or as ten.

A pull code is not a message and carries no version.

A connector reads the code as follows. The code is malformed when

- its scheme is not `https`;
- its path does not end in `/connectors/pair/<identifier>` with a lowercase UUID;
- it has no fragment;
- `k` is absent, or is not 43 unpadded base64url characters that decode to 32
  bytes; or
- `s` is absent or fails the entry normalisation above (fewer than ten characters,
  or a `U`).

A connector ignores any part of the code it does not know, so a fragment with an
extra parameter `x=1` pairs as the code without it. It takes the console's base as
the code without its fragment and without its final
`/connectors/pair/<connection identifier>`, and sends every later console path after
that base. For the code
`https://coop.example/console/connectors/pair/<identifier>#k=...&s=...` the proof goes
to `https://coop.example/console/connectors/pair/<identifier>` and the later calls
under `https://coop.example/console/connectors/`.

The console's pairing endpoint serves no key. It finds the code by the identifier in
its path, and answers an unknown identifier and a lapsed code alike, with `no_code`.
No message carries the console's key to an unpaired connector. A browser or a chat
program that opens the code sends the path and no fragment, so it sends no secret.

## The push code

Under push, the connector makes the code, shows its secret as two groups of five,
keeps the time it was made, and counts the failed proofs it answers. An operator
enters the secret and the connector's address in the console. The console makes the
connection's identifier and its own key, and calls `<address>/connectors/pair`. The
connector learns the identifier and the console's key from that call, and pins the key
only when the proof verifies.

The push connector takes the console's base from the call's `console_base`, as a pull
connector takes it from the code, and sends its later announcements and full reads
under `<console_base>/connectors/`. The base is an `https` URL with a host, as a pull
code's is, because every call to the console is over HTTPS, and it may carry a path. It
has no user information, no query, no fragment and no trailing slash, and names a port, if
any, from 1 to 65535, because the connector writes each console path after it and dials it: the connector refuses a `pair` whose
`console_base` is not of that form as a malformed call (see "A malformed call").

## The first call and its answer

The side that makes the first call sends `pair` with the members of the envelope
(`signatures.md`) and

| Member | Carries |
| --- | --- |
| `caller_key` | the caller's public key, unpadded base64url of its 32 bytes |
| `proof` | the caller's proof of the code over its own key and the connection identifier, unpadded base64url of 32 bytes |
| `manifest` | under pull, the connector's manifest |
| `console_base` | under push, the console's HTTPS base URL without a trailing slash: an `https` URL with a host, a path if any, and no user information, query, fragment or trailing slash, and a port, if any, from 1 to 65535 |

A connector makes a new key for each new code it proves: under pull the `caller_key`
of its call, and under push the `answer_key` of its answer. A pairing again therefore
binds a key the connection never had.

The answerer verifies the proof before it pins any key, pins the caller's key only
on a proof that verifies, and answers `pair_result` with an `outcome`:

| Outcome | Meaning |
| --- | --- |
| `paired` | the proof verified and the caller's key is bound; carries `answer_proof`, and under push also `answer_key`, the connector's public key, and `manifest` |
| `proof_failed` | the proof did not verify; spends one attempt; carries no `answer_key`, no `answer_proof` and no `manifest` |
| `no_code` | the code has lapsed, five failed proofs ended it, or the answerer does not hold it |
| `code_proved_twice` | a second key proved the code, or a later message was signed by a console key the connector dropped for that reason |
| `refused` | under pull only: the proof verified and the console refused the manifest; carries `problem` and `field` (`manifest.md`) |

The answer is signed by the answerer's key. Only a `paired` answer carries
`answer_proof`, the answerer's proof of the code over both keys.

### What each side takes from the answer

- Under push, the console takes the connector's key only from the `answer_key` of a
  `paired` answer that is signed under that key and whose `answer_proof` verifies.
  For a `paired` answer signed under another key, or
  whose `answer_proof` does not verify, the console pins no key, inserts no
  connection and ends its record of the code with `end_reason` `failed_proofs`.
- Under push, every outcome but `paired` comes without a key the console holds, so
  the console reads it without verifying its signature, pins nothing from it, and
  acts on it only by ending its own record of the code. A party on the path can end a
  record with a forged answer other than `paired`, as it can by dropping the call, and
  the operator then makes a new code.
- Under pull, the connector takes the console's key only from the code, pins it only
  after a `paired` answer signed by it whose `answer_proof` verifies, and on a
  `paired` answer whose `answer_proof` does not verify pins nothing and sends no
  further call. A pairing answer signed by another key pins nothing and sends no
  further call either.
- A `refused` answer binds nothing and spends no attempt. The connector calls again
  under the same key and proof with a corrected manifest once its manifest changes,
  and the same call is then answered `paired`. A connector that reads a `problem` it
  does not know shows `problem` and `field` and calls again, under the same key and
  proof, only after its manifest changes or after it restarts (`versions.md`).
- A first call repeated after a lost answer, with the same key and proof, is answered
  again and spends no attempt. A connector keeps one key across the retries of one
  code, and across every process that runs it (`obligations.md`).

### An outcome the receiver does not know

An `outcome` the receiver does not know, and an absent, empty or `null` one, mean not
paired. The receiver pins nothing, shows the answer to its operator, and makes no
further call with that code. `pending` is such a value. No closed list gives an
absent value another meaning.

### A malformed call

A receiver refuses, without stretching the secret and spending no attempt, a `pair`

- whose `connection_id` is not 36 lowercase ASCII characters in the 8-4-4-4-12 form,
- whose `caller_key` or `proof` does not decode to 32 bytes, or
- sent to a push connector, whose `console_base` is not an `https` URL with a host and with no user information, query, fragment or trailing slash, and with a port, if any, from 1 to 65535. A bare `?` is a query, a bare `#` a fragment and a colon with no port is a refused port.

It answers with HTTP status 400 and no body, once the call's headers pass their checks
and its body is within the bound (below). The caller reads that answer as not
paired, pins nothing, and does not send that call again. The forms that do not
decode are a padded value, a value in the standard base64 alphabet, a value in the
`whpk_` form and a value of 31 or 33 bytes. Four wrong proofs after such a call leave
the code live. The headers and the timestamp of a `pair` are checked before its body,
as every message's are (`signatures.md`), so a malformed `pair` whose headers fail is
answered 401.

RFC 9562 spells a UUID in either case:

> "Note that the alphabetic characters may be all uppercase, all lowercase, or mixed case, as per Section 2.3 of [RFC5234]." (RFC 9562, section 4)

This protocol writes and accepts the lowercase form only, because the identifier
enters every input and the signature as its 36 ASCII characters.

## The proof's bytes

Every proof is made from the secret's ten ASCII bytes after the entry
normalisation, the connection identifier and the public keys.

- The identifier enters every input as its 36 ASCII characters: lowercase
  hexadecimal and hyphens in the 8-4-4-4-12 form. These are the bytes the signature
  signs. It never enters as its 16 bytes, upper-case, or in any other form.
- A public key enters as its 32 bytes (RFC 8032, section 5.1.5), never in its
  base64url or `whpk_` form.
- Every field has a fixed length, so no input carries a length.

**The salt** is `membcons pair salt v1`, one zero byte and the identifier: 58 bytes.

**The key K** is PBKDF2 with HMAC-SHA-256 (RFC 8018, section 5.2) over the secret's
ten ASCII bytes, with that salt, at 100,000 iterations, 32 bytes long. RFC 8018
defines the function:

> "PBKDF2 applies a pseudorandom function (see Appendix B.1 for an example) to derive keys." (RFC 8018, section 5.2)

K is made from the secret and the identifier alone, so it is the same for both sides
and for any key.

**The caller's proof** is HMAC-SHA-256 (RFC 2104) under K over `membcons pair caller v1`,
one zero byte, the caller's key and the identifier: 92 bytes. The label is 23 bytes
of text, so the layout is

```
"membcons pair caller v1" 0x00 caller_key(32) connection_id(36)
```

**The answerer's proof** is HMAC-SHA-256 under K over `membcons pair answer v1`, one
zero byte, the caller's key, the answerer's key and the identifier:
```
"membcons pair answer v1" 0x00 caller_key(32) answer_key(32) connection_id(36)
```

124 bytes.

Each proof travels as unpadded base64url (RFC 4648, section 5) of its 32 bytes, and
is compared in constant time. A proof for one purpose never passes for another: a
caller's input under the answer's label, a proof over the identifier's 16 bytes, over
its upper-case form, or over a key's `whpk_` form does not verify.

Unpadded base64url is the form of every key and proof on the wire:

> "This encoding may be referred to as "base64url"." (RFC 4648, section 5)

> "In some circumstances, the use of padding ("=") in base-encoded data is not required or used." (RFC 4648, section 3.2)

A value of 32 bytes is 43 characters unpadded. `vectors/0.1/pairing.json` holds the
salt, K, both inputs and both proofs for one code, the forms that do not verify, the
`pair` bodies a receiver refuses before stretching, and the spellings of a key.

## The side that verifies proofs

A side that verifies proofs, which under push is the connector and under pull the
console:

- verifies a proof before it pins any key;
- counts each proof that does not verify, ends at the fifth a code that no proof has
  verified, and ends every code one hour after it was made;
- answers a proof of a code that has lapsed, that five failed proofs ended or that it
  does not hold `no_code`, so the sixth proof of an ended code is `no_code`;
- answers a repeat of the first call with the same key and proof again and spends no
  attempt;
- keeps checking proofs of a proved code until the code lapses, however many fail, so
  that a valid proof under a second key is still answered `code_proved_twice`.

A push connector answers `paired` with `answer_key`, `answer_proof` and its manifest
only on a proof that verifies, and a wrong proof `proof_failed` with none of them.
Under push the connector takes the console's base from the call's `console_base`.

## A code proved under a second key

Until a code lapses, the side that verifies its proofs treats a valid proof under a
second public key as a code seen by another party:

- it ends the code, with the console's `end_reason` `second_key`;
- it pins neither key;
- it answers that proof and every later proof of that code `code_proved_twice`;
- it spends no attempt on the second key's proof.

The key that proved a code is kept until the code lapses. A key whose proof verified
and was answered `refused` is kept as well, without binding, so a later valid proof
under another key ends the code `second_key`.

When a first key had already been confirmed, the rule runs in both directions.

- A console that had confirmed the first key stops delivering to the connection, sets
  the approval back to pending, and keeps that state until the connection is paired
  again, unless a later pairing again of the connection has been confirmed since.
  Nothing the connection holds is taken.
- A connector that had pinned the first console key drops it and stays unpaired until
  it is paired again. A push connector then answers every later message signed by the
  dropped key `code_proved_twice` until it is paired again, and the console takes
  that answer to any message after its confirmation as a second key after
  confirmation: it stops delivering and sets the approval back to pending.
- A side that gets `code_proved_twice` shows it to its operator and does not try that
  code again. The console shows, under a code of this kind, the line "Two keys proved
  this code. Make a new code." and no confirm control.

## What the console shows before it confirms

Before an operator confirms a first pairing, or a pairing again under pull, the
console shows the connector's manifest, the time the proof arrived as a clock time
and an age, a count of refused attempts at the code, so that a second key is told
from a wrong secret, and the address the proof came from only where a trusted proxy
reported it. The console reads a forwarding header only when the request's peer
address is inside a trusted range, reads the address from the right of it skipping
entries inside a trusted range, and records it only when it is known. Sign-in and
logs keep the address the connection came from.

A first pairing an operator declines retires the pending connection and ends its code
with `end_reason` `declined`. A pairing again an operator declines, and a code that
ended before confirmation, change nothing on the connection, its keys, its records or
its status. The connector may by then sign under its new key alone, which the console
refuses, and the operator then pairs the connection again with a new code. A code
ended by confirming carries `end_reason` `confirmed`. Under push
each of these holds for the record the console keeps for the code it submitted. Until
a first pairing is confirmed, under either transport, the console verifies the
connector's messages for that connection under the key the code bound.

## Pairing again

An operator starts a pairing again from the connection's page, whether the connection
is retired or not. The connection keeps its identifier, its recipients' identifiers
and every record, and a manifest that differs from the approved one is staged as a
change (`manifest.md`).

- Before confirming, the console shows the new address beside the old, where the old
  key last signed a message the console verified, and the line "Records stop reaching
  the old connector. What its application holds stays as it is."
- Between the proof and the confirmation the console sends the new key nothing, keeps
  accepting the old key, and refuses a message signed by a new key with HTTP status
  401, which the connector sends again (`transports.md`). Under push the new address
  waits in the record the console keeps for the code and becomes the connection's
  address only at the confirmation, so records go to the old connector until then.
- From the confirmation the console refuses the old key and answers a message it
  signs `key_replaced` (`signatures.md`).
- A connector that pins the console's key in a pairing holds no other console key for
  that connection from then on, and refuses a message that only an earlier one signed
  as any whose signature does not verify. A console can take a new key for a
  connection, so that a pairing again ends a key that someone else may hold.
- A retired connection accepts no message and returns only by pairing again.
- The console records each pairing again with who made it, when and the address where
  known.

A pairing again whose manifest names a provider other than the connection's is
refused. A console also refuses to pair a connection that it serves from its own
code and not through this protocol.

A first pairing whose manifest names a provider the console already has, whether a
connection holds it or not (a retired connection included, and a provider the console
serves from its own code), is refused with `problem` `not_allowed` and `field`
`/provider`: under pull as a `refused` answer, under push by ending the record
`manifest_refused`. The console's page names the connection, or, for a provider no
connection holds, the provider's display name, and shows that a second installation
registers under a provider key of its own. A first pairing never attaches to a
provider the console already has: a connector that names the key of a provider the
console serves from its own code is refused, and no connection is made for it. A provider keeps one connection.

## Suspension

An operator suspends and resumes a connection from its page. While a connection is
suspended the console sends it no push, read-back or feed item and acts on no message
from its connector: it refuses each with HTTP status 401 once its signature verifies,
with a `message` that names the suspension (`signatures.md`). The connection keeps its
key and its approval, and every record stays as it is.

The connector keeps its key and its store, shows whoever runs it that its messages are
refused, and sends each refused message again as `transports.md` says, so that it is
heard within five minutes of a resume. Resuming delivers what changed while the
connection was suspended.

## The identifiers a connector keeps for good

The identifier the console gives a recipient on a connection never changes, and no
other recipient of the connection, person or workspace, is ever given it, not even
after a forget or a restore of the console from a backup. A console therefore does not
number them in turn: it makes each from at least 120 random bits, or as a keyed hash
of an identifier of its own that it never gives twice. No key rotation and no pairing
again changes one, and a restored console keeps those its backup holds. An identifier,
and a workspace's `organization_id`, is 1 to 64 characters from `A-Z`, `a-z`, `0-9`,
`-` and `_`.

A connector keeps its store under the connection identifier it was paired to and uses
it for no other connection, and a connector paired to a second connection identifier
applies nothing from the first.

A connector that has lost its store finds each thing it made, and its holder, by the
identifiers the console sent, and makes nothing twice (`obligations.md`).

## What the vectors cover

`vectors/0.1/pairing.json` holds the secret in the forms an operator may type it, the
salt, K and both proofs of one code, the proofs that do not verify, the `pair` bodies a
receiver refuses before any stretching, the pull codes a connector reads or refuses,
and the two spellings of a public key. A helper reaches the vector's result in each
case.
