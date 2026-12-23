<!-- SPDX-License-Identifier: Community-Spec-1.0 AND Apache-2.0 -->

# Signatures

This page fixes how every message of the connector protocol is signed, what a
receiver checks before it acts on a message, and how an answer names the request it
answers. The key words MUST, MUST NOT, SHOULD and MAY are used as RFC 2119 and
RFC 8174 use them.

The scheme is Standard Webhooks' asymmetric scheme, `v2a`, at commit
`3d65b1824b6697f05a5a4584e7062bd23512fc8e` of
<https://github.com/standard-webhooks/standard-webhooks>, file
`spec/standard-webhooks.md`. Every quotation of Standard Webhooks below is taken
from that file at that commit and names its section. The scheme's bytes are fixed
here and not by reference, and `vectors/0.1/signatures.json` carries the standard's
own test vector and the vectors of this protocol.

## The headers

Every message of the protocol carries the three headers of Standard Webhooks
(section "Webhook headers (sending metadata to consumers)"):

> "`webhook-id`: the unique webhook identifier described in the sections above." (Standard Webhooks, "Webhook headers (sending metadata to consumers)")

> "`webhook-timestamp`: integer unix timestamp (seconds since epoch)." (Standard Webhooks, "Webhook headers (sending metadata to consumers)")

> "`webhook-signature`: the signature(s) of this webhook." (Standard Webhooks, "Webhook headers (sending metadata to consumers)")

"Every message" covers the console's pushes and requests to a connector, a
connector's requests and reports to the console, and every answer in either
direction. A message without all three headers, or whose `webhook-signature` holds
no `v2a` entry that verifies, MUST be refused. A refused message is applied, stored
and logged no further than the fact of its refusal. An answer with another HTTP
status than 200 is no message: the sender reads its status, its `Retry-After` and its
`message`, signed or not (`transports.md`). The one message read unsigned is a
`pair_result` under push whose outcome is not `paired` (`pairing.md`).

### The message identifier

`webhook-id` is 1 to 256 characters from `A-Z`, `a-z`, `0-9`, `-` and `_`. It holds
no full stop, because the signed string joins its parts with full stops:

> "It's important that both the message id and the timestamp not be user controlled, or at the very least not be allowed to include any `.` to prevent certain attacks." (Standard Webhooks, "Signature scheme")

A message whose `webhook-id` is outside that shape, `msg.1` included, MUST be
refused.

### The timestamp

`webhook-timestamp` is the sender's clock as whole seconds since the Unix epoch, in
decimal. A receiver MUST refuse a message whose timestamp differs from the
receiver's own clock by more than five minutes, in either direction. A difference of
exactly 300 seconds is accepted and one of 301 is refused. The tolerance is the
protection against replay that Standard Webhooks asks for:

> "Make sure to verify the `webhook-timestamp` header has a timestamp that is within some allowable tolerance of the current timestamp to prevent replay attacks." (Standard Webhooks, "Verifying signatures")

## The signed bytes

A signature covers the string

```
<connection identifier>.<webhook-id>.<webhook-timestamp>.<body>
```

where the parts are joined by single full stops and each is the bytes as sent:

- `<connection identifier>` is the 36 ASCII characters of the connection's
  identifier, lowercase hexadecimal and hyphens in the 8-4-4-4-12 form, such as
  `0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12`. It is the pull code's identifier and the
  `connection_id` of the body, and it is compared byte for byte. An upper-case
  spelling is another identifier, and a signature over it does not verify under the
  lowercase one. It is neither the identifier's 16 bytes nor any other form.
- `<webhook-id>` and `<webhook-timestamp>` are the header values.
- `<body>` is the body's bytes before any content coding (below).

The string is hashed with SHA-256, and the 32 bytes of the hash are signed with
Ed25519. Standard Webhooks says what is hashed and signed:

> "The signed content is hashed with SHA-256, and the resulting hash (the raw 32 bytes, not a hex or base64 representation of them) is signed using standard (pure) ed25519:" (Standard Webhooks, "Asymmetric signatures")

Ed25519 here is the pure scheme of RFC 8032, section 5.1. A signer MUST NOT use
Ed25519ph, the variant that hashes the message with SHA-512 first. RFC 8032 says
what makes Ed25519 the pure scheme:

> "For Ed25519, dom2(f,c) is the empty string." (RFC 8032, section 5.1)

A signature entry in the header is `v2a,` followed by the standard base64 alphabet
with padding (RFC 4648, section 4) of the 64 bytes of the signature. Standard
Webhooks' own example is

```
v2a,kG9XaxZjAEpKB8KeQQb5G1Xp73YH5Rf5gxoWe7cg1kYMiyspdtZXe9w+dAwKeOurAwxfqmlOG/QR4m9s37DzAg==
```

The endpoint identifier of Standard Webhooks is, in this protocol, the connection
identifier above. Standard Webhooks says how it is held:

> "When verifying asymmetric signatures, use the endpoint ID the producer shared with you, never one taken from the request." (Standard Webhooks, "Verifying signatures")

A receiver therefore verifies under the identifier of the connection whose keys it
holds, and never under an identifier it reads from the request. The body's
`connection_id` is checked against it (see "The checks every endpoint makes").

### The header

`webhook-signature` holds entries separated by single spaces:

> "The signature header is a space delimited list of signatures associated with this webhook." (Standard Webhooks, "Webhook headers (sending metadata to consumers)")

The header holds at most eight entries. A receiver refuses a message whose header
holds more, before it verifies any entry, as it refuses one whose signature does not
verify.

A sender sends no `v1` and no `v1a` entry. A receiver skips every entry whose prefix
is not `v2a,`, and a message whose only entries are skipped is unsigned. A `v1a`
entry beside a `v2a` entry that verifies does not make the message invalid.

### Keys

A public key is 32 bytes (RFC 8032, section 5.1.5) and travels as unpadded base64url
of those 32 bytes (RFC 4648, section 5), 43 characters, as the pull code's `k` does.
A library that reads Standard Webhooks' `whpk_` form reads the standard base64
alphabet with padding, and a helper converts between the two. No signed input, and
no proof of `pairing.md`, uses the `whpk_` form.

A receiver holds a list of keys for the connection and accepts a message when any
`v2a` entry verifies under any key of the list:

> "Consumers (and libraries) should therefore support verifying against a list of trusted public keys, and accept the webhook if any signature in the header verifies with any of them." (Standard Webhooks, "Verifying signatures")

A connector's list holds one key, the console key it pinned last (`pairing.md`, "Pairing
again").

During an overlap of its keys a sender MAY send one `v2a` entry for each of its two
keys, separated by a space. A receiver holding either key accepts the message, and a
receiver holding neither refuses it.

A receiver takes its keys only from the pairing it took part in (`pairing.md`), and
never from a header or a body:

> "Consumers should establish a trust list of public keys and signature schemes. Do not blindly trust signatures produced by untrusted public keys (e.g. by reading the public key from an additional header from the request payload)." (Standard Webhooks, "Additional considerations:")

## The body is signed before any content coding

A sender signs the body's bytes before any content coding, and sends a request with
no `Content-Encoding` header. A receiver of a request or of an answer removes any
content coding first and verifies over the decoded bytes. A proxy that compresses an
answer with gzip changes the bytes on the wire and not the bytes signed. A signature
over the coded bytes does not verify.

A signed body is sent as it was signed. Standard Webhooks puts the reason:

> "it's important to make sure that the payload sent is the same as the payload signed." (Standard Webhooks, "Signature scheme")

A receiver therefore verifies the bytes it received, and decodes the message from them
only once they verify: before that it reads of the body only the connection it names
(see "The checks every endpoint makes").

## The checks every endpoint makes

Every endpoint, the forget endpoint included, makes these checks, in this order,
before any handler runs, and acts on nothing of a message that fails one.

1. The three headers are present.
2. `webhook-id` is in its shape, and the timestamp is within the tolerance.
3. The body is read with any content coding removed, and is no longer than the bound
   of `transports.md`.
4. The body is one JSON object whose `connection_id` names a connection the receiver
   holds keys for: for a connector, the identifier of its own connection.
5. `webhook-signature` holds at most eight entries (see "The header"), and a `v2a`
   entry of it verifies under a key of the receiver's list for that connection.
6. The body's `op` is present, is one of the operation names of `transports.md`, and
   is the operation of the endpoint the message arrived at. A body of operation
   `apply` posted to the forget endpoint fails here.
7. The body's `protocol_version` names the major that the receiver speaks for the
   connection (`versions.md`). A console judges a `pair` and an `announce` by the
   version their manifest names instead, and refuses one it does not speak with
   `unsupported_version` (`manifest.md`).

A `pair` is checked in the same order: its headers and timestamp before its body, and
its signature under the key it carries (see "The pairing messages"). Check 4 asks of
a `pair` only that its body is one JSON object: under pull, an identifier the console
does not know is answered `no_code`, signed with any key, and the connector stops.

A refusal carries no outcome from the answer vocabulary of `transports.md`: it is a
Connect error answer, which carries `code` and `message` and no `details`
(`json-spelling.md`). A message signed by a key the connection never had is refused
with no outcome as well.

The body of a message carries `protocol_version`, `connection_id` and `op`, and the
body of an answer also `in_reply_to`. The message identifier is the `webhook-id`
header and no member of the body.

### The answer to a refused request

A receiver answers a request that fails a check with the kinds of refusal of
`json-spelling.md`:

- one that fails check 1 or 2, names in check 4 a connection the receiver holds no
  keys for, or fails check 5, with HTTP status 401: the message was not accepted;
- a body that passes the bound at check 3 with HTTP status 413;
- a body whose content coding cannot be removed at check 3, one that is not one JSON
  object at check 4, and one that fails check 6 or 7, with HTTP status 400.

Since the headers are checked before the body is read, a body above the bound whose
headers are missing or whose timestamp is outside the tolerance is answered 401, and
not 413.

Every 401 carries the header `WWW-Authenticate: Webhook-Signature`, a challenge with no
parameter that names the header that holds the signature. A sender reads nothing from
it. RFC 9110 requires a challenge on every 401:

> "The server generating a 401 response MUST send a WWW-Authenticate header field (Section 11.6.1) containing at least one challenge applicable to the target resource." (RFC 9110, section 15.5.2)

A console judges whether it acts on a connection's messages, a suspended or retired
connection's included (`pairing.md`), only after check 5: it refuses a message whose
signature verifies for a connection that is suspended or retired with HTTP status 401,
and its `message` names the cause. A message for a connection the console does not
serve, and one whose signature does not verify, are refused with no cause named, so a
caller without the connection's key learns nothing of the connection's status. A
console's refusal of a timestamp outside the tolerance names that cause too, since the
sender chose the timestamp.

A refusal never ends a key. Only a signed answer that says so ends one: `key_replaced`
(below) and `code_proved_twice` (`pairing.md`). What a sender does after a refusal is
in `transports.md`.

## An answer names the request it answers

Every signed answer carries `in_reply_to` in its signed body: the `webhook-id` of the
request it answers or, under pull, the identifier of the feed item it answers
(`transports.md`).

- The requester MUST refuse an answer whose `in_reply_to` is another identifier. A
  refused answer counts as not done: the request is sent again and the lag is shown.
- On an `apply` answer, the console also refuses an answer whose generation is not
  the one it pushed: an `applied` answer whose `applied_generation` is another
  number than the pushed generation, and a `failed` or `unlinked` answer whose
  `applied_generation` is the pushed generation or higher (`obligations.md`).
- A responder signs each answer when it sends it and stores no signed bytes.

### The identifier a push carries

The `webhook-id` of a push is fixed by its record and its generation
(`transports.md`), so that every attempt to push that record at that generation
carries it. A retry carries the identifier of the first attempt, with a fresh
timestamp and a fresh signature. A later generation carries another identifier. The one
re-check after an announcement is no attempt at that push: it carries the identifier
followed by `-recheck` (`versions.md`).

### A repeated identifier is not refused

A receiver MUST NOT refuse a message because it has seen its `webhook-id` before,
and MUST answer a repeated request again, with a fresh signature. This departs from
one recommendation of Standard Webhooks, which a receiver of this protocol does not
follow:

> "Use the `webhook-id` header as an idempotency key to prevent accidentally processing the same webhook more than once (e.g. save the IDs in redis for 5 minutes)." (Standard Webhooks, "Verifying signatures")

A record carried out again is the protocol's own way of reaching the same state
(`obligations.md`), and replay is bounded by the timestamp tolerance and by the rule
that a record at a generation below the highest begun is `stale`.

## A signature by a replaced key

When the console receives a message signed by a key that pairing again replaced
(`pairing.md`), it refuses the message and answers with the outcome `key_replaced`,
whether or not the connection is suspended. The answer is signed with the console's
key for the connection, carries `in_reply_to` for the message, and carries the time
the key was replaced as `replaced_at`.

A console answers so for at least 30 days after the replacement. After that it MAY
refuse such a message as one whose signature does not verify, with HTTP status 401
(see "The answer to a refused request"). A console MAY keep a replaced key for longer.

`key_replaced` ends the key it answers, for the whole connection. A connector that gets
it stops signing with that key: it sends no further message signed by it, on any
endpoint, neither the message it answers nor a poll, an answer, an announcement or a
page of a full read, and shows its operator that the connection was paired again with
another key. It sends again once it is paired again, under the new key. A connector
that gets `key_replaced` to an acquire refuses its holder's create and takes no
fallback. The console MAY answer any request a connector sends with `key_replaced`.

A push connector whose key a `key_replaced` answer ended, and that is not yet paired
again, answers each call of the console whose signature verifies with HTTP status 503,
which the console reads as no answer (see "An answer that is not an answer") and sends
again once the connector is paired again.

## An answer that is not an answer

`transports.md` says when a request has no answer ("No answer, and what a sender
does"), such as one answered with HTTP 429 or 503. A console MUST NOT
store such an answer as the result of an idempotency key, so a repeat of the request
is answered with its stored result, if one exists, before any rate limit applies.

A connector sends the request again under the same `webhook-id`, signed afresh with a
new timestamp and a new signature, and never sends stored signed bytes again. The
wait before the next attempt is in `transports.md`. A stored signature is refused
once its timestamp is outside the tolerance, and a repeated identifier is not
refused, so a fresh signature under the first identifier is the one retry that
works.

## The pairing messages

A first pairing call is signed with its sender's key like any other message, and its
receiver verifies it under the public key the call carries as `caller_key` and the
identifier it carries as `connection_id`. A key that arrives in a message proves
nothing by that signature, so the pairing proofs and not the signatures authenticate
the two sides (`pairing.md`). Under push, the console verifies a `paired` answer
under the `answer_key` it carries and reads every other outcome without verifying its
signature.

## What the vectors cover

`vectors/0.1/signatures.json` holds Standard Webhooks' own vector, the same
signature checked under another identifier, a body signed under a connection
identifier, an upper-cased identifier, a `v1a` entry alone and beside a `v2a` entry,
an Ed25519ph signature, a message with no entry, a signature of another key, a body
changed by one byte, two entries under each key, headers of eight and of nine entries,
timestamps at 300 and 301 seconds in both directions, a `webhook-id` with a full stop,
and a gzipped body signed over its uncoded and over its coded bytes. A verifier reaches
each vector's verdict.
