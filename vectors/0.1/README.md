<!-- SPDX-License-Identifier: Apache-2.0 -->

# Test vectors for protocol 0.1

The vectors are fixed examples that a console, a connector and every helper run
against their own code. They are computed by `go run ./cmd/membcons-vectors` from
the definitions in `proto/` and the rules of `spec/`, and a test of
`internal/vectors` reads each file back and checks every vector against the
definitions and an independent reading of those rules. `go run ./cmd/membcons-vectors -check`
fails when a committed file is not what the program computes. A vector holds only
ASCII: a character outside it is written as a `\u` escape.

Every secret, key and seed in these files is a test value. None protects anything.

| File | Holds |
| --- | --- |
| `messages.json` | Each message as JSON with its canonical bytes; the bodies a receiver refuses, with the Connect error it answers; the bodies it accepts without refusing, with its reading. |
| `signatures.json` | Standard Webhooks' own vector, vectors that include a connection identifier, and the verdict of each. |
| `pairing.json` | The secret's entry forms, the salt, key K and both proofs of one code, proofs that do not verify, a `pair` refused before any stretching, pull codes and the two spellings of a public key. |
| `manifest/sample.json` | The sample manifest. |
| `manifest/valid.json` | Manifests a console reads whole. |
| `manifest/refused.json` | Manifests a console refuses, with the `problem` and the `field` it answers. |

## Messages

`apply_result unlinked` carries `next_action: sign_in`, which no connector of 0.1
sends (`spec/obligations.md`): it shows that a receiver accepts the field.

`canonical` is the body a signature covers: UTF-8 JSON with no insignificant white
space, the snake_case names of the definitions, members in field-number order, a
64-bit integer as a string, a time and a duration as Protobuf's JSON mapping writes
them. `classes` and `identity` of a manifest, `states` of a manifest that lists the
class `lifecycle`, `last` of a full-read page, `applied_generation` and
`begun_generation` of an apply answer, a read-back item and a feed answer, and `field`
of a refused announcement or pairing answer are written when empty
(`spec/json-spelling.md`).

A refusal of a request gives the Connect error code `invalid_argument` and HTTP
status 400. The error carries `code` and `message` and no `details`; the wording of
the message is the receiver's own. A refused answer (the connector's reply to a
request) has nothing to answer: its verdict is `protocol_error`, and the requester
counts it as not done, retries and shows it.

The refusals hold one body for each spelling `spec/json-spelling.md` refuses: a 64-bit
integer as a number, with a leading zero, as `"-0"`, with a plus sign, a space, an
exponent or a fraction, and above its range; a 32-bit integer as a string, with an
exponent or a fraction, and above its range; a time with an offset other than `Z` or
another count of fractional digits, and a duration with another count of fractional
digits or without `s`; a member under its lowerCamelCase name; and a name given twice. A receiver that reads any of them has not checked the body
before decoding it.

A body whose spelling a JSON parser does not keep is written as `body_text`, a string
of its exact bytes, and has no `body`: a name given twice (a reader keeps one of the
two) and a number written with an exponent or a fraction (`2e2` reads as 200). A
receiver's test sends those bytes as they are. The same holds for `manifest_text` in
`manifest/refused.json`, which a console reads strictly from the bytes as written.

A reading is what a receiver takes from the body. A switch entry reads as
`{key, kind, granted}`, a limit entry as `{key, kind, limit, step}`, where `step` is
the id of the step to apply or `null`, and a read-back item as the `granted` and the
counts it stores. `declares` names the steps a key's manifest declared and what each
does.

## Signatures

A verifier takes `connection_id` as the identifier of the connection whose keys it
holds, `public_keys` as its list of keys, `verifier_clock` as its clock in whole
seconds, and the three headers and the body as received (`body_base64` and
`content_encoding` where the body is coded). `verdict` is `valid` or `refused`, and
`refusal` says which check refuses: `webhook_id`, `timestamp`, `unsigned` (no `v2a`
entry), `signature` (no `v2a` entry verifies under a key of the list) or `coding`.
`test_key_seeds_hex` gives the seeds of the keys that signed the vectors.

## Pairing

The identifier enters every input as its 36 ASCII characters (lowercase
hexadecimal and hyphens, 8-4-4-4-12), and a public key as its 32 bytes. A proof and
a public key travel as unpadded base64url.

- The salt is `membcons pair salt v1`, one zero byte and the identifier: 58 bytes.
- K is PBKDF2 with HMAC-SHA-256 (RFC 8018, section 5.2) over the secret's ten ASCII
  bytes under that salt, at 100,000 iterations, 32 bytes long.
- The caller's proof is HMAC-SHA-256 under K over `membcons pair caller v1`, one
  zero byte, the caller's key and the identifier: 92 bytes.
- The answerer's proof is HMAC-SHA-256 under K over `membcons pair answer v1`, one
  zero byte, the caller's key, the answerer's key and the identifier: 124 bytes.

A person's entry of the secret is read by removing every character that is not an
ASCII letter or digit, making the letters capitals by ASCII rules alone, reading `O`
as `0` and `I` and `L` as `1`, and taking the first ten characters left. A secret of
fewer than ten characters, or holding a `U`, is refused with no proof sent. A `pair`
whose identifier is not in its form, whose `caller_key` or `proof` does not
decode to 32 bytes, or, under push, whose `console_base` is not an `https` URL with a
host and with no user information, query, fragment or trailing slash, or whose port is
not from 1 to 65535, is answered with HTTP status 400 and no body before the secret is stretched. A base may carry a path,
and its scheme is read in any case. A vector of `pairs` whose name begins
`console_base` has an identifier, a key and a proof in their forms: it is refused, or
accepted, by its `console_base` alone, which only a push connector receives.

A pull code is `<base>/connectors/pair/<identifier>#k=<key>&s=<secret>`. It is
malformed when its scheme is not `https`, its path does not end in
`/connectors/pair/<identifier>` with a lowercase UUID, it has no fragment, `k` is
absent or is not 43 unpadded base64url characters that decode to 32 bytes, or `s` is
absent or fails the entry normalisation. A part it does not know is ignored. `base`
is the code without its fragment and without that final path.

`code` lists the salt, K, and the inputs and proofs of the caller and the answerer.

## Manifests

Each refused manifest holds the one fault its name gives. A console names one fault
where there are several, and no connector relies on which.
