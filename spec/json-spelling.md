<!-- SPDX-License-Identifier: Community-Spec-1.0 -->

# The JSON spelling

This specification is licensed under the Community Specification License 1.0, in
`01-community-specification-license-v1.md` at the repository's root. Section 8.2 of the
licence, quoted:

> THESE MATERIALS ARE PROVIDED “AS IS.” The Contributors and Licensees expressly disclaim any warranties (express, implied, or otherwise), including implied warranties of merchantability, non-infringement, fitness for a particular purpose, or title, related to the materials.  The entire risk as to implementing or otherwise using the materials is assumed by the implementer and user. IN NO EVENT WILL THE CONTRIBUTORS OR LICENSEES BE LIABLE TO ANY OTHER PARTY FOR LOST PROFITS OR ANY FORM OF INDIRECT, SPECIAL, INCIDENTAL, OR CONSEQUENTIAL DAMAGES OF ANY CHARACTER FROM ANY CAUSES OF ACTION OF ANY KIND WITH RESPECT TO THIS DELIVERABLE OR ITS GOVERNING AGREEMENT, WHETHER BASED ON BREACH OF CONTRACT, TORT (INCLUDING NEGLIGENCE), OR OTHERWISE, AND WHETHER OR NOT THE OTHER MEMBER HAS BEEN ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

This page fixes how every message of the connector protocol is written as JSON.
JSON over HTTP is the one binding of protocol 0.1: the definitions serve no gRPC
and no gRPC-Web, and a console and a connector both speak JSON over HTTP. Another
binding can be added in a later version without changing a message.

The key words MUST, MUST NOT, SHOULD and MAY are used as RFC 2119 and RFC 8174
use them.

Both sides write one spelling of an integer, a name, a time and a duration, and a
receiver accepts only that one. Protobuf's JSON mapping accepts alternatives (a
64-bit integer as a number, `"1.8e1"` for 18, a lowerCamelCase name, a time with an
offset, a duration with any count of fractional digits), and no receiver relies on a
runtime for any of them: it checks the body as received, before decoding it, and
refuses a message that uses any other spelling of these (see "A receiver refuses any
other spelling" and "Times and durations").

No part of the spelling relies on a Protobuf runtime's default. The definitions
in `proto/` say what a field is; this page says how it travels. Every sender writes
the snake_case names this page gives, whatever its runtime writes by default.

An informative note for authors in Go, which adds no rule: connect-go's JSON codec
writes the lowerCamelCase names by default (`protojson.MarshalOptions{}` in connect-go
v1.21.1), and the helpers and the sidecar write with
`protojson.MarshalOptions{UseProtoNames: true}`.

## Names

- A field name on the wire is the snake_case name of the definition:
  `protocol_version`, `content_hash`, `over_limit`.
- A member travels under its snake_case name only. A receiver reads the snake_case
  name and no other: a lowerCamelCase name such as `appliedGeneration` is not read
  as the field, and the message is refused (see "A receiver refuses any other
  spelling").
- A name appears at most once in an object. A repeat is refused even when both
  values are equal.
- The name of every field that holds a moment ends in `_at` (`starts_at`,
  `replaced_at`). The rule is one rule: no field holds a moment under a name
  ending in `_time`, `_date` or `_on`.
- A name the definition does not give, other than the lowerCamelCase spelling of one
  it does, is an unknown field: every receiver discards it, and the console refuses
  it only in a manifest (see "Unknown fields" below).

## Values from a closed list

Every field whose values come from a list this specification states is a JSON
string, and the definitions hold no enum.

- A sender writes the value as the string the specification spells, which is 1 to
  64 bytes of lowercase ASCII letters, digits and `_`, beginning with a letter.
- A receiver compares the string byte for byte. `"Switch"` and `"SWITCH"` are not
  `"switch"`: each is a value the receiver does not know.
- A JSON number, boolean, object or array where a closed-list string stands is out
  of specification, and a receiver MUST refuse the message. (Protobuf's JSON
  decoders refuse a non-string in a string field.)
- An absent, empty or `null` value means "not set" and nothing else. An empty
  string inside a list is a value outside the list.
- Every field's comment in `proto/` lists its values and says what a value the
  receiver does not know means where the field is used; `versions.md` gathers the
  meanings in one place.
- The field option `membcons.connector.closed_list` (`proto/membcons/connector/options.proto`)
  carries each list in the definitions. It is documentation: it never becomes an
  `enum`, in the OpenAPI and JSON Schema files or anywhere else. Code generated
  from the definitions needs that file, because the generated code of every
  version imports it.

## Numbers

- Every 64-bit integer, which covers every count, every generation and the `limit` of
  an entry or a report, travels as a JSON string of decimal digits: `"generation":
  "18"`, `"limit": "0"`. The string has an optional leading `-`, no leading zero
  except in `"0"`, and no other sign, no space, no exponent and no fraction, and it
  is within the field's range (-9223372036854775808 to 9223372036854775807).
  `"-0"` is refused. The form is `^(0|-?[1-9][0-9]*)$`, and the generated schemas state
  it with the range as a pattern (see "A receiver refuses any other spelling").
- A 32-bit integer travels as a JSON number of the same form: `max_read_back_page`
  in a manifest and `limit` in a `read_back` request, such as `"limit": 200`. It is
  within -2147483648 to 2147483647, and it is not a string, and not written with an
  exponent or a fraction (`2e2` and `200.0` are refused).
- A generation or a sequence of 0 is invalid. A page size or a wait of 0 means the
  default, except in a manifest, where `max_read_back_page` of 0 is refused.
- `applied_generation` MAY be `"0"`, which means that no record stands carried out whole
  (`obligations.md`, "The counts every answer and read-back carries").

## A receiver refuses any other spelling

A message that writes any of the following is refused, as any malformed message is,
and nothing of it is applied:

| Spelling | Example |
| --- | --- |
| a 64-bit integer as a JSON number | `"generation": 18` |
| a 64-bit integer with a leading zero | `"018"` |
| minus zero | `"-0"` |
| a 64-bit integer with a plus sign, a space, an exponent or a fraction | `"+18"`, `" 18"`, `"1.8e1"`, `"18.0"` |
| a 64-bit integer above its range | `"9223372036854775808"` |
| a 32-bit integer as a string | `"limit": "200"` |
| a 32-bit integer with an exponent or a fraction, or above its range | `2e2`, `200.0` |
| a time with an offset other than `Z`, a lowercase `t` or `z`, or another count of fractional digits | `"2027-03-01T00:00:00+00:00"`, `".12Z"` |
| a duration with another count of fractional digits, or without `s` | `"1.50s"`, `"2592000"` |
| a member under its lowerCamelCase name | `appliedGeneration` |
| a name given twice in an object | `"generation": "9", "generation": "9"` |

- A request in one of these spellings whose signature verifies is refused with HTTP
  status 400 and the Connect error code `invalid_argument` (see "Errors"). A refusal of
  an answer counts as not done: the requester sends the request again and shows the
  lag. A record a connector refuses is applied in nothing.
- In a manifest, a lowerCamelCase name is `unknown_field`, a member given twice is
  `duplicate` with `field` naming the repeat, and a number of the wrong form or JSON
  type is `invalid_value` (`manifest.md`). A name given twice that the version does not
  define is the `unknown_field` it is, at the object that holds it. The console reads the
  `manifest` of an `announce`, a `pair` and a push connector's `pair_result` from the raw
  body, so a fault in it is a refused manifest with its `problem` and `field`
  (`pairing.md`), and is not a refused message.
- A receiver records its own class for the refusal, never the decoder's text, which
  can echo the sender's value.
- A closed-list value in another case, such as `SWITCH`, is not a spelling refused
  here: it is a value the receiver does not know, and reads as one (see "Values from
  a closed list").
- `null` where a field has explicit presence, or where a plain scalar is absent,
  means "not set" as the presence rules below say, and is not one of these spellings.
- The generated JSON Schema and OpenAPI file state the 64-bit form and its range as the
  pattern below, and refuse a lowerCamelCase name as a property name. They cannot state
  that a 32-bit integer is not written `2e2` or `200.0`, since a JSON Schema `integer`
  is any number with a zero fractional part, or that a name is not given twice: only the
  check of the raw body refuses these. The vectors hold one refused body for each
  spelling listed above, and a body whose spelling a JSON parser does not keep (a name
  given twice, a number with an exponent or a fraction) is carried as text
  (`vectors/0.1/README.md`).

The pattern of a signed 64-bit integer in the generated files:

```
^(0|[1-9][0-9]{0,17}|(?:[1-8][0-9]{18}|9(?:[0-1][0-9]{17}|2(?:[0-1][0-9]{16}|2(?:[0-2][0-9]{15}|3(?:[0-2][0-9]{14}|3(?:[0-6][0-9]{13}|7(?:[0-1][0-9]{12}|2(?:0(?:[0-2][0-9]{10}|3(?:[0-5][0-9]{9}|6(?:[0-7][0-9]{8}|8(?:[0-4][0-9]{7}|5(?:[0-3][0-9]{6}|4(?:[0-6][0-9]{5}|7(?:[0-6][0-9]{4}|7(?:[0-4][0-9]{3}|5(?:[0-7][0-9]{2}|8(?:0[0-7]))))))))))))))))))|-[1-9][0-9]{0,17}|-(?:[1-8][0-9]{18}|9(?:[0-1][0-9]{17}|2(?:[0-1][0-9]{16}|2(?:[0-2][0-9]{15}|3(?:[0-2][0-9]{14}|3(?:[0-6][0-9]{13}|7(?:[0-1][0-9]{12}|2(?:0(?:[0-2][0-9]{10}|3(?:[0-5][0-9]{9}|6(?:[0-7][0-9]{8}|8(?:[0-4][0-9]{7}|5(?:[0-3][0-9]{6}|4(?:[0-6][0-9]{5}|7(?:[0-6][0-9]{4}|7(?:[0-4][0-9]{3}|5(?:[0-7][0-9]{2}|8(?:0[0-8])))))))))))))))))))$
```

## Times and durations

- A time is a Protobuf `Timestamp` in its JSON mapping: an RFC 3339 string in UTC,
  such as `"2027-03-01T00:00:00Z"`.
- A duration is a Protobuf `Duration` in its JSON mapping: decimal seconds followed
  by `s`, such as `"2592000s"`.
- A time is written in UTC with the suffix `Z` and 0, 3, 6 or 9 fractional digits:
  `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{3}|\.[0-9]{6}|\.[0-9]{9})?Z$`.
  It is a real date and time from `0001-01-01T00:00:00Z` to
  `9999-12-31T23:59:59.999999999Z`. The shortest count of digits is not required:
  `"2027-03-01T00:00:00.000Z"` is read.
- A duration is written as decimal seconds with 0, 3, 6 or 9 fractional digits and the
  suffix `s`: `^-?(0|[1-9][0-9]*)(\.[0-9]{3}|\.[0-9]{6}|\.[0-9]{9})?s$`. It is within
  315576000000 seconds either way. A zero duration has no minus sign. `"1.000s"` is read.
- A receiver refuses a time with an offset other than `Z` (`+00:00`), a lowercase `t` or
  `z`, or another count of fractional digits (`.5`, `.12`), and a duration with another
  count of fractional digits (`1.50s`), without `s` (`"2592000"`) or zero with a minus
  sign (`"-0s"`), though Protobuf's
  JSON mapping reads each. In a manifest the fault is `invalid_value` at the member.
  The vectors hold a refused body for each (`vectors/0.1/README.md`).

## Presence

A field has explicit presence exactly where its receiver reads absence otherwise
than as its zero value. The definitions give explicit presence (`optional`) to:

| Where | Fields |
| --- | --- |
| each record entry (`Entry`) | `limit`, `granted` |
| each read-back item and each apply report (`ReportedEntry`) | `limit`, `granted`, `held`, `restricted`, `locked`, `before_delete`, `moved` |
| each `names` entry of a manifest key (`ManifestName`) | `required` |

A sender writes each such field whenever it applies: a `limit` of `"0"`, a count of
`"0"`, a `granted` of `false` and a `required` of `false` are written, never left
out. A sender never writes a field to mean "none": it leaves it out.

A receiver reads these as follows:

| Field | Absent, `null` or below 0 |
| --- | --- |
| `granted` in an entry | off |
| `limit` in an entry | a limit of 0 with no step |
| a count in a read-back item or an apply report | changes nothing the receiver stores |
| `granted` in a read-back item | not reported |
| `required` in a manifest `names` entry | the console refuses the manifest |

Every other field reads absence as its zero value, and that zero is its safe
reading or is refused:

- `over_limit` and `step` are plain strings whose absent, empty or `null` value
  means no step (`limit-entry.md`).
- A generation or a sequence of 0 is invalid: a record without a generation is
  refused.
- A page size or a wait of 0 means the default, except in a manifest.
- `rename` in a manifest key is a boolean whose absent or `false` value offers no
  move.

### Fields written when empty

A Protobuf JSON encoder leaves an empty list out. A sender of a manifest MUST write
`"classes": []` and `"identity": []` when they are empty, because the console
refuses a manifest where a required field is absent. A sender writes `"states": []`
only with the class `lifecycle`.

`last` on a full-read page is written on every page, `false` included. A reader
reads an absent `last` as `false`.

`applied_generation` and `begun_generation` on an apply answer, a read-back item and
a feed answer are written on every one, `"0"` included. `field` on a refused announcement answer and
a refused pairing answer is written whenever `problem` is, and the empty string
names the whole manifest. The Go helpers write all of these.

## Tokens

- A message identifier, a feed position and a full-read cursor are strings of at
  most 256 characters.
- A read-back cursor is a string of at most 4,096 characters.
- Each is written from `A-Z`, `a-z`, `0-9`, `-` and `_`. A token outside its shape
  is a protocol error: not done, retried and shown. Any cursor fits the alphabet
  once encoded as unpadded base64url (RFC 4648, section 5), and a cursor names no
  account in any encoding.

## Unknown fields

- Every receiver discards a field it does not know and acts on the rest of the
  message. The Go helpers discard them. The lowerCamelCase spelling of a field it does
  know is not an unknown field: it is refused (see "A receiver refuses any other
  spelling").
- A console checks a manifest strictly, against the body as it was received, whatever
  its decoder discards: a field it does not know at any depth refuses the manifest. A
  manifest is read under the snake_case names only, so a lowerCamelCase name such as
  `displayName` is a field it does not know.

## Errors

A Connect error answer carries `code` and `message` and no `details`. `message` is the
receiver's own words for whoever runs the sender, and no program parses it. No message
uses `google.protobuf.Any`. No Protobuf package name travels on the wire, and the
request paths carry no version.

A refusal of a request is one of three kinds (`signatures.md`, "The answer to a refused
request"):

| HTTP status | `code` | Meaning |
| --- | --- | --- |
| 401 | `unauthenticated` | the message was not accepted: its headers, its timestamp, the connection it names or its signature failed; it carries `WWW-Authenticate: Webhook-Signature` |
| 413 | `resource_exhausted` | the receiver answers it for a body larger than the bound of `transports.md`; anything in front of the receiver, such as a proxy, may answer it for a body larger than its own limit, which can be lower |
| 400 | `invalid_argument` | the body does not decode or is not one JSON object, or, once its signature verified, names another operation or major than the endpoint's, or holds a record the receiver refuses, such as one whose entry kind or recipient kind it does not know |

A 413 from anything in front of the receiver need not carry a Connect body, and a
sender acts on the HTTP status alone, whatever the body. What a sender does after each
is in `transports.md`.

A receiver gives a protocol error under push as the 400 `invalid_argument` answer above,
and under pull, where a feed item has no error answer, by applying nothing and leaving
the item unanswered and shown. Either counts as not done, and the console sends a record
again by the rule of `transports.md`, "When a record is delivered".
