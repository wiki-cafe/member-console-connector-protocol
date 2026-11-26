<!-- SPDX-License-Identifier: Apache-2.0 -->

# The JSON spelling

This page fixes how every message of the connector protocol is written as JSON.
JSON over HTTP is the one binding of protocol 0.1: the definitions serve no gRPC
and no gRPC-Web, and a console and a connector both speak JSON over HTTP. Another
binding can be added in a later version without changing a message.

The key words MUST, MUST NOT, SHOULD and MAY are used as RFC 2119 and RFC 8174
use them.

No part of the spelling relies on a Protobuf runtime's default. The definitions
in `proto/` say what a field is; this page says how it travels. The helpers, the
sidecar and the console write with `protojson.MarshalOptions{UseProtoNames: true}`
or its equivalent, because connect-go's JSON codec writes the lowerCamelCase names
by default (`protojson.MarshalOptions{}` in connect-go v1.21.1). A sender in
another language writes the names this page gives, whatever its runtime does.

## Names

- A field name on the wire is the snake_case name of the definition:
  `protocol_version`, `content_hash`, `over_limit`.
- A sender MUST write the snake_case name. A reader MUST accept either Protobuf
  field name for a field, the snake_case name or the lowerCamelCase one, except in
  a manifest (see "Unknown fields").
- The name of every field that holds a moment ends in `_at` (`starts_at`,
  `replaced_at`). The rule is one rule: no field holds a moment under a name
  ending in `_time`, `_date` or `_on`.
- An unknown field is discarded by every receiver and refused by the console
  only in a manifest (see "Unknown fields" below).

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
  meanings in one table.
- The field option `membcons.connector.closed_list` (`proto/membcons/connector/options.proto`)
  carries each list in the definitions. It is documentation: it never becomes an
  `enum`, in the OpenAPI and JSON Schema files or anywhere else. Code generated
  from the definitions needs that file, because the generated code of every
  version imports it.

## Numbers

- Every 64-bit integer, which covers every limit, count, generation and sequence,
  travels as a JSON string: `"generation": "18"`, `"limit": "0"`. A sender that
  writes the JSON number 18 is out of specification.
- A 32-bit integer travels as a JSON number: `max_read_back_page` in a manifest
  and `limit` in a `read_back` request, such as `"limit": 200`.
- A generation or a sequence of 0 is invalid. A page size or a wait of 0 means the
  default, except in a manifest, where `max_read_back_page` of 0 is refused.
- `applied_generation` MAY be `"0"`, which means the connector has applied none.

## Times and durations

- A time is a Protobuf `Timestamp` in its JSON mapping: an RFC 3339 string in UTC,
  such as `"2027-03-01T00:00:00Z"`.
- A duration is a Protobuf `Duration` in its JSON mapping: decimal seconds followed
  by `s`, such as `"2592000s"`.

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

`applied_generation` on an apply answer, a read-back item and a feed answer is
written on every one, `"0"` included. `field` on a refused announcement answer and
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
  message. The Go helpers discard them.
- The console decodes a manifest strictly, from the raw body where its HTTP stack
  discards unknown fields: a field it does not know at any depth refuses the
  manifest. A manifest is read under the snake_case names only, so a lowerCamelCase
  name such as `displayName` is a field it does not know.

## Errors

A Connect error answer carries `code` and `message` and no `details`. No message
uses `google.protobuf.Any`. No Protobuf package name travels on the wire, and the
request paths carry no version.
