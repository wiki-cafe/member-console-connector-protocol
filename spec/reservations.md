<!-- SPDX-License-Identifier: Community-Spec-1.0 -->

# Reservations

The specification reserves a field name, a value in each closed list and three
identifiers for tests. The approval probe, the conformance suite and a console's
own tests send them. The machine-readable copy is `reservations.json`, which holds
the same spellings as this page.

The reservations are written here and not as Protobuf `reserved` statements.
Go's text decoder skips a field the schema reserves without being asked to, so a
JSON reader that did the same would let a strict connector pass the probe and fail
on the first real field. A check of this repository refuses any definition that
uses a reservation instead.

No version of this specification will define any of them.

## The reserved field name

The reserved field name is `reserved_field`.

The approval probe adds it at every level of each message it sends, and the
console re-sends one record the connector has already applied with it at each
announcement after approval. No other message carries it. Its value is the
reserved list value below, as a JSON string.

A connector discards it like any field it does not know and applies the rest of the
message. A connector that refuses it fails the probe.

## The reserved list value

The reserved value of every closed list is `reserved_value`. It follows the grammar
of every value (1 to 64 bytes of lowercase ASCII letters, digits and `_`,
beginning with a letter) and is in no list.

The conformance suite sends each closed-list field as `null` and as
`reserved_value`, and checks that the receiver acts as the meaning of a value it
does not know requires where the field is used (`versions.md`).

## The reserved identifiers

| What | Identifier |
| --- | --- |
| the reserved person | `reserved-test-person` |
| the reserved workspace | `reserved-test-workspace` |
| the reserved organization | `reserved-test-organization` |

No console gives a recipient any of them. The reserved organization is carried as
the reserved workspace's `organization_id`.

A connector reads a record for a reserved recipient as it reads any record, and
carries it out in its own store: it makes no account, links no identity and changes
nothing in its application for that recipient. It answers that record and reports
the recipient in a read-back from its store, as it would for a recipient whose
account held what the store holds.

## The reserved person's identity

A record for the reserved person carries a value for each identity item a manifest
can declare:

| Item | Value |
| --- | --- |
| `email` | `reserved-person@reserved.invalid` |
| `oidc_subject` | `iss` `https://issuer.reserved.invalid`, `sub` `reserved-test-subject` |

The email address is under the top-level domain `invalid`, which never resolves
(RFC 6761, section 6.4).

## What the probe and the suite use

- The probe pushes to the reserved person and the reserved workspace, under the
  reserved identifiers above, with the reserved person's identity values for the
  items its manifest declares.
- The conformance suite sends the same records to the reserved person and to an
  ordinary recipient the connector has linked, and the two read-backs must match.
- Each later probe run sends a generation above the highest an earlier run sent
  the reserved recipients on the connection.
