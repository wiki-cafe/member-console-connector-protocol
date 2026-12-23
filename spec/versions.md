<!-- SPDX-License-Identifier: Community-Spec-1.0 -->

# Versions

## The version a message names

A version is a major and a minor, written in the field `protocol_version` as
`"major.minor"`, such as `"0.1"`.

- A manifest names the version its declarations are written in.
- Every other message names, inside its signed body, the version its connection
  speaks. It is a member of the body of every operation and of the manifest, and
  not of `Recipient`, `Entry` or `Record`.
- A receiver refuses a message of another major and applies nothing of it. A console
  judges a `pair` and an `announce` by the version their manifest names
  (`signatures.md`, "The checks every endpoint makes").

## The version a connection speaks

- A connection speaks the lower of its approved manifest's version and the
  console's version. Each side speaks every earlier minor of its major.
- A console refuses a manifest written in a version above those it speaks, with
  the problem `unsupported_version`, the `field` `/protocol_version` and the
  `versions` it speaks, checked before any other fault. The refusal is signed with
  the console key that pairing bound. A connector announces again, in one of those
  versions, only on a refusal whose signature it verified.
- A console never judges an approved manifest again. A connection paired at 1.1
  stays at 1.1 after its console reaches 1.3, until the connector announces again.

## What a later minor may add

A later minor adds fields, values, operations and classes, and changes nothing a
receiver already does with a message.

- A field it adds means, when absent, what the message meant before.
- A minor may require only a number that a connector sends in a message naming that
  minor or a later one.
- A value, operation or class a minor adds is used only on a connection that speaks
  that minor.
- A console sends the fields of later minors as they are, and sends every record
  again once after a minor that adds a record field.

## A value a receiver does not act on

An absent, empty or `null` value, and a value outside its list, mean the following,
except where the presence rules (`json-spelling.md`) give an absent value its own
reading:

| Where | A value the receiver does not act on means |
| --- | --- |
| a manifest | the console refuses it |
| `over_limit` | `keep`, no step |
| `step`, an id its key did not declare | no step |
| a recipient kind or an entry kind | the connector applies nothing of that record and answers with an error |
| an acquire's answer (a message of the version that first publishes the usage messages) | a refusal |
| a connector's answer to a push or to a lifecycle request | not done, retried and shown |
| `next_action` | none |
| the `problem` of a refused manifest | a refusal the connector cannot correct by itself: it shows `problem` and `field` and announces again only after its manifest changes or after it restarts |
| the `outcome` of a `pair_result` | not paired: the receiver pins nothing, shows it, and makes no further call with that code |
| a report of whether the console is the only way in | not known |
| region data (published by the version that first sends it) | the element's declared fallback, or nothing |

No closed list gives an absent, empty or `null` value any other meaning.

## Every receiver discards unknown fields

A receiver discards a field it does not know and acts on the rest of the message.
The console decodes a manifest strictly and refuses one with a field it does not
know.

## Below 1.0

Before 1.0, each 0.y is a major, and a console speaks only its own 0.y: it sends
nothing to a connection at another 0.y, shows that the versions differ, and takes
the next announcement as a staged change.

The specification stays below 1.0 until the project's first two connectors both
pass the conformance suite. 1.0 is tagged from a 0.y that both passed, with no
change on the wire, and a console of major 1 speaks that 0.y as 1.0 under its own
name. Every wire fix is therefore made in a 0.y before the one 1.0 aliases, and a
wire fix found after both connectors pass ships as a new 0.y that both must pass
before 1.0.

No console has run the rules on limits, and the version whose consoles first approve
a limited key may change any of them. 1.0 carries only limit declarations that a
console approves and a connector has passed.

## Support

From 1.0 on, every console release published within 12 months after a major's
successor is published speaks that major. A 0.y has no such time.

## Packages

Each protocol version's definitions are a Protobuf package of their own, with a
generated Go package of their own: `membcons.connector.v0_1` is generated into
`membcons.dev/connector/protocol/v0_1`, and `v1` follows from 1.0. A version's
package is never deleted or renamed. The module's release numbers are its own and
say nothing about the protocol version: the version a connector sends is the
`Version` constant of the package it imports, and only an edit to an import
changes what a connector speaks.

## Probing

When an operator approves a connection, the console's probe adds the reserved field
(`reservations.md`) at every level of each message it sends, and a connector that
refuses one fails the probe. At each announcement after approval the console sends
once a record the connector has already applied, carrying the reserved field. No
other push carries it. This re-check goes under the record's message identifier
followed by `-recheck` (`R-17-recheck` for generation 17 of the record `R`), under
push and under pull. It is a message of its own and no attempt at the push that
carried that generation. A connector does not read the identifier: it answers with
`in_reply_to` set to the identifier it was sent, and only the console reads the
suffix.
