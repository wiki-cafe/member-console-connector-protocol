<!-- SPDX-License-Identifier: Apache-2.0 -->

# Personal data

This page fixes which fields carry personal data, what a connector may put in a
message it sends, what region data is, and what a console keeps and logs of a message.
The key words MUST, MUST NOT, SHOULD and MAY are used as RFC 2119 and RFC 8174 use
them.

The rule behind the page is that the console sends a connector what the connector must
know about a person, and a connector sends back nothing the console has not minted or
closed in a list. A connector's application is free to hold any text. None of it
travels back except in a manifest, which an operator reads and approves, and in region
data, which the console only draws.

## The fields marked as personal data

The definition marks every field that carries personal data with the field option
`personal_data` (`proto/membcons/connector/options.proto`). The fields so marked are the
identity the console sends for a recipient and every data item the console sends about
a person:

| Message | Marked fields |
| --- | --- |
| `Record` | `email`, `oidc_subject` |
| `OidcSubject` | `iss`, `sub` |

`email` and `oidc_subject` are the two identity items a manifest may declare
(`manifest.md`). A record for a person carries exactly the items its connection's
approved manifest declares, and no other personal data. A person's record carries no
display name, no address and no other item in this version.

A check of this repository fails a definition that adds a field of either kind without
the mark. The helpers carry a mask generated from the definition that lists the marked
fields of each message. Whatever a console keeps of a message, whether the input of a
workflow, a log line, a metric or an error, MUST be written from the definition with
every marked field left out. A workflow started for a push whose body holds a marked
field has none of them in its input.

The reserved person carries fixed values for each item (`reservations.md`), so the
probe and the conformance suite never carry a real person's data.

## What a connector may send

Every value in a message a connector sends, other than its manifest and region data, is
one of:

- a number;
- a time;
- a value from a list the specification closes (`json-spelling.md`);
- an identifier the console minted;
- a cursor or message identifier that the console only returns;
- a public key or a pairing proof, each 32 bytes in unpadded base64url (`pairing.md`);
- in the version that defines lifecycle requests, a lifecycle state that the
  connection's approved manifest declares.

A manifest's provider key, key names, step identifiers, labels and sentences are chosen
by the application, read and approved by an operator (`manifest.md`), and kept by the
console only as the manifest.

### Tokens

A read-back cursor is at most 4,096 characters, and a message identifier, a feed
position and a full-read cursor at most 256, each from `A-Z`, `a-z`, `0-9`, `-` and
`_`. A cursor names no account in any encoding. A token outside its shape is a protocol
error: not done, retried and shown. A read-back page that carries a cursor of 4,097
characters, or one with a space or an `=`, is such an error, and a cursor of 3,000
characters of unpadded base64url is returned unchanged in the request for the next page.

### Commits, releases and failures

Protocol 0.1 defines no acquire, commit or release: the usage messages are published
by the version that first sends them, and the rules of this section bind that version.
A commit and a release name the lease the console granted, and no message names the
application's own identifier for a thing. A commit that names the application's
identifier is refused. An acquire's idempotency key is the message identifier of its
first attempt. A `failed` answer carries no reason and no text, and an error-shaped
field that carries a sentence is neither stored nor logged.

## Region data

Protocol 0.1 defines no region data and no manifest member that declares a region:
the version that first sends region data publishes both, and this section binds that
version. Region data is what a connector supplies for the console to draw in the regions of the
`regions` class. It is the only text an application supplies, and the manifest, not the
data, gives its labels.

The value types of region data are:

- a number;
- a time;
- a duration;
- a value from the region's declared list;
- a link on an approved origin;
- the name of a thing the recipient holds; and
- on operator regions only, an account's name at the application.

On a member's page, region data names no person, and no value is a key's usage or
limit: the region names the key, and the console draws usage and limit from the
recipient's count and limit by its own rule. On an operator's page, region data names
only accounts and things at that connection. A member region whose data names a person,
or carries a key's usage or limit as a value, fails the conformance suite.

## What a console keeps

A console keeps each value of a connector's message only where it uses it, and keeps no
message body as it was received. No connector message is written to a table that stores
webhooks as received. A read-back page's values, the counts and `granted` values, go
where the console uses them and no copy of the body goes anywhere.

The read-back cursor is kept in a row of the console's own, and the read-back's
workflow carries the row's handle and never the cursor, so a cursor of 3,000 characters
appears nowhere in a workflow's history.

Region data is kept only as the latest per region and recipient, and a forget deletes
the region data of the person's records (`obligations.md`).

## What a console logs

A console writes no value a connector chose into a log line, a metric or a workflow's
history. A log line about an inbound message carries:

- the connection;
- the operation;
- the console's own identifiers;
- the name of the field; and
- the problem's class.

Unknown recipients are counted per page and not logged one by one. A transport's error
carries the HTTP status and the console's own class, never a body. The same holds for
an unknown field, a value outside a closed list, an over-long token, an error-shaped
field and an HTTP 500 body: a connector that answers a push with HTTP 500 and a body
that holds a marker leaves `500` and the console's class in the record, and the marker
nowhere. A refusal never carries the value the connector sent (`manifest.md`), and a
log line about an over-long cursor names the field and the class and not the cursor.

## What the suites check

The conformance suite sends every approved data item and the identity as marker values,
and fails a connector whose messages carry a marker outside region data. A connector
that echoes the identity in a non-region field of a read-back item fails, and a
connector whose messages carry markers only inside region data passes.

A console's own tests post a marker in an unknown field, a closed-list field, an
over-long token, an error-shaped field and an HTTP 500 body, and check that it reaches
no table, log line or workflow history.
