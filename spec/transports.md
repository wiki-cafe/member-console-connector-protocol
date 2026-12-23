<!-- SPDX-License-Identifier: Community-Spec-1.0 -->

# Transports

This page fixes the two transports, the operations and where each goes, the push
call, the feed, when a record is delivered, the paged full read, the read-back, and
what a sender does when a request gets no answer. The key words MUST, MUST NOT, SHOULD
and MAY are used as RFC 2119 and RFC 8174 use them. `signatures.md` fixes how each
message is signed and `json-spelling.md` how it is written.

## Two transports, one set of messages

Each connection runs under one transport, `push` or `pull`, the one it was paired
under (`pairing.md`).

- Under push the console calls the connector's address.
- Under pull the connector calls the console, and the console never opens a
  connection to the connector. Every record, read-back request and forget reaches
  the connector through the feed.

Both transports carry the same messages with the same bodies, and the same
obligations bind a connector under either: the body of an `apply` is identical under
push and under pull, and only the way it arrives differs.

The required binding is JSON over HTTPS. A message is an HTTP `POST` whose body is
JSON, or the answer to one, and carries the headers of `signatures.md` and the content
type `application/json`, with or without `charset=utf-8`. Every signed answer goes out
with HTTP status 200, `key_replaced` and `refused` included. A request whose content
type begins with `application/grpc` is answered with HTTP status 415, and no operation
is carried out for it: this version serves no gRPC and no gRPC-Web. A connector needs
HTTPS, JSON and its keys, and no software or credential of the console's: the
console's own processes that relay, retry and read back run inside the console and
are invisible on the wire.

## The size of a body

Every body, of a request or of an answer, in either direction, is at most 1 MiB
(1,048,576 bytes), counted as the bytes the signature covers: the body after any
content coding is removed (`signatures.md`). A body of exactly 1,048,576 bytes is
accepted and one of 1,048,577 is not.

- A sender never sends a longer body. A console's full-read page and feed answer, and
  a connector's read-back page (see "The read-back"), hold fewer records or items when
  their full number would pass the bound.
- A receiver stops reading once the decoded bytes pass the bound, so a small coded body
  cannot make it hold more, and refuses the body whole: it never reads a body cut short
  at the bound.
- A receiver answers a request whose headers pass their checks and whose body passes
  the bound with HTTP status 413 and the Connect error code `resource_exhausted`
  (`json-spelling.md`); one whose headers fail is answered 401 before its body is read
  (`signatures.md`, "The answer to a refused request"). An answer that passes the bound
  is refused as any answer that fails a check is (`signatures.md`).

## The console's base and the connector's address

A console path follows the console's base, which a connector takes from the pull
code under pull and from the `console_base` of the `pair` call under push
(`pairing.md`). A connector path follows the connection's address, which the console
stores without a trailing `/`. Every path below is written after one of the two.

## The operations

The `op` of every body is one of the names below. The answer to each carries the
answer `op` named beside it, `in_reply_to` (`signatures.md`) and the members its
operation gives it.

| `op` | From | To | Answered with |
| --- | --- | --- | --- |
| `pair` | the side that makes the first call | under push `<address>/connectors/pair`; under pull `/connectors/pair/<connection identifier>` | `pair_result` |
| `announce` | the connector | `/connectors/manifest`, under either transport | `announce_result` |
| `apply` | the console | under push `<address>/connectors/apply`; under pull a feed item | `apply_result` |
| `read_back` | the console | under push `<address>/connectors/read_back`; under pull a feed item | `read_back_result` |
| `forget` | the console | under push `<address>/connectors/forget`; under pull a feed item | `forget_result` |
| `feed` | a pull connector | `/connectors/feed` | `feed_items` or `position_lost` |
| `feed_answer` | a pull connector | `/connectors/feed/answers` | `feed_answer_result` |
| `full_read` | the connector | `/connectors/records`, under either transport | `full_read_page` or `position_lost` |

The names `pair_result`, `announce_result`, `apply_result`, `read_back_result`,
`forget_result`, `feed_items`, `position_lost`, `feed_answer_result` and
`full_read_page` are the answer `op`s. A body whose `op` is a name outside this list,
such as `targets`, is refused with nothing applied (`signatures.md`).

- `pair` is answered with a `pair_result` whose `outcome` is `paired`, `proof_failed`,
  `no_code`, `code_proved_twice` or, under pull, `refused`. A `pair` malformed as
  `pairing.md` defines, whose headers pass their checks and whose body is within the
  bound, is answered with HTTP status 400 and no body.
- The connector's manifest rides as `manifest` in the `pair` call under pull, in a
  `pair_result` answer whose outcome is `paired` under push, and in every
  `announce`.
- An `announce_result` carries `outcome`, one of `staged`, `unchanged` and `refused`.
  A refused `announce_result`, and a `pair_result` whose outcome is `refused`, carry
  `problem` and `field` (`manifest.md`), and with the problem `unsupported_version`
  the `field` `/protocol_version` and also `versions`, the versions the console
  speaks.
- The answers to `apply` carry an `outcome` from the answer vocabulary of
  `obligations.md`: `applied`, `failed`, `unlinked`, `linked_elsewhere`, `stale`,
  `conflict` or `forgotten`. An answer to an `apply` also carries `recipient`,
  `applied_generation` and `begun_generation`, written on every one
  (`obligations.md`). The console MAY answer any request a connector sends with
  `key_replaced` (`signatures.md`), and `code_proved_twice` answers a message signed by
  a console key that was dropped because two keys proved its code (`pairing.md`).

## Under push, the console calls a path per operation

Under push the console sends each message as an HTTPS `POST` to the connection's
address followed by `/connectors/<op>`: `apply` for a record, `read_back` for a page
of the read-back, and `forget` for a forget request. The body names `protocol_version`
(the version the connection speaks), `connection_id` and `op`. The connector answers
in the same exchange with a body that names `in_reply_to`, the message identifier of
the request it answers. For the address `https://app.example.org/hooks` a record goes
to `https://app.example.org/hooks/connectors/apply`.

Each call is bounded by the connection's push timeout, ten seconds unless an operator
set another. A call that outlasts it has no answer (below).

### A push carries one whole record

An `apply` message carries exactly one record, whole, as `json-spelling.md` and the
definitions give it. It is sent under the message identifier made of the record's
identifier, a `-` and the generation: generation 17 of the record `R` is sent as
`R-17`. Every attempt to push that generation of that record, whatever the transport,
carries that identifier, except the one re-check after an announcement
(`versions.md`), which is a message of its own and goes under `R-17-recheck`, under
either transport. A later generation carries another, so a push of generation
18 while generation 17 is retrying carries `R-18`.

A repeated attempt is not answered from a stored result. The connector carries the
record out again and answers anew (`obligations.md`).

## Under pull, the connector reads a feed

A pull connector reads the connection's feed with a `POST` to `/connectors/feed`,
operation `feed`, with a body that holds a `position` or none.

- The console answers with `op` `feed_items`, `in_reply_to`, the `position` after the
  last item answered, and the items.
- An item holds an `id`, an `op` of `apply`, `read_back` or `forget`, and the fields
  of that operation's message: the record for `apply`, `cursor` and `limit` for
  `read_back`, the recipient for `forget`. A connector that meets an item whose `op`
  is outside the list answers nothing for it and shows it.
- When an item is due after the position the console answers at once. Otherwise it
  answers after at most five seconds with no items and a position the connector sends
  next.
- A poll without a position is served from the oldest item the console keeps for the
  connection.
- An item for a record carries the record as it stands when the item is served, with
  its message identifier as `id`, or `R-17-recheck` for the re-check after an
  announcement (`versions.md`), so a connector can receive one generation more than
  once.
- The position is a token of at most 256 characters from `A-Z`, `a-z`, `0-9`, `-` and
  `_`. Positions rise within a connection in the order items become ready to serve,
  so a connector that reads after the position it was last given skips no item that
  becomes ready later.
- A console keeps for a feed item identifiers only: for a record its identifier and
  generation, and never the entitlement content, which it reads from the record when
  it serves the item.

A connector keeps the feed position it has reached across a restart, and its first
poll after a restart names that position. It saves a position only once it has
answered every item before it, except an item whose `op` is outside the list, which it
answers nothing for, and an item for a record that a later item of the same record
carried in an answer the connector gave.

### The answer to a feed item

A pull connector answers each feed item with a `POST` to `/connectors/feed/answers`,
operation `feed_answer`, whose body holds `in_reply_to` with the item's `id` as it was
served and the answer to the item's operation: an apply answer, a page of the
read-back, or the answer to a forget. One item can be served under several ids, since
an item for a record carries the message identifier of the generation it is served at,
and a re-check the identifier that ends in `-recheck`.
The console gives the answer the effect on its stored state that the same answer has
under push. A console MAY refuse an answer whose `in_reply_to` names an id it did not
serve the connection, and then treats the item as unanswered.

## When a record is delivered

Under either transport, a record is delivered while the last answer to its generation
is `applied` or `forgotten`, or `unlinked` or `linked_elsewhere` where the record
holds nothing: no switch that is on and no limit above 0. The console sends any other
record again on its own schedule, at least once a day. After `stale` or `conflict` it
first raises the record above the answer's `begun_generation`.

A read-back asked for after the answer ends a delivery when it shows a switch on that
the record turns off. For a record answered `applied` it also does when it shows an
`applied_generation` below the record's, or reaches its last page with no item for the
recipient, as after a restore of the connector's store from a backup. A switch that
reads off though the record has it on is no reason for the console to send by itself:
it shows the switch to the operator, since an administrator may have closed the
account.

Under pull the console offers the record as a new feed item, unless an item for it
still lies after the position the connector's last poll named. A connector carries a
repeated offer of a generation out again.

## A position the console does not serve

When a connector's `position`, or a full read's `cursor`, names something the console
does not serve, the console answers with `op` `position_lost`, `in_reply_to` and no
items, and a connector that receives it reads every record again from the first page.
Examples are a position with a later item the console no longer keeps, a position
above any the console has given, as after its restore from a backup, and a cursor that
names no recipient identifier of the connection. The console serves no partial feed
after a position it has dropped, and never answers a cursor it did not give with a
page.

## The paged full read

A connector reads every record of its connection with a `POST` to `/connectors/records`,
operation `full_read`, under either transport.

- A request without a `cursor` starts a read and ends the connection's open read. The
  console then shows the new read as the open one and still serves the earlier read's
  cursors.
- A page answers with `op` `full_read_page`, `in_reply_to`, up to 200 whole records
  exactly as a push carries them, in ascending order of recipient identifier, a
  `next_cursor`, and `last`, a JSON boolean written on every page, `false` included.
- `next_cursor` names the last recipient identifier served and is absent on the last
  page. A cursor is a token of at most 256 characters from the alphabet above.
- Each record that exists from the first page to the last is on exactly one page. A
  connection with 450 records read in pages of 200 has three pages, and only the third
  has `last` `true` and no `next_cursor`.
- Under pull, the first page also carries `feed_position`, the position of the feed
  taken before the read began. A first page under push carries none.

The read stands for records only: a console gives a `feed_position` that it serves,
before any item of another operation that waits for its answer and was not offered
again since, such as a read-back page, so that a connector that reads the feed from it
is served that item.

A connector that reads under pull reads the feed from `feed_position` while it reads
the pages, and not only after its last page, so that a record that lowers after its
page was served reaches the connector before the last page is asked for.

While the console answers the first request of a connector's full read with 503, the
connector begins reading the feed from no position: before the operator approves a
connection the console serves it no record, and the approval's probe reaches the
connector through the feed (`manifest.md`, "The probe"). When the first page then
arrives, the connector goes on from the position the feed last gave it, and when the
read ends it saves no position its feed has not reached, since a connector cannot tell
whether a position is past `feed_position`.

A connector that has lost its store, restored it from a backup or paired with an empty
one reads every record, and takes out no account because no record covers it until it
has read the last page (`obligations.md`).

### The rate of full reads

A console serves a connection's full-read pages at no more than the connection's rate
of full reads, one page a second unless an operator set another, by delaying the
answer to a page asked sooner and never by refusing it: a page asked half a second
after the one before is answered at least one second after it, with status 200. The
pages of a read the console has ended are served at the same shared rate. No other
request of the connection waits on the full read's rate.

## The read-back

The console asks for the read-back with the operation `read_back`, with a body that
holds `cursor`, the connector's own or none for the first page, and `limit`, the
smaller of 200 and the largest page the connector's manifest says it serves
(`max_read_back_page`, `manifest.md`). A manifest that declares 50 is asked for pages
of 50, and one that declares 500 for pages of 200. Under push the console sends it to
`/connectors/read_back`, and under pull it is a feed item.

The connector's answer holds `op` `read_back_result`, `in_reply_to`, the `items`, and a
`next_cursor` that is absent on the last page. A read-back cursor is a token of at most
4,096 characters from `A-Z`, `a-z`, `0-9`, `-` and `_`, and names no account in any
encoding (`json-spelling.md`).

The read-back lists every recipient the connector has had a record for, one with no
linked account included, whose switches read off, and no forgotten one.

A page holds at most `limit` items, and fewer when `limit` items would pass the bound
of a body (see "The size of a body"): the connector then sends as many as fit, with a
`next_cursor`. A page with fewer items than `limit` and a `next_cursor` is not the
last.

Every attempt at one page carries one message identifier, and a later page carries
another. The console places what a page reports at the moment it first sent that
page's identifier.

## No answer, and what a sender does

A request is unanswered when the receiver, or anything in front of it, answers with an
HTTP status other than 200, 400, 401 and 413, such as 404, 429, 502 or 503, or does
not answer within the sender's deadline, or the request fails to
carry. HTTP 429 is defined by RFC 6585:

> "The 429 status code indicates that the user has sent too many requests in a given amount of time ("rate limiting")." (RFC 6585, section 4)

The sender keeps its key and its state, shows a status other than 429 and 503, and
sends the request again under the same message identifier, signed afresh
with a new timestamp, no sooner than the longer of

- half its own wait, and
- the `Retry-After` the answer gave,

and at its first run after that, for a connector that runs on a schedule rather than
continuously.

- The sender's own wait starts at one second and doubles on each attempt up to five
  minutes, and the sender spreads its attempts. A console sends a record by its own
  schedule instead ("When a record is delivered"), after a refusal too.
- A `Retry-After` above five minutes counts as five minutes. One that is neither a
  whole number of seconds nor an HTTP date counts as absent. RFC 9110 defines the
  field's value:

  > "Retry-After = HTTP-date / delay-seconds" (RFC 9110, section 10.2.3)

  > "A delay-seconds value is a non-negative decimal integer, representing time in seconds." (RFC 9110, section 10.2.3)

- A sender never sends stored signed bytes again. A repeated identifier is not refused
  (`signatures.md`), so a fresh signature under the first identifier is accepted.
- A console never stores what it answers with 429 or 503 as the result of an
  idempotency key.

Cases: a request answered 429 with `Retry-After: 86400` is sent again at the first run
after five minutes, under the same identifier, with a new timestamp; a fourth attempt
whose own wait is 8 seconds, answered with `Retry-After: 2`, is sent no sooner than 4
seconds after the answer; a bare 503 is met with the sender's own backoff; and a
connector that runs only every five minutes and gets no answer sends the request again
at its next run.

### A connector's 429 sets the console's retry

When a connector answers one of the console's calls with 429, the console takes the
delay before its next attempt at that call from the answer's `Retry-After`, counted at
most five minutes, when that is longer than the delay its own schedule gives, and
otherwise keeps its schedule. A connector's 503, a missing or invalid `Retry-After`,
and any failure to answer leave the console's schedule as it is. A push answered 429
with `Retry-After: 120`, where the console's next delay would be 2 seconds, is
attempted again after 120 seconds.

## A refused request, and what a sender does

A request answered HTTP 401 was not accepted (`signatures.md`). A refusal never ends a
key, so the sender keeps its key and its state, its store, its feed's position and its
full read's cursor included, and sends the request again as it sends one that got no
answer (above), under the same message identifier and signed afresh. A connector shows
the refusal, with the answer's `message`, to whoever runs it. A console shows the
status and its own class (`personal-data.md`). A request refused for good,
such as one for a retired connection, is therefore sent again every five minutes until
whoever runs the connector acts, and a suspended connection's connector is heard again
within five minutes of the resume.

A request answered HTTP 413 was refused for the size of its body, by the receiver or by
something in front of it. A body above the bound is not sent again, and a sender sends
none (see "The size of a body"). A 413 for a body within the bound can only come from
something in front of the receiver whose own limit is set below the bound: the sender
shows the refusal, with the body's size, and sends the body again at the backoff's cap,
five minutes, so that the connection heals once that limit is raised, with no restart.

A request answered HTTP 400 was refused for what it holds (`json-spelling.md`,
"Errors"), and an update of either side may heal that. The sender keeps its key and
its state, shows the refusal as after a 401, and sends the request again at the
backoff's cap, five minutes, while its other requests go on. Two are not sent again: a
`pair` (`pairing.md`, "A malformed call"), and an answer to a feed item, because the
console offers the item again.

Every answer of a console carries the console's clock in its `Date` header (RFC 9110,
section 6.6.1). A connector MAY compare it with its own clock to tell whoever runs it
that its clock is off, the cause of a refused timestamp (`signatures.md`). It sets
nothing from the header.

## `failed` and an answer the version does not define

An answer `failed` carries no reason and no claim about whether sending again will
help. The console decides when and how often it sends a record again after `failed`,
and a connector relies on neither the interval, the number nor the order of those
sends: a connector that answers `failed` to every push of a record gets the console's
own schedule, and an answer that claims a retry will fail changes nothing about it. A
field that names a reason is discarded like any field the receiver does not know.

An answer or a read-back value the connector's version does not define is read as not
done, sent again and shown (`versions.md`).
