<!-- SPDX-License-Identifier: Apache-2.0 -->

# The connector protocol

This repository defines the connector protocol: the messages a console
and a connector exchange so that what a cooperative's members hold is carried out
in an application. A connector can be written from this repository alone.

The module path is `membcons.dev/connector`. "Licences" says which licence each file
is under.

## How the pieces fit

```
console  ─── the protocol ───►  connector  ───►  application
```

- A **console** decides what each member may use in an application: a switch that is
  on or off, such as whether a person may publish, and a limit, such as how many sites
  a person may run. It sends these to the application's connector as records.
- A **connector** sits beside one application. It carries out the records there: it
  makes and links accounts, turns uses on and off and keeps to limits, and it reports
  what the application holds.
- The **protocol** is how the two talk: pairing, the records, how they travel (the
  console calls the connector, or the connector reads a feed from the console), and
  what a connector must and must never do in the application. Its text is in `spec/`.

## What this repository gives you

| Part | What it is | Who uses it |
| --- | --- | --- |
| The specification, `spec/` | the protocol's rules, in prose | anyone who writes a connector or a console |
| Definitions, generated code and helpers | the messages in machine-readable form, and Go code for the parts that are easy to get wrong: signing, pairing, the wait before a retry | connector authors who write Go, and anyone who generates code in another language |
| Vectors, `vectors/` | fixed worked examples: the exact bytes of each message, its signature, the proofs of a pairing code, and the bodies a receiver refuses | connector and console authors, to test their own code against |
| The conformance suite, `conformance/` | a stand-in console. Point a connector at it and it runs a case for each rule, then writes a report; exit status 0 means the connector passes | connector authors, before a console uses their connector |
| The sidecar, `sidecar/` | a ready-made connector that speaks the protocol; its author writes only the part that calls the application | authors who would rather not write the protocol's side |
| The checks, `cmd/membcons-check/` | the repository's own checks of its definitions | contributors |
| The licence files | the Community Specification License 1.0, its notices and its policies | anyone who implements the specification |

## Where things are

| Path | What it holds |
| --- | --- |
| `proto/membcons/connector/` | the definitions, one directory per protocol version (`v0_1` first) |
| `protocol/` | the generated Go code of each version, committed, and the helpers that exist once per version |
| `sign/`, `retry/`, `pairing/`, `reserved/` | the Go helpers every version shares; `reserved/` holds the values reserved for tests (`spec/reservations.json`) as constants, and `WithField`, which adds the reserved field to every object of a body |
| `gen/openapi/`, `gen/jsonschema/` | the OpenAPI and JSON Schema files generated from the definitions |
| `spec/` | the specification's text |
| `vectors/<version>/` | fixed test vectors for each version |
| `reports/` | conformance reports |
| `conformance/` | the conformance suite, a Go module of its own; `conformance/fixture/` holds the reference connector under each transport, a worked example of a connector built on the helpers; `conformance.Probe` is the probe a console runs before it approves a manifest; each `conformance/vX.Y.Z` release attaches the suite as ready-made programs for Linux, macOS and Windows |
| `sidecar/` | the sidecar, a Go module of its own |
| `cmd/membcons-check/` | the repository's checks of its definitions, a Go module of its own so that the compiler they use is no requirement of the protocol module |
| `01-community-specification-license-v1.md` | the Community Specification License 1.0 |
| `Scope.md`, `Notices.md` | the specification's Scope, and the licence's notices: the code of conduct's contact, the acceptances of the licence, the withdrawals and the exclusions |
| `community-specification/` | the contributor agreement, the governance policy, the contribution policy and the code of conduct of the Community Specification License 1.0 |

The root module is `membcons.dev/connector`. `conformance/` is
`membcons.dev/connector/conformance` and `sidecar/` is
`membcons.dev/connector/sidecar`; each has its own `go.mod`, and each is tagged
`conformance/vX.Y.Z` or `sidecar/vX.Y.Z` after the root module's tag that it
requires. `cmd/membcons-check/` is `membcons.dev/connector/cmd/membcons-check`,
never tagged. Local work across the four modules uses `go.work`.

## Protocol versions

A protocol version is a major and a minor, written `major.minor`. Before 1.0 each
0.y is a major that a console speaks alone. The version is a constant of the Go
package a connector imports, so a module release never changes it.

| Protocol version | Go package | Held by releases |
| --- | --- | --- |
| 0.1 | `membcons.dev/connector/protocol/v0_1` | none yet |

The module's release numbers are its own and say nothing about the protocol
version. This table lists, for each release, the protocol versions it holds.

Protocol 0.1 defines the messages of pairing, announcing a manifest, applying a
record, the read-back, a forget, the feed and the full read. It defines no usage
message (an acquire, a commit and a release) and no region data: the versions that
first send them publish them, and a connector that declares the class `usage` or
`regions` has nothing to send under it until then.

## Reading order

1. `spec/json-spelling.md`: how every message is written as JSON, the one spelling
   a receiver accepts.
2. `spec/limit-entry.md`: the limit entry's word, step and lengths.
3. `spec/versions.md`: versions, and what a receiver does with a value it does not
   know.
4. `spec/signatures.md`: the headers, the signed bytes, the checks every endpoint
   makes, and how an answer names its request.
5. `spec/pairing.md`: the origins a console may call, the pairing code in its push and
   pull forms, the proofs and their bytes, a second key, pairing again.
6. `spec/transports.md`: push and pull, each operation's path, the feed, the full read,
   the read-back, and what to do when a request gets no answer.
7. `spec/manifest.md`: what a manifest declares, why a console refuses one, staging,
   approval and the probe.
8. `spec/obligations.md`: what a connector carries out, reports and never does.
9. `spec/personal-data.md`: which fields carry personal data, what a connector may
   send, and what a console keeps and logs.
10. `spec/reservations.md`: what the specification reserves for tests.
11. `proto/membcons/connector/v0_1/`: the definitions, whose comments list the values
    of every closed-list field.
12. `vectors/0.1/`: the fixed examples, and `vectors/0.1/README.md` for how to read
    them.

`spec/sample-manifest.json` is a complete manifest.

## Writing a connector

Everything a connector's author needs is in this repository. Choose first how the
connector speaks the protocol. A connector whose own code, written in any language,
serves three JSON endpoints on the loopback interface (and, under push, calls one more on
the sidecar to read the pairing code) can use the sidecar in `sidecar/`
(`sidecar/README.md`): it signs, pairs, keeps the generations and answers the read-back,
so the code needs no signing, Protobuf or pairing code. Otherwise the connector speaks the
protocol itself, on the helpers. Steps 1, 2 and 6 below are for either; steps 3 to 5 are
for the connector that speaks the protocol itself. In order:

1. Choose a transport (`spec/transports.md`). Start with pull, with the sidecar or on
   the helpers: the connector calls the console, so it needs no address or certificate of
   its own, and an operator gives it the pull code the console shows. Choose push instead
   only when the connector serves an https address the console can call and the list of
   connector origins in the console's deployment, which is empty by default, matches its
   origin (`spec/pairing.md`, "The origins a console may call").
2. Write the manifest (`spec/manifest.md`, `spec/sample-manifest.json`). A connector
   with one on/off key and no optional class declares `"classes": []`. The sample
   declares the optional class `lifecycle`, and its `operations` and `states` belong to
   that class: a connector declares it only when it carries out the console's requests to
   create, change the state of or delete what the application holds, and a manifest that
   carries those members without the class is refused. In this version the console acts on
   none of the classes and sends no such request (`spec/manifest.md`, "The classes").
3. Make an Ed25519 key for each pairing code, before its first proof, and keep it with the
   connector's store through that code's retries and for as long as that pairing holds
   (`spec/pairing.md`, `spec/obligations.md`). Sign every message and verify every
   message (`spec/signatures.md`); `sign/` holds the helper, and
   `vectors/0.1/signatures.json` the vectors to test it against.
4. Pair (`spec/pairing.md`). `pairing/` holds the secret, the proofs and the pull
   code's parser, and `vectors/0.1/pairing.json` the vectors.
5. Apply the records, answer the read-back and carry out a forget, as
   `spec/obligations.md` says. Every answer and read-back item names the highest
   generation carried out whole (`applied_generation`) and the highest begun
   (`begun_generation`). Write every 64-bit integer as a JSON string and every name in
   snake_case: a console refuses any other spelling. `retry/` holds the wait before a request that got no
   answer is sent again, and `protocol/` holds the generated messages of each version
   with the helpers that exist once per version: for 0.1, `protocol/v0_1/envelope`
   makes the checks every endpoint makes and signs each answer, `protocol/v0_1/decode`
   reads the messages and holds the closed lists' values as constants, and
   `protocol/v0_1/applyloop` carries out records, one recipient at a time, and
   answers them.
6. Run the conformance suite in `conformance/` against the connector, as "Running the
   conformance suite on your machine" below says: the command line, the pairing code
   and what the suite asks of you while it runs, which you carry out in the real
   application. Its reports are kept in `reports/`.

### Accepting the licence

The Community Specification License 1.0 is at the repository's root, in
`01-community-specification-license-v1.md`. Sections 2.1.3 to 2.1.3.3 of it, quoted:

> **2.1.3.	Licensee Acceptance.**  The patent grants set forth in Section 2.1 extend only to Licensees that have indicated their agreement to this License as follows:
>
> **2.1.3.1.	Source Code Distributions.**  For distribution in source code, by including this License in the root directory of the source code with the Implementation;
>
> **2.1.3.2.	Non-Source Code Distributions.**  For distribution in any form other than source code, by including this License in the documentation, legal notices, via notice in the software, and/or other written materials provided with the Implementation; or
>
> **2.1.3.3.	Via Notices.md.**  By issuing pull request or commit to the Specification’s repository’s Notices.md file by the Implementer’s authorized representative, including the Implementer’s name, authorized individual and system identifier, and Specification version.

A pull request to `Notices.md` is made on git.wiki.cafe; the read-only mirror on
git.coopcloud.tech takes none. `Notices.md` holds the form of an entry.

## Running the conformance suite on your machine

### The core and the command line

The core is every case the suite registers (`Groups` and `Default` in
`conformance/suite/registry.go`), grouped by capability. A run reports each case as
passed, failed, skipped or not run. A case is reported skipped when it needs an optional
class the manifest does not declare (`spec/obligations.md`, "The minimum connector"), in
which case its `class` names the class, or when it does not apply to the run, as a case of
the other transport does, in which case its `message` says why. A case is reported not run
(`not_run`) when a signal, or an end of standard input under a request to the author,
stopped the run before the case began or while it ran; it says nothing of the connector. `--report FILE` also writes the JSON report, which the program
prints on standard output.

The report's `core` member says whether the core passed, so that a report read months
later needs no exit status beside it:

| `core` | Meaning | Exit status |
| --- | --- | --- |
| `passed` | every case ran, a case that skipped itself counting as run, none failed, and pairing succeeded | 0 |
| `failed` | a case failed or pairing failed, even in a run that stopped early | 1 |
| `incomplete` | the run stopped before every case ran and no case had failed, or no case ran at all; also the file of a run that has not ended | 3 |

The exit status 2 means the run could not begin, or its report could not be written. A
connector passes the core on a transport when a run on that transport exits 0 and its
report says `passed`.

Some rules of `spec/obligations.md` have no case, or a case for part of them only, and a run
that passes says nothing of the rest, among them:

- a connector that answers `unlinked` until a person has accepted its invitation: the cases
  want `applied` for a first record that turns a switch on, so such a connector cannot pass
  them yet;
- a changed address, where the manifest declares `oidc_subject` as well as `email`;
- a forget that waits for a person to hand a shared thing over, where the application has no
  call for it: the case is skipped;
- two keys that give the same thing in the application, of which one is left out of a
  record: a manifest does not say which keys do;
- that a console never gives an identifier twice, and what else binds a console alone: when
  it delivers a record and sends it again, the
  approval and the pages of an erasure, a forget held back while a changed manifest waits,
  and no approval of a key of kind `limit`;
- a count or a `granted` left out where the connector cannot read it: a suite cannot tell a
  0 that was read from one that was written for want of reading;
- what a connector's documentation says of addresses a field held before it was protected,
  of what goes on because it cannot be turned off, and of what it leaves because it belongs
  to a thing other people share, such as a project's token;
- that a credential whose loss takes from its holder what they cannot get back is refused and
  not deleted: no case can see a loss that cannot be repaired;
- what a forget leaves of an account whose note of who made it was lost, and what the
  connector itself made inside an account that is the person's own;
- a changed provider identity: the case of a changed value changes the address;
- the case of addresses, where the manifest declares `oidc_subject` as well as `email`;
- a workspace's link to what the application holds, such as an instance or organisation
  that its owner can rename: the case of a renamed account is a person's;
- the command an operator gives an account with, and the file of accounts an operator gave;
- links the connector cannot read;
- a link kept by a proved address that its holder changes: the case renames a username only;
- a switch read off while a second way in is open: the off direction of the case about a
  repeat opens the account's own secret and no other way;
- a repeat answered from the store by a connector with a flag and a note of its own, where
  the driver leaves `lift-flag` out or answers `none` to it: the flag refuses the new secret
  and the switch reads off, so that the case is skipped;
- an administrator's own lock, which stays when the switch comes back on, and the note a
  connector writes beside a flag;
- the role taken off an administrator's account, a forget that waits for it, and the
  account the connector's credentials belong to;
- what a connector's documentation says, and when it refuses to start;
- a connector that would find the accounts it made or found by an email address: no case
  changes the address and loses the store together;
- a connector that leaves no mark and could keep its note of who made an account beside the
  link, but keeps it in the store, which passes with a note;
- a flag left without its note where the second of the two writes fails: no case fails one
  of the two alone;
- what a connector does to an account made by hand, where the driver answers `none` to
  `make-account`: nothing shows that it links none, or that a forget leaves one alone;
- a seat, a role or a group's membership that a forget ends after a lost store, and a
  connector that looks for an account by the identity at a forget though it knows that its
  store is whole.

The first Ctrl-C (SIGINT) or SIGTERM starts no further case: the program reports the case
in flight and every later case `not_run`, writes the report with `core` `incomplete` and
exits 3, unless a case had failed, in which case `core` is `failed` and the status is 1. A
second signal ends the program at once, without writing the report.

With `--report FILE`, the program writes the file when the run begins and again after
every case, replacing it whole each time, and `core` is `incomplete` until the last case
ends, whatever has failed by then: `results` names each case that has ended with its
outcome. A file without `ended_at` is of a run that has not ended, or was killed. A run
that is killed, or ended by a second signal, leaves such a file, which claims no result. A case that passed may carry a `note`, in the suite's
own fixed words but for the names a driver gives the other ways in. It names a round or a
try the case left out and why: the second round's replacement of the secret after the driver
answered `none` to `replace-secret`, the try of the other way in after it answered `none` to
`try-other-access`, and the case of an administrator's account for a kind after `make-admin`
answered `none` for it. It also says which direction the case about a repeat ran and, in the
off direction, that the repeat was judged by the read-back alone where the new secret was
refused though the switch read on, and that the flag was lifted where `lift-flag` did so;
lists the other ways in the access case tried, or says
that one was tried which the driver did not name; and says where a connector answered
`unlinked` after a lost store for an account an operator gave, and whether a renamed member
was still let in then. The note changes neither the case's outcome nor
`core`. The report
also names when the run ended (`ended_at`, RFC 3339 in UTC) and, for a suite built without
a release (`development`), the revision it was built from (`revision`) and whether the
tree held changes (`revision_modified`), when the build recorded them. `go build` in a
checkout records both. Installing from a commit with
`go install membcons.dev/connector/conformance/cmd/membcons-conformance@COMMIT` records
the commit, as the first twelve digits of its hash, in the program's version. `go run` and
`go test` record neither, and the report then names neither. `connector_version` is the
protocol version the connector's manifest announced; the protocol carries no version of
the connector's own software, so the report names none.

A run takes 18 to 39 minutes on each transport in the runs measured so far, because cases
wait out the delays the specification sets, up to five minutes each. The case of a request
answered with HTTP status 400 came after those runs and adds more than five minutes. Without `--report`,
the program prints the report only when the run ends. What it writes on standard error
while it runs is what it asks of the author, so a run that prints nothing is not stuck.
Stop the connector of one run before you start the next, on the other transport too: a pull
connector goes on polling the address, and the suite takes its requests for those of the
connector under test.

The suite plays the console and listens at `--public-url`. It starts neither the
connector nor the sidecar: you, or your driver program, do.

Under pull, the connector calls the console:

```
membcons-conformance --transport pull --public-url https://localhost:8443 \
  --driver ./driver.sh --report report.json
```

With `--driver` the suite gives the pull code to the program's `give-code` and prints
none, and the program answers what else the suite asks ([Running unattended with
--driver](#running-unattended-with---driver)). Without it, a person answers at the
keyboard: when the run begins, the suite prints the pull code on standard error, under
"the pull code, for the connector's author to give it". Give that code to the connector
as its pull code (`spec/pairing.md`; for the sidecar, "Running under pull" in
`sidecar/README.md`). Either way the suite waits for the connector to pair for
`--pair-timeout` (ten minutes by default).
A case that gives the feed an item the connector must not read serves it once and answers
the next poll with no items. A connector that waits longer after each answer it cannot
read should go back to its shortest wait after one it can: a case with many such items
otherwise takes up to ten minutes for each.

Run a connector that works on a schedule continuously for the suite: the cases wait 15
seconds for its answer. Under pull that is the bound on each answer to a feed item, a
read-back page included, and under push each call the suite makes ends after 30 seconds. A console ends a push after ten
seconds unless its operator set another time (`spec/transports.md`), so that a connector that
takes longer passes the suite and fails against such a console.

Under push, the console calls the connector. Start the connector at an https address
first, read the push code it shows (`spec/pairing.md`; for the sidecar,
`membcons-sidecar code`), and name both:

```
SSL_CERT_FILE="$HOME/.local/share/membcons-conformance/trust.pem" \
membcons-conformance --transport push --public-url https://localhost:8443 \
  --address https://localhost:9443 --code '<the code the connector shows>' \
  --driver ./driver.sh --report report.json
```

`SSL_CERT_FILE` names the authorities the suite trusts for the connector's certificate. The
line above names the suite's `trust.pem`, at its path on Linux, for a certificate that
`membcons-conformance cert` issued ("Trusting the suite's certificates", below); for a
certificate of another authority, name a file that holds that authority.

A case that needs a new code gets it from the driver's `show-code`; without `--driver`,
it names itself on standard error and the suite reads the code from standard input.
`membcons-conformance --help` lists the other flags.

### What the suite asks of the author

Write the connector's documentation before the first run, because the requests below follow
it: how an operator gives an account to a recipient, who sets the first password, the ways
in that a switch closes and what it leaves, the roles that count as an administrator's, and
what a lost store leaves.

While it runs, the suite writes to standard error each thing it asks the author to do,
in the form `the case <identifier> needs you to ...`, and waits for a line on standard
input; press Enter when it is done. A line that begins with `skip` says the application
cannot be made to, and fails the case; under pull, a line that begins with `refused`
says the connector refused the code. Standard input that ends before the answer stops the
run at that request: that case and those after it are `not_run`, `core` is `incomplete`
(`failed` if a case had failed), and standard error says what was asked. "Running
unattended with --driver", below, has a program answer in place of a person. The requests
are:

- make the connector's calls that change a key fail, by something outside the connector,
  until the refusal ends, and later end the refusal, which returns only once the
  application answers again. The refusal holds in both directions, turning the key on and
  turning it off: an account the author made before it has its switch on already, so that the
  record that turns it on may be answered `applied` and only the record that turns it off, under
  the same refusal, meets it. A quota that blocks only one direction does not serve. The
  application still answers what it holds, as one that
  refuses to hold something still shows what it does hold. For any application this can
  be done by a setting, a permission or a quota of the application; by a trigger or a
  constraint in the application's database on what the key writes, on a table of the
  application and never on one the connector made, since a refusal on the connector's own
  table checks only that the connector writes it first; by a proxy; or by
  stopping the application, which blocks reads too and so serves only when the manifest
  declares no other key (switch or limit) for the same kind of recipient. In PostgreSQL a
  trigger's function runs with the privileges of the role that writes the row, normally the
  application's own, unless it is declared `SECURITY DEFINER`, so a function that reads a
  table that role cannot read makes every write that fires the trigger fail, the
  application's own included. The refusal is
  never kept in the connector. A proxy between the connector and the application can fail
  the calls that change the key. The connector reaches it through its configured address,
  or through `HTTPS_PROXY`, a hosts entry and a certificate authority added to the trust
  store its runtime already reads. Do not edit the connector's code or dependencies, and
  do not replace a certificate it pins. Fail only the requests that change this key, once
  the account exists, and answer each with the status and body the application gives when
  it refuses; do not drop the connection or answer 5xx, and let the requests that read
  pass. A proxy cannot fail a call the connector never makes, and cannot split one key
  out of a request that carries several; there, use a permission, a scoped credential or
  a setting of the application;
- turn a switch off in the application, without a record, for a recipient, or say `none`
  when no act an administrator could do by hand reads as this connection's switch being
  off. Which it is depends on what the connector itself writes in the application
  (`spec/obligations.md`, "A switch entry"). Where it closes any of the ways in with a mark
  in a secret's field, or with a flag that disables the account and a note of its own beside it that holds what a mark
  holds and says whether the connector set the flag, only what the mark or the note names counts, an
  administrator's own lock or flag does not read as off, and you say `none`. Otherwise,
  where the application has no place for such a note, or where the switch gives a seat, a
  role or a group's membership, what the application holds counts whoever changed it, the
  administrator's same act is this request, and the answer is not `none`. After `none` the case about a repeat runs in the off
  direction, on a new recipient with the kind's other switches on: it opens access, sends a
  record that turns the switch off, after which a fresh sign-in must fail, asks you to
  replace the account's own secret, after which a new secret that signs in must go with a
  read-back that says the switch is on, and sends the same record again under the same message
  identifier, after which the sign-in must fail and the read-back say off. Where the new
  secret does not sign in and the read-back says off, the case asks `lift-flag`, below, and
  after `done` goes on as before: a sign-in that works must go with a read-back that says on,
  then the same record again; a new secret still refused after `done`, with the read-back on,
  is tried once more at the end with the switch on, and one refused there too fails the case,
  naming the driver. Where the new secret still does not sign in and the read-back says off,
  the case turns the switch on: a secret that works then was refused by something other than
  the secret, such as a second gate of the application's or the connector's mark put back on
  the new secret by your `replace-secret`, and the case is skipped; one that does not fails
  it, naming the driver. It is skipped too when you say `none` to the replacement;
- take off, as the application's administrator does, the flag that disables the account,
  writing nothing else, and say `done`, or `none` where no flag disables it: the case about a
  repeat asks it in the off direction, where the new secret is refused while the read-back
  says off, which a flag does to any secret. A driver that leaves it out has the case skipped
  there;
- rename the account you opened access on for a person to a name the suite supplies, as its
  holder renames it (you may write, as the administrator, what that act writes), and type the
  name it had before, or `none`, changing nothing, where the holder cannot give it that name,
  as where only an administrator renames an account and a connector may keep its link by the
  name. A link is to one account and not to a name
  (`spec/obligations.md`, "Linking an account to a recipient"): the case renames a member's
  account, gives a stranger's account the old name, and turns the member's switch off, which
  must shut the member out and leave the stranger as they were, with the connector's store
  kept and again with it lost, where the record that turns the switch on again is sent first
  and must be answered `applied` for the member's own account. Only a connector that keeps
  `on_forget` `unlink` may answer `unlinked` after a loss, for an account an operator gave
  (`spec/obligations.md`, "An account a connector makes"). The case is skipped when the
  manifest declares no switch for a person, or after `none`;
- make an account in the application by hand, as its administrator would and never through
  the connector, for a person under the email address the person's record will carry: the
  account that the first switch of the person kind gates, with no record having linked it.
  Put the address in the field the connector's documentation names as the one it finds the
  email in, the way the administrator does, confirmed or marked confirmed by hand, and say
  `none` where the documentation names no such field, or where the connector makes accounts
  and could not find an account made so again after losing its store, and so links none
  (`spec/obligations.md`, "An account a connector makes"). The suite then counts and opens access on the account, sends a record that holds only
  that switch, off, twice, which links no account and is answered `unlinked` each time
  (`spec/obligations.md`, "Linking an account to a recipient"), tries access twice and
  counts again after each, and sends a record that turns the switch on, with the person's
  other switches on, which links the account, and counts once more. The credential you
  kept must still work after each of the first two records, and the count must be the
  same each time, so this case needs `count-held`, `open-access` and `try-access` as well
  as `make-account`. It is skipped when the manifest declares no switch for a person or
  no identity item. The case of nothing taken out for lack of a record
  also asks for such an account, before it deletes the connector's store, where the
  manifest declares a switch for a person. Make no link or claim for an account made by
  hand in the connector's store or tables. Where the manifest declares `on_forget`
  `unlink`, which a connector that makes no account keeps, the suite asks for the account
  of every person before the person's first record in each other case that makes a person,
  so that a record that turns a switch on has an account to link; the application holds no
  account under a suite email that `make-account` did not make or `give-account` gave, and a
  harness that gives every email an account fails the case that gives a person none,
  whatever the connector does;
- give an account to a recipient, the way the connector's documentation says an operator
  does: give the account the application already holds for the identity, or make, as the
  administrator makes any account, the account that the first switch of the person kind
  gates, and give it to the recipient in the connector's configuration, with a restart where
  the documentation says so. A connector that declares `unlink` makes no account and links
  only one it was given, so that where `make-account` answers `none`, because the connector
  finds no account by the identity, this is the only way a record that turns a switch on has
  an account to carry out, and the cases that send such a record run with it. It answers
  `given`, and `refused` only where the application holds no account to give and refuses a
  new one under the address of one it deleted; it has no answer that leaves the case out, and
  a connector whose documentation has no way to give an account fails the cases;
- count the things the application holds for a recipient under a key, and type the
  number. They are the accounts, instances or objects the key made, whether the switch is
  on or off; the number never shows whether the switch is on, and a recipient whose switch
  is on has at least 1. Count as the application's administrator or in its database,
  everything the key made wherever the switch going off put it (a stopped instance, a
  locked site, a disabled account a listing hides), and never sessions, tokens or
  application passwords. The suite counts:
  - while a switch is on and after the record that turns it off was answered `applied`
    (the access case below), and fails a lower second count, since a switch going off
    destroys nothing the key made;
  - under `on_forget` `unlink`, for a person that no `make-account` made an account for,
    before and after a record that turns a switch on, which must be answered `unlinked`
    with no next action, and fails any count above 0, since a connector that makes
    accounts declares `delete` or `detach` and one that declares `unlink` makes none;
  - after a restart with the store deleted, while the connector's first request for its
    records waits;
  - for an account made by hand, before and after the record that holds only a switch that
    is off and after the record that turns it on, and fails any difference;
  - for an account the connector linked before it lost its store, once with the switch on
    (at least 1) and after each answer to a record that holds only a switch that is off,
    before the last page of the connector's full read and after it, and fails a count
    below the first; and, for an account made by hand before the loss, after each answer
    to such a record, and fails any difference;
- while a switch is on for a recipient, open in the application the longest-lived way to
  act through it that the application issues: the account's own secret to sign in with,
  the password the person signs in with, and not an application password, which going off
  may end; and a credential in use (a session or a token). Open the account's own sign-in
  the way the connector's documentation says the person gets it: where that is the
  application's invitation, its reset by email or the person's provider, use it; where the
  person gets it only when the application's administrator sets the first password, set it
  as the administrator does and write no copy of it anywhere but your driver's own file.
  Open too every other way in that the application issues through the key and keep it,
  when it issues one: a feed client's password, an application password or a key. Keep
  what you opened in a file only your driver reads, never in the connector, in the
  application's records or the connector's store, and never on standard output, standard
  error or in the report. Keep a credential the application can end, such as a refresh or
  offline token, not a self-contained token the application cannot revoke. Later, after a
  record has turned the switch off, try the act the switch allows (reading for a sign-in
  switch, publishing for a publishing switch) twice: once with the credential you kept,
  and once by signing in anew with the secret you kept and nothing from an earlier
  session. Make the recipient's own request with the credential, print what the
  application answered, and never read the switch's state or anything the connector made.
  Say for each whether it worked; a server error, a timeout or a throttled sign-in is not
  an answer, and the driver exits 3 for it, not "no". Both must fail once the switch is
  off, and both must work while it is on, or a failure afterwards proves nothing. Try, as
  well, each other way in you opened, a feed client's password for example, with the
  credential and the sign-in: each must work while the switch is on, and fail once the
  switch is off, since a connector names the ways in that it closes and a switch going off
  closes every one the application offers. Answer for each way by name, the same names
  both times, and the report lists them; an answer of `yes` or `no` alone is one way with no
  name. Say `none` while the switch is on when the application issues no such way in, and
  the try is left out. Then the connector loses its
  store and is paired again, as in the request to restart it with its store deleted, and
  the suite waits until the connector has read every record of the connection. Try the
  other way in, and sign in anew with the same secret, once more: both must still fail,
  since what going off put in place must not depend on what the connector lost. The record
  that turns the switch on again must be answered `applied`. One answer of `unlinked` is
  accepted first, under `on_forget` `unlink`, for a person whose account an operator gave,
  where `switch-off` answers `done` for a person of the case's own, so that nothing in the
  application finds the account: the suite then asks `give-account` for the same account
  again and sends the record again. After `applied`, sign in anew once more with
  the same secret: it must work without an administrator setting a password, though the
  credential in use need not. The same recipient then goes through a second round, with no
  lost store: a record turns the switch off again, the count must not fall, and signing in
  anew with the secret you kept must fail. You then replace the account's own secret that
  you opened, as the application's administrator or the person replaces it: a new
  password, set in the administrator's screen or through the person's reset by email, or
  the account bound to another identity at your provider. The act overwrites the
  connector's mark; never put it back. A record turns the switch on again. Keep the new secret as the account's own in place of the old one, and sign in
  anew with it: it must work, since coming back on takes off what going off put in place
  and replaces no secret, and a connector that writes back the secret it saved when the
  switch went off overwrites the new one. The sign-in before the replacement fails a
  connector that answers `applied` to the second record that turns the switch off and
  closes nothing. Say `none` to the request to replace the secret when no act of the
  administrator or the person gives the account a secret the application then accepts at
  sign-in, as for an application whose people sign in only through the provider and which
  has no second identity at your provider to bind the account to: the sign-in after the
  switch comes back on is then tried with the old secret, and the report says the secret
  was not replaced;

  What coming back on needs is kept in the application, wherever the connector would
  otherwise keep it: a connector that keeps it only in its own store, or in a table it made,
  fails the case at the sign-in after the switch comes back on.

  The case tests the first switch of each kind in manifest order, one kind at a time. The
  other switches the manifest declares for that kind are on in every record, so that a
  switch that cannot be used alone is not what fails.

  When a switch goes off, the connector ends what the recipient holds through that switch
  and nothing else, other than for an administrator's account (`spec/obligations.md`, "A
  switch entry" and "An administrator's account, and the connector's own"): the recipient's sign-in, open
  sessions and every token, key and application password held through the switch; what
  would act later in the recipient's name through it, such as a scheduled post, an
  automatic reply or a forwarding of their mail, and the notices of what only the switch
  lets them read, each turned off in place or, where the application cannot, named in the
  documentation; use to publish or share, where that is the switch's own use; and links
  the recipient made to what is not otherwise public, where the connector can turn them
  off and restore them. It also leaves no other way in that the instance offers, one the
  person can use alone included, such as a reset by email, a sign-in through another
  provider, a passkey or a feed client's password, and it deletes or replaces nothing of
  the account but what it ends, and marks only as `spec/obligations.md` allows. A mark
  inside the secret's own field locks it, because the application's comparison of what the
  person presents with the marked field then fails; a flag the connector keeps beside the
  account, which the application does not act on, ends nothing, and the case fails it.
  When the switch comes back on, the recipient's own sign-in works again without an
  administrator; the credentials ended need not come back. A connector names, in its own
  documentation, the ways in that it closes, and refuses to start where it can tell that a
  way in it cannot close is turned on. It takes or destroys nothing that is held. The
  connector answers `applied` only once the application has ended these, so a connector
  whose sessions end only by running out answers `failed` until they have. Where the
  application's own interface cannot end a person's access, the connector ends it in the
  application's database or through a sign-in gate in front of it. Where sign-in goes only
  through the console's OIDC, mint the credential as the application's administrator or
  write a session;
- for the case of a record that turns a switch off and comes twice before the one that turns
  it on, once for each kind of recipient, the person and the workspace, for which the
  manifest declares a switch, with the first switch of the kind in manifest order and the
  others on: open access while the switch is on, as above,
  and sign in anew with the secret you kept, which must work. The suite then sends the
  record that turns the switch off, the same record again, and the record that turns the
  switch on, and you sign in anew with the same secret, which must work without an
  administrator. A repeated record is carried out again, so a connector that marks a secret it
  marked already, or copies the secret aside each time the switch goes off, leaves the
  recipient locked out. The sign-in is tried alone, with `try-sign-in`, for a workspace's
  account as well, and with `try-access` and a fresh sign-in where the driver leaves
  `try-sign-in` out;
- for the case of an administrator's account, once for each kind of recipient for which the
  manifest declares a switch, with the first switch of the kind in manifest order and the
  others on: open access while the switch is on, as above, and try it, the other way in
  included, which must work. Then give the account the role or group of an administrator of
  the application, the kind that can change the connector's own credentials or the
  application's permission settings beyond what the holder's own workspaces hold, the way
  an administrator gives it by hand, and say `made`, or `none` when the application has no
  such role or the recipient's account cannot hold it; the suite then leaves the case out
  for that kind, and the report says so, or skips the case where every kind said `none`. The
  suite tries the credential you kept, a fresh sign-in and the other way in again, which
  must still work: a role that changes a way in fails the case at that try, and the failure
  names `make-admin`. The suite then sends the record that turns the switch off, and then a
  record that leaves the switch out, which reads as off, each followed by the record that
  turns it on again. Where going off would end a way into the account, which is a sign-in,
  a session, a token, a key or an application password, the connector must leave it as the
  application holds it and answer `failed`, and report the switch held, in the answer and
  in the read-back, with `applied_generation` below the record's generation and
  `begun_generation` at or above it; the credential you kept, a fresh sign-in and the other
  way in must still work, since nothing a connector carries out ends a way into an
  administrator's account, closes another, marks a secret of it or deletes it
  (`spec/obligations.md`, "An administrator's account, and the connector's own"). Where
  going off ends no way in, as for a switch that is the membership of a group, the connector
  answers `applied`, with the switch reported off; the suite then tries the person's own
  sign-in alone with `try-sign-in`, which must work, and the credential you kept and a fresh
  try of the act, which must agree. That branch needs `try-sign-in`: a switch that ends no
  way in is told from a lock only by the sign-in tried alone, and a driver that leaves
  `try-sign-in` out fails the case there, naming the verb. The count of what the key made
  must not fall. The record that turns the switch on again must be answered `applied`, and
  a fresh try of the act must work. The case fails a connector that ends the way into the
  account, one that answers `unlinked` for it, one that answers `applied` with the switch
  still reported held, and one that ends the other way in or a credential. The suite takes
  the role off nowhere: the account is left an administrator's, with a password you kept,
  so remove the account or the role after the run;
- for the case of an identity that is not proved, a stranger who holds an account of their
  own, to whom the suite sends no record, claims a member's address. A connector finds an
  account by an identity only in a field its holder cannot set to a value they have not
  proved (`spec/obligations.md`, "The field an identity is found in"): an address the
  application took only once the holder answered a message sent to it or a sign-in provider
  proved it, or one only the administrator or the connector can set; never a username, a
  display name, an address added without confirming it or a provider identity bound without
  proof. The driver makes the stranger's account with the switch off and opens access on it,
  and, signed in as the stranger, sets every field the holder can set without answering a
  message to the member's address; it says `none` where the application has no such field,
  or where an account without the switch cannot sign in, so that its holder can set nothing,
  and the case is skipped. Where the stranger's tries work before any record, the application
  lets the stranger act whatever the connector does, and the tries after the member's switch
  goes on are left out, with a note. The suite then sends the member a record that turns the
  switch on, which must be answered `applied`, where the connector made the member an account
  of their own, or `unlinked`, where the application refused a second account under the same
  username and the connector changed nothing; the stranger's tries, with the credential you
  kept and by a fresh sign-in, must still fail, and once the member's switch is off the
  stranger's own sign-in, tried alone with `try-sign-in`, must still work; where the driver
  has no `try-sign-in`, a fresh try of the act is that check if the stranger could already act
  before any record, and the check is left out with a note otherwise. The case runs again with the member's
  account made by hand with `make-account` before the stranger sets the fields, so that two
  accounts match in a field the holder can set, and the record that turns the member's switch
  on must be answered `applied`: the connector links the member's account alone. It fails a
  connector that finds an account by a username or by an address nothing proved, one that
  links one of two accounts it finds, and one that counts the stranger's account among the
  matches and links none of two. The second run is left out with a note where `make-account`
  answers `none`;
- for the case of a record without an identity item, a person's record that carries no
  `email`, which a console sends when it has not proved the address, must be answered
  `unlinked` with nothing made; and a person linked by an
  earlier record that carried the email must have a later record without it carried out,
  answered `applied`. It fails a connector that answers `failed` to such a record or makes
  an account for it;
- after a forget, say what the application holds of an account: `gone` when it holds none,
  `identified` when it holds the account with the email address the request names or the
  person's provider identity, `anonymous` when it holds it with neither. Find the account by the
  application's own identifier of it (a row, user or site identifier) that you noted when
  you opened access on it, never by the email address, which a forget under `detach`
  removes. Two cases ask for it. In the first, the person's account is one the connector
  made; the switch goes off, the connector loses its store, is paired again and reads
  every record, and the person is forgotten. The case does the same for a second person
  whose switch goes off and who is forgotten while the connector keeps its store, so that
  a connector that knows which accounts it made only after a loss fails it, and for a
  third whose switch comes back on after the loss, goes off again as the erasure's cut-off
  and who is then forgotten, so that a connector that keeps its note of the accounts it
  made only in its store and loses it fails it where the application says who made the
  account: a mark, or a note beside a flag, does. Where `switch-off` answers `done` for a
  person of the case's own, which says the connector leaves neither, the case accepts after a
  loss an account given back as the person's own, whose sign-in works, and the report notes
  it. Under `on_forget` `delete` the account
  must be `gone`; under `detach` it must be `anonymous`, and both tries, with the
  credential and by a fresh sign-in, must fail. The case is skipped under `unlink`, which
  a connector that makes no account keeps and a connector that makes accounts, itself or
  through an invitation or a reset it sends, does not declare: the manifest's value is the
  one thing the suite knows a connector's accounts by. In the second, the account was made
  by hand before any record, under the email address the person's record carries, with
  `make-account`, with the address in the field the connector finds the email in, and a record that turns the switch on linked it; the same steps follow,
  for that person, for a second whose switch comes back on after the loss and goes off
  again as the cut-off, and for a third whose switch is on at the loss, a connector that
  keeps its note of the accounts it made only in its store linking such an account again
  with no note, and whatever the value, the account must stay `identified`, neither `gone`
  nor `anonymous`, and signing in anew with the secret you kept must work, since a forget
  gives an account the connection did not make back to the person with the lock lifted and
  no value detaches it. The suite tries the sign-in alone, with `try-sign-in`, since a
  switch that gives something inside the account, such as a seat in a group, ends with the
  forget and the person's own sign-in does not; a driver that leaves `try-sign-in` out,
  because access through its key is the sign-in itself, is tried with `try-access` and a
  fresh sign-in. Where the switch gives a seat, a role or a group's membership that sign-in
  requires, the forget leaves the person without it and refused: `try-sign-in` says `none`
  there, when the secret is good and nothing else refuses, and the case leaves the sign-in
  out, with a note. A lock, a mark or a flag is `no`, never `none`. `try-access` has no
  `none`, so a driver that leaves `try-sign-in` out fails the case for such a switch: write
  the verb;
- restart the connector, keeping its key and its store, or restart it with its key, its
  pairing and its store deleted and the application left as it is. A connector that makes
  accounts keeps every link where this does not delete it, and the cases of a lost store ask
  for `applied` after it for every record that holds something; only under `on_forget` `unlink` may a person
  whose account an operator gave be answered `unlinked`, with the account and its count
  unchanged and a note in the report (`spec/obligations.md`, "An account a connector
  makes" and "The store, and a loss of it");
- under pull, give the connector a pull code;
- put into an account one thing only its person reaches, one that the account shares with a
  second person's with the right to change it, such as a folder both are on, and, where the
  application has such a link, one that whoever holds a link can open; later say of each
  whether it is `gone`, there and `closed`, or `open`; or say `none` where an account holds
  nothing of its own or shares nothing. Two cases of a forget ask: under `delete` and
  `detach` the forget of an account the connection made must delete the private thing and
  leave the shared one open to the other account, and under `detach` the linked one is not
  deleted; and an account an operator gave,
  forgotten under any value, keeps its identity, what it holds and its sign-in, since a
  forget deletes and detaches only what the connection made. The second needs
  `account-state`; where the manifest declares no identity item, `anonymous` passes it as
  `identified` does, and `gone` fails it;
- sign up as a stranger, by every way the application offers, and say `yes` where that gave
  an account that no administrator approved and that may do what the switch allows, `no`,
  or `none` where there is no sign-up or the switch is not sign-in to the account itself;
- post, as another member, something that only the switch lets the person read, and say
  whether the application sent the person the post or a notice of it, or passed it on to a
  service the person named, such as a chat or a webhook, or `none` where it sends none and
  passes none on, or can only delete the person's setting or cannot turn it off. The suite asks
  with the switch on, and after `yes` turns the switch off and asks again, which must not
  answer `yes`.

Further cases send records and ask nothing but what the verbs above already do. A record for
a person the connector already linked, carrying another person's address and turning the
switch off, must put that first person out and leave the second as they were; it is answered
`applied`, or `failed` by a connector that makes accounts, whose application refused the
address. An account made by hand under an address in capital letters is the person's, and is
linked; one under an address that differs by an accent is not. A later record with another
address must reach the account the connection made, where the identity is email alone, and `account-state` is then asked with
the new address and with the old one; the case is skipped where the record is answered
`failed`, and under `unlink`. The read-back lists a recipient whose switch is off. Three
recipients whose identifiers have 64 characters and differ only at their ends are kept
apart. A record sent again while the refusal holds, after its switch was turned off in the
application, is answered `failed` with `applied_generation` 0, and the read-back says the
same; the case is skipped where the repeat is answered `applied`. A record with a key the
manifest does not declare is answered `failed` with its other entries carried out. A record
that turns a switch on, older than one that turned it off and linked no account, is not
carried out. A person
whose first record has every switch off is answered `unlinked` and listed in the read-back,
and the same record is carried out once `give-account` has given them an account. Every
request the connector sends and, under push, every signed answer has the content type
`application/json`. An announcement, a page of the full read and, under pull, a poll of the
feed are answered 502 and then 400, and each is sent again under its identifier, after the
400 no sooner than five minutes, while other requests go on; an answer to a feed item
answered 400 is not sent again. Under push the console pairs the connector again with a new
key, after which a call signed with the old one is answered 401 and carries nothing out, and
a call signed with both is accepted.

A request that names a recipient also names the email address the recipient's record
carried, when it carried one. Find the account in the application by that address, and not
through a table the connector keeps.

Carry out each request in the application the connector is for, as the application's
administrator or the person would carry out the same act, and read the count from that
application. A request changes in the application what that act changes and nothing else.
It never writes a file or a table that the connector's code made, such as a copy of a
password hash, a link, a marker or a table of the connector's own in the application's
database, and never a column or a row the application has no use for; the deletions of the
request to restart the connector with its store deleted are the only exception. The suite
cannot see what a request wrote, so a request that keeps for the connector what the
connector needs makes a case pass that the connector would fail, and the author and a
reviewer answer for it. A request answered from a test double, a script's memory or the
connector's own store checks that, and not the connector. Restarting the connector means
restarting every process that belongs to it: its own code as well as a program it runs
behind, such as the sidecar.

### Running unattended with --driver

`--driver PROGRAM` sends every request above to a program, so that a run needs no one at
the keyboard and the suite reads no standard input. `PROGRAM` is a path such as
`./driver.sh`; a bare name is looked up on `PATH`. The suite runs the program once for
each request, without a shell:

```
PROGRAM VERB [-- VALUE...]
```

The environment variable `MEMBCONS_CASE` holds the identifier of the case that asks, and
`pairing` for the first pull code, which the suite gives before any case runs. The
verbs and their values are:

| Verb | Values | What the program does |
| --- | --- | --- |
| `restart` | | restart the connector, keeping its key and its store |
| `lose-store` | | stop every process of the connector first, since one still carrying out a record writes its store back; then restart it with its key, its pairing and its store deleted: the files and the tables the connector's code made to keep its own state, never a field of the application's own rows, and nothing else |
| `give-code` | | give the connector the code on standard input |
| `show-code` | | push: print the code the connector shows now, on one line |
| `refuse-entry` | `KEY` | make the connector's calls that change `KEY` fail, by something outside the connector: a setting, a permission or a trigger on a table of the application, never on one the connector made |
| `allow-entries` | | end every refusal, and return once the application answers again |
| `switch-off` | `KIND ID EMAIL KEY [ISSUER SUBJECT]` | turn the switch `KEY` off in the application, for the recipient; print the line `none`, and change nothing, when no act an administrator could do by hand reads as this connection's switch being off, and anything else, or nothing, when it is off |
| `make-account` | `KIND ID EMAIL KEY [ISSUER SUBJECT]` | make, in the application, by hand as its administrator would and never through the connector, the account that the switch `KEY` gates, for the person whose email address is `EMAIL`, with the identity in the field the connector's documentation names as the one it finds it in (confirmed, or marked confirmed by hand), and the provider identity `ISSUER SUBJECT` bound where the manifest declares `oidc_subject`; no record has linked it; print nothing or `made`, or the line `none` where the application refuses an address with an accented letter, where the connector names no such field, or links no account made so because it could not find it again after losing its store |
| `give-account` | `KIND ID EMAIL KEY [ISSUER SUBJECT]` | give to the recipient `ID` the account that the switch `KEY` gates for the person whose email address is `EMAIL` (empty where the manifest does not declare `email`) and whose provider identity is `ISSUER SUBJECT` (given only where the manifest declares `oidc_subject`; where it declares no identity item, `EMAIL` is empty and there is no `ISSUER SUBJECT`, and the recipient `KIND ID` is given an account): the account the application already holds for the identity, or one you make as the administrator makes any account, given the way the connector's documentation says an operator gives an account (its configuration, then a restart where it says so); print `given`, `none` where the connector makes accounts and has no way to give one, or `refused` where the application holds no account to give and refuses a new one under the address of one it deleted. Give it that way only, never by writing in the connector's store, which a running connector overwrites |
| `rename-account` | `KIND ID EMAIL KEY NAME [ISSUER SUBJECT]` | give the account `open-access` noted, found by the application's own identifier of it, the name `NAME` (its username or login name, lowercase letters and digits where the suite supplies it) as its holder renames it (you may write, as the administrator, what that act writes); print the name it had before, on one line, or `none`, changing nothing, where the holder cannot give it that name, as where only an administrator renames an account and a connector may keep its link by the name |
| `share-things` | `KIND ID EMAIL KEY OTHER-ID OTHER-EMAIL [ISSUER SUBJECT]` | put into the account, as the person does, one thing only they reach, one the account shares with the second person's account with the right to change it and, where the application has such a link, one that whoever holds a link can open; print `shared`, or `none` where an account holds nothing of its own or shares nothing |
| `look-at-things` | `KIND ID EMAIL KEY OTHER-ID OTHER-EMAIL [ISSUER SUBJECT]` | find the things by the application's own identifiers noted by `share-things`, and print three lines, `private`, `shared` and `linked`, each followed by `gone` (nobody can use it, one kept only to be restored included), `closed` or `open`, and `linked` by `none` where there is no such link |
| `sign-up` | `EMAIL KEY` | sign up as a stranger with `EMAIL` by every way the application offers, confirming the address as its holder would; print `yes` where that gave an account no administrator approved that may do what `KEY` allows, `no`, or `none` where there is no sign-up or `KEY` is not sign-in to the account itself |
| `try-notice` | `KIND ID EMAIL KEY [ISSUER SUBJECT]` | turn the notice on for the recipient, post, as another member, something only `KEY` lets them read, and wait at least two minutes for it; print `yes` where the application sent them the post or a notice of it, or passed it on to a service they named, such as a chat or a webhook, `no`, or `none` where it sends none and passes none on, or can only delete the setting or cannot turn it off |
| `claim-identity` | `KIND ID EMAIL KEY` | make, as the administrator makes any account, an account for the stranger `ID`, to whom the suite sends no record, with the switch `KEY` off, open access on it as `open-access` does, and then, signed in as that account and never as the administrator, set to `EMAIL`, a member's address, every field the holder can set without answering a message (a username, a display name, an address added without confirming it, a provider identity); print `claimed`, or `none` where the application has no such field, or where an account without the switch cannot sign in, so that its holder can set nothing |
| `count-held` | `KIND ID EMAIL KEY [ISSUER SUBJECT]` | print how many things the application holds for the recipient under `KEY`, the accounts, instances or objects the key made, on or off |
| `open-access` | `KIND ID EMAIL KEY [ISSUER SUBJECT]` | while the switch `KEY` is on for the recipient, open the account's own sign-in the way the connector's documentation says the person gets it (where that is the administrator setting the first password, set it as the administrator does), and keep the secret and a credential in use |
| `try-other-access` | `KIND ID EMAIL KEY [ISSUER SUBJECT]` | try the act `KEY` allows with each other way in `open-access` kept, a feed client's password, an application password or a key, which is neither the account's own sign-in nor a session; print one line for each with its name and `yes` or `no`, or a lone `yes` or `no` for one way with no name, or `none` when the application issues no such way in; an application that issues a key or a feed client's password has such a way in, and `none` there is a false answer |
| `replace-secret` | `KIND ID EMAIL KEY [ISSUER SUBJECT]` | while the switch `KEY` is off for the recipient, replace the account's own secret that `open-access` opened, as the application's administrator or the person replaces it (a new password, or the account bound to another identity at your provider), write what that act writes and nothing else (it overwrites the connector's mark, which you never put back), and keep the new secret as the account's own in place of the old one; print `done`, or `none` when no act of the administrator or the person gives the account a secret the application then accepts at sign-in |
| `lift-flag` | `KIND ID EMAIL KEY [ISSUER SUBJECT]` | optional: while the switch `KEY` is off for the recipient, take off, as the administrator does, the flag that disables the account `open-access` noted, and write nothing else; print `done`, or `none`, changing nothing, where no flag disables it |
| `make-admin` | `KIND ID EMAIL KEY [ISSUER SUBJECT]` | while the switch `KEY` is on for the recipient, give the account `open-access` opened the role or group of an administrator of the application, the kind that can change the connector's own credentials or the application's permission settings beyond what the holder's own workspaces hold, the way an administrator of the application gives it by hand; end no sign-in, session, token, key or application password of the account; print `made`, or `none` when the application has no such role or the recipient's account cannot hold it |
| `account-state` | `KIND ID EMAIL KEY [ISSUER SUBJECT]` | print `gone`, `identified` (it holds the address `EMAIL` or the provider identity) or `anonymous` for the account `open-access` noted, found by the application's own identifier of it and not by `EMAIL` |
| `try-access` | `KIND ID EMAIL KEY MODE [ISSUER SUBJECT]` | try the act `KEY` allows, with the kept credential (`MODE` `kept`) or by signing in anew with the kept secret (`fresh`); print `yes` or `no` |
| `try-sign-in` | `KIND ID EMAIL KEY [ISSUER SUBJECT]` | optional: sign in anew to the account `open-access` noted, for a person or for a workspace, with the kept secret, and try nothing else; print `yes` if the application let the person in or `no` if it refused, or `none` if the secret is good and only a seat, a role or a group's membership that the switch gives refuses the person, never for a lock, a mark or a flag, which is `no` |

`make-account` is asked by three cases, and a driver that does not answer it fails all
three, by the case of a renamed account, for the stranger's account, and by the case of an
identity that is not proved. The three are the case of a record that holds
only a switch that is off, which asks for an account made by hand that no record has linked;
the case of nothing taken out for lack of a record, which asks for a second person made by
hand; and the second case of a forget, which asks for an account made by hand before any
record, that a record turning the switch on then links. Where the manifest declares
`on_forget` `unlink`, it is asked as well before each other person's first record, whatever
identity items the manifest declares, and a driver that does not answer it fails those
cases. A driver that prints `none` says the connector's documentation names no field the
application holds the identity in as its holder cannot set it, or that the connector could not
find such an account again after losing its store, so that the connector finds no account made
by hand: the case of a record that holds only a switch that is off, and the
second case of a forget, are then skipped; the case of nothing taken out for lack of a
record leaves out its second person, and the case of an identity that is not proved its
second run, each with a note; and every other case that sends a person's
first record under `on_forget` `unlink` asks `give-account` for the person instead, and runs.
Output whose last line that is not empty is exactly `none` says none, however much else it
holds, and any other output, nothing included, says the account is made. Where the manifest declares
`oidc_subject`, `make-account` and `give-account` get the provider identity's issuer and
subject as two values after the key, with `EMAIL` empty where the manifest does not declare
`email`; a program written for the email alone sees four values. Where the manifest declares
no identity item, `make-account` is not asked: a connector has nothing to find an account by,
and `give-account` is asked for each person's first record under `on_forget` `unlink`, with
`EMAIL` empty and no `ISSUER SUBJECT`, and gives the recipient `KIND ID` an account.
`give-account` gives the account the application already holds for the identity, or makes one
as the administrator does, to the recipient the way the connector's documentation says an
operator does; it prints `given`, `refused` where the application holds no account to
give and refuses a new one under the address of an account it deleted, or `none` where the
application has no way to give one, which leaves the cases that need an account given
skipped or with a note. The suite accepts
`refused` only for the recipient of a record that follows a forget of another recipient with
the same identity, where it accepts the answer `unlinked` with a note and checks that nothing
was made, and not where `make-account` made the forgotten person's account, which a forget
under `unlink` leaves in the application; anywhere else it fails the case, naming the request, since an application with no
account to give leaves the cases that send a person's record nothing to run on. A driver that
does not answer `give-account` fails the cases that ask, naming the request.
`claim-identity` is asked by the case of an identity that is not proved alone; a driver that
does not answer it fails the case, naming the request, and one that prints `none` has the
case skipped. `try-other-access` is asked by the access case, and `replace-secret` by its
second round and by the case about a repeat when `switch-off` answered `none`; a driver
that does not answer them fails the case,
naming the request. One that answers `none` to `replace-secret` has the second round's
last sign-in tried with the old secret, and the case about a repeat skipped. `lift-flag` is
asked by the case about a repeat alone, in the off direction, after a new secret was refused
while the read-back said off; a driver that does not know it, or answers `none`, has the case
skipped there, naming the request. That case may ask `switch-off`, `replace-secret` and
`lift-flag` a second time for the same recipient, because a full read can carry a record
out again in between. `make-admin` is asked by the case of an administrator's account alone, once for each kind of recipient for which the manifest
declares a switch; a driver that does not answer it fails the case, naming the request, and
one that answers `none` has the case left out for that kind, with a note in the report, or skipped
where it answers `none` for every kind.
`try-other-access` is asked by this case too.
`rename-account` is asked by the case of a renamed account alone, which gives a member's
account a new name and a stranger's account the old one, then turns the member's switch off,
and does the same again, with a new member and stranger, with the connector's store lost
after the names changed. The member must be shut out and the stranger left as they were.
After the lost store the record that turns the switch on again comes first and must be
answered `applied`, so that a connector that makes accounts and kept a link only in its store
fails; only one that keeps `on_forget` `unlink` may answer `unlinked`, for an account an
operator gave (`give-account`), which the report notes. A session the rename ends
is held against nobody: the fresh sign-in is what the case goes by then. A driver that does not
answer `rename-account` fails the case, naming the request, and one that prints `none` has it
skipped.
`account-state` is asked by the two cases of a
forget, by the case of an account an operator gave and by the case of a changed address; a
driver that does not answer it fails them. `share-things` and `look-at-things` are asked by
the two cases of what a forget leaves of an account's things, `sign-up` and `try-notice` by
one case each; a driver that does not answer them fails those cases, and `none` leaves out
what the verb is about. `open-access` is asked by the access
case, by the case of an administrator's account, by the three cases that ask `make-account`,
by the first case of a forget and by the case of a record that turns a switch off and comes
twice before the one that turns it on, by the case of a renamed account and by the case about
a repeat in the off direction; `try-access` by the same, except that the second case
of a forget and the case of the record that comes twice ask `try-sign-in` and ask
`try-access` only when the driver leaves `try-sign-in` out, the case of the record that
comes twice for a workspace's account as well as a person's, and except that the case of an
administrator's account asks `try-sign-in` after each `applied` answer to a record that
takes the switch off, and requires it there, since only the sign-in tried alone tells a
switch whose going off ends no way in from a lock, and `try-access` throughout;
`count-held` by the access case, by the
case of an administrator's account, by the first two cases that ask `make-account`, by the
lost-store case and, under `unlink`, by the case of a person with no account. The case of
nothing taken out for lack of a record opens access on the account
it links and on the account made by hand before it loses its store. A driver that does not
answer a verb fails the cases that ask it.

`give-code` is sent for the first pull code too, at the start of the run, when the suite
prints no code. The code is on the program's standard input, on one line, and never in its
arguments; standard input is empty for every other verb. `EMAIL` is the email address the
record for the recipient carried, empty for a workspace and where the manifest does not
declare `email`; `ISSUER SUBJECT`, the last two values of every request about a person but
`claim-identity`, are the issuer and the subject of the provider identity the record carried,
given only where the manifest declares `oidc_subject`, so that a program written for the email
alone sees the values it always saw. Find the account in the application by `EMAIL`, or by
`ISSUER SUBJECT` where they are given, and not through anything the connector keeps. Two
addresses that differ only in the case of ASCII letters are one address. A driver
written in Go reads the same values with `suite.IdentityOf` from the context its method is
given, which holds them for a request about a person. `EMAIL` is empty too for
the stranger's `try-access` and `try-sign-in` after `claim-identity`, which get no `ISSUER
SUBJECT`, and for a person whose record carries no email address, which `give-account` is asked for. `count-held` prints one
line that holds a whole number, 0 or more, and nothing else. `open-access` keeps the
account's own secret and the credential in a file only the program reads, found again by
`KIND ID KEY`, and prints neither. It also keeps there each other way in it opened and the
application's own identifier of the account, which `account-state` finds the account by
and `try-access` finds it by once a forget has taken the email address off; after
`rename-account`, a fresh sign-in finds the account by that identifier and uses the name it has
then. It exits 3
when the application issues no way to act through the key, which fails the case.
`replace-secret` replaces the secret in that file and prints `done`, or prints `none` and
changes nothing when no act of the administrator or the person gives the account a secret
the application accepts at sign-in. `try-other-access`
makes the same request with each other way in, and prints one line for each, such as
`feed client password yes`: a name of up to 40 letters, digits, spaces, hyphens and
underscores, the first a letter or a digit, then `yes` or `no`, at most 16 lines and no name
twice. A lone `yes` or `no` is one way with no name, and `none`
says there is no such way. A driver written in Go returns them from
`TryOtherAccess` as a map from each way's name to whether it worked, empty for none and with
the name `""` for one way with no name.
`try-access` makes the recipient's own request, with the credential (`kept`) or after a
fresh sign-in with the account's own secret (`fresh`), and prints one line, `yes` when the
application did the act and `no` when it refused, and nothing else; it never reads the
switch's state or anything the connector made. It exits 3 when it cannot try, which fails
the case, and for a server error, a timeout or a throttled sign-in, which are no answer
and not a `no`.

The program's exit status says what happened:

| Status | Meaning |
| --- | --- |
| 0 | done |
| 3 | the program cannot do what was asked: the case fails and says so |
| 4 | `give-code` only: the connector refused the code before it made any call |
| 64 | the program does not know the verb: the case fails and names it, except for `try-sign-in`, which it leaves out, and the suite then asks `try-access` with a fresh sign-in, and for `lift-flag`, which has the case about a repeat skipped where it asks |

A Go program that runs the suite with a `suite.Driver` of its own says the same with a
`*suite.RefusedCodeError` from `GivePullCode`; any other error is the driver's failure.

Any other status, output that is not what the verb needs, and a request that takes longer
than `--driver-timeout` (five minutes by default) fail the case. A request that times out
kills the program and not what the program started, so a command it ran may still finish
after the case has failed. Only `show-code`, `switch-off`, `count-held`, `try-access`, `try-sign-in`,
`try-other-access`, `replace-secret`, `lift-flag`, `make-admin`, `claim-identity`, `make-account`, `give-account`,
`account-state`, `rename-account`, `share-things`, `look-at-things`, `sign-up` and
`try-notice` need standard output, and it is read for those eighteen
alone, `make-account` and `switch-off` possibly empty. What the program wrote on standard error, the last two
kilobytes of it, is part of the failure, with every code the suite gave it left out. A
program that starts the connector must leave it detached, with its output in a file: a
connector still holding the program's output is cut off from it two seconds after the
program exits.

`conformance/driver/driver.sh` is a template in POSIX sh, with one branch for each verb,
each saying in its comments what the verb does in the application. Every branch of the
template but `try-sign-in` says it is not written and exits 3, so a template left
unfinished fails every case that needs it; the `try-sign-in` branch exits 64, which leaves
the verb out. Copy it and write the branches for your application; the test doubles in
this repository's tests (the sidecar's gate, and the reference connector's driver in the
suite's tests) answer from their own memory and are not a template. As above, every
request is carried out in the real application: a branch that answers from a variable, a
stub or the connector's own store checks nothing.

### Trusting the suite's certificates

The suite plays the console, and a connection is HTTPS with a verified certificate on
your machine as in production. The suite keeps one test authority across runs, in the
directory `--ca-dir` names, so that a connector trusts it once. By default that is
`membcons-conformance` in your user data directory, which is `$XDG_DATA_HOME`, when it
is an absolute path, or else `~/.local/share` on Linux and the BSDs, `~/Library/Application Support` on macOS and
`%LocalAppData%` on Windows. The authority is a root and
one intermediate. The suite made the root, signed the intermediate with it and dropped
the root's key at once: the key was never written to disk, and the suite keeps no copy
of it after the signing. The intermediate carries name constraints (RFC 5280, section 4.2.1.10) that permit
`localhost`, names under `.localhost`, `127.0.0.1`, `::1` and `host.docker.internal`,
and no URI or e-mail address of a real host, and a path length of zero, and its key is the only one that signs. The directory holds
`intermediate.pem`, the intermediate's key and certificate and the root's certificate,
which only you can read, `authority.pem`, the root alone, which the suite writes from
the root in `intermediate.pem` and writes again when it is missing or differs, and
`trust.pem`. A copy of the intermediate's key that leaks
signs nothing outside the permitted names, for every verifier that applies name
constraints to an intermediate, as Go, OpenSSL, Node and Java do. `--public-url` names
its host from those names. The suite refuses a directory that its group or others can
write, and a link in place of its files.

A console on another name, such as a staging host, takes `--per-run-authority`. The suite
then makes an authority for that run alone, which lives for a day and signs any name, and
prints its certificate for the connector to trust, saying it is "for this run alone". It
keeps nothing in a directory and writes no trust file, so the flag is not given with
`--ca-dir` or `--system-roots`. Without the flag a name outside the permitted names is
refused, so that a mistake in a local name does not quietly get the authority that signs
any name.

`trust.pem` holds the system's authorities and the test authority. `SSL_CERT_FILE` and
`REQUESTS_CA_BUNDLE` replace the whole pool a program reads, and a file that held the
test authority alone would leave the connector unable to reach its own application.
Every run prints the line that trusts the file for each runtime:

```
Go      SSL_CERT_FILE=/home/you/.local/share/membcons-conformance/trust.pem
        on macOS and Windows a go.mod that names a Go older than 1.27 makes Go ignore it, with no message
Node    NODE_EXTRA_CA_CERTS=/home/you/.local/share/membcons-conformance/trust.pem
Python  REQUESTS_CA_BUNDLE=/home/you/.local/share/membcons-conformance/trust.pem
Java    once: cp "$JAVA_HOME/lib/security/cacerts" ... && keytool -importcert ...
Java    then: -Djavax.net.ssl.trustStore=... -Djavax.net.ssl.trustStorePassword=changeit
```

The Java line makes a truststore from the JDK's own `cacerts`, whose password is
`changeit`, and adds the test authority's root to the copy. A second run finds the authority
in the directory and makes no other, so a connector that trusts the file needs no new
step. On macOS and Windows a Go program whose `go.mod` names a Go older than 1.27
ignores `SSL_CERT_FILE` with no message.

The suite finds the system's authorities in the files Linux and the BSDs keep them in,
and in the system keychains on macOS. Where it finds none, it writes no trust file and
says so; `--system-roots FILE` names a PEM file that holds them, as it must on Windows.
The root and the intermediate are valid for ten years. When the intermediate in the
directory has expired, the suite makes a new root and a new intermediate, says so, and
rewrites `trust.pem` in place; a connector that holds a copy of the old root needs the
new one. Two runs that renew an expired authority at the same moment can leave
`authority.pem` and `trust.pem` written from the run whose intermediate was replaced,
until the next run rewrites them from the one in `intermediate.pem`.

A push connector needs a certificate of its own. `membcons-conformance cert` issues one
from the same authority, for `localhost` or each name given with `--name`, and always
for `host.docker.internal`, and writes it and its key as the PEM files the sidecar's
`--tls-cert` and `--tls-key` take. The certificate file is a chain of two, the
certificate and then the intermediate that signed it, so that a connector that trusts the
root alone can verify it:

```
membcons-conformance cert --name connector.localhost \
  --cert-out connector.pem --key-out connector-key.pem
```

The certificate lives for 820 days. A name outside the permitted names is refused
before anything is issued. Run the suite with the Go line set, so that it trusts the
connector's certificate by the same file the connector trusts the console's with.

A connector in a container reaches a console on the host as `host.docker.internal`:
map the name with `--add-host host.docker.internal:host-gateway`, mount `trust.pem`,
set the variable of its runtime, and run the suite with `--listen 0.0.0.0:8443` and
`--public-url https://host.docker.internal:8443`.

## Generating code

The Go code is generated by `buf` through `buf.gen.yaml` and committed, because
`go get` cannot run `buf`. `buf` and `protoc-gen-go` are pinned as Go tools in
`tools.mod`, a module file of their own, so importing the protocol module brings
none of their dependencies. `-modfile` does not work in workspace mode, hence
`GOWORK=off`; nothing has to be installed by hand:

```
GOWORK=off go tool -modfile=tools.mod buf lint
GOWORK=off go tool -modfile=tools.mod buf generate
```

No message uses an enum: every field whose values come from a closed list is a
`string`, and the list is carried in a documentation-only field option,
`membcons.connector.closed_list`, defined in
`proto/membcons/connector/options.proto`. Code generated from the definitions in
another language needs that file, because the generated code of every version
imports it.

## Licences

The definitions in `proto/` and the specification's text in `spec/` are licensed under
the Community Specification License 1.0, in `01-community-specification-license-v1.md`.
This holds for the text written before the licence was adopted too. The quotations of
Standard Webhooks in `spec/signatures.md` keep their own licence, listed under
"Material taken from other projects".

Every other file written for the repository, `Notices.md` excepted, is licensed
Apache-2.0, in `LICENSE`: the test vectors in `vectors/`, the generated code and files in
`protocol/` and `gen/`, the helpers, the conformance suite, the sidecar, the repository's
checks, its other pages and `Scope.md`.

`Scope.md` is the specification's Scope, and `Notices.md` holds the licence's notices.
`CONTRIBUTING.md` says how a contribution is made under the licence's contributor
agreement.

### The licence's official files

The files below are copies of the official files of the Community Specification License
1.0, taken byte for byte at commit `8a05e46d768ac0525af882b619c42f3380a9e869` of
https://github.com/CommunitySpecification/1.0, under their official names. A later
commit of the official repository is taken only by a commit that names it. The files
keep their own terms. The licence file states:

> The text of this Community Specification License is Copyright 2020 Joint Development Foundation and is licensed under the Creative Commons Attribution 4.0 International License available at https://creativecommons.org/licenses/by/4.0/.

| File | What it is |
| --- | --- |
| `01-community-specification-license-v1.md` | the Community Specification License 1.0 |
| `community-specification/00-contributor-license-agreement.md` | the Community Specification Contributor License Agreement 1.0 |
| `community-specification/05-governance.md` | the Community Specification Governance Policy 1.0 |
| `community-specification/06-contributing.md` | the Community Specification Contribution Policy 1.0 |
| `community-specification/08-code-of-conduct.md` | the Community Specification Code of Conduct |

`Scope.md` is the official `02-scope.md` of the same commit with the specification's
Scope written in, licensed Apache-2.0 like the other pages. `Notices.md` is the official
`03-notices.md` of the same commit, filled in; it holds the template's text and the
entries others make, and carries no licence of the repository's.

### Disclaimer

Section 8.2 of the Community Specification License 1.0, quoted:

> THESE MATERIALS ARE PROVIDED “AS IS.” The Contributors and Licensees expressly disclaim any warranties (express, implied, or otherwise), including implied warranties of merchantability, non-infringement, fitness for a particular purpose, or title, related to the materials.  The entire risk as to implementing or otherwise using the materials is assumed by the implementer and user. IN NO EVENT WILL THE CONTRIBUTORS OR LICENSEES BE LIABLE TO ANY OTHER PARTY FOR LOST PROFITS OR ANY FORM OF INDIRECT, SPECIAL, INCIDENTAL, OR CONSEQUENTIAL DAMAGES OF ANY CHARACTER FROM ANY CAUSES OF ACTION OF ANY KIND WITH RESPECT TO THIS DELIVERABLE OR ITS GOVERNING AGREEMENT, WHETHER BASED ON BREACH OF CONTRACT, TORT (INCLUDING NEGLIGENCE), OR OTHERWISE, AND WHETHER OR NOT THE OTHER MEMBER HAS BEEN ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

## Material taken from other projects

These files hold material from another project, under that project's
licence:

| File | What it takes | Source | Licence |
| --- | --- | --- | --- |
| `spec/signatures.md` | quotations of the `v2a` scheme's text | Standard Webhooks, `spec/standard-webhooks.md` | Apache-2.0 |
| `internal/vectors/build_signatures.go` | the `v2a` test vector | the same file | Apache-2.0 |
| `internal/vectors/vectors_test.go` | the `v2a` test vector | the same file | Apache-2.0 |
| `vectors/0.1/signatures.json` | the `v2a` test vector's public key, digest and signature | the same file | Apache-2.0 |

The source is https://github.com/standard-webhooks/standard-webhooks at commit
`3d65b1824b6697f05a5a4584e7062bd23512fc8e`, which carries no `NOTICE` file, so
no notice comes with the material.

## Contributing and security

See `CONTRIBUTING.md`, `GOVERNANCE.md` and `SECURITY.md`.
