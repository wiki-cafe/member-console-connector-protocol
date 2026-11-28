<!-- SPDX-License-Identifier: Apache-2.0 -->

# The connector protocol

This repository defines the connector protocol: the messages a member-console
and a connector exchange so that what a cooperative's members hold is carried out
in an application. A connector can be written from this repository alone.

The module path is `membcons.dev/connector`, and every file written for the
repository is licensed Apache-2.0.

## What is here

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

Everything a connector's author needs is in this repository. In order:

1. Choose a transport (`spec/transports.md`). Under push the connector serves an
   address and the console calls it; under pull the connector calls the console and
   needs no address of its own.
2. Write the manifest (`spec/manifest.md`, `spec/sample-manifest.json`). A connector
   with one on/off key and no optional class declares `"classes": []`.
3. Make one Ed25519 key before the first proof, and keep it with the connector's store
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
6. Run the conformance suite in `conformance/` against the connector; its reports are
   kept in `reports/`.

The sidecar in `sidecar/` carries the protocol's side for an application that cannot
serve it itself.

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

## Contributing and security

See `CONTRIBUTING.md`, `GOVERNANCE.md` and `SECURITY.md`.
