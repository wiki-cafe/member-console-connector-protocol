<!-- SPDX-License-Identifier: Apache-2.0 -->

# Contributing

A change is a pull request on git.wiki.cafe. `GOVERNANCE.md` describes the
process and who decides.

## The contributor agreement

The repository carries the Community Specification Contributor License Agreement 1.0 in
`community-specification/00-contributor-license-agreement.md`, copied unmodified at
commit `8a05e46d768ac0525af882b619c42f3380a9e869` of the official repository,
https://github.com/CommunitySpecification/1.0. Its opening sentence:

> By making a Contribution to this repository, I agree to the terms of the following documents located at [https://github.com/CommunitySpecification/1.0](https://github.com/CommunitySpecification/1.0):

Nothing is signed. The README's "Licences" section says which files are under which
licence.

## Contributions to files under Apache-2.0

A contribution to a file that is licensed Apache-2.0 is received under Apache-2.0
section 5. See `LICENSE`. A file taken from another project's code keeps its own
licence.

## The sign-off

Every commit but a merge commit carries a `Signed-off-by` line that certifies the
[Developer Certificate of Origin 1.1](https://developercertificate.org/). Add it
with `git commit -s`.

- A sign-off under a known identity is accepted. The CNCF's
  [DCO Guidelines](https://github.com/cncf/foundation/blob/main/dco-guidelines.md)
  say what that means; this repository defines nothing of its own.
- A sign-off is added only by the person it names. Nobody adds another person's.
- A pull request whose commits, merge commits excepted, lack a `Signed-off-by` that
  names the commit's author is refused by the repository's check.

## Changes to the definitions, the text and the vectors

Until the repository adopts a standard patent commitment for contributors, the
repository's check refuses a change by anyone but the maintainer to a file under
`proto/`, `spec/` or `vectors/`. Other directories take outside changes now.
Open an issue first when a change to those directories is what you have in mind.

## Before you open a pull request

- Run `GOWORK=off go tool -modfile=tools.mod buf lint` and
  `GOWORK=off go tool -modfile=tools.mod buf generate`, and commit the generated
  files: a check fails when a committed generated file differs from what
  `buf generate` produces.
- Run `go run ./cmd/membcons-check all`, `go run ./cmd/membcons-check generated` and
  `go run ./cmd/membcons-check dependencies`: the repository's checks of the
  definitions, the drift check of the generated files, and the check that no module
  depends on a Temporal SDK. A new singular scalar field without `optional` fails `scalar-presence`
  until `spec/scalar-presence.txt` lists it in a reviewed change.
- Run `go test ./...` in the root module, with `GOWORK=off` so that it builds on
  its own requirements, and in `cmd/membcons-check/`. Run `go test -timeout 90m ./...`
  in `conformance/`, whose suite takes about 45 minutes and whose release test about
  13, and `go test -timeout 30m ./...` in `sidecar/`, whose gate takes 13 to 16 minutes
  and runs every time: the default timeout of 10 minutes ends both runs.
- Do not report a vulnerability in a public issue or pull request: see
  `SECURITY.md`.
