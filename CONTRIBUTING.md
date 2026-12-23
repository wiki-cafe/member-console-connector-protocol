<!-- SPDX-License-Identifier: Apache-2.0 -->

# Contributing

A change is a pull request on git.wiki.cafe. `GOVERNANCE.md` describes the
process and who decides.

## An account and a pull request

An issue or a pull request needs an account on git.wiki.cafe. On its sign-in page,
choose "Sign in with Wiki Cafe Auth"; the page that opens has a "Register" link.
Register, confirm the email address, and sign in: the forge makes the account at the
first sign-in. Such an account has no password on the forge, so git reaches the
repository over SSH with a key added in the forge's settings, or over HTTPS with an
access token from the settings in place of a password.

A pull request comes from a fork, or without one from a push to `refs/for/`, Forgejo's
[AGit workflow](https://forgejo.org/docs/latest/user/agit-support/), with a topic of
your choosing that names the change:

    git push origin HEAD:refs/for/main/<topic> -o title="<title>"

Pushing again to the same topic adds commits to the open pull request; after a rebase
or an amended commit, add `-o force-push=true`. The repository's checks run on a pull
request once the Maintainer has approved them for it.

## The contributor agreement

The repository carries the Community Specification Contributor License Agreement 1.0 in
`community-specification/00-contributor-license-agreement.md`, copied unmodified at
commit `8a05e46d768ac0525af882b619c42f3380a9e869` of the official repository,
https://github.com/CommunitySpecification/1.0. Its opening sentence:

> By making a Contribution to this repository, I agree to the terms of the following documents located at [https://github.com/CommunitySpecification/1.0](https://github.com/CommunitySpecification/1.0):

It closes:

> I represent that I am legally entitled to make the grants set forth in the documents above.  If my employer(s) has rights to intellectual property that may be infringed by the materials developed by this Working Group, I represent that I have received permission to enter these agreements on behalf of that employer.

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

## How the suite's own tests work

The conformance suite is tested in three ways, and a change to a case keeps all three
true.

- A correct connector passes every case. `conformance/fixture/` holds the reference
  connector, under push and under pull, and the tests in
  `conformance/suite/reference_test.go` run the cases against it.
- A broken connector fails the cases for the rule it breaks, and no other case. Each
  fault in `conformance/fixture/` breaks one rule, and the table in
  `conformance/suite/mutants_test.go` names the cases each fault fails. A case that no
  fault fails is listed in `conformance/suite/testdata/no-failing-fixture.txt`, and
  `TestEveryCaseHasAFixtureThatFailsItOrIsListed` fails when a case is neither.
- The sidecar passes the suite. The gate in `sidecar/internal/gate/` runs the suite's
  core against the sidecar under each transport.

A new case comes with a fault that fails it, or with a line in that list.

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
  its own requirements, and in `cmd/membcons-check/`. Run `go test -timeout 180m ./...`
  in `conformance/`, whose suite takes more than two hours and whose release test about
  20 minutes, and `go test -timeout 75m ./...` in `sidecar/`, whose gate takes about 40
  minutes and runs every time: the default timeout of 10 minutes ends both runs.
  `.woodpecker/ci.yaml` runs the suite in three parts side by side, in about an hour,
  and the same commands work on a contributor's machine.
- Do not report a vulnerability in a public issue or pull request: see
  `SECURITY.md`.
