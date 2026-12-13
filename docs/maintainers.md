<!-- SPDX-License-Identifier: Apache-2.0 -->

# Maintainer notes

## The module path and its meta tags

The root module's path is `membcons.dev/connector`. Go finds the repository
through two meta tags that the domain serves over HTTPS, on `/connector` and on
every path under it, so that `membcons.dev/connector/conformance`,
`membcons.dev/connector/sidecar` and every package path resolve too. Whoever holds
the domain can serve them from any host. The tags are:

```html
<meta name="go-import" content="membcons.dev/connector git https://git.wiki.cafe/wiki-cafe/member-console-connector-protocol">
<meta name="go-source" content="membcons.dev/connector https://git.wiki.cafe/wiki-cafe/member-console-connector-protocol https://git.wiki.cafe/wiki-cafe/member-console-connector-protocol/src/branch/main{/dir} https://git.wiki.cafe/wiki-cafe/member-console-connector-protocol/src/branch/main{/dir}/{file}#L{line}">
```

The repository lives at git.wiki.cafe; git.coopcloud.tech holds a read-only mirror.

A move of the repository to another forge carries every published tag, and only
these two tags change. Another repository of the project gets a path of its own
beside `/connector`, never one under it.

## Tags

Three series, each tagged after the root module's tag it requires:

| Series | Tag |
| --- | --- |
| root module | `vX.Y.Z` |
| conformance suite | `conformance/vX.Y.Z` |
| sidecar | `sidecar/vX.Y.Z` |

Tag the root module first, then raise the `require` of `conformance/go.mod` and
`sidecar/go.mod` to it and tag them. No committed `go.mod` carries a `replace`.
Until the root module is tagged, the two nested modules carry no `require` of it and
are built through `go.work`. A published tag is never moved.

## Releases

The README lists, for each release, the protocol versions it holds.

A root-module tag whose release holds a protocol version for the first time, or a
change to the text of an Approved version, is pushed two weeks or more after an issue
announced it, because the push approves that text (`GOVERNANCE.md`).

The announcing issue carries the label `approval-notice` and names the tag in its
title, as `v0.1.0`. The tag is pushed through the check, from the commit it tags:

```sh
go run ./cmd/membcons-check -tag v0.1.0 approval-notice && git tag v0.1.0 && git push origin v0.1.0
```

The check passes when neither `proto/` nor `spec/` changed since the highest earlier
root-module tag, because the tag then approves no text, or when an open issue with the
label names the tag in its title and was opened two weeks or more before. It reads the
issues from git.wiki.cafe. Otherwise it fails, so the rest of the line does not run,
and says from which date the tag can be pushed. The issue is closed once the tag is pushed; a closed issue no longer
counts.

## Exclusion notices

A contributor excludes a patent from the licence's patent commitment with an Exclusion
Notice: a pull request that adds an entry under "Exclusions" in `Notices.md`, with what
that section lists. The licence gives two windows for it: 45 days from the contribution
whose text needs the patent (section 3.1, "As a Result of Contributions"), and, for text
the contributor did not write, the time before the version that holds the text is
approved (section 3.2, "As a Result of a Draft Specification Becoming an Approved
Specification").

The Maintainer answers such a pull request with its dates against both windows, and
then decides on the issue that announces the version whether the text changes so that
it no longer needs the patent. The version's tag waits for that decision.

## The conformance programs

Pushing a `conformance/vX.Y.Z` tag runs `.woodpecker/release.yaml`. It builds the
conformance suite for Linux and macOS on amd64 and arm64 and for Windows on amd64
with Go 1.27, checks the build information of each program, and attaches the five
programs to the tag's release as `membcons-conformance_<os>_<arch>`, with `.exe` on
Windows, and with `01-community-specification-license-v1.md` and `LICENSE` from the
repository's root, so that a release carries the licences of the programs and of the
specification they implement. A connector's author runs one without a Go toolchain.
The conformance module cannot embed files of the root, so the step is given the root
with `-licences ..` and copies the two files from it unchanged.

The programs are built with the `x509sslcertoverrideplatform` setting at 1, from a
`//go:debug` line in the main package, so that each reads `SSL_CERT_FILE` and
`SSL_CERT_DIR` on every platform: the author trusts the test authority the suite keeps
in the directory `--ca-dir` names with them. The pipeline's images are Go 1.27 for the same reason.

The step takes its token from the Woodpecker secret `forge_token`, which may write
releases of this repository, and takes the forge's address and the repository from
the pipeline's `CI_FORGE_URL` and `CI_REPO`. It makes the tag's release if there is
none, and refuses one that already holds a program or a licence file: a published
release is never changed. A release made by this step stays a draft until the five
programs and the two licence files are all attached, so that a failure half way leaves
no public release without them. `go run ./cmd/membcons-release build -licences ..` and `check`, run in
`conformance/`, make and check the release's files locally.

## The sidecar programs

Pushing a `sidecar/vX.Y.Z` tag runs `.woodpecker/release-sidecar.yaml`, the same release
step with `-product sidecar`: it builds the sidecar for the same five platforms with
Go 1.27, checks each program's build information, and attaches them to the tag's
release as `membcons-sidecar_<os>_<arch>`, with the same two licence files. The token
is the Woodpecker secret `forge_token`.

## The sign-off check

On a pull request, the workflow `.woodpecker/signoff.yaml` refuses a commit, merge
commits excepted, whose `Signed-off-by` does not name its author. Mark the status
`ci/woodpecker/pr/signoff`, the workflow's own, as required for the branch on the
forge. The workflow uses no secret. A commit's author email is what the commit claims,
so the check sorts pull requests for review and does not replace it.
