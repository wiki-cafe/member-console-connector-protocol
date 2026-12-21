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
title, as `v0.1.0`. The tag is annotated and is pushed through the check, from the commit
it tags:

```sh
go run ./cmd/membcons-check -tag v0.1.0 -message /tmp/tag-message approval-notice && git tag -a v0.1.0 -F /tmp/tag-message && git push origin v0.1.0
```

The check passes when neither `proto/` nor `spec/` changed since the highest earlier
root-module tag, because the tag then approves no text, or when all of these hold:

- exactly one open issue with the label names the tag in its title, and it was opened
  two weeks or more before. The check reads the issues from git.wiki.cafe. When
  several are open and name the tag, it fails and names them all: the oldest counts,
  so close the one that a later notice replaced.
- no first-parent commit from the tagged commit back to the earlier root-module tag, or
  to the root when there is none, touches `proto/` or `spec/` later than that issue's
  creation, unless the text at the tagged commit equals the text at the newest commit
  made before the issue, as after a change and its revert. A merge counts as a change of
  the files it brings, at the time it was made. A commit's time is the latest committer
  time on the first-parent history up to it, so that a commit made later and given an
  older committer time still counts as late.

Merge a change to `spec/` or `proto/` only with the forge's merge commit, whose
committer time is the merge's. Never merge one with "Fast-forward only", or with a
rebase that has nothing to rewrite: both keep the branch's own commits and their
committer times from before the notice, so they can slip a change past the check. A
forge's "Rebase and merge" gives rewritten commits the merge's time, and its explicit
form makes a merge commit; either is safe. The repository's settings should offer only
the merge-commit style.

A change that could make a connector or a console fail that met the text before it, or
the reverse, merges first. Then the fresh notice opens, and then the one it replaces
closes. While both are open the check fails, and when the old one is closed the fresh
one counts.

Otherwise the check fails, so the rest of the line does not run. It says from which date
the tag can be pushed, and lists each late commit with its short hash, time and
subject. A late commit that only clarifies is accepted by name with `-accept`, once for
each commit, as any git revision on the first-parent history that touches `proto/` or
`spec/`:

```sh
go run ./cmd/membcons-check -tag v0.1.0 -accept 3f2a9c1 -accept 7be04d2 -message /tmp/tag-message approval-notice && git tag -a v0.1.0 -F /tmp/tag-message && git push origin v0.1.0
```

The check prints each accepted commit with its subject, and refuses a name that is no
commit, one outside that history, or one that touches neither folder. When it passes,
`-message` writes the tag's message to the file: the notice that counted, by number,
title and address, and the commits since it that touched `proto/` or `spec/`, each with
its full hash and as a clarification when accepted by name and as a change otherwise, so
that the record stays in the repository's history when the forge moves. The issue is
closed once the tag is pushed; a closed issue no longer counts. The check finds the
earlier root-module tag among the repository's local tags.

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
