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

## The conformance programs

Pushing a `conformance/vX.Y.Z` tag runs `.woodpecker/release.yaml`. It builds the
conformance suite for Linux and macOS on amd64 and arm64 and for Windows on amd64
with Go 1.27, checks the build information of each program, and attaches the five
programs to the tag's release as `membcons-conformance_<os>_<arch>`, with `.exe` on
Windows. A connector's author runs one without a Go toolchain.

The programs are built with the `x509sslcertoverrideplatform` setting at 1, from a
`//go:debug` line in the main package, so that each reads `SSL_CERT_FILE` and
`SSL_CERT_DIR` on every platform: the author trusts the test authority the suite keeps
in the directory `--ca-dir` names with them. The pipeline's images are Go 1.27 for the same reason.

The step takes its token from the Woodpecker secret `forge_token`, which may write
releases of this repository, and takes the forge's address and the repository from
the pipeline's `CI_FORGE_URL` and `CI_REPO`. It makes the tag's release if there is
none, and refuses one that already holds a program: a published release is never
changed. `go run ./cmd/membcons-release build` and `check`, run in `conformance/`,
make and check the programs locally.

## The sidecar programs

Pushing a `sidecar/vX.Y.Z` tag runs `.woodpecker/release-sidecar.yaml`, the same release
step with `-product sidecar`: it builds the sidecar for the same five platforms with
Go 1.27, checks each program's build information, and attaches them to the tag's
release as `membcons-sidecar_<os>_<arch>`. The token is the Woodpecker secret
`forge_token`.

## The sign-off check

On a pull request, the workflow `.woodpecker/signoff.yaml` refuses a commit, merge
commits excepted, whose `Signed-off-by` does not name its author, and a commit, a merge
commit included, by an author whose email is not yours that changes a file under
`proto/`, `spec/` or `vectors/`. Create the Woodpecker secret `maintainer_emails`, your
commit addresses separated by commas, with the `pull_request` event enabled, before this
is merged: until it exists the workflow fails to start on every pull request. Mark the
status `ci/woodpecker/pr/signoff`, the workflow's own, as required for the branch on the
forge. Secrets are filtered by event, not by fork, so a pull request from a fork gets
the secret once you approve its pipeline; the check then refuses the outside author's
change to the three directories because their email is not listed, which is the
interim rule. A commit's author email is what the commit claims, so the check sorts pull
requests for review and does not replace it.
