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
