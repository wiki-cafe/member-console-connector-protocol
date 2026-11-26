<!-- SPDX-License-Identifier: Apache-2.0 -->

# Governance

This repository is maintained by the member-console project. The project keeps the
final say on what the repository holds.

## How a change is made

1. A change starts as an issue on the repository's forge, or directly as a pull
   request when it is small. A change to a protocol version that has been
   published starts as an issue, because it can break connectors that already
   work.
2. Every change is a pull request. Nobody pushes to the default branch directly,
   the maintainers included, and merges are never squashed, so that each commit
   keeps its sign-off (`CONTRIBUTING.md`).
3. A pull request is merged when a maintainer approves it, the repository's checks
   pass and its commits are signed off. Discussion happens on the pull request or
   the issue, in public.
4. A change to the definitions, the text or the vectors states which protocol
   version it changes. A fix to a published version's wire is made in a new 0.y
   before 1.0, as `spec/versions.md` says.

## Who decides

The project's maintainers decide whether a change is merged. Where a contributor
and the project disagree, the project decides, and says why on the pull request.
The decision is recorded in the repository's history and not elsewhere.

## Changing this page

This page changes like any other file: by a pull request the project merges.
