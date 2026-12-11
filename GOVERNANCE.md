<!-- SPDX-License-Identifier: Apache-2.0 -->

# Governance

This repository follows the Community Specification Governance Policy 1.0, copied in
`community-specification/05-governance.md`. This page names who holds its roles and
adds the repository's own process.

## Maintainer and Editor

The Maintainer is `galo` on git.wiki.cafe, and so is the Editor. Another Maintainer or
Editor joins as section 1 of the policy says.

## How a change is made

1. A change starts as an issue on git.wiki.cafe, or directly as a pull
   request when it is small. A change to a protocol version that has been
   published starts as an issue, because it can break connectors that already
   work.
2. Every change is a pull request. Nobody pushes to the default branch directly,
   the Maintainer included, and merges are never squashed, so that each commit
   keeps its sign-off (`CONTRIBUTING.md`).
3. A pull request is merged when the Maintainer approves it, the repository's checks
   pass and its commits are signed off. Discussion happens on the pull request or
   the issue, in public.
4. A change to the definitions, the text or the vectors states which protocol
   version it changes. A fix to a published version's wire is made in a new 0.y
   before 1.0, as `spec/versions.md` says.
5. A rule that a test vector shows and `spec/` does not state is written into
   `spec/`, so that the specification never depends on a vector.

## Who decides

Sections 2.1 and 2.2 of the policy say who decides:

> **2.1.	Consensus-Based Decision Making.**  Working Groups make decisions through a consensus process (“Approval” or “Approved”).  While the agreement of all Participants is preferred, it is not required for consensus.  Rather, the Maintainer will determine consensus based on their good faith consideration of a number of factors, including the dominant view of the Working Group Participants and nature of support and objections.  The Maintainer will document evidence of consensus in accordance with these requirements.
>
> **2.2.	Appeal Process.**  Decisions may be appealed be via a pull request or an issue, and that appeal will be considered by the Maintainer in good faith, who will respond in writing within a reasonable time.

The Maintainer writes the evidence of consensus, and the answer to an appeal, on the
pull request or the issue concerned, and not elsewhere.

## When a version is a Draft Specification and when it is Approved

Each version is a Draft Specification until it is published. Its publication is
announced in an issue two weeks before (section 3.2 of the licence, "As a Result of a
Draft Specification Becoming an Approved Specification"), and the version becomes an
Approved Specification when the root module's first tag `vX.Y.Z` whose release holds it
is pushed, which records the approval in the repository's history. A change to the
text of an Approved version after that tag is a Draft Specification until a later tag
holds it, announced the same way.

## Entries in `Notices.md`

A pull request that adds an entry of acceptance to `Notices.md` is merged when the
entry carries what section 2.1.3.3 of the licence lists: "the Implementer’s name,
authorized individual and system identifier, and Specification version". The
Maintainer checks the form of the entry and does not judge the authority of the
representative who makes it.

## Changing this page

This page changes like any other file: by a pull request the Maintainer merges.
