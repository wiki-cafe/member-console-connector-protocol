<!-- SPDX-License-Identifier: Apache-2.0 -->

# Security policy

## Reporting a vulnerability

**Please do not report security vulnerabilities through public issues, pull
requests, or discussions.**

Report them privately, by email, so that the issue can be assessed and fixed
before it is disclosed. Reporting by email needs no account on git.wiki.cafe.

- Email **mail@wiki.cafe** with a description of the issue and, if possible, steps
  to reproduce.

Please include:

- a description of the vulnerability and its potential impact;
- steps to reproduce or a proof of concept;
- the affected versions: the release tag and the protocol version;
- the affected components: the parts of this repository, such as the definitions,
  the specification's text, the test vectors, the helpers, the generated code, the
  generated OpenAPI and JSON Schema files, the checks, the CI workflow, the
  conformance suite or the sidecar.

## What to expect

- We will acknowledge your report as soon as we are able.
- We will investigate, keep you informed of progress, and let you know when a fix
  is available.
- We will credit reporters who wish to be named once a fix has shipped, unless you
  prefer to remain anonymous.

## Scope

This policy covers every file of the repository and the programs attached to its
releases.

The secrets published in the test vectors and the conformance suite's mutant
connectors are not vulnerabilities: they are fixed, public values made for tests.
