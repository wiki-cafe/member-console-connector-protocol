<!-- SPDX-License-Identifier: Apache-2.0 -->

# Scope

This specification defines the connector protocol: the messages a console and a
connector exchange so that what a cooperative's members hold is carried out in an
application, and the rules each side follows when it sends, receives and answers
them. Both sides are in scope, the console's and the connector's.

The scope includes:

- signing, verification and versions;
- pairing;
- the manifest, the limits its keys declare and the rules by which a console accepts
  it;
- the records a console sends, and how a connector applies, answers and reports them
  and carries out a forget;
- the push and pull transports, the feed and the full read;
- personal data.

Any changes of Scope are not retroactive.
