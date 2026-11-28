// SPDX-License-Identifier: Apache-2.0

// Package reserved holds the values the specification reserves for tests
// (`spec/reservations.md`, `spec/reservations.json`), for every protocol version: the
// field name, the closed-list value, the recipient identifiers and the reserved
// person's identity. No console gives a recipient any of the identifiers, and no
// definition uses the field name or the list value. A test of a connector or a
// console sends them to see what the receiver does with a field or a value it does not
// know. The package knows nothing of any protocol version's messages.
package reserved
