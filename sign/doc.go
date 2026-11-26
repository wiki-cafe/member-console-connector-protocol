// SPDX-License-Identifier: Apache-2.0

// Package sign signs and verifies the messages of the connector protocol, for
// every protocol version (Standard Webhooks v2a; `spec/signatures.md`).
//
// A signature covers `<connection identifier>.<webhook-id>.<webhook-timestamp>.<body>`
// hashed with SHA-256 and signed with pure Ed25519. The package implements those
// bytes itself and uses nothing outside the standard library, because no release of
// Standard Webhooks' Go library ships `v2a` yet. It knows nothing of any protocol
// version's messages, so a connector of any version imports it.
package sign
