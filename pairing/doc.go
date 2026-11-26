// SPDX-License-Identifier: Apache-2.0

// Package pairing holds the pairing code and proofs shared by every protocol
// version (`spec/pairing.md`).
//
// It has four parts. The secret: its entry normalisation and its generator
// (secret.go). The proofs: the salt, the key K and both proofs over the bytes the
// specification fixes, and the refusal of a malformed call (proof.go). The pull code
// and the calling side of a pull connector, which pins the console's key only
// after a `paired` answer it can verify (pullcode.go, puller.go). The verifying
// side of a push connector that shows its own code (verifier.go).
//
// The package describes a message's members as plain strings and knows nothing of
// any protocol version's generated types, so a connector of any version imports it.
package pairing
