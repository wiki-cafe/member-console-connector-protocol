// SPDX-License-Identifier: Apache-2.0

// Package retry holds the retry rules shared by every protocol version
// (`spec/transports.md`, `spec/signatures.md`).
//
// A request that gets 429, 503 or no answer is sent again under the same
// webhook-id, signed afresh with a new timestamp, no sooner than the longer of half
// its own wait and the Retry-After it was given, and at the first run after that for
// a connector that runs on a schedule. The package computes those times and signs
// each attempt; it sends nothing and keeps no signed bytes.
package retry
