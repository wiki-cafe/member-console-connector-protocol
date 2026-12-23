// SPDX-License-Identifier: Apache-2.0

// Package retry holds the retry rules shared by every protocol version
// (`spec/transports.md`, `spec/signatures.md`).
//
// A request that is answered with any status but 200, or not answered, is sent again
// under the same webhook-id, signed afresh with a new timestamp, no sooner than the
// longer of half its own wait and the Retry-After it was given, and at the first run
// after that for a connector that runs on a schedule. A refusal with 401 is met the
// same way, since a refusal never ends a key. One answered 413 for a body within the
// bound, or 400, is sent again at the backoff's cap of five minutes; a `pair` and an
// answer to a feed item are not sent again after a 400. The package computes those
// times and signs each attempt; it sends nothing and keeps no signed bytes.
package retry
