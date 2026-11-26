// SPDX-License-Identifier: Apache-2.0

package v0_1

// Version is the protocol version this package defines, as the `protocol_version`
// of every message spells it. The module's own release numbers say nothing about
// it.
const Version = "0.1"

// The request paths. They carry no version and no package name: the version
// travels only in the signed body.
const (
	// PathPair is where a push connector serves `pair`, and the path of the
	// console's pairing route without its connection identifier.
	PathPair = "/connectors/pair"

	// PathManifest is where the console serves `announce`.
	PathManifest = "/connectors/manifest"

	// PathApply is where a push connector serves `apply`.
	PathApply = "/connectors/apply"

	// PathReadBack is where a push connector serves `read_back`.
	PathReadBack = "/connectors/read_back"

	// PathForget is where a push connector serves `forget`.
	PathForget = "/connectors/forget"

	// PathFeed is where the console serves `feed`.
	PathFeed = "/connectors/feed"

	// PathFeedAnswers is where the console serves `feed_answer`.
	PathFeedAnswers = "/connectors/feed/answers"

	// PathRecords is where the console serves `full_read`.
	PathRecords = "/connectors/records"
)

// PairPath returns the console's pairing path for a connection identifier, which
// a pull connector posts its first call to.
func PairPath(connectionID string) string {
	return PathPair + "/" + connectionID
}
