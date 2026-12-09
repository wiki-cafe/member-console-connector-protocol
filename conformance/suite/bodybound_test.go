// SPDX-License-Identifier: Apache-2.0

package suite

// The cases of the bound on a body (spec/transports.md): a body of more than 1 MiB once its
// content coding is removed is refused whole, one of exactly 1 MiB is not, and a coded
// body is bounded by its decoded bytes, whatever it takes to carry them.
const (
	bodyPastBoundCase      = "protocol-signatures/body-past-the-bound-refused"
	codedBodyPastBoundCase = "protocol-signatures/gzipped-body-past-the-bound-refused"
	acceptedSpellingsCase  = "protocol-signatures/accepted-spellings"
)
