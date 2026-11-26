// SPDX-License-Identifier: Apache-2.0

// Command protoc-gen-membcons is the protoc plugin buf runs for the generated
// files other generators do not write: the JSON Schema and OpenAPI files and the
// personal-data mask. See package membcons.dev/connector/internal/gen.
package main

import "membcons.dev/connector/internal/gen"

func main() { gen.Main() }
