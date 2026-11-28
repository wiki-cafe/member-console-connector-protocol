// membcons-check is a module of its own so that protocompile, which compiles the
// definitions for its checks, is not a requirement of the protocol module a
// connector imports. It is run and tested only in the repository's workspace.
module membcons.dev/connector/cmd/membcons-check

go 1.27.1

require (
	github.com/bufbuild/protocompile v0.14.2-0.20261020145055-56248e843b50
	go.yaml.in/yaml/v3 v3.0.5
	google.golang.org/protobuf v1.36.13-0.20261016172727-e9ee2a76ab8e
)

require (
	buf.build/gen/go/bufbuild/protodescriptor/protocolbuffers/go v1.36.12-20261012172039-ff528c23443f.2 // indirect
	buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go v1.36.12-20260825204119-511051f7f437.2 // indirect
	github.com/petermattis/goid v0.0.0-20260918085751-abfca077860b // indirect
	github.com/tidwall/btree v1.8.2 // indirect
	golang.org/x/exp v0.0.0-20261014143641-f0251eb4aa3e // indirect
	golang.org/x/sync v0.24.0 // indirect
)
