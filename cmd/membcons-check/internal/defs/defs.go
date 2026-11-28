// SPDX-License-Identifier: Apache-2.0

// Package defs compiles the repository's Protobuf definitions for its checks and
// its generator, and reads the repository's own options from them.
package defs

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"sort"
	"strings"

	"github.com/bufbuild/protocompile"
	"github.com/bufbuild/protocompile/linker"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"

	"membcons.dev/connector/protocol/options"
)

// ProtoRoot is the directory of the repository that holds the definitions.
const ProtoRoot = "proto"

// Set is a compiled set of definitions: every .proto file under ProtoRoot.
type Set struct {
	// Files are the compiled files, sorted by path, with source information so
	// that comments can be read.
	Files []protoreflect.FileDescriptor
}

// Load compiles every .proto file under ProtoRoot of the repository root fsys.
func Load(fsys fs.FS) (*Set, error) {
	sub, err := fs.Sub(fsys, ProtoRoot)
	if err != nil {
		return nil, err
	}
	var paths []string
	err = fs.WalkDir(sub, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(p, ".proto") {
			paths = append(paths, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	if len(paths) == 0 {
		return &Set{}, nil
	}
	c := protocompile.Compiler{
		Resolver: protocompile.WithStandardImports(&protocompile.SourceResolver{
			Accessor: func(path string) (io.ReadCloser, error) {
				b, err := fs.ReadFile(sub, path)
				if err != nil {
					return nil, err
				}
				return io.NopCloser(bytes.NewReader(b)), nil
			},
		}),
		SourceInfoMode: protocompile.SourceInfoStandard,
	}
	files, err := c.Compile(context.Background(), paths...)
	if err != nil {
		return nil, fmt.Errorf("compile definitions: %w", err)
	}
	s := &Set{}
	for _, f := range files {
		s.Files = append(s.Files, f)
	}
	return s, nil
}

var _ linker.File // protocompile's compiled files satisfy protoreflect.FileDescriptor

// Messages returns every message of the set, nested ones included, in file order.
func (s *Set) Messages() []protoreflect.MessageDescriptor {
	var out []protoreflect.MessageDescriptor
	for _, f := range s.Files {
		out = appendMessages(out, f.Messages())
	}
	return out
}

func appendMessages(out []protoreflect.MessageDescriptor, ms protoreflect.MessageDescriptors) []protoreflect.MessageDescriptor {
	for i := 0; i < ms.Len(); i++ {
		m := ms.Get(i)
		out = append(out, m)
		out = appendMessages(out, m.Messages())
	}
	return out
}

// Fields returns every field of every message of the set, extensions excluded.
func (s *Set) Fields() []protoreflect.FieldDescriptor {
	var out []protoreflect.FieldDescriptor
	for _, m := range s.Messages() {
		for i := 0; i < m.Fields().Len(); i++ {
			out = append(out, m.Fields().Get(i))
		}
	}
	return out
}

// Enums returns every enum of the set, nested ones included.
func (s *Set) Enums() []protoreflect.EnumDescriptor {
	var out []protoreflect.EnumDescriptor
	for _, f := range s.Files {
		for i := 0; i < f.Enums().Len(); i++ {
			out = append(out, f.Enums().Get(i))
		}
	}
	for _, m := range s.Messages() {
		for i := 0; i < m.Enums().Len(); i++ {
			out = append(out, m.Enums().Get(i))
		}
	}
	return out
}

// fieldOptions returns the options of fd with the repository's extensions
// resolved, whatever resolver the descriptor's compiler used.
func fieldOptions(fd protoreflect.FieldDescriptor) *descriptorpb.FieldOptions {
	o, ok := fd.Options().(*descriptorpb.FieldOptions)
	if !ok || o == nil {
		return nil
	}
	b, err := proto.Marshal(o)
	if err != nil {
		return nil
	}
	out := &descriptorpb.FieldOptions{}
	if err := (proto.UnmarshalOptions{Resolver: protoregistry.GlobalTypes}).Unmarshal(b, out); err != nil {
		return nil
	}
	return out
}

// ClosedList returns the values of fd's closed_list option and whether the field
// carries the option.
func ClosedList(fd protoreflect.FieldDescriptor) ([]string, bool) {
	o := fieldOptions(fd)
	if o == nil || !proto.HasExtension(o, options.E_ClosedList) {
		return nil, false
	}
	cl, _ := proto.GetExtension(o, options.E_ClosedList).(*options.ClosedList)
	return cl.GetValues(), true
}

// PersonalData reports whether fd carries the personal_data option set to true.
func PersonalData(fd protoreflect.FieldDescriptor) bool {
	o := fieldOptions(fd)
	if o == nil || !proto.HasExtension(o, options.E_PersonalData) {
		return false
	}
	v, _ := proto.GetExtension(o, options.E_PersonalData).(bool)
	return v
}

// Comment returns the leading comment of the descriptor, without the comment
// markers, or the empty string.
func Comment(d protoreflect.Descriptor) string {
	loc := d.ParentFile().SourceLocations().ByDescriptor(d)
	return strings.TrimSpace(loc.LeadingComments)
}

// Where names a descriptor the way a finding does: "membcons.connector.v0_1.Entry.kind".
func Where(d protoreflect.Descriptor) string { return string(d.FullName()) }

// IsScalar reports whether kind is a Protobuf scalar kind (not a message, group or enum).
func IsScalar(k protoreflect.Kind) bool {
	switch k {
	case protoreflect.MessageKind, protoreflect.GroupKind, protoreflect.EnumKind:
		return false
	}
	return true
}
