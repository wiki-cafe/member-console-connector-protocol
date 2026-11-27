// SPDX-License-Identifier: Apache-2.0

// Package canonical writes a message the way the JSON spelling requires. The
// signed vectors and the helpers' JSON codec both write through it, so one rule
// says which empty field is written.
package canonical

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Marshal returns the canonical bytes of a message, the bytes a signature
// covers in every vector: UTF-8 JSON with no insignificant white space and
// the snake_case names of the definitions, members in field-number order,
// a 64-bit integer as a string, a time and a duration as Protobuf's JSON mapping
// writes them. A field is written when it is populated, and also where the JSON
// spelling requires it (spec/json-spelling.md, "Fields written when empty"):
// `classes` and `identity` of a manifest, `states` of a manifest that lists the
// class `lifecycle`, `last` of a full-read page, `applied_generation` and
// `begun_generation` of an apply answer, a read-back item and a feed answer, and `field` of a refused
// announcement or pairing answer.
func Marshal(m proto.Message) ([]byte, error) {
	var b bytes.Buffer
	if err := writeMessage(&b, m.ProtoReflect()); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// forced reports whether the JSON spelling requires the field to be written
// when it is empty.
func forced(m protoreflect.Message, fd protoreflect.FieldDescriptor) bool {
	switch m.Descriptor().FullName() {
	case "membcons.connector.v0_1.Manifest":
		switch fd.Name() {
		case "classes", "identity":
			return true
		case "states":
			classes := m.Get(m.Descriptor().Fields().ByName("classes")).List()
			for i := 0; i < classes.Len(); i++ {
				if classes.Get(i).String() == "lifecycle" {
					return true
				}
			}
		}
	case "membcons.connector.v0_1.FullReadPage":
		return fd.Name() == "last"
	case "membcons.connector.v0_1.ApplyResult", "membcons.connector.v0_1.ReadBackItem", "membcons.connector.v0_1.FeedAnswer":
		return fd.Name() == "applied_generation" || fd.Name() == "begun_generation"
	case "membcons.connector.v0_1.AnnounceResult", "membcons.connector.v0_1.PairResult":
		return fd.Name() == "field" && m.Has(m.Descriptor().Fields().ByName("problem"))
	}
	return false
}

func writeMessage(b *bytes.Buffer, m protoreflect.Message) error {
	switch m.Descriptor().FullName() {
	case "google.protobuf.Timestamp", "google.protobuf.Duration":
		out, err := protojson.Marshal(m.Interface())
		if err != nil {
			return err
		}
		b.Write(out)
		return nil
	}
	var fds []protoreflect.FieldDescriptor
	fields := m.Descriptor().Fields()
	for i := 0; i < fields.Len(); i++ {
		fds = append(fds, fields.Get(i))
	}
	sort.Slice(fds, func(i, j int) bool { return fds[i].Number() < fds[j].Number() })
	b.WriteByte('{')
	first := true
	for _, fd := range fds {
		if !m.Has(fd) && !forced(m, fd) {
			continue
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		writeString(b, string(fd.Name()))
		b.WriteByte(':')
		if err := writeField(b, m, fd); err != nil {
			return err
		}
	}
	b.WriteByte('}')
	return nil
}

func writeField(b *bytes.Buffer, m protoreflect.Message, fd protoreflect.FieldDescriptor) error {
	if fd.IsList() {
		l := m.Get(fd).List()
		b.WriteByte('[')
		for i := 0; i < l.Len(); i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeValue(b, fd, l.Get(i)); err != nil {
				return err
			}
		}
		b.WriteByte(']')
		return nil
	}
	return writeValue(b, fd, m.Get(fd))
}

func writeValue(b *bytes.Buffer, fd protoreflect.FieldDescriptor, v protoreflect.Value) error {
	switch fd.Kind() {
	case protoreflect.StringKind:
		writeString(b, v.String())
	case protoreflect.BoolKind:
		b.WriteString(strconv.FormatBool(v.Bool()))
	case protoreflect.Int32Kind:
		b.WriteString(strconv.FormatInt(v.Int(), 10))
	case protoreflect.Int64Kind:
		writeString(b, strconv.FormatInt(v.Int(), 10))
	case protoreflect.MessageKind:
		return writeMessage(b, v.Message())
	default:
		return fmt.Errorf("vectors: field %s has kind %s, which the canonical form does not write", fd.FullName(), fd.Kind())
	}
	return nil
}

func writeString(b *bytes.Buffer, s string) {
	var tmp bytes.Buffer
	enc := json.NewEncoder(&tmp)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	b.Write(bytes.TrimRight(tmp.Bytes(), "\n"))
}
