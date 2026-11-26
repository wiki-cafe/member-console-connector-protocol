// SPDX-License-Identifier: Apache-2.0

package options

import (
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	descriptorpb "google.golang.org/protobuf/types/descriptorpb"
)

// IsPersonalData reports whether the field carries the personal_data option.
func IsPersonalData(fd protoreflect.FieldDescriptor) bool {
	o, ok := fd.Options().(*descriptorpb.FieldOptions)
	if !ok || o == nil || !proto.HasExtension(o, E_PersonalData) {
		return false
	}
	v, _ := proto.GetExtension(o, E_PersonalData).(bool)
	return v
}

// ClearPersonalData clears, in place and at every depth, each field of m that
// carries the personal_data option. A console writes whatever it keeps of a
// message (a workflow input, a log line, a metric, an error) from a copy it has
// passed through this function (proto.Clone first when m is still in use).
func ClearPersonalData(m proto.Message) {
	clearPersonal(m.ProtoReflect())
}

func clearPersonal(m protoreflect.Message) {
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if IsPersonalData(fd) {
			m.Clear(fd)
			return true
		}
		switch {
		case fd.IsList() && fd.Message() != nil:
			l := v.List()
			for i := 0; i < l.Len(); i++ {
				clearPersonal(l.Get(i).Message())
			}
		case fd.IsMap() && fd.MapValue().Message() != nil:
			v.Map().Range(func(_ protoreflect.MapKey, mv protoreflect.Value) bool {
				clearPersonal(mv.Message())
				return true
			})
		case fd.Message() != nil && !fd.IsList() && !fd.IsMap():
			clearPersonal(v.Message())
		}
		return true
	})
}
