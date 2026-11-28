// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"encoding/json"
	"io/fs"
	"sort"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"

	"membcons.dev/connector/cmd/membcons-check/internal/defs"
)

// ReservationsPath is the machine-readable copy of spec/reservations.md.
const ReservationsPath = "spec/reservations.json"

// Reservations are the spellings the specification reserves for tests.
type Reservations struct {
	FieldName      string `json:"field_name"`
	ListValue      string `json:"list_value"`
	PersonID       string `json:"person_id"`
	WorkspaceID    string `json:"workspace_id"`
	OrganizationID string `json:"organization_id"`
	PersonIdentity struct {
		Email       string `json:"email"`
		OIDCSubject struct {
			Iss string `json:"iss"`
			Sub string `json:"sub"`
		} `json:"oidc_subject"`
	} `json:"person_identity"`
}

func (r Reservations) kinds() map[string]string {
	m := map[string]string{
		r.FieldName:                      "the reserved field name",
		r.ListValue:                      "the reserved closed-list value",
		r.PersonID:                       "the reserved person identifier",
		r.WorkspaceID:                    "the reserved workspace identifier",
		r.OrganizationID:                 "the reserved organization identifier",
		r.PersonIdentity.Email:           "the reserved person's email address",
		r.PersonIdentity.OIDCSubject.Iss: "the reserved person's issuer",
		r.PersonIdentity.OIDCSubject.Sub: "the reserved person's subject",
	}
	delete(m, "")
	return m
}

// CheckReservedNames is the check `reserved-names`: no definition uses the
// reserved field name, the reserved list value or a reserved identifier. Every
// string of every compiled file (names, JSON names, option values such as a
// closed list) is compared with the reservations; comments are not read.
func CheckReservedNames(root fs.FS) ([]Finding, error) {
	b, err := fs.ReadFile(root, ReservationsPath)
	if err != nil {
		return nil, err
	}
	var r Reservations
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	kinds := r.kinds()
	set, err := defs.Load(root)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, f := range set.Files {
		fdp := protodesc.ToFileDescriptorProto(f)
		fdp.SourceCodeInfo = nil
		raw, err := proto.Marshal(fdp)
		if err != nil {
			return nil, err
		}
		resolved := &descriptorpb.FileDescriptorProto{}
		if err := (proto.UnmarshalOptions{Resolver: protoregistry.GlobalTypes}).Unmarshal(raw, resolved); err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		walkStrings(resolved.ProtoReflect(), func(s string) {
			if what, ok := kinds[s]; ok && !seen[s] {
				seen[s] = true
				out = append(out, finding(ReservedNames, f.Path(), "uses %s, %q", what, s))
			}
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Msg < out[j].Msg })
	return sortFindings(out), nil
}

func walkStrings(m protoreflect.Message, fn func(string)) {
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		walkValue(fd, v, fn)
		return true
	})
}

func walkValue(fd protoreflect.FieldDescriptor, v protoreflect.Value, fn func(string)) {
	switch {
	case fd.IsList():
		l := v.List()
		for i := 0; i < l.Len(); i++ {
			walkSingle(fd.Kind(), l.Get(i), fn)
		}
	case fd.IsMap():
		v.Map().Range(func(_ protoreflect.MapKey, mv protoreflect.Value) bool {
			walkSingle(fd.MapValue().Kind(), mv, fn)
			return true
		})
	default:
		walkSingle(fd.Kind(), v, fn)
	}
}

func walkSingle(k protoreflect.Kind, v protoreflect.Value, fn func(string)) {
	switch k {
	case protoreflect.StringKind:
		fn(v.String())
	case protoreflect.MessageKind, protoreflect.GroupKind:
		walkStrings(v.Message(), fn)
	}
}
