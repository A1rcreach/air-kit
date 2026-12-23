package schema

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
)

type fieldMode uint8

const (
	fieldUnset fieldMode = iota
	fieldAll
	fieldList
)

// FieldSet is an explicit result-field projection with three internal states:
//   - zero value (unset): IsSet() == false; rejected by rule validation.
//   - AllFields(): every declared field is permitted.
//   - NoFields() / SomeFields(...): only the sorted unique fields in list are
//     permitted; an empty list permits zero fields (never all fields).
//
// JSON encoding (wire / storage):
//
//	{"all":true}              → AllFields
//	{"list":["id","title"]}   → SomeFields
//	{"list":[]}               → NoFields (and unset, e.g. on denied Decisions)
//
// A JSON array, a missing object key on a Rule, all:true with a list key,
// and objects that cannot be classified are rejected on decode.
type FieldSet struct {
	mode fieldMode
	list []string
}

// AllFields returns an unrestricted FieldSet.
func AllFields() FieldSet { return FieldSet{mode: fieldAll} }

// NoFields returns an explicitly initialized FieldSet permitting zero fields.
func NoFields() FieldSet { return FieldSet{mode: fieldList} }

// SomeFields returns a restricted FieldSet containing only the named fields.
func SomeFields(fields ...string) FieldSet {
	return FieldSet{mode: fieldList, list: uniqueSorted(fields)}
}

// IsSet reports whether f was explicitly constructed (not the zero value).
func (f FieldSet) IsSet() bool { return f.mode != fieldUnset }

// IsAll reports whether every declared field is permitted.
func (f FieldSet) IsAll() bool { return f.mode == fieldAll }

// Names returns a copy of the permitted field names when IsAll() is false.
func (f FieldSet) Names() []string {
	if f.mode != fieldList || len(f.list) == 0 {
		return nil
	}
	return slices.Clone(f.list)
}

// Clone returns a deep copy of f.
func (f FieldSet) Clone() FieldSet {
	if f.mode != fieldList {
		return FieldSet{mode: f.mode}
	}
	return FieldSet{mode: fieldList, list: slices.Clone(f.list)}
}

// Allows reports whether name is included in the projection.
func (f FieldSet) Allows(name string) bool {
	if f.mode == fieldAll {
		return true
	}
	return f.mode == fieldList && slices.Contains(f.list, name)
}

// IsEmpty reports whether no fields at all are permitted.
func (f FieldSet) IsEmpty() bool {
	return f.mode != fieldAll && len(f.list) == 0
}

// Union returns the combined projection of f and other.
func (f FieldSet) Union(other FieldSet) FieldSet {
	if f.mode == fieldAll || other.mode == fieldAll {
		return AllFields()
	}
	if f.mode == fieldUnset && other.mode == fieldUnset {
		return FieldSet{}
	}
	combined := make([]string, 0, len(f.list)+len(other.list))
	combined = append(combined, f.list...)
	combined = append(combined, other.list...)
	return FieldSet{mode: fieldList, list: uniqueSorted(combined)}
}

// Intersect returns the narrowed projection permitted by both f and other.
func (f FieldSet) Intersect(other FieldSet) FieldSet {
	if f.mode == fieldAll {
		return other.Clone()
	}
	if other.mode == fieldAll {
		return f.Clone()
	}
	if f.mode == fieldUnset && other.mode == fieldUnset {
		return FieldSet{}
	}
	var out []string
	for _, x := range f.list {
		if slices.Contains(other.list, x) {
			out = append(out, x)
		}
	}
	return FieldSet{mode: fieldList, list: out}
}

// Covers reports whether f permits every field permitted by want.
func (f FieldSet) Covers(want FieldSet) bool {
	if f.mode == fieldAll {
		return true
	}
	if want.mode == fieldAll {
		return false
	}
	for _, x := range want.list {
		if !slices.Contains(f.list, x) {
			return false
		}
	}
	return true
}

// Equal reports whether f and other represent the exact same projection state.
func (f FieldSet) Equal(other FieldSet) bool {
	if f.mode != other.mode {
		return false
	}
	if f.mode != fieldList {
		return true
	}
	return slices.Equal(f.list, other.list)
}

// MarshalJSON encodes FieldSet. AllFields emits {"all":true}; NoFields,
// SomeFields, and the unset zero value emit {"list":[...]} (never null).
func (f FieldSet) MarshalJSON() ([]byte, error) {
	if f.mode == fieldAll {
		return []byte(`{"all":true}`), nil
	}
	list := f.list
	if list == nil {
		list = []string{}
	}
	return json.Marshal(struct {
		List []string `json:"list"`
	}{List: list})
}

// UnmarshalJSON decodes an explicit FieldSet object.
// JSON arrays and unclassifiable objects are rejected.
func (f *FieldSet) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return fmt.Errorf("schema: FieldSet: empty input")
	}
	switch data[0] {
	case '[':
		return fmt.Errorf("schema: FieldSet must be a JSON object, not an array")
	case '{':
		// ok
	default:
		return fmt.Errorf("schema: FieldSet must be a JSON object")
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("schema: FieldSet: %w", err)
	}
	for k := range raw {
		if k != "all" && k != "list" {
			return fmt.Errorf("schema: FieldSet: unknown key %q", k)
		}
	}

	allRaw, hasAll := raw["all"]
	listRaw, hasList := raw["list"]
	if !hasAll && !hasList {
		return fmt.Errorf("schema: FieldSet requires \"all\" or \"list\"")
	}

	if hasAll {
		var all bool
		if err := json.Unmarshal(allRaw, &all); err != nil {
			return fmt.Errorf("schema: FieldSet.all: %w", err)
		}
		if all {
			if hasList {
				return fmt.Errorf("schema: FieldSet: all:true must not include list")
			}
			*f = AllFields()
			return nil
		}
		if !hasList {
			return fmt.Errorf("schema: FieldSet: all:false requires list")
		}
	}

	if string(bytes.TrimSpace(listRaw)) == "null" {
		return fmt.Errorf("schema: FieldSet.list must be an array, not null")
	}
	var list []string
	if err := json.Unmarshal(listRaw, &list); err != nil {
		return fmt.Errorf("schema: FieldSet.list: %w", err)
	}
	if len(list) == 0 {
		*f = NoFields()
		return nil
	}
	*f = SomeFields(list...)
	return nil
}

func uniqueSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}
