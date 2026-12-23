package schema

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
)

// FieldSet is an explicit result-field projection.
//
// All=true means every declared field is permitted.
// All=false means ONLY the sorted unique fields in List are permitted;
// an empty List permits NO fields (never all fields).
//
// JSON encoding (wire / storage):
//
//	{"all":true}              → AllFields
//	{"list":["id","title"]}   → SomeFields
//	{"list":[]}               → NoFields
//
// A JSON array, a missing object key on a Rule, all:true with a list key,
// and objects that cannot be classified are rejected.
type FieldSet struct {
	All  bool
	List []string
}

// AllFields returns an unrestricted FieldSet.
func AllFields() FieldSet { return FieldSet{All: true} }

// NoFields returns a FieldSet permitting zero fields.
func NoFields() FieldSet { return FieldSet{} }

// SomeFields returns a restricted FieldSet containing only the named fields.
func SomeFields(fields ...string) FieldSet {
	return FieldSet{List: uniqueSorted(fields)}
}

// Clone returns a deep copy of f.
func (f FieldSet) Clone() FieldSet {
	if f.All {
		return AllFields()
	}
	return FieldSet{List: slices.Clone(f.List)}
}

// Allows reports whether name is included in the projection.
func (f FieldSet) Allows(name string) bool {
	return f.All || slices.Contains(f.List, name)
}

// IsEmpty reports whether no fields at all are permitted.
func (f FieldSet) IsEmpty() bool {
	return !f.All && len(f.List) == 0
}

// Union returns the combined projection of f and other.
func (f FieldSet) Union(other FieldSet) FieldSet {
	if f.All || other.All {
		return AllFields()
	}
	combined := make([]string, 0, len(f.List)+len(other.List))
	combined = append(combined, f.List...)
	combined = append(combined, other.List...)
	return FieldSet{List: uniqueSorted(combined)}
}

// Intersect returns the narrowed projection permitted by both f and other.
func (f FieldSet) Intersect(other FieldSet) FieldSet {
	if f.All {
		return FieldSet{All: other.All, List: slices.Clone(other.List)}
	}
	if other.All {
		return FieldSet{All: f.All, List: slices.Clone(f.List)}
	}
	var out []string
	for _, x := range f.List {
		if slices.Contains(other.List, x) {
			out = append(out, x)
		}
	}
	return FieldSet{List: out}
}

// Covers reports whether f permits every field permitted by want.
func (f FieldSet) Covers(want FieldSet) bool {
	if f.All {
		return true
	}
	if want.All {
		return false
	}
	for _, x := range want.List {
		if !slices.Contains(f.List, x) {
			return false
		}
	}
	return true
}

// Equal reports whether f and other represent the exact same projection.
func (f FieldSet) Equal(other FieldSet) bool {
	if f.All != other.All {
		return false
	}
	if f.All {
		return true
	}
	return slices.Equal(f.List, other.List)
}

// MarshalJSON encodes the three explicit FieldSet states.
// Empty List is always emitted as "list":[] (never omitted, never null).
func (f FieldSet) MarshalJSON() ([]byte, error) {
	if f.All {
		return []byte(`{"all":true}`), nil
	}
	list := f.List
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
