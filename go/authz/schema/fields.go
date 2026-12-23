package schema

import "slices"

// FieldSet is an explicit result-field projection.
//
// All=true means every declared field is permitted.
// All=false means ONLY the sorted unique fields in List are permitted;
// an empty List permits NO fields (never all fields).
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

// FieldSetFromRule converts a stored rule's omitempty []string field list.
//
// Historical wire/storage encoding (ambiguous, kept until a coordinated break):
//   - empty / omitted  → AllFields (unrestricted)
//   - non-empty list   → SomeFields(list)
// Zero fields (NoFields) cannot be expressed in this encoding at all.
// Runtime FieldSet itself is unambiguous: All=false with empty List means NoFields.
// Future breaking encoding should carry an explicit All flag (see authz README).
func FieldSetFromRule(fields []string) FieldSet {
	if len(fields) == 0 {
		return AllFields()
	}
	return SomeFields(fields...)
}

// Allows reports whether name is included in the projection.
func (f FieldSet) Allows(name string) bool {
	return f.All || slices.Contains(f.List, name)
}

// IsEmpty reports whether no fields at all are permitted.
func (f FieldSet) IsEmpty() bool {
	return !f.All && len(f.List) == 0
}

// Slice returns nil when unrestricted, or a clone of the sorted allowed list.
func (f FieldSet) Slice() []string {
	if f.All {
		return nil
	}
	return slices.Clone(f.List)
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
