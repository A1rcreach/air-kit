package expr

// Eq builds a scalar string equality condition (ref == val).
func Eq(ref, val string) Cond { return Cond{Eq: &Cmp{Left: Ref(ref), Right: Str(val)}} }

// EqRef builds an attribute-to-attribute equality condition (left == right).
func EqRef(left, right string) Cond { return Cond{Eq: &Cmp{Left: Ref(left), Right: Ref(right)}} }

// EqInt builds an integer equality condition (ref == n).
func EqInt(ref string, n int64) Cond {
	return Cond{Eq: &Cmp{Left: Ref(ref), Right: Int(n)}}
}

// EqBool builds a boolean equality condition (ref == b).
func EqBool(ref string, b bool) Cond {
	return Cond{Eq: &Cmp{Left: Ref(ref), Right: Bool(b)}}
}

// NeBool builds a boolean inequality condition (ref != b).
func NeBool(ref string, b bool) Cond {
	return Cond{Ne: &Cmp{Left: Ref(ref), Right: Bool(b)}}
}

// Ne builds a scalar string inequality condition (ref != val).
func Ne(ref, val string) Cond { return Cond{Ne: &Cmp{Left: Ref(ref), Right: Str(val)}} }

// Prefix builds a string prefix condition (strings.HasPrefix(ref, pfx)).
func Prefix(ref, pfx string) Cond {
	return Cond{Prefix: &Cmp{Left: Ref(ref), Right: Str(pfx)}}
}

// In builds a scalar string membership condition (ref in vals).
func In(ref string, vals ...string) Cond {
	return Cond{In: &InCmp{Left: Ref(ref), Right: uniqueSortedStrings(vals)}}
}

// Lt builds an integer less-than condition (ref < n).
func Lt(ref string, n int64) Cond { return Cond{Lt: &Cmp{Left: Ref(ref), Right: Int(n)}} }

// Gt builds an integer greater-than condition (ref > n).
func Gt(ref string, n int64) Cond { return Cond{Gt: &Cmp{Left: Ref(ref), Right: Int(n)}} }

// Le builds an integer less-than-or-equal condition (ref <= n).
func Le(ref string, n int64) Cond { return Cond{Le: &Cmp{Left: Ref(ref), Right: Int(n)}} }

// Ge builds an integer greater-than-or-equal condition (ref >= n).
func Ge(ref string, n int64) Cond { return Cond{Ge: &Cmp{Left: Ref(ref), Right: Int(n)}} }

// Exists builds an attribute-presence condition for ref.
func Exists(ref string) Cond { return Cond{Exists: ref} }

// Contains builds a string-set containment condition (val in ref).
func Contains(ref, val string) Cond {
	return Cond{Contains: &Cmp{Left: Ref(ref), Right: Str(val)}}
}

// Intersects builds a string-set intersection condition (ref ∩ vals != ∅).
func Intersects(ref string, vals ...string) Cond {
	return Cond{Intersects: &InCmp{Left: Ref(ref), Right: uniqueSortedStrings(vals)}}
}

// Not builds a Kleene K3 logical negation of c.
func Not(c Cond) Cond { return Cond{Not: &c} }

// All builds a Kleene K3 logical conjunction over cs.
func All(cs ...Cond) Cond { return Cond{All: cs} }

// Any builds a Kleene K3 logical disjunction over cs.
func Any(cs ...Cond) Cond { return Cond{Any: cs} }

// And combines c and other with logical conjunction.
func (c Cond) And(other Cond) Cond {
	return All(c, other)
}

// Or combines c and other with logical disjunction.
func (c Cond) Or(other Cond) Cond {
	return Any(c, other)
}

// Negate returns the logical negation of c.
func (c Cond) Negate() Cond {
	return Not(c)
}

// StringAttr is a typed fluent builder for scalar string attribute references.
type StringAttr string

// Attr starts a fluent string-attribute condition builder for ref.
func Attr(ref string) StringAttr { return StringAttr(ref) }

// Eq matches when the attribute equals val.
func (a StringAttr) Eq(val string) Cond { return Eq(string(a), val) }

// EqRef matches when the attribute equals the referenced attribute otherRef.
func (a StringAttr) EqRef(otherRef string) Cond { return EqRef(string(a), otherRef) }

// Ne matches when the attribute does not equal val.
func (a StringAttr) Ne(val string) Cond { return Ne(string(a), val) }

// HasPrefix matches when the attribute starts with pfx.
func (a StringAttr) HasPrefix(pfx string) Cond { return Prefix(string(a), pfx) }

// In matches when the attribute is one of vals.
func (a StringAttr) In(vals ...string) Cond { return In(string(a), vals...) }

// Exists matches when the attribute is present and non-empty.
func (a StringAttr) Exists() Cond { return Exists(string(a)) }

// LtStr matches when the attribute is lexicographically less than val.
func (a StringAttr) LtStr(val string) Cond {
	return Cond{Lt: &Cmp{Left: Ref(string(a)), Right: Str(val)}}
}

// GtStr matches when the attribute is lexicographically greater than val.
func (a StringAttr) GtStr(val string) Cond {
	return Cond{Gt: &Cmp{Left: Ref(string(a)), Right: Str(val)}}
}

// LeStr matches when the attribute is lexicographically less than or equal to val.
func (a StringAttr) LeStr(val string) Cond {
	return Cond{Le: &Cmp{Left: Ref(string(a)), Right: Str(val)}}
}

// GeStr matches when the attribute is lexicographically greater than or equal to val.
func (a StringAttr) GeStr(val string) Cond {
	return Cond{Ge: &Cmp{Left: Ref(string(a)), Right: Str(val)}}
}

// IntAttrRef is a typed fluent builder for integer attribute references.
type IntAttrRef string

// IntAttr starts a fluent integer-attribute condition builder for ref.
func IntAttr(ref string) IntAttrRef { return IntAttrRef(ref) }

// Eq matches when the integer attribute equals n.
func (a IntAttrRef) Eq(n int64) Cond { return EqInt(string(a), n) }

// Lt matches when the integer attribute is less than n.
func (a IntAttrRef) Lt(n int64) Cond { return Lt(string(a), n) }

// Gt matches when the integer attribute is greater than n.
func (a IntAttrRef) Gt(n int64) Cond { return Gt(string(a), n) }

// Le matches when the integer attribute is less than or equal to n.
func (a IntAttrRef) Le(n int64) Cond { return Le(string(a), n) }

// Ge matches when the integer attribute is greater than or equal to n.
func (a IntAttrRef) Ge(n int64) Cond { return Ge(string(a), n) }

// SetAttrRef is a typed fluent builder for string-set attribute references
// (e.g. subject.groups, subject.scopes, resource.scopes).
type SetAttrRef string

// SetAttr starts a fluent string-set condition builder for ref.
func SetAttr(ref string) SetAttrRef { return SetAttrRef(ref) }

// Contains matches when the set contains val.
func (a SetAttrRef) Contains(val string) Cond { return Contains(string(a), val) }

// Intersects matches when the set shares at least one element with vals.
func (a SetAttrRef) Intersects(vals ...string) Cond { return Intersects(string(a), vals...) }

// Exists matches when the set is present and non-empty.
func (a SetAttrRef) Exists() Cond { return Exists(string(a)) }

// BoolAttrRef is a typed fluent builder for boolean attribute references.
type BoolAttrRef string

// BoolAttr starts a fluent boolean-attribute condition builder for ref.
func BoolAttr(ref string) BoolAttrRef { return BoolAttrRef(ref) }

// Eq matches when the boolean attribute equals b.
func (a BoolAttrRef) Eq(b bool) Cond { return EqBool(string(a), b) }

// Ne matches when the boolean attribute does not equal b.
func (a BoolAttrRef) Ne(b bool) Cond { return NeBool(string(a), b) }

// Exists matches when the boolean attribute is present.
func (a BoolAttrRef) Exists() Cond { return Exists(string(a)) }
