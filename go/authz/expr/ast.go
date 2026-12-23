// Package expr implements a finite, strictly typed condition AST evaluated
// under Kleene three-valued logic (K3), together with a fluent builder,
// and polynomial-time attenuation/coverage proofs (Covers).
//
// It depends solely on the Go standard library.
package expr

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const (
	// DefaultMaxDepth is the maximum allowed AST nesting depth (DoS guard).
	DefaultMaxDepth = 8
	// DefaultMaxNodes is the maximum allowed number of AST nodes (DoS guard).
	DefaultMaxNodes = 64
)

// TriState is a Kleene three-valued logic (K3) truth value.
type TriState uint8

const (
	TriFalse TriState = iota
	TriUnknown
	TriTrue
)

// String returns the canonical name of the TriState.
func (t TriState) String() string {
	switch t {
	case TriFalse:
		return "false"
	case TriUnknown:
		return "unknown"
	case TriTrue:
		return "true"
	default:
		return "invalid"
	}
}

// And returns the Kleene K3 conjunction of t and other.
func (t TriState) And(other TriState) TriState {
	if t == TriFalse || other == TriFalse {
		return TriFalse
	}
	if t == TriTrue && other == TriTrue {
		return TriTrue
	}
	return TriUnknown
}

// Or returns the Kleene K3 disjunction of t and other.
func (t TriState) Or(other TriState) TriState {
	if t == TriTrue || other == TriTrue {
		return TriTrue
	}
	if t == TriFalse && other == TriFalse {
		return TriFalse
	}
	return TriUnknown
}

// Not returns the Kleene K3 negation of t.
func (t TriState) Not() TriState {
	switch t {
	case TriTrue:
		return TriFalse
	case TriFalse:
		return TriTrue
	default:
		return TriUnknown
	}
}

// Kind is the static type of an operand expression.
type Kind uint8

const (
	KindInvalid Kind = iota
	KindString
	KindInt
	KindBool
	KindStringSet
)

// String returns the canonical name of the Kind.
func (k Kind) String() string {
	switch k {
	case KindString:
		return "string"
	case KindInt:
		return "int"
	case KindBool:
		return "bool"
	case KindStringSet:
		return "string_set"
	default:
		return "invalid"
	}
}

// Expr is a strictly typed operand: either a named attribute reference or a
// typed literal (string, int64, or bool). Exactly one field must be set.
type Expr struct {
	Ref  string  `json:"ref,omitempty"`
	Str  *string `json:"str,omitempty"`
	Int  *int64  `json:"int,omitempty"`
	Bool *bool   `json:"bool,omitempty"`
}

// Ref builds a reference expression.
func Ref(ref string) Expr { return Expr{Ref: ref} }

// Str builds a string literal expression.
func Str(s string) Expr { return Expr{Str: &s} }

// Int builds an integer literal expression.
func Int(n int64) Expr { return Expr{Int: &n} }

// Bool builds a boolean literal expression.
func Bool(b bool) Expr { return Expr{Bool: &b} }

func (e Expr) isRef() bool { return e.Ref != "" }

func (e Expr) kind(resolver KindResolver) (Kind, error) {
	n := 0
	var k Kind
	if e.Ref != "" {
		n++
		var err error
		k, err = RefKind(e.Ref, resolver)
		if err != nil {
			return KindInvalid, err
		}
	}
	if e.Str != nil {
		n++
		k = KindString
	}
	if e.Int != nil {
		n++
		k = KindInt
	}
	if e.Bool != nil {
		n++
		k = KindBool
	}
	if n != 1 {
		return KindInvalid, fmt.Errorf("expr: expression must set exactly one of ref, str, int, bool")
	}
	return k, nil
}

// KindResolver optionally overrides or extends static reference typing.
// Return (kind, true) to override, or (KindInvalid, false) to fall back to default rules.
type KindResolver func(ref string) (Kind, bool)

// RefKind returns the static Kind of an attribute reference.
func RefKind(ref string, custom KindResolver) (Kind, error) {
	if ref == "" || strings.ContainsAny(ref, " \t\n\r") {
		return KindInvalid, fmt.Errorf("expr: invalid reference %q", ref)
	}
	if custom != nil {
		if k, ok := custom(ref); ok {
			if k == KindInvalid {
				return KindInvalid, fmt.Errorf("expr: invalid custom reference %q", ref)
			}
			return k, nil
		}
	}
	switch ref {
	case "subject.groups", "subject.roles", "subject.scopes", "resource.scopes":
		return KindStringSet, nil
	case "context.now":
		return KindInt, nil
	case "subject.id", "subject.tenant", "resource.id", "resource.type", "resource.tenant", "resource.owner",
		"context.tenant":
		return KindString, nil
	}
	for _, pfx := range []string{"subject.", "resource.", "context."} {
		if rest, ok := strings.CutPrefix(ref, pfx); ok && validAttrKey(rest) {
			return KindString, nil
		}
	}
	return KindInvalid, fmt.Errorf("expr: unknown reference %q", ref)
}

func validAttrKey(k string) bool {
	if k == "" || len(k) > 128 {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if i == 0 {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
				return false
			}
			continue
		}
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

// Cond is one node of a finite, strictly typed condition AST.
// Exactly one operator field must be set.
type Cond struct {
	All        []Cond `json:"all,omitempty"`
	Any        []Cond `json:"any,omitempty"`
	Not        *Cond  `json:"not,omitempty"`
	Eq         *Cmp   `json:"eq,omitempty"`
	Ne         *Cmp   `json:"ne,omitempty"`
	Prefix     *Cmp   `json:"prefix,omitempty"`
	In         *InCmp `json:"in,omitempty"`
	Lt         *Cmp   `json:"lt,omitempty"`
	Gt         *Cmp   `json:"gt,omitempty"`
	Le         *Cmp   `json:"le,omitempty"`
	Ge         *Cmp   `json:"ge,omitempty"`
	Exists     string `json:"exists,omitempty"`
	Contains   *Cmp   `json:"contains,omitempty"`
	Intersects *InCmp `json:"intersects,omitempty"`
}

// Cmp compares two typed expressions.
type Cmp struct {
	Left  Expr `json:"left"`
	Right Expr `json:"right"`
}

// InCmp checks membership of a scalar string in a list (in), or intersection
// of a string set with a list (intersects).
type InCmp struct {
	Left  Expr     `json:"left"`
	Right []string `json:"right"`
}

// CheckOptions configures static validation of condition trees.
type CheckOptions struct {
	MaxDepth     int          // <= 0 defaults to DefaultMaxDepth (8)
	MaxNodes     int          // <= 0 defaults to DefaultMaxNodes (64)
	KindResolver KindResolver // optional custom reference type resolver
	// OpaqueRefs lists references (e.g. "context.token_id") for which prefix and
	// ordering operators (lt/gt/le/ge) are forbidden.
	OpaqueRefs []string
}

func (o CheckOptions) withDefaults() CheckOptions {
	if o.MaxDepth <= 0 {
		o.MaxDepth = DefaultMaxDepth
	}
	if o.MaxNodes <= 0 {
		o.MaxNodes = DefaultMaxNodes
	}
	return o
}

func (o CheckOptions) isOpaque(e Expr) bool {
	return e.Ref != "" && slices.Contains(o.OpaqueRefs, e.Ref)
}

// Check validates a condition tree using default bounds and reference typing.
func Check(c Cond) error {
	return CheckWith(c, CheckOptions{})
}

// CheckWith validates structure, depth/node bounds, opaque ref rules, and static types.
func CheckWith(c Cond, opts CheckOptions) error {
	opts = opts.withDefaults()
	nodes := 0
	return checkAt(c, 1, &nodes, opts)
}

func checkAt(c Cond, depth int, nodes *int, opts CheckOptions) error {
	if depth > opts.MaxDepth {
		return fmt.Errorf("expr: condition tree deeper than %d", opts.MaxDepth)
	}
	*nodes++
	if *nodes > opts.MaxNodes {
		return fmt.Errorf("expr: condition tree larger than %d nodes", opts.MaxNodes)
	}
	setCount := 0
	for _, present := range []bool{
		len(c.All) > 0, len(c.Any) > 0, c.Not != nil,
		c.Eq != nil, c.Ne != nil, c.Prefix != nil, c.In != nil,
		c.Lt != nil, c.Gt != nil, c.Le != nil, c.Ge != nil,
		c.Exists != "", c.Contains != nil, c.Intersects != nil,
	} {
		if present {
			setCount++
		}
	}
	if setCount != 1 {
		return fmt.Errorf("expr: condition must set exactly one operator")
	}
	switch {
	case len(c.All) > 0:
		for _, child := range c.All {
			if err := checkAt(child, depth+1, nodes, opts); err != nil {
				return err
			}
		}
	case len(c.Any) > 0:
		for _, child := range c.Any {
			if err := checkAt(child, depth+1, nodes, opts); err != nil {
				return err
			}
		}
	case c.Not != nil:
		return checkAt(*c.Not, depth+1, nodes, opts)
	case c.Eq != nil:
		return checkSameScalar(c.Eq, "eq", opts.KindResolver)
	case c.Ne != nil:
		return checkSameScalar(c.Ne, "ne", opts.KindResolver)
	case c.Prefix != nil:
		lk, rk, err := checkPair(c.Prefix, opts.KindResolver)
		if err != nil {
			return err
		}
		if lk != KindString || rk != KindString {
			return fmt.Errorf("expr: prefix requires string operands, got %s and %s", lk, rk)
		}
		if opts.isOpaque(c.Prefix.Left) || opts.isOpaque(c.Prefix.Right) {
			return fmt.Errorf("expr: prefix is not allowed on opaque reference")
		}
	case c.Lt != nil, c.Gt != nil, c.Le != nil, c.Ge != nil:
		cmp, op := c.Lt, "lt"
		if c.Gt != nil {
			cmp, op = c.Gt, "gt"
		} else if c.Le != nil {
			cmp, op = c.Le, "le"
		} else if c.Ge != nil {
			cmp, op = c.Ge, "ge"
		}
		lk, rk, err := checkPair(cmp, opts.KindResolver)
		if err != nil {
			return err
		}
		if lk != rk || (lk != KindString && lk != KindInt) {
			return fmt.Errorf("expr: %s requires matching string or int operands, got %s and %s", op, lk, rk)
		}
		if opts.isOpaque(cmp.Left) || opts.isOpaque(cmp.Right) {
			return fmt.Errorf("expr: %s is not allowed on opaque reference", op)
		}
	case c.In != nil:
		lk, err := c.In.Left.kind(opts.KindResolver)
		if err != nil {
			return err
		}
		if lk != KindString {
			return fmt.Errorf("expr: in requires scalar string operand, got %s (use intersects for sets)", lk)
		}
		if len(c.In.Right) == 0 {
			return fmt.Errorf("expr: in requires at least one value")
		}
	case c.Exists != "":
		if _, err := RefKind(c.Exists, opts.KindResolver); err != nil {
			return err
		}
	case c.Contains != nil:
		lk, rk, err := checkPair(c.Contains, opts.KindResolver)
		if err != nil {
			return err
		}
		if lk != KindStringSet || rk != KindString {
			return fmt.Errorf("expr: contains requires (string_set, string), got (%s, %s)", lk, rk)
		}
	case c.Intersects != nil:
		lk, err := c.Intersects.Left.kind(opts.KindResolver)
		if err != nil {
			return err
		}
		if lk != KindStringSet {
			return fmt.Errorf("expr: intersects requires string_set operand, got %s", lk)
		}
		if len(c.Intersects.Right) == 0 {
			return fmt.Errorf("expr: intersects requires at least one value")
		}
	}
	return nil
}

func checkPair(cmp *Cmp, resolver KindResolver) (Kind, Kind, error) {
	lk, err := cmp.Left.kind(resolver)
	if err != nil {
		return KindInvalid, KindInvalid, err
	}
	rk, err := cmp.Right.kind(resolver)
	if err != nil {
		return KindInvalid, KindInvalid, err
	}
	return lk, rk, nil
}

func checkSameScalar(cmp *Cmp, op string, resolver KindResolver) error {
	lk, rk, err := checkPair(cmp, resolver)
	if err != nil {
		return err
	}
	if lk == KindStringSet || rk == KindStringSet {
		return fmt.Errorf("expr: %s does not accept string_set (use contains or intersects)", op)
	}
	if lk != rk {
		return fmt.Errorf("expr: %s requires matching types, got %s and %s", op, lk, rk)
	}
	return nil
}

// Canonical returns a deterministic, normalized copy of c (sorted children and
// deduplicated list operands).
func Canonical(c Cond) Cond {
	switch {
	case len(c.All) > 0:
		return Cond{All: canonicalSlice(c.All)}
	case len(c.Any) > 0:
		return Cond{Any: canonicalSlice(c.Any)}
	case c.Not != nil:
		sub := Canonical(*c.Not)
		return Cond{Not: &sub}
	case c.In != nil:
		return Cond{In: &InCmp{Left: c.In.Left, Right: uniqueSortedStrings(c.In.Right)}}
	case c.Intersects != nil:
		return Cond{Intersects: &InCmp{Left: c.Intersects.Left, Right: uniqueSortedStrings(c.Intersects.Right)}}
	default:
		return c
	}
}

// Key returns a deterministic, injective canonical encoding of c for
// deduplication and diffing. The encoding is produced by AppendKey without
// reflection and is independent of JSON formatting.
func Key(c Cond) string {
	var b strings.Builder
	AppendKey(&b, Canonical(c))
	return b.String()
}

// AppendKey appends a deterministic, injective encoding of c to b.
//
// Every node encodes all of its fields in a fixed order with explicit
// presence tags, followed by self-delimiting operands: strings are
// length-prefixed ("<len>:<bytes>"), literal presence is explicit, integers are terminated by ';', and slices are prefixed by their
// element count. Consequently any two distinct condition trees (including
// operands containing NUL, quotes, commas, or invalid UTF-8) produce distinct
// encodings, and nil and empty slices encode identically, matching their
// semantic equivalence.
func AppendKey(b *strings.Builder, c Cond) {
	// Fixed field order with explicit presence flags keeps the encoding
	// injective even for structurally invalid nodes that set several operators.
	appendCondList(b, c.All)
	appendCondList(b, c.Any)
	if c.Not != nil {
		b.WriteByte('n')
		AppendKey(b, *c.Not)
	} else {
		b.WriteByte('-')
	}
	appendOptCmp(b, 'e', c.Eq)
	appendOptCmp(b, 'N', c.Ne)
	appendOptCmp(b, 'p', c.Prefix)
	appendOptIn(b, 'i', c.In)
	appendOptCmp(b, 'l', c.Lt)
	appendOptCmp(b, 'g', c.Gt)
	appendOptCmp(b, 'L', c.Le)
	appendOptCmp(b, 'G', c.Ge)
	AppendStringKey(b, c.Exists)
	appendOptCmp(b, 'c', c.Contains)
	appendOptIn(b, 'I', c.Intersects)
}

func appendOptCmp(b *strings.Builder, tag byte, cmp *Cmp) {
	if cmp == nil {
		b.WriteByte('-')
		return
	}
	b.WriteByte(tag)
	appendCmp(b, cmp)
}

func appendOptIn(b *strings.Builder, tag byte, cmp *InCmp) {
	if cmp == nil {
		b.WriteByte('-')
		return
	}
	b.WriteByte(tag)
	appendInCmp(b, cmp)
}

// AppendStringKey appends s in length-prefixed form ("<len>:<bytes>"), which is
// injective for arbitrary byte contents.
func AppendStringKey(b *strings.Builder, s string) {
	var buf [20]byte
	b.Write(strconv.AppendInt(buf[:0], int64(len(s)), 10))
	b.WriteByte(':')
	b.WriteString(s)
}

// AppendStringsKey appends a count-prefixed, length-prefixed encoding of a
// string slice.
func AppendStringsKey(b *strings.Builder, list []string) {
	appendCount(b, len(list))
	for _, s := range list {
		AppendStringKey(b, s)
	}
}

func appendCount(b *strings.Builder, n int) {
	var buf [20]byte
	b.Write(strconv.AppendInt(buf[:0], int64(n), 10))
	b.WriteByte(';')
}

func appendCondList(b *strings.Builder, list []Cond) {
	appendCount(b, len(list))
	for _, child := range list {
		AppendKey(b, child)
	}
}

func appendCmp(b *strings.Builder, cmp *Cmp) {
	appendExpr(b, cmp.Left)
	appendExpr(b, cmp.Right)
}

func appendInCmp(b *strings.Builder, cmp *InCmp) {
	appendExpr(b, cmp.Left)
	AppendStringsKey(b, cmp.Right)
}

func appendExpr(b *strings.Builder, e Expr) {
	var buf [20]byte
	b.WriteByte('(')
	AppendStringKey(b, e.Ref)
	if e.Str != nil {
		b.WriteByte('s')
		AppendStringKey(b, *e.Str)
	}
	if e.Int != nil {
		b.WriteByte('i')
		b.Write(strconv.AppendInt(buf[:0], *e.Int, 10))
		b.WriteByte(';')
	}
	if e.Bool != nil {
		if *e.Bool {
			b.WriteString("bt")
		} else {
			b.WriteString("bf")
		}
	}
	b.WriteByte(')')
}

func uniqueSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

func canonicalSlice(in []Cond) []Cond {
	type keyed struct {
		cond Cond
		key  string
	}
	items := make([]keyed, len(in))
	for i, x := range in {
		c := Canonical(x)
		var b strings.Builder
		AppendKey(&b, c)
		items[i] = keyed{cond: c, key: b.String()}
	}
	slices.SortFunc(items, func(a, b keyed) int {
		return strings.Compare(a.key, b.key)
	})
	out := make([]Cond, len(in))
	for i, it := range items {
		out[i] = it.cond
	}
	return out
}
