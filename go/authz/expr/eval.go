package expr

import (
	"slices"
	"strings"
)

// Resolver supplies attribute values during condition evaluation without
// requiring callers to allocate intermediate maps on the hot path.
type Resolver interface {
	String(ref string) (string, bool)
	Int(ref string) (int64, bool)
	Bool(ref string) (bool, bool)
	StringSet(ref string) ([]string, bool)
}

// MapResolver is a convenient map-backed Resolver for standalone evaluation and tests.
type MapResolver struct {
	Strings    map[string]string
	Ints       map[string]int64
	Bools      map[string]bool
	StringSets map[string][]string
}

func (m MapResolver) String(ref string) (string, bool) {
	v, ok := m.Strings[ref]
	return v, ok
}

func (m MapResolver) Int(ref string) (int64, bool) {
	v, ok := m.Ints[ref]
	return v, ok
}

func (m MapResolver) Bool(ref string) (bool, bool) {
	v, ok := m.Bools[ref]
	return v, ok
}

func (m MapResolver) StringSet(ref string) ([]string, bool) {
	v, ok := m.StringSets[ref]
	return v, ok
}

// EvalOptions carries optional runtime checks (such as opaque ref guards and
// custom KindResolver) for condition evaluation.
type EvalOptions struct {
	KindResolver KindResolver
	OpaqueRefs   []string
}

func (o EvalOptions) isOpaque(e Expr) bool {
	return e.Ref != "" && slices.Contains(o.OpaqueRefs, e.Ref)
}

// Holds reports whether c evaluates to TriTrue for res.
func (c Cond) Holds(res Resolver) bool {
	return c.Eval(res) == TriTrue
}

// Eval evaluates c under strict Kleene K3 three-valued logic.
// Missing attributes yield TriUnknown (fail-closed at the top level, including under Not).
func (c Cond) Eval(res Resolver) TriState {
	return c.evalWith(res, false, EvalOptions{})
}

// EvalWith evaluates c under Kleene K3 with explicit EvalOptions.
func (c Cond) EvalWith(res Resolver, opts EvalOptions) TriState {
	return c.evalWith(res, false, opts)
}

// EvalCollection partially evaluates c for a collection-open request where
// per-item resource attributes are not yet loaded: every resource.* reference
// yields TriUnknown while subject.* and context.* evaluate normally.
func (c Cond) EvalCollection(res Resolver) TriState {
	return c.evalWith(res, true, EvalOptions{})
}

// EvalCollectionWith partially evaluates c in collection mode with explicit EvalOptions.
func (c Cond) EvalCollectionWith(res Resolver, opts EvalOptions) TriState {
	return c.evalWith(res, true, opts)
}

func (c Cond) evalWith(res Resolver, collection bool, opts EvalOptions) TriState {
	switch {
	case len(c.All) > 0:
		unknown := false
		for _, child := range c.All {
			switch child.evalWith(res, collection, opts) {
			case TriFalse:
				return TriFalse
			case TriUnknown:
				unknown = true
			}
		}
		if unknown {
			return TriUnknown
		}
		return TriTrue
	case len(c.Any) > 0:
		unknown := false
		for _, child := range c.Any {
			switch child.evalWith(res, collection, opts) {
			case TriTrue:
				return TriTrue
			case TriUnknown:
				unknown = true
			}
		}
		if unknown {
			return TriUnknown
		}
		return TriFalse
	case c.Not != nil:
		return c.Not.evalWith(res, collection, opts).Not()
	case c.Eq != nil:
		return evalEq(c.Eq, res, collection, opts, false)
	case c.Ne != nil:
		return evalEq(c.Ne, res, collection, opts, true)
	case c.Prefix != nil:
		if opts.isOpaque(c.Prefix.Left) || opts.isOpaque(c.Prefix.Right) {
			return TriUnknown
		}
		l, lok := resolveString(c.Prefix.Left, res, collection)
		r, rok := resolveString(c.Prefix.Right, res, collection)
		if !lok || !rok {
			return TriUnknown
		}
		return fromBool(r != "" && strings.HasPrefix(l, r))
	case c.In != nil:
		l, lok := resolveString(c.In.Left, res, collection)
		if !lok {
			return TriUnknown
		}
		return fromBool(slices.Contains(c.In.Right, l))
	case c.Exists != "":
		if collection && strings.HasPrefix(c.Exists, "resource.") {
			return TriUnknown
		}
		if res == nil {
			return TriFalse
		}
		k, err := RefKind(c.Exists, opts.KindResolver)
		if err != nil {
			return TriUnknown
		}
		switch k {
		case KindStringSet:
			s, ok := res.StringSet(c.Exists)
			return fromBool(ok && len(s) > 0)
		case KindInt:
			_, ok := res.Int(c.Exists)
			return fromBool(ok)
		case KindBool:
			_, ok := res.Bool(c.Exists)
			return fromBool(ok)
		case KindString:
			v, ok := res.String(c.Exists)
			return fromBool(ok && v != "")
		default:
			return TriUnknown
		}
	case c.Contains != nil:
		s, sok := resolveSet(c.Contains.Left, res, collection)
		v, vok := resolveString(c.Contains.Right, res, collection)
		if !sok || !vok {
			return TriUnknown
		}
		return fromBool(slices.Contains(s, v))
	case c.Intersects != nil:
		s, sok := resolveSet(c.Intersects.Left, res, collection)
		if !sok {
			return TriUnknown
		}
		for _, item := range s {
			if slices.Contains(c.Intersects.Right, item) {
				return TriTrue
			}
		}
		return TriFalse
	case c.Lt != nil:
		return evalOrder(c.Lt, res, collection, opts, func(n int) bool { return n < 0 })
	case c.Gt != nil:
		return evalOrder(c.Gt, res, collection, opts, func(n int) bool { return n > 0 })
	case c.Le != nil:
		return evalOrder(c.Le, res, collection, opts, func(n int) bool { return n <= 0 })
	case c.Ge != nil:
		return evalOrder(c.Ge, res, collection, opts, func(n int) bool { return n >= 0 })
	default:
		return TriUnknown
	}
}

func fromBool(b bool) TriState {
	if b {
		return TriTrue
	}
	return TriFalse
}

func evalEq(cmp *Cmp, res Resolver, collection bool, opts EvalOptions, negate bool) TriState {
	lk, err := cmp.Left.kind(opts.KindResolver)
	if err != nil {
		return TriUnknown
	}
	var eq bool
	switch lk {
	case KindString:
		lv, lok := resolveString(cmp.Left, res, collection)
		rv, rok := resolveString(cmp.Right, res, collection)
		if !lok || !rok {
			return TriUnknown
		}
		eq = lv == rv
	case KindInt:
		lv, lok := resolveInt(cmp.Left, res, collection)
		rv, rok := resolveInt(cmp.Right, res, collection)
		if !lok || !rok {
			return TriUnknown
		}
		eq = lv == rv
	case KindBool:
		lv, lok := resolveBool(cmp.Left, res, collection)
		rv, rok := resolveBool(cmp.Right, res, collection)
		if !lok || !rok {
			return TriUnknown
		}
		eq = lv == rv
	default:
		return TriUnknown
	}
	if negate {
		return fromBool(!eq)
	}
	return fromBool(eq)
}

func evalOrder(cmp *Cmp, res Resolver, collection bool, opts EvalOptions, pred func(int) bool) TriState {
	if opts.isOpaque(cmp.Left) || opts.isOpaque(cmp.Right) {
		return TriUnknown
	}
	lk, err := cmp.Left.kind(opts.KindResolver)
	if err != nil {
		return TriUnknown
	}
	switch lk {
	case KindString:
		lv, lok := resolveString(cmp.Left, res, collection)
		rv, rok := resolveString(cmp.Right, res, collection)
		if !lok || !rok {
			return TriUnknown
		}
		return fromBool(pred(strings.Compare(lv, rv)))
	case KindInt:
		lv, lok := resolveInt(cmp.Left, res, collection)
		rv, rok := resolveInt(cmp.Right, res, collection)
		if !lok || !rok {
			return TriUnknown
		}
		var d int
		switch {
		case lv < rv:
			d = -1
		case lv > rv:
			d = 1
		}
		return fromBool(pred(d))
	default:
		return TriUnknown
	}
}

func resolveString(e Expr, res Resolver, collection bool) (string, bool) {
	if e.Str != nil {
		return *e.Str, true
	}
	if e.Ref == "" || res == nil {
		return "", false
	}
	if collection && strings.HasPrefix(e.Ref, "resource.") {
		return "", false
	}
	return res.String(e.Ref)
}

func resolveInt(e Expr, res Resolver, collection bool) (int64, bool) {
	if e.Int != nil {
		return *e.Int, true
	}
	if e.Ref == "" || res == nil {
		return 0, false
	}
	if collection && strings.HasPrefix(e.Ref, "resource.") {
		return 0, false
	}
	return res.Int(e.Ref)
}

func resolveBool(e Expr, res Resolver, collection bool) (bool, bool) {
	if e.Bool != nil {
		return *e.Bool, true
	}
	if e.Ref == "" || res == nil {
		return false, false
	}
	if collection && strings.HasPrefix(e.Ref, "resource.") {
		return false, false
	}
	return res.Bool(e.Ref)
}

func resolveSet(e Expr, res Resolver, collection bool) ([]string, bool) {
	if e.Ref == "" || res == nil {
		return nil, false
	}
	if collection && strings.HasPrefix(e.Ref, "resource.") {
		return nil, false
	}
	return res.StringSet(e.Ref)
}
