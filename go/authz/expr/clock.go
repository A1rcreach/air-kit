package expr

import "math"

// ClockRef is the context reference whose integer value advances with the
// evaluation clock (unix seconds).
const ClockRef = "context.now"

func isClock(e Expr) bool { return e.Ref == ClockRef }

// ReferencesClock reports whether any operand of c reads context.now, i.e.
// whether the truth value of c may change as the clock advances.
func (c Cond) ReferencesClock() bool {
	for _, child := range c.All {
		if child.ReferencesClock() {
			return true
		}
	}
	for _, child := range c.Any {
		if child.ReferencesClock() {
			return true
		}
	}
	if c.Not != nil && c.Not.ReferencesClock() {
		return true
	}
	for _, cmp := range []*Cmp{c.Eq, c.Ne, c.Lt, c.Gt, c.Le, c.Ge} {
		if cmp != nil && (isClock(cmp.Left) || isClock(cmp.Right)) {
			return true
		}
	}
	return c.Exists == ClockRef
}

// clockOrder is an ordering predicate on context.now relative to a threshold k.
type clockOrder uint8

const (
	clockEq clockOrder = iota
	clockNe
	clockLt // now < k
	clockLe // now <= k
	clockGt // now > k
	clockGe // now >= k
)

// AppendClockBreakpoints appends every unix second t at which the truth value
// of c may change when context.now becomes t, while every other reference keeps
// the value res resolves now. Between consecutive breakpoints (and after the
// last one) the truth value is constant, so evaluating at the breakpoints and
// one second before each is enough to observe every value c can take.
//
// Equality against k contributes both k and k+1 because now == k holds for
// exactly one second. Operands that are missing, mistyped, or opaque make the
// comparison Unknown for every clock value and contribute nothing.
func (c Cond) AppendClockBreakpoints(dst []int64, res Resolver, collection bool, opts EvalOptions) []int64 {
	switch {
	case len(c.All) > 0:
		for _, child := range c.All {
			dst = child.AppendClockBreakpoints(dst, res, collection, opts)
		}
	case len(c.Any) > 0:
		for _, child := range c.Any {
			dst = child.AppendClockBreakpoints(dst, res, collection, opts)
		}
	case c.Not != nil:
		dst = c.Not.AppendClockBreakpoints(dst, res, collection, opts)
	case c.Eq != nil:
		dst = appendCmpBreakpoints(dst, c.Eq, clockEq, res, collection, opts)
	case c.Ne != nil:
		dst = appendCmpBreakpoints(dst, c.Ne, clockNe, res, collection, opts)
	case c.Lt != nil:
		dst = appendCmpBreakpoints(dst, c.Lt, clockLt, res, collection, opts)
	case c.Gt != nil:
		dst = appendCmpBreakpoints(dst, c.Gt, clockGt, res, collection, opts)
	case c.Le != nil:
		dst = appendCmpBreakpoints(dst, c.Le, clockLe, res, collection, opts)
	case c.Ge != nil:
		dst = appendCmpBreakpoints(dst, c.Ge, clockGe, res, collection, opts)
	}
	return dst
}

func appendCmpBreakpoints(dst []int64, cmp *Cmp, op clockOrder, res Resolver, collection bool, opts EvalOptions) []int64 {
	leftClock, rightClock := isClock(cmp.Left), isClock(cmp.Right)
	if leftClock == rightClock {
		// Neither side reads the clock, or both do (constant comparison).
		return dst
	}
	if op != clockEq && op != clockNe && (opts.isOpaque(cmp.Left) || opts.isOpaque(cmp.Right)) {
		return dst
	}
	if k, err := cmp.Left.kind(opts.KindResolver); err != nil || k != KindInt {
		return dst
	}
	if k, err := cmp.Right.kind(opts.KindResolver); err != nil || k != KindInt {
		return dst
	}
	other := cmp.Right
	if rightClock {
		other = cmp.Left
		switch op {
		case clockLt:
			op = clockGt
		case clockLe:
			op = clockGe
		case clockGt:
			op = clockLt
		case clockGe:
			op = clockLe
		}
	}
	k, ok := resolveInt(other, res, collection)
	if !ok {
		return dst
	}
	switch op {
	case clockEq, clockNe:
		dst = append(dst, k)
		if k < math.MaxInt64 {
			dst = append(dst, k+1)
		}
	case clockLt, clockGe:
		dst = append(dst, k)
	case clockLe, clockGt:
		if k < math.MaxInt64 {
			dst = append(dst, k+1)
		}
	}
	return dst
}
