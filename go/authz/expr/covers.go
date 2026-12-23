package expr

import (
	"math"
	"slices"
	"strings"
)

// Window is a half-open / inclusive validity time interval in Unix seconds.
// Zero NotBefore means unbounded in the past; zero NotAfter means unbounded in the future.
type Window struct {
	NotBefore int64 `json:"not_before,omitempty"`
	NotAfter  int64 `json:"not_after,omitempty"`
}

// Valid reports whether w is a well-formed non-empty time window:
// timestamps must be non-negative, and when both bounds are set NotBefore < NotAfter.
func (w Window) Valid() bool {
	if w.NotBefore < 0 || w.NotAfter < 0 {
		return false
	}
	if w.NotBefore > 0 && w.NotAfter > 0 && w.NotBefore >= w.NotAfter {
		return false
	}
	return true
}

// Active reports whether now falls within w ([NotBefore, NotAfter)).
func (w Window) Active(now int64) bool {
	if !w.Valid() {
		return false
	}
	if w.NotBefore > 0 && now < w.NotBefore {
		return false
	}
	if w.NotAfter > 0 && now >= w.NotAfter {
		return false
	}
	return true
}

// Overlaps reports whether w and other share at least one instant in time.
func (w Window) Overlaps(other Window) bool {
	if !w.Valid() || !other.Valid() {
		return false
	}
	if w.NotAfter > 0 && other.NotBefore > 0 && w.NotAfter <= other.NotBefore {
		return false
	}
	if other.NotAfter > 0 && w.NotBefore > 0 && other.NotAfter <= w.NotBefore {
		return false
	}
	return true
}

// Covers reports whether w spans every instant spanned by target.
// Used to enforce time-window monotonicity during delegation.
func (w Window) Covers(target Window) bool {
	if !w.Valid() || !target.Valid() {
		return false
	}
	if w.NotBefore > 0 {
		if target.NotBefore == 0 || target.NotBefore < w.NotBefore {
			return false
		}
	}
	if w.NotAfter > 0 {
		if target.NotAfter == 0 || target.NotAfter > w.NotAfter {
			return false
		}
	}
	return true
}

// FlattenConj flattens top-level All(...) conjunctions into a flat slice of atomic conditions.
func FlattenConj(conds []Cond) []Cond {
	var out []Cond
	for _, c := range conds {
		if len(c.All) > 0 {
			out = append(out, FlattenConj(c.All)...)
			continue
		}
		out = append(out, c)
	}
	return out
}

// CondCovers reports whether held conditions logically subsume want conditions
// (i.e. whenever want holds, held also holds across all possible request contexts).
func CondCovers(held, want []Cond) bool {
	hp := BuildProfile(FlattenConj(held))
	wp := BuildProfile(FlattenConj(want))
	return hp.Covers(wp, "")
}

// SingleAxisUnionCovers reports whether multiple held condition sets jointly
// cover a finite string In(...) constraint on a single attribute axis while
// agreeing on all other constraints.
func SingleAxisUnionCovers(heldSets [][]Cond, want []Cond) bool {
	wp := BuildProfile(FlattenConj(want))
	for ref, wd := range wp.str {
		if len(wd.values) <= 1 || wd.open {
			continue
		}
		covered := make(map[string]bool, len(wd.values))
		for _, held := range heldSets {
			hp := BuildProfile(FlattenConj(held))
			if !hp.Covers(wp, ref) {
				continue
			}
			hd, ok := hp.str[ref]
			if !ok || hd.open {
				return true
			}
			for _, v := range hd.values {
				covered[v] = true
			}
		}
		allCovered := true
		for _, v := range wd.values {
			if !covered[v] {
				allCovered = false
				break
			}
		}
		if allCovered {
			return true
		}
	}
	return false
}

// CondsDisjoint reports whether two conjunctive condition sets are provably
// mutually exclusive (cannot simultaneously hold in any request context).
// Fail-closed: returns false whenever disjointness cannot be statically proven.
func CondsDisjoint(a, b []Cond) bool {
	pa := BuildProfile(FlattenConj(a))
	pb := BuildProfile(FlattenConj(b))
	for ref, da := range pa.str {
		if db, ok := pb.str[ref]; ok && da.disjoint(db) {
			return true
		}
	}
	for ref, da := range pa.ints {
		if db, ok := pb.ints[ref]; ok && da.disjoint(db) {
			return true
		}
	}
	for ref, da := range pa.bools {
		if db, ok := pb.bools[ref]; ok && da.disjoint(db) {
			return true
		}
	}
	for atom := range pa.atoms {
		if pb.negs[atom] {
			return true
		}
	}
	for atom := range pb.atoms {
		if pa.negs[atom] {
			return true
		}
	}
	return false
}

// HasDisallowedOpaqueOp reports whether any condition in conds uses prefix or
// ordering operators on an opaque reference.
func HasDisallowedOpaqueOp(conds []Cond, opaqueRefs []string) bool {
	if len(opaqueRefs) == 0 {
		return false
	}
	for _, c := range conds {
		if hasOpaqueOp(c, opaqueRefs) {
			return true
		}
	}
	return false
}

func hasOpaqueOp(c Cond, opaqueRefs []string) bool {
	isOpaque := func(e Expr) bool { return e.Ref != "" && slices.Contains(opaqueRefs, e.Ref) }
	switch {
	case len(c.All) > 0:
		for _, x := range c.All {
			if hasOpaqueOp(x, opaqueRefs) {
				return true
			}
		}
	case len(c.Any) > 0:
		for _, x := range c.Any {
			if hasOpaqueOp(x, opaqueRefs) {
				return true
			}
		}
	case c.Not != nil:
		return hasOpaqueOp(*c.Not, opaqueRefs)
	case c.Prefix != nil:
		return isOpaque(c.Prefix.Left) || isOpaque(c.Prefix.Right)
	case c.Lt != nil:
		return isOpaque(c.Lt.Left) || isOpaque(c.Lt.Right)
	case c.Gt != nil:
		return isOpaque(c.Gt.Left) || isOpaque(c.Gt.Right)
	case c.Le != nil:
		return isOpaque(c.Le.Left) || isOpaque(c.Le.Right)
	case c.Ge != nil:
		return isOpaque(c.Ge.Left) || isOpaque(c.Ge.Right)
	}
	return false
}

// strDomain represents a conjunctive constraint over a scalar string reference.
type strDomain struct {
	open     bool     // true if unconstrained except for prefix/notVals
	values   []string // exact finite allowed values when !open
	prefixes []string
	notVals  []string
}

func (d strDomain) covers(want strDomain) bool {
	for _, p := range d.prefixes {
		if want.open {
			if !slices.Contains(want.prefixes, p) &&
				!slices.ContainsFunc(want.prefixes, func(wp string) bool { return strings.HasPrefix(wp, p) }) {
				return false
			}
		} else {
			for _, wv := range want.values {
				if !strings.HasPrefix(wv, p) {
					return false
				}
			}
		}
	}
	for _, nv := range d.notVals {
		if want.open {
			if !slices.Contains(want.notVals, nv) {
				return false
			}
		} else if slices.Contains(want.values, nv) {
			return false
		}
	}
	if !d.open {
		if want.open {
			return false
		}
		for _, wv := range want.values {
			if !slices.Contains(d.values, wv) {
				return false
			}
		}
	}
	return true
}

func (d strDomain) disjoint(other strDomain) bool {
	if !d.open && !other.open {
		for _, v := range d.values {
			if slices.Contains(other.values, v) {
				return false
			}
		}
		return true
	}
	if !d.open && other.open {
		if len(d.values) == 0 {
			return true
		}
		for _, v := range d.values {
			blocked := slices.Contains(other.notVals, v)
			for _, p := range other.prefixes {
				if !strings.HasPrefix(v, p) {
					blocked = true
				}
			}
			if !blocked {
				return false
			}
		}
		return true
	}
	if d.open && !other.open {
		return other.disjoint(d)
	}
	return false
}

// intDomain represents an inclusive integer interval constraint.
type intDomain struct {
	hasMin bool
	min    int64
	hasMax bool
	max    int64
	unsat  bool
}

func (d intDomain) isEmpty() bool {
	return d.unsat || (d.hasMin && d.hasMax && d.min > d.max)
}

func (d intDomain) covers(want intDomain) bool {
	if want.isEmpty() {
		return true
	}
	if d.isEmpty() {
		return false
	}
	if d.hasMin {
		if !want.hasMin || want.min < d.min {
			return false
		}
	}
	if d.hasMax {
		if !want.hasMax || want.max > d.max {
			return false
		}
	}
	return true
}

func (d intDomain) disjoint(other intDomain) bool {
	if d.isEmpty() || other.isEmpty() {
		return true
	}
	if d.hasMax && other.hasMin && d.max < other.min {
		return true
	}
	if other.hasMax && d.hasMin && other.max < d.min {
		return true
	}
	return false
}

// boolDomain is a bitmask of permitted boolean values:
// bit 0 (1) = false, bit 1 (2) = true, 3 = both, 0 = unsatisfiable.
type boolDomain uint8

const (
	boolFalse boolDomain = 1 << 0
	boolTrue  boolDomain = 1 << 1
	boolBoth  boolDomain = boolFalse | boolTrue
)

func (d boolDomain) covers(want boolDomain) bool {
	return want & ^d == 0
}

func (d boolDomain) disjoint(other boolDomain) bool {
	return d&other == 0
}

// Profile is a polynomial-time summary of a conjunctive condition set used for
// static coverage and disjointness proofs.
type Profile struct {
	str   map[string]strDomain
	ints  map[string]intDomain
	bools map[string]boolDomain
	atoms map[string]bool
	negs  map[string]bool
	raw   map[string]bool // non-domain atoms that must match identically
}

// BuildProfile compiles a flat slice of conjunctive conditions into a Profile.
func BuildProfile(conj []Cond) Profile {
	p := Profile{
		str:   make(map[string]strDomain),
		ints:  make(map[string]intDomain),
		bools: make(map[string]boolDomain),
		atoms: make(map[string]bool),
		negs:  make(map[string]bool),
		raw:   make(map[string]bool),
	}
	for _, c := range conj {
		if c.Not != nil {
			p.negs[Key(*c.Not)] = true
		}
		k := Key(c)
		p.atoms[k] = true

		switch {
		case c.Eq != nil && c.Eq.Left.isRef() && c.Eq.Right.Str != nil:
			ref, val := c.Eq.Left.Ref, *c.Eq.Right.Str
			d, ok := p.str[ref]
			if !ok || d.open {
				d.open = false
				d.values = []string{val}
			} else {
				d.values = intersectStrings(d.values, []string{val})
			}
			p.str[ref] = d
		case c.Ne != nil && c.Ne.Left.isRef() && c.Ne.Right.Str != nil:
			ref, val := c.Ne.Left.Ref, *c.Ne.Right.Str
			d, ok := p.str[ref]
			if !ok {
				d.open = true
			}
			d.notVals = uniqueSortedStrings(append(d.notVals, val))
			p.str[ref] = d
		case c.Prefix != nil && c.Prefix.Left.isRef() && c.Prefix.Right.Str != nil:
			ref, val := c.Prefix.Left.Ref, *c.Prefix.Right.Str
			d, ok := p.str[ref]
			if !ok {
				d.open = true
			}
			d.prefixes = uniqueSortedStrings(append(d.prefixes, val))
			p.str[ref] = d
		case c.In != nil && c.In.Left.isRef():
			ref := c.In.Left.Ref
			d, ok := p.str[ref]
			if !ok || d.open {
				d.open = false
				d.values = uniqueSortedStrings(c.In.Right)
			} else {
				d.values = intersectStrings(d.values, uniqueSortedStrings(c.In.Right))
			}
			p.str[ref] = d
		case c.Eq != nil && c.Eq.Left.isRef() && c.Eq.Right.Int != nil:
			ref, n := c.Eq.Left.Ref, *c.Eq.Right.Int
			d := p.ints[ref]
			d.min, d.hasMin = maxBound(d.hasMin, d.min, n), true
			d.max, d.hasMax = minBound(d.hasMax, d.max, n), true
			p.ints[ref] = d
		case c.Ge != nil && c.Ge.Left.isRef() && c.Ge.Right.Int != nil:
			ref, n := c.Ge.Left.Ref, *c.Ge.Right.Int
			d := p.ints[ref]
			d.min, d.hasMin = maxBound(d.hasMin, d.min, n), true
			p.ints[ref] = d
		case c.Gt != nil && c.Gt.Left.isRef() && c.Gt.Right.Int != nil:
			ref, n := c.Gt.Left.Ref, *c.Gt.Right.Int
			d := p.ints[ref]
			if n == math.MaxInt64 {
				d.unsat = true
			} else {
				d.min, d.hasMin = maxBound(d.hasMin, d.min, n+1), true
			}
			p.ints[ref] = d
		case c.Le != nil && c.Le.Left.isRef() && c.Le.Right.Int != nil:
			ref, n := c.Le.Left.Ref, *c.Le.Right.Int
			d := p.ints[ref]
			d.max, d.hasMax = minBound(d.hasMax, d.max, n), true
			p.ints[ref] = d
		case c.Lt != nil && c.Lt.Left.isRef() && c.Lt.Right.Int != nil:
			ref, n := c.Lt.Left.Ref, *c.Lt.Right.Int
			d := p.ints[ref]
			if n == math.MinInt64 {
				d.unsat = true
			} else {
				d.max, d.hasMax = minBound(d.hasMax, d.max, n-1), true
			}
			p.ints[ref] = d
		case c.Eq != nil && c.Eq.Left.isRef() && c.Eq.Right.Bool != nil:
			ref := c.Eq.Left.Ref
			mask := boolFalse
			if *c.Eq.Right.Bool {
				mask = boolTrue
			}
			cur, ok := p.bools[ref]
			if !ok {
				cur = boolBoth
			}
			p.bools[ref] = cur & mask
		case c.Ne != nil && c.Ne.Left.isRef() && c.Ne.Right.Bool != nil:
			ref := c.Ne.Left.Ref
			mask := boolTrue
			if *c.Ne.Right.Bool {
				mask = boolFalse
			}
			cur, ok := p.bools[ref]
			if !ok {
				cur = boolBoth
			}
			p.bools[ref] = cur & mask
		default:
			p.raw[k] = true
		}
	}
	return p
}

// Covers reports whether held profile p implies want, optionally skipping one
// string reference axis (used for single-axis union coverage).
func (p Profile) Covers(want Profile, skipRef string) bool {
	for ref, hd := range p.str {
		if ref == skipRef {
			continue
		}
		wd, ok := want.str[ref]
		if !ok {
			return false
		}
		if !hd.covers(wd) {
			return false
		}
	}
	for ref, hd := range p.ints {
		wd, ok := want.ints[ref]
		if !ok {
			return false
		}
		if !hd.covers(wd) {
			return false
		}
	}
	for ref, hd := range p.bools {
		wd, ok := want.bools[ref]
		if !ok {
			return false
		}
		if !hd.covers(wd) {
			return false
		}
	}
	for atom := range p.raw {
		if !want.atoms[atom] {
			return false
		}
	}
	return true
}

func intersectStrings(a, b []string) []string {
	var out []string
	for _, x := range a {
		if slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return uniqueSortedStrings(out)
}

func maxBound(has bool, cur, next int64) int64 {
	if !has || next > cur {
		return next
	}
	return cur
}

func minBound(has bool, cur, next int64) int64 {
	if !has || next < cur {
		return next
	}
	return cur
}
