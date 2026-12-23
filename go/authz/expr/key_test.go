package expr_test

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/A1rcreach/air-kit/go/authz/expr"
)

// TestKeyInjectiveForAdversarialStrings checks that the reflection-free
// canonical key never collides for operands containing NUL, quotes, commas,
// separators, or invalid UTF-8, and that AppendKey agrees with Key.
func TestKeyInjectiveForAdversarialStrings(t *testing.T) {
	nul := "\x00"
	weird := []string{"", "a", "b", "a,b", "a\"b", "a" + nul + "b", nul, "a" + nul, nul + "a", "1:a", "2:ab", ":", ",", "\"", "\xff\xfe", "eq", "-"}
	seen := map[string]string{}
	record := func(desc string, c expr.Cond) {
		k := expr.Key(c)
		canon := describe(expr.Canonical(c))
		if prev, ok := seen[k]; ok && prev != canon {
			t.Fatalf("key collision between %s and %s (from %s): %q", prev, canon, desc, k)
		}
		seen[k] = canon
		var b strings.Builder
		expr.AppendKey(&b, expr.Canonical(c))
		if b.String() != k {
			t.Fatalf("AppendKey disagrees with Key for %s", desc)
		}
	}
	q := strconv.Quote
	for _, s := range weird {
		for _, r := range weird {
			record("eq "+q(s), expr.Eq("resource.a", s))
			record("ne "+q(s), expr.Ne("resource.a", s))
			record("lit "+q(s)+"|"+q(r), expr.Cond{Eq: &expr.Cmp{Left: expr.Str(s), Right: expr.Str(r)}})
			record("in "+q(s)+"|"+q(r), expr.In("resource.a", s, r))
			record("intersects "+q(s)+"|"+q(r), expr.Intersects("subject.groups", s, r))
			record("prefix "+q(s), expr.Prefix("resource.a", s))
			record("contains "+q(s), expr.Contains("subject.groups", s))
			record("all "+q(s)+"|"+q(r), expr.All(expr.Eq("resource.a", s), expr.Eq("resource.b", r)))
			record("not "+q(s), expr.Cond{Not: ptr(expr.Eq("resource.a", s))})
		}
		if s != "" {
			record("exists "+q(s), expr.Exists(s))
		}
	}

	if expr.Key(expr.Eq("resource.a", "x")) == expr.Key(expr.Ne("resource.a", "x")) {
		t.Fatal("eq/ne collision")
	}
	empty := ""
	nilRight := expr.Cond{Eq: &expr.Cmp{Left: expr.Ref("resource.a")}}
	emptyRight := expr.Cond{Eq: &expr.Cmp{Left: expr.Ref("resource.a"), Right: expr.Expr{Str: &empty}}}
	if expr.Key(nilRight) == expr.Key(emptyRight) {
		t.Fatal("nil literal vs empty string literal collision")
	}
	// Structurally invalid nodes that set several operators must stay distinct.
	multi := expr.Eq("resource.a", "x")
	multi.Exists = "resource.b"
	if expr.Key(multi) == expr.Key(expr.Eq("resource.a", "x")) {
		t.Fatal("multi-operator node collision")
	}
	// nil and empty slices are semantically identical.
	if expr.Key(expr.Cond{All: nil, Eq: expr.Eq("resource.a", "x").Eq}) != expr.Key(expr.Eq("resource.a", "x")) {
		t.Fatal("nil slice must encode like empty slice")
	}

	c1 := expr.All(expr.Eq("resource.b", nul+",\""), expr.Eq("resource.a", "1"))
	c2 := expr.All(expr.Eq("resource.a", "1"), expr.Eq("resource.b", nul+",\""))
	if expr.Key(c1) != expr.Key(c2) {
		t.Fatal("canonical key must be order-independent")
	}
}

func ptr(c expr.Cond) *expr.Cond { return &c }

// describe renders the full structure of c (operators, refs, and %q-quoted
// literals) so semantically different canonical trees get different descriptions.
func describe(c expr.Cond) string {
	var b strings.Builder
	describeInto(&b, c)
	return b.String()
}

func describeInto(b *strings.Builder, c expr.Cond) {
	list := func(name string, cs []expr.Cond) {
		if len(cs) == 0 {
			return
		}
		b.WriteString(name + "[")
		for _, x := range cs {
			describeInto(b, x)
			b.WriteString(";")
		}
		b.WriteString("]")
	}
	list("all", c.All)
	list("any", c.Any)
	if c.Not != nil {
		b.WriteString("not(")
		describeInto(b, *c.Not)
		b.WriteString(")")
	}
	cmp := func(name string, x *expr.Cmp) {
		if x != nil {
			fmt.Fprintf(b, "%s(%s,%s)", name, describeExpr(x.Left), describeExpr(x.Right))
		}
	}
	in := func(name string, x *expr.InCmp) {
		if x != nil {
			fmt.Fprintf(b, "%s(%s,%q)", name, describeExpr(x.Left), x.Right)
		}
	}
	cmp("eq", c.Eq)
	cmp("ne", c.Ne)
	cmp("prefix", c.Prefix)
	in("in", c.In)
	cmp("lt", c.Lt)
	cmp("gt", c.Gt)
	cmp("le", c.Le)
	cmp("ge", c.Ge)
	if c.Exists != "" {
		fmt.Fprintf(b, "exists(%q)", c.Exists)
	}
	cmp("contains", c.Contains)
	in("intersects", c.Intersects)
}

func describeExpr(e expr.Expr) string {
	switch {
	case e.Str != nil:
		return "s" + strconv.Quote(*e.Str)
	case e.Int != nil:
		return "i" + strconv.FormatInt(*e.Int, 10)
	case e.Bool != nil:
		return "b" + strconv.FormatBool(*e.Bool)
	}
	return "r" + strconv.Quote(e.Ref)
}
