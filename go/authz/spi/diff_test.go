package spi_test

import (
	"slices"
	"testing"

	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

func TestDiffBasic(t *testing.T) {
	have := []spi.Rule{
		{Effect: spi.EffectAllow, Actions: []string{"doc.read", "doc.write"}},
	}
	want := []spi.Rule{
		{Effect: spi.EffectAllow, Actions: []string{"doc.read", "doc.delete"}},
	}
	added, removed := spi.Diff(have, want)
	if len(added) != 1 || !slices.Equal(added[0].Actions, []string{"doc.delete"}) {
		t.Fatalf("unexpected added: %+v", added)
	}
	if len(removed) != 1 || !slices.Equal(removed[0].Actions, []string{"doc.write"}) {
		t.Fatalf("unexpected removed: %+v", removed)
	}
}

func TestDiffCanonicalOrderIndependent(t *testing.T) {
	c1 := expr.All(expr.Eq("resource.b", "2"), expr.Eq("resource.a", "1"))
	c2 := expr.All(expr.Eq("resource.a", "1"), expr.Eq("resource.b", "2"))

	have := []spi.Rule{
		{Effect: spi.EffectAllow, Actions: []string{"doc.read", "doc.list"}, When: []expr.Cond{c1}, Fields: schema.SomeFields("b", "a")},
	}
	want := []spi.Rule{
		{Effect: spi.EffectAllow, Actions: []string{"doc.list", "doc.write"}, When: []expr.Cond{c2}, Fields: schema.SomeFields("a", "b")},
	}
	added, removed := spi.Diff(have, want)
	if len(added) != 1 || !slices.Equal(added[0].Actions, []string{"doc.write"}) {
		t.Fatalf("unexpected Diff added: %+v", added)
	}
	if len(removed) != 1 || !slices.Equal(removed[0].Actions, []string{"doc.read"}) {
		t.Fatalf("unexpected Diff removed: %+v", removed)
	}
}

func TestCanonicalRulesGroupsAndSorts(t *testing.T) {
	in := []spi.Rule{
		{Effect: spi.EffectDeny, Actions: []string{"b", "a", "a"}, Fields: schema.SomeFields("z", "x", "x")},
		{Effect: spi.EffectAllow, Actions: []string{"c", "b"}, When: []expr.Cond{expr.Eq("resource.b", "2"), expr.Eq("resource.a", "1")}},
	}
	got := spi.CanonicalRules(in)
	if len(got) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(got))
	}
	// Idempotent
	got2 := spi.CanonicalRules(got)
	if len(got2) != len(got) || !slices.Equal(got[0].Actions, got2[0].Actions) {
		t.Fatalf("CanonicalRules not idempotent: %+v vs %+v", got, got2)
	}
	// Multiple added actions sharing identical constraint must be regrouped into one Rule.
	added, removed := spi.Diff(nil, []spi.Rule{
		{Effect: spi.EffectAllow, Actions: []string{"a", "b"}, Fields: schema.SomeFields("f1")},
	})
	if len(added) != 1 || !slices.Equal(added[0].Actions, []string{"a", "b"}) || len(removed) != 0 {
		t.Fatalf("regroup failed: added=%+v removed=%+v", added, removed)
	}
}
