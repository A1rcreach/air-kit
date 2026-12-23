package spi_test

import (
	"slices"
	"testing"

	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

func TestDiffNoCollisionWithAdversarialActions(t *testing.T) {
	// Actions containing NUL, quotes and commas must stay distinct keys.
	have := []spi.Rule{
		{Effect: spi.EffectAllow, Actions: []string{"a\x00b", "x,y", "q\"z"}, Fields: schema.AllFields()},
	}
	want := []spi.Rule{
		{Effect: spi.EffectAllow, Actions: []string{"a", "b", "x", "y", "q", "z", "a\x00b"}, Fields: schema.AllFields()},
	}
	added, removed := spi.Diff(have, want)
	var addActs, remActs []string
	for _, r := range added {
		addActs = append(addActs, r.Actions...)
	}
	for _, r := range removed {
		remActs = append(remActs, r.Actions...)
	}
	slices.Sort(addActs)
	slices.Sort(remActs)
	if !slices.Equal(remActs, []string{"q\"z", "x,y"}) {
		t.Fatalf("unexpected removed: %q", remActs)
	}
	if !slices.Equal(addActs, []string{"a", "b", "q", "x", "y", "z"}) {
		t.Fatalf("unexpected added: %q", addActs)
	}

	// Same action with different conditions containing tricky strings is a different constraint.
	h2 := []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{"doc.read"}, When: []expr.Cond{expr.Eq("resource.a", "x\x00y")}, Fields: schema.AllFields()}}
	w2 := []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{"doc.read"}, When: []expr.Cond{expr.Eq("resource.a", "x")}, Fields: schema.AllFields()}}
	added, removed = spi.Diff(h2, w2)
	if len(added) != 1 || len(removed) != 1 {
		t.Fatalf("condition strings must not collide: added=%+v removed=%+v", added, removed)
	}

	// Field boundaries: ["a","b"] vs ["a,b"].
	h3 := []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{"doc.read"}, Fields: schema.SomeFields("a", "b")}}
	w3 := []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{"doc.read"}, Fields: schema.SomeFields("a,b")}}
	added, removed = spi.Diff(h3, w3)
	if len(added) != 1 || len(removed) != 1 {
		t.Fatalf("field boundaries must not collide: added=%+v removed=%+v", added, removed)
	}
}
