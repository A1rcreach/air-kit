package schema_test

import (
	"slices"
	"testing"

	"github.com/A1rcreach/air-kit/go/authz/schema"
)

func TestActionPatternAndExplicitOnly(t *testing.T) {
	if !schema.MatchPattern("doc.*", "doc.read", false) {
		t.Fatal("expected doc.* to match doc.read")
	}
	if !schema.MatchPattern("*", "doc.read", false) {
		t.Fatal("expected * to match doc.read")
	}
	if schema.MatchPattern("doc.*", "doc.purge", true) {
		t.Fatal("ExplicitOnly action must NOT match prefix wildcard")
	}
	if schema.MatchPattern("*", "doc.purge", true) {
		t.Fatal("ExplicitOnly action must NOT match * wildcard")
	}
	if !schema.MatchPattern("doc.purge", "doc.purge", true) {
		t.Fatal("ExplicitOnly action must match exact name")
	}
}

func TestRegistryValidationAndExpand(t *testing.T) {
	reg := schema.NewRegistry()
	reg.MustRegisterResource(schema.ResourceType{
		Name:       "document",
		Attributes: []string{"env", "sensitivity"},
		Relations:  []string{"owner", "editor"},
	})
	reg.MustRegisterAction(schema.ActionMeta{
		Name:   "auth.login",
		Mode:   schema.ModeAnonymous,
		Effect: schema.EffectWrite,
	})
	reg.MustRegisterAction(schema.ActionMeta{
		Name:         "doc.list",
		ResourceType: "document",
		Mode:         schema.ModeAuthorized,
		Effect:       schema.EffectRead,
		Collection:   true,
		ItemAction:   "doc.read",
	})
	reg.MustRegisterAction(schema.ActionMeta{
		Name:             "doc.read",
		ResourceType:     "document",
		Mode:             schema.ModeAuthorized,
		Effect:           schema.EffectRead,
		AllowedRelations: []string{"owner", "editor"},
		DeclaredFields:   []string{"id", "title", "body", "secret"},
	})
	reg.MustRegisterAction(schema.ActionMeta{
		Name:         "doc.purge",
		ResourceType: "document",
		Mode:         schema.ModeAuthorized,
		Effect:       schema.EffectAdmin,
		ExplicitOnly: true,
	})

	if err := reg.Validate(); err != nil {
		t.Fatalf("expected valid registry, got %v", err)
	}

	// Wildcard expansion excludes ExplicitOnly and non-delegable actions.
	got := reg.Expand([]string{"*"})
	want := []string{"doc.list", "doc.read"}
	if !slices.Equal(got, want) {
		t.Fatalf("Expand(*) = %v, want %v", got, want)
	}
	// Exact mention includes ExplicitOnly.
	got = reg.Expand([]string{"doc.*", "doc.purge"})
	want = []string{"doc.list", "doc.purge", "doc.read"}
	if !slices.Equal(got, want) {
		t.Fatalf("Expand(doc.*, doc.purge) = %v, want %v", got, want)
	}

	// DeclaredFields validation.
	if err := reg.ValidateFields("doc.read", schema.SomeFields("id", "title")); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := reg.ValidateFields("doc.read", schema.SomeFields("id", "nonexistent")); err == nil {
		t.Fatal("expected error for undeclared field")
	}
}

func TestRegistryRejectsInvalidDefinitions(t *testing.T) {
	reg := schema.NewRegistry()
	if err := reg.RegisterAction(schema.ActionMeta{
		Name:             "bad.self",
		Mode:             schema.ModeSelf,
		AllowedRelations: []string{"owner"},
	}); err == nil {
		t.Fatal("expected error for AllowedRelations on ModeSelf")
	}
	if err := reg.RegisterAction(schema.ActionMeta{
		Name:         "bad.anon",
		Mode:         schema.ModeAnonymous,
		ExplicitOnly: true,
	}); err == nil {
		t.Fatal("expected error for ExplicitOnly on ModeAnonymous")
	}
	if err := reg.RegisterAction(schema.ActionMeta{
		Name:       "bad.item",
		Mode:       schema.ModeAuthorized,
		ItemAction: "does.not.exist",
	}); err != nil {
		t.Fatalf("RegisterAction should succeed before cross-check: %v", err)
	}
	if err := reg.Validate(); err == nil {
		t.Fatal("expected Validate to fail on unknown ItemAction")
	}
}

func TestFieldSetAlgebra(t *testing.T) {
	all := schema.AllFields()
	none := schema.NoFields()
	ab := schema.SomeFields("b", "a", "a")
	bc := schema.SomeFields("b", "c")

	if !none.IsEmpty() || none.Allows("a") {
		t.Fatal("NoFields must allow nothing")
	}
	if !all.Covers(ab) || !all.Covers(none) || ab.Covers(all) {
		t.Fatal("FieldSet.Covers failed for AllFields")
	}
	if !ab.Union(bc).Equal(schema.SomeFields("a", "b", "c")) {
		t.Fatalf("Union got %v", ab.Union(bc))
	}
	if !ab.Intersect(bc).Equal(schema.SomeFields("b")) {
		t.Fatalf("Intersect got %v", ab.Intersect(bc))
	}
	if !ab.Intersect(schema.SomeFields("z")).IsEmpty() {
		t.Fatal("disjoint Intersect must be empty")
	}
	if !schema.FieldSetFromRule(nil).All {
		t.Fatal("empty rule fields must mean AllFields")
	}
}
