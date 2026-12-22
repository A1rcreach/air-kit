package schema_test

import (
	"slices"
	"testing"

	"github.com/A1rcreach/air-kit/go/authz/schema"
)

func TestAuthModeAndEffectKindRoundTrip(t *testing.T) {
	modes := []struct {
		m    schema.AuthMode
		name string
	}{
		{schema.ModeAnonymous, "anonymous"},
		{schema.ModeSelf, "self"},
		{schema.ModeAuthorized, "authorized"},
		{schema.ModeInternal, "internal"},
	}
	for _, tc := range modes {
		if !tc.m.Valid() || tc.m.String() != tc.name {
			t.Fatalf("mode %v: valid=%v string=%q", tc.m, tc.m.Valid(), tc.m.String())
		}
		got, ok := schema.ParseAuthMode(tc.name)
		if !ok || got != tc.m {
			t.Fatalf("ParseAuthMode(%q) = (%v, %v)", tc.name, got, ok)
		}
	}
	if schema.AuthMode(0).Valid() || schema.AuthMode(99).String() != "invalid" {
		t.Fatal("invalid AuthMode check failed")
	}
	if _, ok := schema.ParseAuthMode("bogus"); ok {
		t.Fatal("ParseAuthMode(bogus) should fail")
	}

	effects := []struct {
		e    schema.EffectKind
		name string
	}{
		{schema.EffectRead, "read"},
		{schema.EffectWrite, "write"},
		{schema.EffectAdmin, "admin"},
	}
	for _, tc := range effects {
		if !tc.e.Valid() || tc.e.String() != tc.name {
			t.Fatalf("effect %v: valid=%v string=%q", tc.e, tc.e.Valid(), tc.e.String())
		}
		got, ok := schema.ParseEffectKind(tc.name)
		if !ok || got != tc.e {
			t.Fatalf("ParseEffectKind(%q) = (%v, %v)", tc.name, got, ok)
		}
	}
	if schema.EffectKind(0).Valid() || schema.EffectKind(99).String() != "invalid" {
		t.Fatal("invalid EffectKind check failed")
	}
	if _, ok := schema.ParseEffectKind("bogus"); ok {
		t.Fatal("ParseEffectKind(bogus) should fail")
	}
}

func TestActionPatternAdversarialBoundaries(t *testing.T) {
	validPatterns := []string{"*", "doc.*", "a.b.c.*", "doc.read", "DOC.READ"}
	for _, p := range validPatterns {
		if !schema.ValidActionPattern(p) {
			t.Fatalf("expected ValidActionPattern(%q) = true", p)
		}
	}
	invalidPatterns := []string{
		"",
		" ",
		"doc. read",
		"doc.read\n",
		"doc*",       // dotless wildcard must be rejected
		".*",         // empty prefix before dot
		"doc.**",     // double star
		"doc.*.read", // interior wildcard
		"*doc.read",  // leading wildcard
		"**",         // double star
	}
	for _, p := range invalidPatterns {
		if schema.ValidActionPattern(p) {
			t.Fatalf("expected ValidActionPattern(%q) = false", p)
		}
	}

	matchCases := []struct {
		pattern      string
		action       string
		explicitOnly bool
		want         bool
	}{
		{"", "", false, false},
		{"", "", true, false},
		{"*", "", false, false},
		{"doc.*", "doc.read", false, true},
		{"doc.*", "doc.sub.read", false, true},
		{"doc.*", "doc_admin.read", false, false},
		{"doc*", "doc_admin.read", false, false}, // dotless wildcard must never match
		{"doc.*", "DOC.READ", false, false},      // case-sensitive
		{"doc.read", "DOC.READ", false, false},   // case-sensitive
		{"a.b.*", "a.b.c", false, true},
		{"a.b.*", "a.b.c", true, false}, // ExplicitOnly blocks multi-level wildcard
		{"*", "a.b.c", true, false},     // ExplicitOnly blocks *
		{"a.b.c", "a.b.c", true, true},  // ExplicitOnly allows exact match
	}
	for _, tc := range matchCases {
		got := schema.MatchPattern(tc.pattern, tc.action, tc.explicitOnly)
		if got != tc.want {
			t.Errorf("MatchPattern(%q, %q, %v) = %v, want %v", tc.pattern, tc.action, tc.explicitOnly, got, tc.want)
		}
	}
}

func TestFieldSetAdditionalOperations(t *testing.T) {
	all := schema.AllFields()
	if all.Slice() != nil {
		t.Fatal("AllFields().Slice() must be nil")
	}
	s := schema.SomeFields("b", "", "a", "b")
	if !slices.Equal(s.Slice(), []string{"a", "b"}) {
		t.Fatalf("unexpected Slice: %v", s.Slice())
	}
	if !s.Allows("a") || s.Allows("z") {
		t.Fatal("Allows failed")
	}
	if !schema.SomeFields("", "").IsEmpty() {
		t.Fatal("SomeFields of only empty strings must be empty")
	}
	if !all.Intersect(s).Equal(s) || !s.Intersect(all).Equal(s) {
		t.Fatal("Intersect with AllFields failed")
	}
	if !all.Union(s).Equal(all) || !s.Union(all).Equal(all) {
		t.Fatal("Union with AllFields failed")
	}
	if all.Equal(s) || !all.Equal(schema.AllFields()) {
		t.Fatal("Equal failed")
	}
	if schema.SomeFields("a").Covers(schema.SomeFields("a", "b")) {
		t.Fatal("subset must not cover superset")
	}
	if !schema.FieldSetFromRule([]string{"x", "y"}).Equal(schema.SomeFields("x", "y")) {
		t.Fatal("FieldSetFromRule non-empty failed")
	}
}

func TestRegistryEdgeCasesAndPanics(t *testing.T) {
	reg := schema.NewRegistry()

	// Resource registration errors & duplicates.
	if err := reg.RegisterResource(schema.ResourceType{Name: ""}); err == nil {
		t.Fatal("expected error for empty resource name")
	}
	if err := reg.RegisterResource(schema.ResourceType{Name: "bad*"}); err == nil {
		t.Fatal("expected error for wildcard in resource name")
	}
	reg.MustRegisterResource(schema.ResourceType{Name: "doc", Relations: []string{"owner"}})
	if err := reg.RegisterResource(schema.ResourceType{Name: "doc"}); err == nil {
		t.Fatal("expected duplicate resource error")
	}

	// MustRegisterResource panic on invalid.
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected MustRegisterResource to panic")
			}
		}()
		reg.MustRegisterResource(schema.ResourceType{Name: ""})
	}()

	// Action registration errors.
	badActions := []schema.ActionMeta{
		{Name: "", Mode: schema.ModeAuthorized},
		{Name: "bad*", Mode: schema.ModeAuthorized},
		{Name: "bad.mode", Mode: 0},
		{Name: "bad.eff", Mode: schema.ModeAuthorized, Effect: 99},
		{Name: "bad.field", Mode: schema.ModeAuthorized, DeclaredFields: []string{"ok", "bad*"}},
		{Name: "bad.rel", Mode: schema.ModeAuthorized, AllowedRelations: []string{""}},
	}
	for _, a := range badActions {
		if err := reg.RegisterAction(a); err == nil {
			t.Fatalf("expected RegisterAction(%+v) to fail", a)
		}
	}

	reg.MustRegisterAction(schema.ActionMeta{Name: "doc.read", ResourceType: "doc", Mode: schema.ModeAuthorized, AllowedRelations: []string{"owner"}})
	if err := reg.RegisterAction(schema.ActionMeta{Name: "doc.read", Mode: schema.ModeAuthorized}); err == nil {
		t.Fatal("expected duplicate action error")
	}
	if m, ok := reg.Lookup("doc.read"); !ok || !m.AllowsRelation("owner") || m.AllowsRelation("admin") {
		t.Fatal("Lookup / AllowsRelation failed")
	}
	if len(reg.Actions()) != 1 {
		t.Fatalf("expected 1 action, got %d", len(reg.Actions()))
	}

	// MustRegisterAction panic on invalid.
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected MustRegisterAction to panic")
			}
		}()
		reg.MustRegisterAction(schema.ActionMeta{Name: ""})
	}()

	// Validate cross-checks: non-delegable ItemAction, unknown ResourceType, undeclared relation.
	reg2 := schema.NewRegistry()
	reg2.MustRegisterAction(schema.ActionMeta{Name: "self.act", Mode: schema.ModeSelf})
	reg2.MustRegisterAction(schema.ActionMeta{Name: "list.act", Mode: schema.ModeAuthorized, ItemAction: "self.act"})
	if err := reg2.Validate(); err == nil {
		t.Fatal("expected Validate to fail on non-delegable ItemAction")
	}

	reg3 := schema.NewRegistry()
	reg3.MustRegisterResource(schema.ResourceType{Name: "doc", Relations: []string{"owner"}})
	reg3.MustRegisterAction(schema.ActionMeta{Name: "x.read", ResourceType: "unknown", Mode: schema.ModeAuthorized})
	if err := reg3.Validate(); err == nil {
		t.Fatal("expected Validate to fail on unknown ResourceType")
	}

	reg4 := schema.NewRegistry()
	reg4.MustRegisterResource(schema.ResourceType{Name: "doc", Relations: []string{"owner"}})
	reg4.MustRegisterAction(schema.ActionMeta{Name: "doc.read", ResourceType: "doc", Mode: schema.ModeAuthorized, AllowedRelations: []string{"editor"}})
	if err := reg4.Validate(); err == nil {
		t.Fatal("expected Validate to fail on undeclared relation")
	}

	// ValidateFields on unknown action & unrestricted action.
	if err := reg.ValidateFields("does.not.exist", schema.SomeFields("a")); err == nil {
		t.Fatal("expected ValidateFields error for unknown action")
	}
	if err := reg.ValidateFields("doc.read", schema.SomeFields("anything")); err != nil {
		t.Fatalf("action with no DeclaredFields should allow any field: %v", err)
	}
	// Expand ignores invalid patterns.
	if got := reg.Expand([]string{"doc*", "bad.*.pat"}); len(got) != 0 {
		t.Fatalf("expected empty Expand for invalid patterns, got %v", got)
	}
}
