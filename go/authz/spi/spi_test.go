package spi_test

import (
	"testing"
	"time"

	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/scope"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

func TestClocks(t *testing.T) {
	var sc spi.SystemClock
	if sc.Now().IsZero() {
		t.Fatal("SystemClock.Now must return non-zero time")
	}

	t0 := time.Unix(1_700_000_000, 0).UTC()
	fc := &spi.FixedClock{Current: t0}
	if !fc.Now().Equal(t0) {
		t.Fatalf("FixedClock.Now = %v, want %v", fc.Now(), t0)
	}
	fc.Advance(90 * time.Second)
	if !fc.Now().Equal(t0.Add(90 * time.Second)) {
		t.Fatalf("after Advance: %v", fc.Now())
	}
}

func TestRuleGrantAndAttenuationHelpers(t *testing.T) {
	rAll := spi.Rule{Effect: spi.EffectAllow, Actions: []string{"doc.*"}, Fields: schema.AllFields()}
	if !rAll.Fields.IsAll() {
		t.Fatal("AllFields rule must have All=true")
	}
	rZero := spi.Rule{Effect: spi.EffectAllow, Actions: []string{"doc.read"}, Fields: schema.NoFields()}
	if !rZero.Fields.IsEmpty() {
		t.Fatal("NoFields rule must permit zero fields")
	}
	if !rAll.MatchesAction("doc.read", false) {
		t.Fatal("doc.* should match doc.read when not explicitOnly")
	}
	if rAll.MatchesAction("doc.purge", true) {
		t.Fatal("doc.* must not match explicitOnly action")
	}
	if rAll.MatchesAction("other.read", false) {
		t.Fatal("doc.* must not match other.read")
	}

	rSome := spi.Rule{Effect: spi.EffectAllow, Actions: []string{"doc.read"}, Fields: schema.SomeFields("title", "id")}
	if !rSome.Fields.Equal(schema.SomeFields("id", "title")) {
		t.Fatalf("unexpected FieldSet: %+v", rSome.Fields)
	}

	g := spi.Grant{NotBefore: 1000, NotAfter: 2000}
	if g.Window().NotBefore != 1000 || g.Window().NotAfter != 2000 {
		t.Fatalf("unexpected Window: %+v", g.Window())
	}
	if g.Active(999) || !g.Active(1000) || !g.Active(1999) || g.Active(2000) {
		t.Fatal("Grant.Active boundary check failed")
	}

	attOpen := spi.Attenuation{Name: "open"}
	if !attOpen.AllowsAction("anything.at.all", true) {
		t.Fatal("empty Attenuation.Actions must allow any action")
	}
	attScoped := spi.Attenuation{Name: "scoped", Actions: []string{"doc.*", "admin.audit"}}
	if !attScoped.AllowsAction("doc.read", false) {
		t.Fatal("scoped attenuation should allow doc.read")
	}
	if attScoped.AllowsAction("doc.purge", true) {
		t.Fatal("scoped attenuation wildcard must not match explicitOnly action")
	}
	if !attScoped.AllowsAction("admin.audit", true) {
		t.Fatal("scoped attenuation exact action must match explicitOnly action")
	}
	if attScoped.AllowsAction("user.delete", false) {
		t.Fatal("scoped attenuation must reject unlisted action")
	}
}

func TestRuleAndGrantConstructors(t *testing.T) {
	c1 := expr.Eq("resource.env", "prod")
	c2 := expr.Eq("subject.team", "core")
	base := spi.Allow(schema.SomeFields("id", "name"), "doc.read")
	withWhen := base.WithWhen(c1).WithWhen(c2)
	if len(base.When) != 0 {
		t.Fatal("WithWhen must not mutate receiver rule")
	}
	if len(withWhen.When) != 2 || withWhen.Effect != spi.EffectAllow || !withWhen.Fields.Allows("id") {
		t.Fatalf("unexpected Allow rule: %+v", withWhen)
	}
	if err := withWhen.Validate(); err != nil {
		t.Fatalf("valid Allow rule failed Validate: %v", err)
	}

	deny := spi.Deny("doc.delete").WithWhen(c1)
	if deny.Effect != spi.EffectDeny || !deny.Fields.IsSet() || !deny.Fields.IsEmpty() {
		t.Fatalf("unexpected Deny rule: %+v", deny)
	}
	if err := deny.Validate(); err != nil {
		t.Fatalf("valid Deny rule failed Validate: %v", err)
	}

	// Validate rejects unset Fields, empty Actions, invalid Effect.
	if err := (spi.Rule{Effect: spi.EffectAllow, Actions: []string{"doc.read"}}).Validate(); err == nil {
		t.Fatal("unset Fields must fail Validate")
	}
	if err := (spi.Rule{Effect: spi.EffectAllow, Fields: schema.AllFields()}).Validate(); err == nil {
		t.Fatal("empty Actions must fail Validate")
	}
	if err := (spi.Rule{Actions: []string{"doc.read"}, Fields: schema.AllFields()}).Validate(); err == nil {
		t.Fatal("empty Effect must fail Validate")
	}

	ref := scope.Ref{Kind: "dept", ID: "eng"}
	rg := spi.RoleGrant("g1", "editor", ref).WithWindow(100, 200)
	if rg.Source != spi.GrantRole || rg.Role != "editor" || len(rg.Scopes) != 1 || rg.NotBefore != 100 || rg.NotAfter != 200 {
		t.Fatalf("unexpected RoleGrant: %+v", rg)
	}
	dg := spi.DirectGrant("g2", base)
	if dg.Source != spi.GrantDirect || len(dg.Rules) != 1 {
		t.Fatalf("unexpected DirectGrant: %+v", dg)
	}
	pg := spi.PlatformGrant("g3", deny)
	if pg.Source != spi.GrantPlatform || !pg.Platform || len(pg.Rules) != 1 {
		t.Fatalf("unexpected PlatformGrant: %+v", pg)
	}
}
