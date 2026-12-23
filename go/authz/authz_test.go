package authz_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/air-kit/go/authz"
	"github.com/A1rcreach/air-kit/go/authz/audit"
	"github.com/A1rcreach/air-kit/go/authz/authztest"
	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/scope"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

func testRegistry() *schema.Registry {
	reg := schema.NewRegistry()
	reg.MustRegisterResource(schema.ResourceType{
		Name:       "doc",
		Attributes: []string{"env", "tier", "name"},
		Relations:  []string{"owner", "maintainer"},
	})
	reg.MustRegisterAction(schema.ActionMeta{
		Name:   "public.health",
		Mode:   schema.ModeAnonymous,
		Effect: schema.EffectRead,
	})
	reg.MustRegisterAction(schema.ActionMeta{
		Name:   "account.profile",
		Mode:   schema.ModeSelf,
		Effect: schema.EffectRead,
	})
	reg.MustRegisterAction(schema.ActionMeta{
		Name:   "system.gc",
		Mode:   schema.ModeInternal,
		Effect: schema.EffectAdmin,
	})
	reg.MustRegisterAction(schema.ActionMeta{
		Name:         "doc.list",
		ResourceType: "doc",
		Mode:         schema.ModeAuthorized,
		Effect:       schema.EffectRead,
		Collection:   true,
		ItemAction:   "doc.read",
	})
	reg.MustRegisterAction(schema.ActionMeta{
		Name:             "doc.read",
		ResourceType:     "doc",
		Mode:             schema.ModeAuthorized,
		Effect:           schema.EffectRead,
		AllowedRelations: []string{"owner", "maintainer"},
		DeclaredFields:   []string{"id", "title", "body", "secret"},
	})
	reg.MustRegisterAction(schema.ActionMeta{
		Name:             "doc.write",
		ResourceType:     "doc",
		Mode:             schema.ModeAuthorized,
		Effect:           schema.EffectWrite,
		AllowedRelations: []string{"owner"},
	})
	reg.MustRegisterAction(schema.ActionMeta{
		Name:         "doc.purge",
		ResourceType: "doc",
		Mode:         schema.ModeAuthorized,
		Effect:       schema.EffectAdmin,
		ExplicitOnly: true,
	})
	return reg
}

func TestSingleTenantZeroBoilerplate(t *testing.T) {
	ctx := context.Background()
	store := authztest.NewMemoryStore().
		SetPrincipal(spi.PrincipalRecord{ID: "alice", Groups: []string{"eng"}}).
		SetRole("", "reader", authztest.AllowRule("doc.*")).
		AddGrant("", "alice", authztest.RoleGrant("g1", "reader"))

	eng, err := authz.New(
		authz.WithRegistry(testRegistry()),
		authz.WithTransactor(store),
		authz.WithInternalPrincipal("gc-worker", "system.gc"),
	)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	// Anonymous action allowed without principal.
	authztest.AssertAllowed(t, eng.Decide(ctx, authz.Subject{}, authz.Request{Action: "public.health"}))
	// Self action requires auth.
	authztest.AssertDenied(t, eng.Decide(ctx, authz.Subject{}, authz.Request{Action: "account.profile"}), audit.ReasonUnauthenticated)
	authztest.AssertAllowed(t, eng.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{Action: "account.profile"}))
	// Internal action only for registered internal principal.
	authztest.AssertDenied(t, eng.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{Action: "system.gc"}), audit.ReasonImplicitDeny)
	authztest.AssertAllowed(t, eng.Decide(ctx, authz.Subject{Internal: "gc-worker"}, authz.Request{Action: "system.gc"}))
	// Wildcard allows doc.read, but NOT ExplicitOnly doc.purge!
	authztest.AssertAllowed(t, eng.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{Action: "doc.read", Resource: authz.NamedResource("doc", "d1")}))
	authztest.AssertDenied(t, eng.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{Action: "doc.purge", Resource: authz.NamedResource("doc", "d1")}), audit.ReasonImplicitDeny)
}

func TestMultiTenantHardIsolationAndPlatformGrant(t *testing.T) {
	ctx := context.Background()
	store := authztest.NewMemoryStore().
		SetPrincipal(spi.PrincipalRecord{ID: "alice", Tenant: "tenant-a"}).
		SetPrincipal(spi.PrincipalRecord{ID: "sre", Tenant: "platform"}).
		AddGrant("tenant-a", "alice", authztest.DirectGrant("g-a", authztest.AllowRule("doc.read"))).
		AddGrant("platform", "sre", authztest.PlatformGrant("g-plat", authztest.AllowRule("doc.read")))

	eng, err := authz.New(
		authz.WithMultiTenant(),
		authz.WithRegistry(testRegistry()),
		authz.WithTransactor(store),
	)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	// Missing tenant on caller -> fail-closed ReasonMissingTenant.
	authztest.AssertDenied(t, eng.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{
		Action:   "doc.read",
		Resource: authz.Resource{Type: "doc", ID: "d1", Tenant: "tenant-a"},
	}), audit.ReasonMissingTenant)

	// Same tenant -> allowed.
	authztest.AssertAllowed(t, eng.Decide(ctx, authz.Subject{ID: "alice", Tenant: "tenant-a"}, authz.Request{
		Action:   "doc.read",
		Resource: authz.Resource{Type: "doc", ID: "d1", Tenant: "tenant-a"},
	}))

	// Cross-tenant without Platform grant -> hard denied ReasonCrossTenantDenied.
	authztest.AssertDenied(t, eng.Decide(ctx, authz.Subject{ID: "alice", Tenant: "tenant-a"}, authz.Request{
		Action:   "doc.read",
		Resource: authz.Resource{Type: "doc", ID: "d2", Tenant: "tenant-b"},
	}), audit.ReasonCrossTenantDenied)

	// Explicit PlatformGrant allows cross-tenant access.
	authztest.AssertAllowed(t, eng.Decide(ctx, authz.Subject{ID: "sre", Tenant: "platform"}, authz.Request{
		Action:   "doc.read",
		Resource: authz.Resource{Type: "doc", ID: "d2", Tenant: "tenant-b"},
	}))
}

func TestOrgScopeTreeInheritanceAndExactOnly(t *testing.T) {
	ctx := context.Background()
	org := scope.Ref{Kind: "org", ID: "acme"}
	deptEng := scope.Ref{Kind: "dept", ID: "eng"}
	deptHR := scope.Ref{Kind: "dept", ID: "hr"}
	teamInfra := scope.Ref{Kind: "team", ID: "infra"}

	tree := scope.NewStaticTree().
		SetParent("acme", deptEng, org).
		SetParent("acme", deptHR, org).
		SetParent("acme", teamInfra, deptEng).
		AddMembership("acme", "alice", scope.Membership{
			At:          deptEng,
			Roles:       []string{"editor"},
			Inheritance: scope.InheritDownward,
		}).
		AddMembership("acme", "bob", scope.Membership{
			At:          deptEng,
			Roles:       []string{"editor"},
			Inheritance: scope.InheritExactOnly,
		})

	store := authztest.NewMemoryStore().
		SetPrincipal(spi.PrincipalRecord{ID: "alice", Tenant: "acme"}).
		SetPrincipal(spi.PrincipalRecord{ID: "bob", Tenant: "acme"}).
		SetRole("acme", "editor", authztest.AllowRule("doc.write"))

	eng, err := authz.New(
		authz.WithMultiTenant(),
		authz.WithRegistry(testRegistry()),
		authz.WithTransactor(store),
		authz.WithOrgResolver(tree),
	)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	infraDoc := authz.Resource{Type: "doc", ID: "k8s-spec", Tenant: "acme", Scopes: []scope.Ref{teamInfra}}
	deptDoc := authz.Resource{Type: "doc", ID: "eng-handbook", Tenant: "acme", Scopes: []scope.Ref{deptEng}}
	hrDoc := authz.Resource{Type: "doc", ID: "payroll", Tenant: "acme", Scopes: []scope.Ref{deptHR}}

	// Alice (downward at dept:eng) can write both dept:eng and descendant team:infra, but NOT dept:hr.
	alice := authz.Subject{ID: "alice", Tenant: "acme"}
	authztest.AssertAllowed(t, eng.Decide(ctx, alice, authz.Request{Action: "doc.write", Resource: infraDoc}))
	authztest.AssertAllowed(t, eng.Decide(ctx, alice, authz.Request{Action: "doc.write", Resource: deptDoc}))
	authztest.AssertDenied(t, eng.Decide(ctx, alice, authz.Request{Action: "doc.write", Resource: hrDoc}), audit.ReasonImplicitDeny)

	// Bob (exact-only at dept:eng) can write dept:eng, but NOT descendant team:infra.
	bob := authz.Subject{ID: "bob", Tenant: "acme"}
	authztest.AssertAllowed(t, eng.Decide(ctx, bob, authz.Request{Action: "doc.write", Resource: deptDoc}))
	authztest.AssertDenied(t, eng.Decide(ctx, bob, authz.Request{Action: "doc.write", Resource: infraDoc}), audit.ReasonImplicitDeny)
}

func TestMultiAttrSetsQuantifiersAndDenyOverridesRelation(t *testing.T) {
	ctx := context.Background()
	rels := authztest.NewMemoryRelations().
		Add("", "alice", "maintainer", "doc", "d-prod")

	store := authztest.NewMemoryStore().
		SetPrincipal(spi.PrincipalRecord{ID: "alice"}).
		AddGrant("", "alice", authztest.DirectGrant("g1",
			authztest.AllowRuleWhen([]string{"doc.write"}, expr.Attr("resource.env").In("dev", "staging")),
			authztest.DenyRuleWhen([]string{"doc.read", "doc.write"}, expr.Attr("resource.tier").Eq("restricted")),
		))

	eng, err := authz.New(
		authz.WithRegistry(testRegistry()),
		authz.WithTransactor(store),
		authz.WithRelationResolver(rels),
	)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	alice := authz.Subject{ID: "alice"}

	// Allow uses UNIVERSAL quantifier over AttrSets: moving from dev -> prod fails because second AttrSet is prod.
	authztest.AssertDenied(t, eng.Decide(ctx, alice, authz.Request{
		Action: "doc.write",
		Resource: authz.Resource{
			Type: "doc", ID: "d1",
			AttrSets: []map[string]string{
				{"env": "dev", "tier": "public"},
				{"env": "prod", "tier": "public"},
			},
		},
	}), audit.ReasonImplicitDeny)

	// Moving from dev -> staging succeeds because ALL AttrSets satisfy env in (dev, staging).
	authztest.AssertAllowed(t, eng.Decide(ctx, alice, authz.Request{
		Action: "doc.write",
		Resource: authz.Resource{
			Type: "doc", ID: "d1",
			AttrSets: []map[string]string{
				{"env": "dev", "tier": "public"},
				{"env": "staging", "tier": "public"},
			},
		},
	}))

	// Deny uses EXISTENTIAL quantifier: if ANY AttrSet is tier=restricted, whole request is denied!
	authztest.AssertDenied(t, eng.Decide(ctx, alice, authz.Request{
		Action: "doc.write",
		Resource: authz.Resource{
			Type: "doc", ID: "d1",
			AttrSets: []map[string]string{
				{"env": "dev", "tier": "public"},
				{"env": "staging", "tier": "restricted"},
			},
		},
	}), audit.ReasonExplicitDeny)

	// Relation allows maintainer on non-restricted doc.
	dec := eng.Decide(ctx, alice, authz.Request{
		Action: "doc.read",
		Resource: authz.Resource{
			Type: "doc", ID: "d-prod",
			AttrSets: []map[string]string{{"env": "prod", "tier": "public"}},
		},
	})
	authztest.AssertAllowed(t, dec)
	if dec.Reason != audit.ReasonRelationAllowed {
		t.Fatalf("expected ReasonRelationAllowed, got %s", dec.Reason)
	}

	// Explicit Deny MUST override Relation allowance!
	authztest.AssertDenied(t, eng.Decide(ctx, alice, authz.Request{
		Action: "doc.read",
		Resource: authz.Resource{
			Type: "doc", ID: "d-prod",
			AttrSets: []map[string]string{{"env": "prod", "tier": "restricted"}},
		},
	}), audit.ReasonExplicitDeny)
}

func TestAttenuationAndFieldProjection(t *testing.T) {
	ctx := context.Background()
	store := authztest.NewMemoryStore().
		SetPrincipal(spi.PrincipalRecord{ID: "alice"}).
		AddGrant("", "alice", authztest.DirectGrant("g1",
			spi.Rule{Effect: spi.EffectAllow, Actions: []string{"doc.read"}, Fields: schema.SomeFields("id", "title", "body")},
		))

	eng, err := authz.New(
		authz.WithRegistry(testRegistry()),
		authz.WithTransactor(store),
	)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	narrowFields := schema.SomeFields("id", "title", "secret")
	caller := authz.Subject{
		ID: "alice",
		Attenuations: []spi.Attenuation{
			{
				Name:    "api-token",
				Actions: []string{"doc.read"},
				When:    []expr.Cond{expr.Attr("resource.env").Eq("staging")},
				Fields:  &narrowFields,
			},
		},
	}

	// Matching env: allowed with intersected fields {id, title} (secret was not in grant, body was not in attenuation).
	dec := eng.Decide(ctx, caller, authz.Request{
		Action: "doc.read",
		Resource: authz.Resource{
			Type: "doc", ID: "d1",
			AttrSets: []map[string]string{{"env": "staging"}},
		},
	})
	authztest.AssertAllowed(t, dec)
	if !dec.Fields.Equal(schema.SomeFields("id", "title")) {
		t.Fatalf("expected intersected fields [id title], got %+v", dec.Fields)
	}

	// Wrong env: denied by attenuation.
	authztest.AssertDenied(t, eng.Decide(ctx, caller, authz.Request{
		Action: "doc.read",
		Resource: authz.Resource{
			Type: "doc", ID: "d2",
			AttrSets: []map[string]string{{"env": "prod"}},
		},
	}), audit.ReasonAttenuationDenied)
}

func TestStillValidO1FastPathAndTimeTransition(t *testing.T) {
	ctx := context.Background()
	clk := &spi.FixedClock{Current: time.Unix(1000, 0)}

	store := authztest.NewMemoryStore().
		SetPrincipal(spi.PrincipalRecord{ID: "alice"}).
		AddGrant("", "alice", spi.Grant{
			ID:       "temp-grant",
			Source:   spi.GrantDirect,
			Rules:    []spi.Rule{authztest.AllowRule("doc.read")},
			NotAfter: 1100,
		})

	eng, err := authz.New(
		authz.WithRegistry(testRegistry()),
		authz.WithTransactor(store),
		authz.WithClock(clk),
	)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	req := authz.Request{Action: "doc.read", Resource: authz.NamedResource("doc", "d1")}
	snap := eng.Snapshot(ctx, authz.Subject{ID: "alice"})
	authztest.AssertAllowed(t, snap.Decide(ctx, req))
	if snap.NextTransitionAt() != 1100 {
		t.Fatalf("expected NextTransitionAt=1100, got %d", snap.NextTransitionAt())
	}

	// Reset counters and verify O(1) StillValid checks ONLY Revision, never GrantsOf or GetPrincipal.
	store.ResetCounters()
	clk.Advance(50 * time.Second) // t=1050 < 1100
	ok, snap2, dec := eng.StillValid(ctx, snap, req)
	if !ok || !dec.Allowed || snap2 != snap {
		t.Fatalf("expected O(1) fast path valid reuse, got ok=%v allowed=%v", ok, dec.Allowed)
	}
	if store.RevisionCalls() != 1 || store.GrantsCalls() != 0 || store.PrincipalCalls() != 0 {
		t.Fatalf("StillValid must NOT reload store on O(1) hit: rev=%d grants=%d principal=%d",
			store.RevisionCalls(), store.GrantsCalls(), store.PrincipalCalls())
	}

	// Advance clock past NotAfter (t=1100): must rebuild snapshot and deny!
	clk.Advance(50 * time.Second) // t=1100 == NotAfter
	ok, snap3, dec := eng.StillValid(ctx, snap, req)
	if ok || dec.Allowed || snap3 == snap {
		t.Fatalf("expected StillValid to deny after grant expiry, got ok=%v allowed=%v", ok, dec.Allowed)
	}
	if store.GrantsCalls() != 1 {
		t.Fatalf("expected 1 reload after expiry, got %d", store.GrantsCalls())
	}
}

func TestExplainMatchesDecideAndFilterBatch(t *testing.T) {
	ctx := context.Background()
	store := authztest.NewMemoryStore().
		SetPrincipal(spi.PrincipalRecord{ID: "alice"}).
		AddGrant("", "alice", authztest.DirectGrant("g1",
			authztest.AllowRuleWhen([]string{"doc.read"}, expr.Attr("resource.env").Eq("dev")),
		))

	eng, err := authz.New(
		authz.WithRegistry(testRegistry()),
		authz.WithTransactor(store),
	)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	snap := eng.Snapshot(ctx, authz.Subject{ID: "alice"})

	// Collection pre-open should succeed because resource.env is TriUnknown in collection mode.
	authztest.AssertAllowed(t, snap.Decide(ctx, authz.Request{Action: "doc.list", Collection: true}))

	type docItem struct {
		ID  string
		Env string
	}
	items := []docItem{
		{ID: "d1", Env: "dev"},
		{ID: "d2", Env: "prod"},
		{ID: "d3", Env: "dev"},
	}

	// Generic Filter with single Snapshot.
	visible := authz.Filter(ctx, snap, items, func(d docItem) authz.Request {
		return authz.Request{
			Action: "doc.read",
			Resource: authz.Resource{
				Type:     "doc",
				ID:       d.ID,
				AttrSets: []map[string]string{{"env": d.Env}},
			},
		}
	})
	if len(visible) != 2 || visible[0].ID != "d1" || visible[1].ID != "d3" {
		t.Fatalf("unexpected filtered items: %+v", visible)
	}

	// Explain must match Decide identically and include trace steps.
	for _, it := range items {
		req := authz.Request{
			Action: "doc.read",
			Resource: authz.Resource{
				Type:     "doc",
				ID:       it.ID,
				AttrSets: []map[string]string{{"env": it.Env}},
			},
		}
		d1 := snap.Decide(ctx, req)
		d2, trace := snap.Explain(ctx, req)
		if d1.Allowed != d2.Allowed || d1.Reason != d2.Reason || !d1.Fields.Equal(d2.Fields) {
			t.Fatalf("Decide vs Explain mismatch for %s: %+v vs %+v", it.ID, d1, d2)
		}
		if len(trace.Steps) == 0 || trace.Allowed != d1.Allowed || trace.Reason != d1.Reason {
			t.Fatalf("invalid Explain trace: %+v", trace)
		}
	}
}

func TestAuthorizeDelegationInTx(t *testing.T) {
	ctx := context.Background()
	store := authztest.NewMemoryStore().
		SetPrincipal(spi.PrincipalRecord{ID: "alice"}).
		AddGrant("", "alice", spi.Grant{
			ID:     "g-alice",
			Source: spi.GrantDirect,
			Rules: []spi.Rule{
				{
					Effect:  spi.EffectAllow,
					Actions: []string{"doc.read"},
					When:    []expr.Cond{expr.Attr("resource.env").In("dev", "staging")},
					Fields:  schema.SomeFields("id", "title"),
				},
			},
			NotBefore: 100,
			NotAfter:  500,
		})

	eng, err := authz.New(
		authz.WithRegistry(testRegistry()),
		authz.WithTransactor(store),
	)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	alice := authz.Subject{ID: "alice"}

	// Valid narrowed delegation: subset env=dev, subset fields=[id], narrower window [200, 400].
	if err := eng.AuthorizeDelegationInTx(ctx, store, alice, authz.DelegationRequest{
		Rules: []spi.Rule{{
			Effect:  spi.EffectAllow,
			Actions: []string{"doc.read"},
			When:    []expr.Cond{expr.Attr("resource.env").Eq("dev")},
			Fields:  schema.SomeFields("id"),
		}},
		Window: expr.Window{NotBefore: 200, NotAfter: 400},
	}); err != nil {
		t.Fatalf("expected valid narrowed delegation to succeed, got %v", err)
	}

	// Escalating fields (adding "secret") must fail.
	if err := eng.AuthorizeDelegationInTx(ctx, store, alice, authz.DelegationRequest{
		Rules: []spi.Rule{{
			Effect:  spi.EffectAllow,
			Actions: []string{"doc.read"},
			When:    []expr.Cond{expr.Attr("resource.env").Eq("dev")},
			Fields:  schema.SomeFields("id", "secret"),
		}},
		Window: expr.Window{NotBefore: 200, NotAfter: 400},
	}); err == nil {
		t.Fatal("expected field escalation delegation to fail")
	}

	// Escalating duration (NotAfter=600 > 500) must fail.
	if err := eng.AuthorizeDelegationInTx(ctx, store, alice, authz.DelegationRequest{
		Rules: []spi.Rule{{
			Effect:  spi.EffectAllow,
			Actions: []string{"doc.read"},
			When:    []expr.Cond{expr.Attr("resource.env").Eq("dev")},
			Fields:  schema.SomeFields("id"),
		}},
		Window: expr.Window{NotBefore: 200, NotAfter: 600},
	}); err == nil {
		t.Fatal("expected duration escalation delegation to fail")
	}

	// Escalating env (prod) must fail.
	if err := eng.AuthorizeDelegationInTx(ctx, store, alice, authz.DelegationRequest{
		Rules: []spi.Rule{{
			Effect:  spi.EffectAllow,
			Actions: []string{"doc.read"},
			When:    []expr.Cond{expr.Attr("resource.env").Eq("prod")},
			Fields:  schema.SomeFields("id"),
		}},
		Window: expr.Window{NotBefore: 200, NotAfter: 400},
	}); err == nil {
		t.Fatal("expected condition escalation delegation to fail")
	}
}

func TestConcurrencySafety(t *testing.T) {
	ctx := context.Background()
	store := authztest.NewMemoryStore().
		SetPrincipal(spi.PrincipalRecord{ID: "alice"}).
		AddGrant("", "alice", authztest.DirectGrant("g1", authztest.AllowRule("doc.read")))

	eng, err := authz.New(
		authz.WithRegistry(testRegistry()),
		authz.WithTransactor(store),
	)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	snap := eng.Snapshot(ctx, authz.Subject{ID: "alice"})
	req := authz.Request{Action: "doc.read", Resource: authz.NamedResource("doc", "d1")}

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				if !snap.Decide(ctx, req).Allowed {
					t.Error("expected Allowed=true")
					return
				}
				if ok, _, _ := eng.StillValid(ctx, snap, req); !ok {
					t.Error("expected StillValid=true")
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestCollectionItemActionDenyAndFields(t *testing.T) {
	reg := schema.NewRegistry()
	reg.MustRegisterAction(schema.ActionMeta{Name: "svc.list", Mode: schema.ModeAuthorized, Collection: true, ItemAction: "svc.show", DeclaredFields: []string{"items"}})
	reg.MustRegisterAction(schema.ActionMeta{Name: "svc.show", Mode: schema.ModeAuthorized, DeclaredFields: []string{"name", "state"}})
	store := authztest.NewMemoryStore()
	store.SetPrincipal(spi.PrincipalRecord{ID: "alice", Status: spi.StatusActive})
	store.SetPrincipal(spi.PrincipalRecord{ID: "bob", Status: spi.StatusActive})
	store.AddGrant("", "alice", spi.Grant{
		ID:     "g-alice-show",
		Source: spi.GrantDirect,
		Rules: []spi.Rule{
			{Effect: spi.EffectAllow, Actions: []string{"svc.show"}, Fields: schema.SomeFields("name")},
		},
	})
	store.AddGrant("", "bob", spi.Grant{
		ID:     "g-bob-show",
		Source: spi.GrantDirect,
		Rules: []spi.Rule{
			{Effect: spi.EffectAllow, Actions: []string{"svc.show"}, Fields: schema.AllFields()},
			{Effect: spi.EffectDeny, Actions: []string{"svc.show"}, When: []expr.Cond{expr.Eq("context.via", "web")}, Fields: schema.AllFields()},
		},
	})

	eng, err := authz.New(authz.WithRegistry(reg), authz.WithTransactor(store))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Alice has svc.show with narrowed fields ["name"]; opening svc.list via ItemAction
	// must grant AllFields for the collection wrapper itself, not ["name"].
	dec := eng.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{Action: "svc.list", Collection: true})
	if !dec.Allowed || !dec.Fields.All {
		t.Fatalf("expected collection opened with AllFields, got %+v", dec)
	}

	// Bob has a collection-level deny on svc.show when context.via == "web":
	// opening svc.list via ItemAction must honor the explicit deny.
	decBobWeb := eng.Decide(ctx, authz.Subject{ID: "bob"}, authz.Request{
		Action:     "svc.list",
		Collection: true,
		Context:    authz.Context{Attrs: map[string]string{"via": "web"}},
	})
	if decBobWeb.Allowed || decBobWeb.Reason != audit.ReasonExplicitDeny {
		t.Fatalf("expected explicit deny from itemAction, got %+v", decBobWeb)
	}
	// Over cli, Bob's deny does not match so svc.list opens.
	decBobCLI := eng.Decide(ctx, authz.Subject{ID: "bob"}, authz.Request{
		Action:     "svc.list",
		Collection: true,
		Context:    authz.Context{Attrs: map[string]string{"via": "cli"}},
	})
	if !decBobCLI.Allowed || !decBobCLI.Fields.All {
		t.Fatalf("expected bob cli collection open, got %+v", decBobCLI)
	}
}

func TestEngineRevisionAndSnapshotAccessors(t *testing.T) {
	reg := schema.NewRegistry()
	reg.MustRegisterAction(schema.ActionMeta{Name: "svc.show", Mode: schema.ModeAuthorized})
	store := authztest.NewMemoryStore()
	store.SetPrincipal(spi.PrincipalRecord{ID: "root", Status: spi.StatusActive, BreakGlass: true})
	store.SetPrincipal(spi.PrincipalRecord{ID: "disabled", Status: spi.StatusDisabled})
	store.SetPrincipal(spi.PrincipalRecord{ID: "alice", Status: spi.StatusActive})
	store.AddGrant("", "alice", spi.Grant{ID: "g-1", Source: spi.GrantDirect, Rules: []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{"svc.show"}, Fields: schema.AllFields()}}})
	revBefore, _ := store.Revision(context.Background(), "")
	store.BumpRevision("")
	_ = revBefore

	eng, err := authz.New(authz.WithRegistry(reg), authz.WithTransactor(store))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	rev, err := eng.Revision(ctx, "")
	if err != nil || rev != revBefore+1 {
		t.Fatalf("Revision() = (%d, %v), want (42, nil)", rev, err)
	}

	rootSnap := eng.Snapshot(ctx, authz.Subject{ID: "root"})
	if !rootSnap.BreakGlass() {
		t.Fatal("expected rootSnap.BreakGlass() == true")
	}
	if _, refused := rootSnap.Refusal(); refused {
		t.Fatal("expected rootSnap.Refusal() == false")
	}

	disSnap := eng.Snapshot(ctx, authz.Subject{ID: "disabled"})
	if dec, refused := disSnap.Refusal(); !refused || dec.Reason != audit.ReasonAccountDisabled {
		t.Fatalf("expected disabled refusal, got (%+v, %v)", dec, refused)
	}

	aliceSnap := eng.Snapshot(ctx, authz.Subject{ID: "alice"})
	if ids := aliceSnap.GrantIDs(); len(ids) != 1 || ids[0] != "g-1" {
		t.Fatalf("GrantIDs() = %v, want [g-1]", ids)
	}

	var nilSnap *authz.Snapshot
	if nilSnap.BreakGlass() || nilSnap.GrantIDs() != nil {
		t.Fatal("nil snapshot accessors should return zero values")
	}
	if dec, refused := nilSnap.Refusal(); !refused || dec.Reason != audit.ReasonAuthzUnavailable {
		t.Fatalf("nil snapshot Refusal() = (%+v, %v)", dec, refused)
	}

	// Multi-tenant Revision requires explicit tenant.
	mtEng, err := authz.New(authz.WithMultiTenant(), authz.WithRegistry(reg), authz.WithTransactor(store))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mtEng.Revision(ctx, ""); err == nil {
		t.Fatal("expected error for empty tenant in multi-tenant mode")
	}
}
