package authz_test

import (
	"context"
	"errors"
	"testing"

	"github.com/A1rcreach/air-kit/go/authz"
	"github.com/A1rcreach/air-kit/go/authz/audit"
	"github.com/A1rcreach/air-kit/go/authz/authztest"
	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/scope"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

func buildSecurityRegistry() *schema.Registry {
	reg := schema.NewRegistry()
	reg.MustRegisterResource(schema.ResourceType{
		Name:       "doc",
		Attributes: []string{"env", "owner", "tier"},
		Relations:  []string{"owner", "editor"},
	})
	reg.MustRegisterAction(schema.ActionMeta{
		Name:   "auth.login",
		Mode:   schema.ModeAnonymous,
		Effect: schema.EffectWrite,
	})
	reg.MustRegisterAction(schema.ActionMeta{
		Name:   "account.me",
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
		AllowedRelations: []string{"owner", "editor"},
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

func TestAdversarialMultiTenantIsolation(t *testing.T) {
	ctx := context.Background()
	store := authztest.NewMemoryStore()
	store.SetPrincipal(spi.PrincipalRecord{ID: "alice", Tenant: "acme", Status: spi.StatusActive})
	store.SetPrincipal(spi.PrincipalRecord{ID: "bob", Tenant: "globex", Status: spi.StatusActive})
	store.AddGrant("acme", "alice", authztest.DirectGrant("g-acme", authztest.AllowRule("doc.*")))
	store.AddGrant("globex", "bob", authztest.DirectGrant("g-globex", authztest.AllowRule("doc.*")))

	// Defense-in-depth: inject a foreign-tenant grant into acme's grant list
	// simulating a buggy PolicyStore returning Tenant B's grant for Tenant A.
	foreignGrant := authztest.DirectGrant("g-leaked", authztest.AllowRule("doc.purge"))
	foreignGrant.Tenant = "globex"
	store.AddGrant("acme", "alice", foreignGrant)

	eng, err := authz.New(
		authz.WithMultiTenant(),
		authz.WithRegistry(buildSecurityRegistry()),
		authz.WithTransactor(store),
	)
	if err != nil {
		t.Fatalf("authz.New: %v", err)
	}
	if eng.TenantMode() != authz.MultiTenant || eng.Registry() == nil {
		t.Fatal("Engine getters mismatch")
	}

	// 1. Empty, whitespace-only, and padded tenants must all fail closed.
	for _, badTenant := range []string{"", "   ", "\t\n", " acme", "acme "} {
		dec := eng.Decide(ctx, authz.Subject{ID: "alice", Tenant: badTenant}, authz.Request{Action: "doc.read"})
		authztest.AssertDenied(t, dec, audit.ReasonMissingTenant)
	}

	// 2. Foreign-tenant leaked grant must be ignored (defense-in-depth).
	decLeak := eng.Decide(ctx, authz.Subject{ID: "alice", Tenant: "acme"}, authz.Request{
		Action:   "doc.purge",
		Resource: authz.NamedResource("doc", "d1"),
	})
	authztest.AssertDenied(t, decLeak, audit.ReasonImplicitDeny)

	// 3. Cross-tenant resource access without PlatformGrant must fail with ReasonCrossTenantDenied.
	decCross := eng.Decide(ctx, authz.Subject{ID: "alice", Tenant: "acme"}, authz.Request{
		Action: "doc.read",
		Resource: authz.Resource{
			Type:   "doc",
			ID:     "g1",
			Tenant: "globex",
			Owner:  "alice", // even matching Owner across tenants must NOT allow!
		},
	})
	authztest.AssertDenied(t, decCross, audit.ReasonCrossTenantDenied)

	// 4. Tenant A revision bump must NOT invalidate Tenant B's snapshot.
	snapBob := eng.Snapshot(ctx, authz.Subject{ID: "bob", Tenant: "globex"})
	store.BumpRevision("acme")
	store.ResetCounters()
	ok, snap2, decBob := eng.StillValid(ctx, snapBob, authz.Request{
		Action:   "doc.read",
		Resource: authz.NamedResource("doc", "d1"),
	})
	if !ok || !decBob.Allowed || snap2 != snapBob {
		t.Fatalf("Tenant A revision bump must not affect Tenant B: ok=%v dec=%+v", ok, decBob)
	}
	if store.GrantsCalls() != 0 || store.PrincipalCalls() != 0 {
		t.Fatalf("expected 0 store reloads for Tenant B, got grants=%d principals=%d", store.GrantsCalls(), store.PrincipalCalls())
	}
}

func TestAdversarialDenyOverridesAndMultiAttrSets(t *testing.T) {
	ctx := context.Background()
	store := authztest.NewMemoryStore()
	rels := authztest.NewMemoryRelations()
	rels.Add("", "alice", "editor", "doc", "d1")

	store.SetPrincipal(spi.PrincipalRecord{ID: "alice", Status: spi.StatusActive})
	store.SetRole("", "editor", authztest.AllowRule("*"))
	store.AddGrant("", "alice", authztest.RoleGrant("g-role", "editor"))
	store.AddGrant("", "alice", authztest.DirectGrant("g-allow", authztest.AllowRule("doc.read", "doc.write")))
	// Explicit deny on env=restricted.
	store.AddGrant("", "alice", authztest.DirectGrant("g-deny",
		authztest.DenyRuleWhen([]string{"doc.*"}, expr.Eq("resource.env", "restricted")),
	))
	// Unknown/bogus effect must never fail-open as Allow.
	store.AddGrant("", "alice", spi.Grant{
		ID:     "g-bogus",
		Source: spi.GrantDirect,
		Rules:  []spi.Rule{{Effect: "bogus", Actions: []string{"doc.purge"}}},
	})

	eng, err := authz.New(
		authz.WithRegistry(buildSecurityRegistry()),
		authz.WithTransactor(store),
		authz.WithRelationResolver(rels),
	)
	if err != nil {
		t.Fatalf("authz.New: %v", err)
	}

	// Explicit Deny overrides Role Allow, Direct Allow, AND AllowedRelations (owner + editor).
	dec := eng.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{
		Action: "doc.read",
		Resource: authz.Resource{
			Type:     "doc",
			ID:       "d1",
			Owner:    "alice",
			AttrSets: []map[string]string{{"env": "restricted"}},
		},
	})
	authztest.AssertDenied(t, dec, audit.ReasonExplicitDeny)

	// Multi-AttrSets: Deny uses existential quantifier (1 of 2 sets hits Deny -> whole request denied).
	decMultiDeny := eng.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{
		Action: "doc.write",
		Resource: authz.Resource{
			Type: "doc",
			ID:   "d1",
			AttrSets: []map[string]string{
				{"env": "dev"},
				{"env": "restricted"},
			},
		},
	})
	authztest.AssertDenied(t, decMultiDeny, audit.ReasonExplicitDeny)

	// Multi-AttrSets: Allow uses universal quantifier (state-change spoofing blocked in both directions).
	store.SetPrincipal(spi.PrincipalRecord{ID: "bob", Status: spi.StatusActive})
	store.AddGrant("", "bob", authztest.DirectGrant("g-bob-dev",
		authztest.AllowRuleWhen([]string{"doc.write"}, expr.Eq("resource.env", "dev")),
	))
	for _, pair := range [][]map[string]string{
		{{"env": "dev"}, {"env": "prod"}}, // old valid -> new escalated
		{{"env": "prod"}, {"env": "dev"}}, // old escalated -> new valid
	} {
		d := eng.Decide(ctx, authz.Subject{ID: "bob"}, authz.Request{
			Action:   "doc.write",
			Resource: authz.Resource{Type: "doc", ID: "d2", AttrSets: pair},
		})
		authztest.AssertDenied(t, d, audit.ReasonImplicitDeny)
	}

	// Bogus effect must never grant doc.purge; ExplicitOnly must not match "*".
	authztest.AssertDenied(t, eng.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{
		Action:   "doc.purge",
		Resource: authz.NamedResource("doc", "d1"),
	}), audit.ReasonImplicitDeny)
}

func TestAdversarialAttenuationChainAttacks(t *testing.T) {
	ctx := context.Background()
	store := authztest.NewMemoryStore()
	store.SetPrincipal(spi.PrincipalRecord{ID: "alice", Status: spi.StatusActive})
	store.AddGrant("", "alice", authztest.DirectGrant("g-fields", spi.Rule{
		Effect:  spi.EffectAllow,
		Actions: []string{"doc.read"},
		Fields:  schema.SomeFields("id", "title", "body"),
	}))
	store.AddGrant("", "alice", authztest.DirectGrant("g-deny-secret",
		authztest.DenyRuleWhen([]string{"doc.read"}, expr.Eq("resource.tier", "top")),
	))

	eng, err := authz.New(
		authz.WithRegistry(buildSecurityRegistry()),
		authz.WithTransactor(store),
	)
	if err != nil {
		t.Fatalf("authz.New: %v", err)
	}

	// 1. Attenuation trying to widen FieldSet (asking for "secret") must only intersect, never widen.
	widen := schema.SomeFields("id", "title", "secret")
	narrow := schema.SomeFields("title", "body")
	dec := eng.Decide(ctx, authz.Subject{
		ID: "alice",
		Attenuations: []spi.Attenuation{
			{Name: "token-a", Actions: []string{"doc.*"}, Fields: &widen},
			{Name: "token-b", Actions: []string{"doc.read"}, Fields: &narrow},
		},
	}, authz.Request{
		Action:   "doc.read",
		Resource: authz.NamedResource("doc", "d1"),
	})
	authztest.AssertAllowed(t, dec)
	if !dec.Fields.Equal(schema.SomeFields("title")) {
		t.Fatalf("expected intersected fields {title}, got %+v", dec.Fields)
	}

	// 2. Attenuation chain narrowing to empty FieldSet must deny with ReasonAttenuationDenied.
	disjoint := schema.SomeFields("secret")
	decEmpty := eng.Decide(ctx, authz.Subject{
		ID:           "alice",
		Attenuations: []spi.Attenuation{{Name: "disjoint", Fields: &disjoint}},
	}, authz.Request{
		Action:   "doc.read",
		Resource: authz.NamedResource("doc", "d1"),
	})
	authztest.AssertDenied(t, decEmpty, audit.ReasonAttenuationDenied)

	// 3. Attenuation can NEVER bypass an explicit Deny.
	allF := schema.AllFields()
	decDeny := eng.Decide(ctx, authz.Subject{
		ID:           "alice",
		Attenuations: []spi.Attenuation{{Name: "wide", Actions: []string{"*"}, Fields: &allF}},
	}, authz.Request{
		Action:   "doc.read",
		Resource: authz.Resource{Type: "doc", ID: "d1", AttrSets: []map[string]string{{"tier": "top"}}},
	})
	authztest.AssertDenied(t, decDeny, audit.ReasonExplicitDeny)

	// 4. Attenuation condition failure denies.
	decCond := eng.Decide(ctx, authz.Subject{
		ID: "alice",
		Attenuations: []spi.Attenuation{{
			Name: "prod-only",
			When: []expr.Cond{expr.Eq("resource.env", "prod")},
		}},
	}, authz.Request{
		Action:   "doc.read",
		Resource: authz.Resource{Type: "doc", ID: "d1", AttrSets: []map[string]string{{"env": "dev"}}},
	})
	authztest.AssertDenied(t, decCond, audit.ReasonAttenuationDenied)

	// 5. Even BreakGlass is narrowed by Attenuations.
	decBG := eng.Decide(ctx, authz.Subject{
		ID:           "alice",
		BreakGlass:   true,
		Attenuations: []spi.Attenuation{{Name: "read-only", Actions: []string{"doc.read"}, Fields: &narrow}},
	}, authz.Request{
		Action:   "doc.purge",
		Resource: authz.NamedResource("doc", "d1"),
	})
	authztest.AssertDenied(t, decBG, audit.ReasonAttenuationDenied)
}

func TestAdversarialDelegationAntiEscalation(t *testing.T) {
	ctx := context.Background()
	store := authztest.NewMemoryStore()
	store.SetPrincipal(spi.PrincipalRecord{ID: "alice", Tenant: "acme", Status: spi.StatusActive})
	store.SetPrincipal(spi.PrincipalRecord{ID: "disabled", Tenant: "acme", Status: spi.StatusDisabled})

	// Alice holds doc.read in [1000, 2000) for env in {dev, staging}, fields {id, title}.
	store.AddGrant("acme", "alice", spi.Grant{
		ID:        "g-allow",
		Tenant:    "acme",
		Source:    spi.GrantDirect,
		NotBefore: 1000,
		NotAfter:  2000,
		Rules: []spi.Rule{{
			Effect:  spi.EffectAllow,
			Actions: []string{"doc.read"},
			When:    []expr.Cond{expr.In("resource.env", "dev", "staging")},
			Fields:  schema.SomeFields("id", "title"),
		}},
	})
	// Alice ALSO has a partial-window Deny during [1400, 1600) for env=staging!
	store.AddGrant("acme", "alice", spi.Grant{
		ID:        "g-partial-deny",
		Tenant:    "acme",
		Source:    spi.GrantDirect,
		NotBefore: 1400,
		NotAfter:  1600,
		Rules: []spi.Rule{{
			Effect:  spi.EffectDeny,
			Actions: []string{"doc.read"},
			When:    []expr.Cond{expr.Eq("resource.env", "staging")},
			Fields:  schema.AllFields(),
		}},
	})

	eng, err := authz.New(
		authz.WithMultiTenant(),
		authz.WithRegistry(buildSecurityRegistry()),
		authz.WithTransactor(store),
	)
	if err != nil {
		t.Fatalf("authz.New: %v", err)
	}
	alice := authz.Subject{ID: "alice", Tenant: "acme"}

	// Valid narrowed delegation for env=dev inside [1100, 1900) (disjoint from staging Deny).
	if err := eng.AuthorizeDelegation(ctx, alice, authz.DelegationRequest{
		Tenant: "acme",
		Window: expr.Window{NotBefore: 1100, NotAfter: 1900},
		Rules: []spi.Rule{{
			Effect:  spi.EffectAllow,
			Actions: []string{"doc.read"},
			When:    []expr.Cond{expr.Eq("resource.env", "dev")},
			Fields:  schema.SomeFields("id"),
		}},
	}); err != nil {
		t.Fatalf("valid narrowed delegation should succeed, got: %v", err)
	}

	// Valid delegation for env=staging OUTSIDE the deny window [1000, 1400).
	if err := eng.AuthorizeDelegation(ctx, alice, authz.DelegationRequest{
		Tenant: "acme",
		Window: expr.Window{NotBefore: 1000, NotAfter: 1400},
		Rules: []spi.Rule{{
			Effect:  spi.EffectAllow,
			Actions: []string{"doc.read"},
			When:    []expr.Cond{expr.Eq("resource.env", "staging")},
			Fields:  schema.SomeFields("id"),
		}},
	}); err != nil {
		t.Fatalf("non-overlapping deny window should allow delegation, got: %v", err)
	}

	attacks := []struct {
		name   string
		caller authz.Subject
		req    authz.DelegationRequest
	}{
		{
			name:   "partial_window_deny_overlap_must_block",
			caller: alice,
			req: authz.DelegationRequest{
				Tenant: "acme",
				Window: expr.Window{NotBefore: 1000, NotAfter: 2000}, // overlaps [1400, 1600) staging Deny!
				Rules: []spi.Rule{{
					Effect:  spi.EffectAllow,
					Actions: []string{"doc.read"},
					When:    []expr.Cond{expr.Eq("resource.env", "staging")},
					Fields:  schema.SomeFields("id"),
				}},
			},
		},
		{
			name:   "time_window_start_earlier_by_1s",
			caller: alice,
			req: authz.DelegationRequest{
				Tenant: "acme",
				Window: expr.Window{NotBefore: 999, NotAfter: 1900},
				Rules: []spi.Rule{{
					Effect:  spi.EffectAllow,
					Actions: []string{"doc.read"},
					When:    []expr.Cond{expr.Eq("resource.env", "dev")},
					Fields:  schema.SomeFields("id"),
				}},
			},
		},
		{
			name:   "time_window_end_later_by_1s",
			caller: alice,
			req: authz.DelegationRequest{
				Tenant: "acme",
				Window: expr.Window{NotBefore: 1000, NotAfter: 2001},
				Rules: []spi.Rule{{
					Effect:  spi.EffectAllow,
					Actions: []string{"doc.read"},
					When:    []expr.Cond{expr.Eq("resource.env", "dev")},
					Fields:  schema.SomeFields("id"),
				}},
			},
		},
		{
			name:   "unbounded_window_over_bounded",
			caller: alice,
			req: authz.DelegationRequest{
				Tenant: "acme",
				Window: expr.Window{},
				Rules: []spi.Rule{{
					Effect:  spi.EffectAllow,
					Actions: []string{"doc.read"},
					When:    []expr.Cond{expr.Eq("resource.env", "dev")},
					Fields:  schema.SomeFields("id"),
				}},
			},
		},
		{
			name:   "inverted_window_rejected",
			caller: alice,
			req: authz.DelegationRequest{
				Tenant: "acme",
				Window: expr.Window{NotBefore: 1500, NotAfter: 1200},
				Rules:  []spi.Rule{authztest.AllowRule("doc.read")},
			},
		},
		{
			name:   "fieldset_widening_rejected",
			caller: alice,
			req: authz.DelegationRequest{
				Tenant: "acme",
				Window: expr.Window{NotBefore: 1000, NotAfter: 1400},
				Rules: []spi.Rule{{
					Effect:  spi.EffectAllow,
					Actions: []string{"doc.read"},
					When:    []expr.Cond{expr.Eq("resource.env", "dev")},
					Fields:  schema.SomeFields("id", "title", "body"), // body not held!
				}},
			},
		},
		{
			name:   "dropping_condition_rejected",
			caller: alice,
			req: authz.DelegationRequest{
				Tenant: "acme",
				Window: expr.Window{NotBefore: 1000, NotAfter: 1400},
				Rules: []spi.Rule{{
					Effect:  spi.EffectAllow,
					Actions: []string{"doc.read"},
					Fields:  schema.SomeFields("id"),
				}},
			},
		},
		{
			name:   "cross_tenant_without_platform_grant_rejected",
			caller: alice,
			req: authz.DelegationRequest{
				Tenant: "globex",
				Window: expr.Window{NotBefore: 1000, NotAfter: 1400},
				Rules: []spi.Rule{{
					Effect:  spi.EffectAllow,
					Actions: []string{"doc.read"},
					When:    []expr.Cond{expr.Eq("resource.env", "dev")},
					Fields:  schema.SomeFields("id"),
				}},
			},
		},
		{
			name:   "disabled_caller_rejected",
			caller: authz.Subject{ID: "disabled", Tenant: "acme"},
			req: authz.DelegationRequest{
				Tenant: "acme",
				Window: expr.Window{NotBefore: 1000, NotAfter: 1400},
				Rules:  []spi.Rule{authztest.AllowRule("doc.read")},
			},
		},
		{
			name:   "unauthenticated_caller_rejected",
			caller: authz.Subject{Tenant: "acme"},
			req:    authz.DelegationRequest{Tenant: "acme", Rules: []spi.Rule{authztest.AllowRule("doc.read")}},
		},
		{
			name:   "undeclared_field_rejected",
			caller: alice,
			req: authz.DelegationRequest{
				Tenant: "acme",
				Window: expr.Window{NotBefore: 1000, NotAfter: 1400},
				Rules: []spi.Rule{{
					Effect:  spi.EffectAllow,
					Actions: []string{"doc.read"},
					When:    []expr.Cond{expr.Eq("resource.env", "dev")},
					Fields:  schema.SomeFields("nonexistent_field"),
				}},
			},
		},
		{
			name: "caller_attenuation_blocks_wider_delegation",
			caller: authz.Subject{
				ID:     "alice",
				Tenant: "acme",
				Attenuations: []spi.Attenuation{{
					Name: "id-only",
					When: []expr.Cond{expr.Eq("resource.env", "dev")},
				}},
			},
			req: authz.DelegationRequest{
				Tenant: "acme",
				Window: expr.Window{NotBefore: 1000, NotAfter: 1300},
				Rules: []spi.Rule{{
					Effect:  spi.EffectAllow,
					Actions: []string{"doc.read"},
					When:    []expr.Cond{expr.Eq("resource.env", "staging")},
					Fields:  schema.SomeFields("id"),
				}},
			},
		},
	}

	for _, tc := range attacks {
		t.Run(tc.name, func(t *testing.T) {
			err := eng.AuthorizeDelegation(ctx, tc.caller, tc.req)
			if err == nil {
				t.Fatalf("attack %s MUST be rejected, but succeeded!", tc.name)
			}
			var derr *authz.DelegationError
			if !errors.As(err, &derr) || derr.Error() == "" {
				t.Fatalf("expected *DelegationError, got %T: %v", err, err)
			}
		})
	}
}

func TestOptionsCompositeViewAndHelpersCoverage(t *testing.T) {
	ctx := context.Background()
	store := authztest.NewMemoryStore()
	store.SetPrincipal(spi.PrincipalRecord{ID: "alice", Status: spi.StatusActive, Groups: []string{"ops"}, Attrs: map[string]string{"dept": "eng"}})
	store.SetPrincipal(spi.PrincipalRecord{ID: "del", Status: spi.StatusDeleted})
	store.AddGrant("", "alice", authztest.DirectGrant("g1", authztest.AllowRuleWhen(
		[]string{"doc.read"},
		expr.Eq("subject.dept", "eng"),
		expr.Contains("subject.groups", "ops"),
		expr.Eq("context.via", "api"),
		expr.Eq("context.node", "n1"),
	)))

	// New validation error branches.
	if _, err := authz.New(); err == nil {
		t.Fatal("expected error without registry")
	}
	if _, err := authz.New(authz.WithRegistry(buildSecurityRegistry())); err == nil {
		t.Fatal("expected error without store/transactor")
	}

	// Standalone SPI options (compositeReadView path) + InternalPrincipal + OpaqueRefs + KindResolver.
	eng, err := authz.New(
		authz.WithSingleTenant(),
		authz.WithRegistry(buildSecurityRegistry()),
		authz.WithPolicyStore(store),
		authz.WithPrincipalProvider(store),
		authz.WithRevisionStore(store),
		authz.WithInternalPrincipal("gc-worker", "system.gc"),
		authz.WithCheckOptions(expr.CheckOptions{OpaqueRefs: []string{"context.node"}}),
	)
	if err != nil {
		t.Fatalf("authz.New: %v", err)
	}

	// Engine.Explain + Request helpers (NoResource, TypedResource, OwnedResource).
	dec, tr := eng.Explain(ctx, authz.Subject{ID: "alice"}, authz.Request{
		Action:   "doc.read",
		Resource: authz.OwnedResource("doc", "d1", "alice"),
		Context:  authz.Context{Attrs: map[string]string{"via": "api", "node": "n1"}},
	})
	authztest.AssertAllowed(t, dec)
	if !tr.Allowed || len(tr.Steps) == 0 {
		t.Fatalf("unexpected Explain trace: %+v", tr)
	}

	// ModeAnonymous, ModeSelf, ModeInternal, UnknownAction, Deleted account, Nil Snapshot.
	authztest.AssertAllowed(t, eng.Decide(ctx, authz.Subject{}, authz.Request{Action: "auth.login", Resource: authz.NoResource()}))
	authztest.AssertDenied(t, eng.Decide(ctx, authz.Subject{}, authz.Request{Action: "account.me"}), audit.ReasonUnauthenticated)
	authztest.AssertAllowed(t, eng.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{Action: "account.me"}))
	authztest.AssertAllowed(t, eng.Decide(ctx, authz.Subject{Internal: "gc-worker"}, authz.Request{Action: "system.gc"}))
	authztest.AssertDenied(t, eng.Decide(ctx, authz.Subject{Internal: "gc-worker"}, authz.Request{Action: "doc.read"}), audit.ReasonImplicitDeny)
	authztest.AssertDenied(t, eng.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{Action: "system.gc"}), audit.ReasonImplicitDeny)
	authztest.AssertDenied(t, eng.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{Action: "no.such.action"}), audit.ReasonUnknownAction)
	authztest.AssertDenied(t, eng.Decide(ctx, authz.Subject{ID: "del"}, authz.Request{Action: "doc.read"}), audit.ReasonAccountDeleted)
	authztest.AssertDenied(t, eng.Decide(ctx, authz.Subject{ID: "ghost"}, authz.Request{Action: "doc.read"}), audit.ReasonAccountDeleted)

	var nilSnap *authz.Snapshot
	if nilSnap.Revision() != 0 || nilSnap.Tenant() != "" || nilSnap.Roles() != nil || nilSnap.NextTransitionAt() != 0 {
		t.Fatal("nil Snapshot getters failed")
	}
	authztest.AssertDenied(t, nilSnap.Decide(ctx, authz.Request{Action: "doc.read"}), audit.ReasonAuthzUnavailable)
	if d, _ := nilSnap.Explain(ctx, authz.Request{Action: "doc.read"}); d.Reason != audit.ReasonAuthzUnavailable {
		t.Fatal("nil Snapshot Explain failed")
	}
	if ok, _, _ := eng.StillValid(ctx, nilSnap, authz.Request{Action: "doc.read"}); ok {
		t.Fatal("StillValid on nil Snapshot must return false")
	}
}

type failingOrgResolver struct {
	memErr error
	resErr error
}

func (f failingOrgResolver) ResolveResource(context.Context, string, []scope.Ref) ([]scope.Path, error) {
	return nil, f.resErr
}
func (f failingOrgResolver) Memberships(context.Context, string, string) ([]scope.Membership, error) {
	return nil, f.memErr
}

type failingRelResolver struct{ err error }

func (f failingRelResolver) HasRelation(context.Context, string, string, string, string, string) (bool, error) {
	return false, f.err
}

type failingTransactor struct{ err error }

func (f failingTransactor) Read(context.Context, func(spi.ReadView) error) error { return f.err }

func TestUnavailableAndEvalEnvExhaustive(t *testing.T) {
	ctx := context.Background()
	reg := buildSecurityRegistry()
	boom := errors.New("backend unavailable")

	// 1. Failing Transactor -> ReasonAuthzUnavailable.
	engTxErr, _ := authz.New(authz.WithRegistry(reg), authz.WithTransactor(failingTransactor{err: boom}))
	authztest.AssertDenied(t, engTxErr.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{Action: "doc.read"}), audit.ReasonAuthzUnavailable)

	// 2. Failing OrgResolver.Memberships & ResolveResource -> ReasonAuthzUnavailable.
	store := authztest.NewMemoryStore()
	store.SetPrincipal(spi.PrincipalRecord{ID: "alice", Status: spi.StatusActive})
	store.AddGrant("", "alice", authztest.DirectGrant("g1", authztest.AllowRule("doc.read")))
	engMemErr, _ := authz.New(authz.WithRegistry(reg), authz.WithTransactor(store), authz.WithOrgResolver(failingOrgResolver{memErr: boom}))
	authztest.AssertDenied(t, engMemErr.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{Action: "doc.read"}), audit.ReasonAuthzUnavailable)

	engResErr, _ := authz.New(authz.WithRegistry(reg), authz.WithTransactor(store), authz.WithOrgResolver(failingOrgResolver{resErr: boom}))
	authztest.AssertDenied(t, engResErr.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{
		Action:   "doc.read",
		Resource: authz.Resource{Type: "doc", ID: "d1", Scopes: []scope.Ref{{Kind: "team", ID: "a"}}},
	}), audit.ReasonAuthzUnavailable)

	// 3. Failing RelationResolver -> ReasonAuthzUnavailable.
	storeRel := authztest.NewMemoryStore()
	storeRel.SetPrincipal(spi.PrincipalRecord{ID: "bob", Status: spi.StatusActive})
	engRelErr, _ := authz.New(authz.WithRegistry(reg), authz.WithTransactor(storeRel), authz.WithRelationResolver(failingRelResolver{err: boom}))
	authztest.AssertDenied(t, engRelErr.Decide(ctx, authz.Subject{ID: "bob"}, authz.Request{
		Action:   "doc.read",
		Resource: authz.NamedResource("doc", "d1"),
	}), audit.ReasonAuthzUnavailable)

	// 4. CompositeReadView with only PolicyStore (nil RevisionStore & PrincipalProvider) + RoleVersions.
	storeOnly := authztest.NewMemoryStore()
	storeOnly.SetRole("", "r1", authztest.AllowRule("doc.read"))
	storeOnly.AddGrant("", "carol", authztest.RoleGrant("gr1", "r1"))
	engMinimal, _ := authz.New(authz.WithRegistry(reg), authz.WithPolicyStore(storeOnly))
	snapMin := engMinimal.Snapshot(ctx, authz.Subject{ID: "carol"})
	if snapMin.Tenant() != authz.DefaultTenant || len(snapMin.Roles()) != 1 || snapMin.DecideBatch(ctx, nil) != nil {
		t.Fatalf("unexpected minimal snapshot getters: tenant=%q roles=%v", snapMin.Tenant(), snapMin.Roles())
	}
	authztest.AssertAllowed(t, snapMin.Decide(ctx, authz.Request{Action: "doc.read", Resource: authz.TypedResource("doc")}))

	// 5. Exercise all evalEnv branches: subject.id/tenant/roles/scopes/groups, resource.id/type/tenant/owner/scopes, context.tenant/now/attrs.
	tree := scope.NewStaticTree()
	tree.SetParent(authz.DefaultTenant, scope.Ref{Kind: "team", ID: "infra"}, scope.Ref{Kind: "dept", ID: "eng"})
	tree.AddMembership(authz.DefaultTenant, "alice", scope.Membership{
		At:     scope.Ref{Kind: "dept", ID: "eng"},
		Groups: []string{"scoped-ops"},
		Roles:  []string{"r1"},
	})
	storeEnv := authztest.NewMemoryStore()
	storeEnv.SetPrincipal(spi.PrincipalRecord{ID: "alice", Status: spi.StatusActive})
	storeEnv.SetRole("", "r1", authztest.AllowRuleWhen(
		[]string{"doc.read"},
		expr.Eq("subject.id", "alice"),
		expr.Eq("subject.tenant", authz.DefaultTenant),
		expr.Eq("resource.id", "d9"),
		expr.Eq("resource.type", "doc"),
		expr.Eq("resource.tenant", authz.DefaultTenant),
		expr.Eq("resource.owner", "owner-x"),
		expr.Eq("context.tenant", authz.DefaultTenant),
		expr.Eq("context.region", "tokyo"),
		expr.Ge("context.now", 100),
		expr.Contains("subject.groups", "scoped-ops"),
		expr.Contains("subject.roles", "r1"),
		expr.Contains("subject.scopes", "dept:eng"),
		expr.Contains("resource.scopes", "dept:eng"),
	))
	engEnv, _ := authz.New(authz.WithRegistry(reg), authz.WithTransactor(storeEnv), authz.WithOrgResolver(tree))
	decEnv := engEnv.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{
		Action: "doc.read",
		Resource: authz.Resource{
			Type:   "doc",
			ID:     "d9",
			Owner:  "owner-x",
			Scopes: []scope.Ref{{Kind: "team", ID: "infra"}},
		},
		Context: authz.Context{
			Now:   500,
			Attrs: map[string]string{"region": "tokyo"},
		},
	})
	authztest.AssertAllowed(t, decEnv)
	if decEnv.Reason != audit.ReasonAllowed {
		t.Fatalf("expected ReasonAllowed (rule match, not relation fallback), got %s", decEnv.Reason)
	}

	// 6. Delegation edge branches: BreakGlass, Role-based + SingleAxisUnion, invalid action pattern, invalid cond, non-delegable action.
	storeDel := authztest.NewMemoryStore()
	storeDel.SetPrincipal(spi.PrincipalRecord{ID: "lead", Status: spi.StatusActive})
	storeDel.SetPrincipal(spi.PrincipalRecord{ID: "root", Status: spi.StatusActive, BreakGlass: true})
	storeDel.SetRole("", "dev", authztest.AllowRuleWhen([]string{"doc.read"}, expr.Eq("resource.env", "dev")))
	storeDel.SetRole("", "stg", authztest.AllowRuleWhen([]string{"doc.read"}, expr.Eq("resource.env", "staging")))
	storeDel.AddGrant("", "lead", authztest.RoleGrant("g-dev", "dev"))
	storeDel.AddGrant("", "lead", authztest.RoleGrant("g-stg", "stg"))
	engDel, _ := authz.New(authz.WithRegistry(reg), authz.WithTransactor(storeDel))

	// Single-axis union across two role grants covers In(dev, staging).
	if err := engDel.AuthorizeDelegation(ctx, authz.Subject{ID: "lead"}, authz.DelegationRequest{
		Rules: []spi.Rule{authztest.AllowRuleWhen([]string{"doc.read"}, expr.In("resource.env", "dev", "staging"))},
	}); err != nil {
		t.Fatalf("single-axis union across role grants should succeed: %v", err)
	}
	// BreakGlass delegation succeeds.
	if err := engDel.AuthorizeDelegation(ctx, authz.Subject{ID: "root"}, authz.DelegationRequest{
		Rules: []spi.Rule{authztest.AllowRule("doc.purge")},
	}); err != nil {
		t.Fatalf("break-glass delegation should succeed: %v", err)
	}
	// Invalid action pattern, invalid cond, non-delegable action all rejected.
	if err := engDel.AuthorizeDelegation(ctx, authz.Subject{ID: "lead"}, authz.DelegationRequest{
		Rules: []spi.Rule{authztest.AllowRule("doc*")},
	}); err == nil {
		t.Fatal("expected error for invalid action pattern")
	}
	if err := engDel.AuthorizeDelegation(ctx, authz.Subject{ID: "lead"}, authz.DelegationRequest{
		Rules: []spi.Rule{authztest.AllowRuleWhen([]string{"doc.read"}, expr.Cond{})},
	}); err == nil {
		t.Fatal("expected error for invalid condition")
	}
	if err := engDel.AuthorizeDelegation(ctx, authz.Subject{ID: "lead"}, authz.DelegationRequest{
		Rules: []spi.Rule{authztest.AllowRule("account.me")},
	}); err == nil {
		t.Fatal("expected error for non-delegable action")
	}
	// Attenuation action/field narrowing blocks delegation.
	fOnly := schema.SomeFields("id")
	if err := engDel.AuthorizeDelegation(ctx, authz.Subject{
		ID:           "lead",
		Attenuations: []spi.Attenuation{{Name: "narrow", Actions: []string{"doc.read"}, Fields: &fOnly}},
	}, authz.DelegationRequest{
		Rules: []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{"doc.read"}, When: []expr.Cond{expr.Eq("resource.env", "dev")}, Fields: schema.SomeFields("id", "title")}},
	}); err == nil {
		t.Fatal("expected error when delegation widens attenuation fields")
	}
	if err := engDel.AuthorizeDelegation(ctx, authz.Subject{
		ID:           "lead",
		Attenuations: []spi.Attenuation{{Name: "write-only", Actions: []string{"doc.write"}}},
	}, authz.DelegationRequest{
		Rules: []spi.Rule{authztest.AllowRuleWhen([]string{"doc.read"}, expr.Eq("resource.env", "dev"))},
	}); err == nil {
		t.Fatal("expected error when delegation action outside attenuation")
	}
}
