package authz_test

import (
	"context"
	"testing"

	"github.com/A1rcreach/air-kit/go/authz"
	"github.com/A1rcreach/air-kit/go/authz/audit"
	"github.com/A1rcreach/air-kit/go/authz/memory"
	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/scope"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

// TestP0_1_DelegationCannotLaunderContextDeny verifies that a caller holding a
// conditional Deny (e.g. context.via == "https") can NEVER launder it out by
// calling AuthorizeDelegation; only a statically disjoint want condition passes.
func TestP0_1_DelegationCannotLaunderContextDeny(t *testing.T) {
	ctx := context.Background()
	reg := schema.NewRegistry()
	if err := reg.RegisterAction(schema.ActionMeta{Name: "doc.read", Mode: schema.ModeAuthorized}); err != nil {
		t.Fatal(err)
	}

	store := memory.NewStore()
	store.SetPrincipal(spi.PrincipalRecord{ID: "alice", Status: spi.StatusActive})
	store.AddGrant(authz.DefaultTenant, "alice", spi.Grant{
		ID:     "g-allow",
		Source: spi.GrantDirect,
		Rules: []spi.Rule{
			{Effect: spi.EffectAllow, Actions: []string{"doc.read"}, Fields: schema.AllFields()},
			{Effect: spi.EffectDeny, Actions: []string{"doc.read"}, When: []expr.Cond{expr.Eq("context.via", "https")}, Fields: schema.AllFields()},
		},
	})

	eng, err := authz.New(authz.WithRegistry(reg), authz.WithTransactor(store))
	if err != nil {
		t.Fatal(err)
	}
	alice := authz.Subject{ID: "alice"}

	// 1. Unrestricted delegation must be REJECTED (would bypass Deny on https).
	if err := eng.AuthorizeDelegation(ctx, alice, authz.DelegationRequest{
		Rules: []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{"doc.read"}, Fields: schema.AllFields()}},
	}); err == nil {
		t.Fatal("delegation without excluding https must be denied")
	}

	// 2. Delegating with context.via == "https" must be REJECTED.
	if err := eng.AuthorizeDelegation(ctx, alice, authz.DelegationRequest{
		Rules: []spi.Rule{spi.Allow(schema.AllFields(), "doc.read").WithWhen(expr.Eq("context.via", "https"))},
	}); err == nil {
		t.Fatal("delegation for denied context.via=https must be denied")
	}

	// 3. Delegating with statically disjoint context.via == "unix" must SUCCEED.
	if err := eng.AuthorizeDelegation(ctx, alice, authz.DelegationRequest{
		Rules: []spi.Rule{spi.Allow(schema.AllFields(), "doc.read").WithWhen(expr.Eq("context.via", "unix"))},
	}); err != nil {
		t.Fatalf("statically disjoint context.via=unix should succeed: %v", err)
	}

	// 4. Delegating with statically disjoint context.via != "https" must SUCCEED.
	if err := eng.AuthorizeDelegation(ctx, alice, authz.DelegationRequest{
		Rules: []spi.Rule{spi.Allow(schema.AllFields(), "doc.read").WithWhen(expr.Ne("context.via", "https"))},
	}); err != nil {
		t.Fatalf("statically disjoint context.via!=https should succeed: %v", err)
	}
}

// TestP0_2_DelegationScopeEnforcementTreeAndMatrix verifies scope monotonicity,
// inheritance bounds, local Deny overlap detection, and org membership grants.
func TestP0_2_DelegationScopeEnforcementTreeAndMatrix(t *testing.T) {
	ctx := context.Background()
	reg := schema.NewRegistry()
	if err := reg.RegisterAction(schema.ActionMeta{Name: "doc.read", Mode: schema.ModeAuthorized}); err != nil {
		t.Fatal(err)
	}

	org := scope.Ref{Kind: "org", ID: "acme"}
	engDept := scope.Ref{Kind: "dept", ID: "eng"}
	hrDept := scope.Ref{Kind: "dept", ID: "hr"}
	infra := scope.Ref{Kind: "team", ID: "infra"}

	tree := scope.NewStaticTree().
		SetParent(authz.DefaultTenant, engDept, org).
		SetParent(authz.DefaultTenant, hrDept, org).
		SetParent(authz.DefaultTenant, infra, engDept)

	store := memory.NewStore()
	store.SetPrincipal(spi.PrincipalRecord{ID: "dept-lead", Status: spi.StatusActive})
	store.SetPrincipal(spi.PrincipalRecord{ID: "exact-lead", Status: spi.StatusActive})
	store.SetPrincipal(spi.PrincipalRecord{ID: "org-with-hr-deny", Status: spi.StatusActive})
	store.SetPrincipal(spi.PrincipalRecord{ID: "mem-lead", Status: spi.StatusActive})

	allowRule := []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{"doc.read"}, Fields: schema.AllFields()}}

	// dept-lead: Allow on dept:eng (Downward)
	store.AddGrant(authz.DefaultTenant, "dept-lead", spi.Grant{
		ID:     "g-eng",
		Source: spi.GrantDirect,
		Scopes: []scope.Ref{engDept},
		Rules:  allowRule,
	})
	// exact-lead: Allow on dept:eng (ExactOnly)
	store.AddGrant(authz.DefaultTenant, "exact-lead", spi.Grant{
		ID:          "g-eng-exact",
		Source:      spi.GrantDirect,
		Scopes:      []scope.Ref{engDept},
		Inheritance: scope.InheritExactOnly,
		Rules:       allowRule,
	})
	// org-with-hr-deny: Allow on org:acme (Downward) + Deny on dept:hr (ExactOnly)
	store.AddGrant(authz.DefaultTenant, "org-with-hr-deny", spi.Grant{
		ID:     "g-org-allow",
		Source: spi.GrantDirect,
		Scopes: []scope.Ref{org},
		Rules:  allowRule,
	})
	store.AddGrant(authz.DefaultTenant, "org-with-hr-deny", spi.Grant{
		ID:          "g-hr-deny",
		Source:      spi.GrantDirect,
		Scopes:      []scope.Ref{hrDept},
		Inheritance: scope.InheritExactOnly,
		Rules:       []spi.Rule{{Effect: spi.EffectDeny, Actions: []string{"doc.read"}, Fields: schema.AllFields()}},
	})
	// mem-lead: role via OrgResolver.Memberships at dept:eng
	store.SetRole(authz.DefaultTenant, "reader", allowRule...)
	tree.AddMembership(authz.DefaultTenant, "mem-lead", scope.Membership{
		At:    engDept,
		Roles: []string{"reader"},
	})

	eng, err := authz.New(
		authz.WithRegistry(reg),
		authz.WithTransactor(store),
		authz.WithOrgResolver(tree),
	)
	if err != nil {
		t.Fatal(err)
	}

	// dept-lead checks:
	if err := eng.AuthorizeDelegation(ctx, authz.Subject{ID: "dept-lead"}, authz.DelegationRequest{
		Rules: allowRule,
	}); err == nil {
		t.Fatal("scoped dept grant must NOT delegate global (unscoped) grant")
	}
	if err := eng.AuthorizeDelegation(ctx, authz.Subject{ID: "dept-lead"}, authz.DelegationRequest{
		Rules: allowRule, Scopes: []scope.Ref{org},
	}); err == nil {
		t.Fatal("dept:eng must NOT delegate ancestor org:acme")
	}
	if err := eng.AuthorizeDelegation(ctx, authz.Subject{ID: "dept-lead"}, authz.DelegationRequest{
		Rules: allowRule, Scopes: []scope.Ref{hrDept},
	}); err == nil {
		t.Fatal("dept:eng must NOT delegate sibling dept:hr")
	}
	if err := eng.AuthorizeDelegation(ctx, authz.Subject{ID: "dept-lead"}, authz.DelegationRequest{
		Rules: allowRule, Scopes: []scope.Ref{infra},
	}); err != nil {
		t.Fatalf("dept:eng (Downward) must cover descendant team:infra: %v", err)
	}
	if err := eng.AuthorizeDelegation(ctx, authz.Subject{ID: "dept-lead"}, authz.DelegationRequest{
		Rules: allowRule, Scopes: []scope.Ref{{Kind: "bad:kind", ID: "1"}},
	}); err == nil {
		t.Fatal("invalid scope ref must be rejected")
	}

	// exact-lead checks:
	if err := eng.AuthorizeDelegation(ctx, authz.Subject{ID: "exact-lead"}, authz.DelegationRequest{
		Rules: allowRule, Scopes: []scope.Ref{engDept}, Inheritance: scope.InheritDownward,
	}); err == nil {
		t.Fatal("InheritExactOnly grant must NOT delegate InheritDownward")
	}
	if err := eng.AuthorizeDelegation(ctx, authz.Subject{ID: "exact-lead"}, authz.DelegationRequest{
		Rules: allowRule, Scopes: []scope.Ref{engDept}, Inheritance: scope.InheritExactOnly,
	}); err != nil {
		t.Fatalf("InheritExactOnly grant must delegate same InheritExactOnly scope: %v", err)
	}

	// org-with-hr-deny checks:
	if err := eng.AuthorizeDelegation(ctx, authz.Subject{ID: "org-with-hr-deny"}, authz.DelegationRequest{
		Rules: allowRule, Scopes: []scope.Ref{org}, Inheritance: scope.InheritDownward,
	}); err == nil {
		t.Fatal("descendant Deny on dept:hr must block Downward delegation of org:acme")
	}
	if err := eng.AuthorizeDelegation(ctx, authz.Subject{ID: "org-with-hr-deny"}, authz.DelegationRequest{
		Rules: allowRule, Scopes: []scope.Ref{engDept},
	}); err != nil {
		t.Fatalf("disjoint branch dept:eng should NOT be blocked by dept:hr Deny: %v", err)
	}
	if err := eng.AuthorizeDelegation(ctx, authz.Subject{ID: "org-with-hr-deny"}, authz.DelegationRequest{
		Rules: allowRule, Scopes: []scope.Ref{org}, Inheritance: scope.InheritExactOnly,
	}); err != nil {
		t.Fatalf("org:acme InheritExactOnly should NOT overlap dept:hr Deny: %v", err)
	}

	// mem-lead checks (OrgResolver.Memberships materialized in delegation):
	if err := eng.AuthorizeDelegation(ctx, authz.Subject{ID: "mem-lead"}, authz.DelegationRequest{
		Rules: allowRule, Scopes: []scope.Ref{infra},
	}); err != nil {
		t.Fatalf("membership role at dept:eng must cover team:infra delegation: %v", err)
	}
	if err := eng.AuthorizeDelegation(ctx, authz.Subject{ID: "mem-lead"}, authz.DelegationRequest{
		Rules: allowRule,
	}); err == nil {
		t.Fatal("membership role at dept:eng must NOT cover global delegation")
	}

	// Matrix (multi-parent DAG) check: team:shared has parents dept:eng and proj:phoenix.
	proj := scope.Ref{Kind: "proj", ID: "phoenix"}
	shared := scope.Ref{Kind: "team", ID: "shared"}
	matrix := scope.NewStaticMatrix().
		AddParent(authz.DefaultTenant, engDept, org).
		AddParent(authz.DefaultTenant, proj, org).
		AddParent(authz.DefaultTenant, shared, engDept).
		AddParent(authz.DefaultTenant, shared, proj)

	mStore := memory.NewStore()
	mStore.SetPrincipal(spi.PrincipalRecord{ID: "mat-lead", Status: spi.StatusActive})
	mStore.AddGrant(authz.DefaultTenant, "mat-lead", spi.Grant{
		ID:     "g-m-allow",
		Source: spi.GrantDirect,
		Scopes: []scope.Ref{org},
		Rules:  allowRule,
	})
	mStore.AddGrant(authz.DefaultTenant, "mat-lead", spi.Grant{
		ID:     "g-m-deny",
		Source: spi.GrantDirect,
		Scopes: []scope.Ref{shared},
		Rules:  []spi.Rule{{Effect: spi.EffectDeny, Actions: []string{"doc.read"}, Fields: schema.AllFields()}},
	})
	mEng, err := authz.New(
		authz.WithRegistry(reg),
		authz.WithTransactor(mStore),
		authz.WithOrgResolver(matrix),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := mEng.AuthorizeDelegation(ctx, authz.Subject{ID: "mat-lead"}, authz.DelegationRequest{
		Rules: allowRule, Scopes: []scope.Ref{proj},
	}); err == nil {
		t.Fatal("Matrix Deny on shared child team:shared must block Downward delegation of proj:phoenix")
	}

	// Flat (no org hierarchy) exact scope match vs mismatch:
	fStore := memory.NewStore()
	fStore.SetPrincipal(spi.PrincipalRecord{ID: "flat-u", Status: spi.StatusActive})
	fStore.AddGrant(authz.DefaultTenant, "flat-u", spi.Grant{
		ID:     "g-flat",
		Source: spi.GrantDirect,
		Scopes: []scope.Ref{engDept},
		Rules:  allowRule,
	})
	fEng, err := authz.New(authz.WithRegistry(reg), authz.WithTransactor(fStore))
	if err != nil {
		t.Fatal(err)
	}
	if err := fEng.AuthorizeDelegation(ctx, authz.Subject{ID: "flat-u"}, authz.DelegationRequest{
		Rules: allowRule, Scopes: []scope.Ref{engDept},
	}); err != nil {
		t.Fatalf("Flat exact scope match should succeed: %v", err)
	}
	if err := fEng.AuthorizeDelegation(ctx, authz.Subject{ID: "flat-u"}, authz.DelegationRequest{
		Rules: allowRule, Scopes: []scope.Ref{infra},
	}); err == nil {
		t.Fatal("Flat without hierarchy must fail-closed on non-identical scope")
	}
}

// TestP1_2_MembershipAttrsAndTypedIntBoolEval verifies Membership.Attrs fallback
// precedence and full end-to-end KindInt / KindBool evaluation and delegation.
func TestP1_2_MembershipAttrsAndTypedIntBoolEval(t *testing.T) {
	ctx := context.Background()
	reg := schema.NewRegistry()
	if err := reg.RegisterAction(schema.ActionMeta{Name: "doc.edit", Mode: schema.ModeAuthorized}); err != nil {
		t.Fatal(err)
	}

	kindResolver := func(ref string) (expr.Kind, bool) {
		switch ref {
		case "subject.mfa_verified", "resource.archived", "context.emergency":
			return expr.KindBool, true
		case "subject.clearance_level", "resource.level", "context.risk_score":
			return expr.KindInt, true
		default:
			return expr.KindInvalid, false
		}
	}
	checkOpts := expr.CheckOptions{KindResolver: kindResolver}

	org := scope.Ref{Kind: "org", ID: "acme"}
	engDept := scope.Ref{Kind: "dept", ID: "eng"}
	hrDept := scope.Ref{Kind: "dept", ID: "hr"}
	infra := scope.Ref{Kind: "team", ID: "infra"}
	tree := scope.NewStaticTree().
		SetParent(authz.DefaultTenant, engDept, org).
		SetParent(authz.DefaultTenant, hrDept, org).
		SetParent(authz.DefaultTenant, infra, engDept).
		AddMembership(authz.DefaultTenant, "alice", scope.Membership{
			At:    engDept,
			Attrs: map[string]string{"clearance": "secret", "tier": "staff"},
		})

	store := memory.NewStore()
	store.SetPrincipal(spi.PrincipalRecord{
		ID:        "alice",
		Status:    spi.StatusActive,
		Attrs:     map[string]string{"tier": "principal"}, // overrides membership "staff"
		IntAttrs:  map[string]int64{"clearance_level": 4},
		BoolAttrs: map[string]bool{"mfa_verified": true},
	})
	conds := []expr.Cond{
		expr.Eq("subject.clearance", "secret"),
		expr.Eq("subject.tier", "principal"),
		expr.BoolAttr("subject.mfa_verified").Eq(true),
		expr.IntAttr("subject.clearance_level").Ge(3),
		expr.IntAttr("resource.level").Le(3),
		expr.BoolAttr("resource.archived").Eq(false),
		expr.IntAttr("context.risk_score").Lt(50),
		expr.BoolAttr("context.emergency").Eq(false),
	}
	for _, c := range conds {
		if err := expr.CheckWith(c, checkOpts); err != nil {
			t.Fatalf("CheckWith failed for %+v: %v", c, err)
		}
	}
	store.AddGrant(authz.DefaultTenant, "alice", spi.Grant{
		ID:     "g-typed",
		Source: spi.GrantDirect,
		Rules: []spi.Rule{
			spi.Allow(schema.AllFields(), "doc.edit").WithWhen(conds...),
		},
	})

	eng, err := authz.New(
		authz.WithRegistry(reg),
		authz.WithTransactor(store),
		authz.WithOrgResolver(tree),
		authz.WithCheckOptions(checkOpts),
	)
	if err != nil {
		t.Fatal(err)
	}

	snap := eng.Snapshot(ctx, authz.Subject{ID: "alice"})

	// 1. All typed attributes & membership attrs satisfied -> Allowed.
	reqOK := authz.Request{
		Action: "doc.edit",
		Resource: authz.Resource{
			Type:      "doc",
			ID:        "d1",
			Scopes: []scope.Ref{infra},
			State: authz.State{
				IntAttrs:  map[string]int64{"level": 2},
				BoolAttrs: map[string]bool{"archived": false},
			},
		},
		Context: authz.Context{
			IntAttrs:  map[string]int64{"risk_score": 10},
			BoolAttrs: map[string]bool{"emergency": false},
		},
	}
	if dec, trace := snap.Explain(ctx, reqOK); !dec.Allowed || !trace.Allowed {
		t.Fatalf("expected allowed, got dec=%+v trace=%+v", dec, trace)
	}

	// 2. Resource in dept:hr -> membership at dept:eng does NOT apply -> clearance missing -> Denied.
	reqWrongScope := reqOK
	reqWrongScope.Resource.Scopes = []scope.Ref{hrDept}
	if dec := snap.Decide(ctx, reqWrongScope); dec.Allowed {
		t.Fatal("membership attrs from dept:eng must not leak into dept:hr")
	}

	// 3. Missing BoolAttr -> Kleene-K3 TriUnknown -> Denied.
	reqMissingBool := reqOK
	reqMissingBool.Context.BoolAttrs = nil
	if dec := snap.Decide(ctx, reqMissingBool); dec.Allowed {
		t.Fatal("missing context.emergency bool must evaluate to TriUnknown and deny")
	}

	// 4. Multi-state IntAttrs: state 0 has level=2 (ok), state 1 has level=5 (>3) -> Universal quantifier denies.
	reqMultiInt := reqOK
	reqMultiInt.Resource.State = authz.State{}
	reqMultiInt.Resource.States = []authz.State{
		{IntAttrs: map[string]int64{"level": 2}, BoolAttrs: map[string]bool{"archived": false}},
		{IntAttrs: map[string]int64{"level": 5}, BoolAttrs: map[string]bool{"archived": false}},
	}
	if dec := snap.Decide(ctx, reqMultiInt); dec.Allowed {
		t.Fatal("Allow must reject when any state in States violates resource.level <= 3")
	}

	// 5. Multi-state BoolAttrs: state 0 archived=false, state 1 archived=true -> Universal quantifier denies.
	reqMultiBool := reqOK
	reqMultiBool.Resource.State = authz.State{}
	reqMultiBool.Resource.States = []authz.State{
		{IntAttrs: map[string]int64{"level": 2}, BoolAttrs: map[string]bool{"archived": false}},
		{IntAttrs: map[string]int64{"level": 2}, BoolAttrs: map[string]bool{"archived": true}},
	}
	if dec := snap.Decide(ctx, reqMultiBool); dec.Allowed {
		t.Fatal("Allow must reject when any state in States violates resource.archived == false")
	}

	// 6. Delegation with KindBool & KindInt CondCovers:
	if err := eng.AuthorizeDelegation(ctx, authz.Subject{ID: "alice"}, authz.DelegationRequest{
		Rules: []spi.Rule{{
			Effect:  spi.EffectAllow,
			Actions: []string{"doc.edit"},
			Fields:  schema.AllFields(),
			When: []expr.Cond{
				expr.Eq("subject.clearance", "secret"),
				expr.Eq("subject.tier", "principal"),
				expr.BoolAttr("subject.mfa_verified").Ne(false),
				expr.IntAttr("subject.clearance_level").Ge(4),
				expr.IntAttr("resource.level").Le(2),
				expr.BoolAttr("resource.archived").Eq(false),
				expr.IntAttr("context.risk_score").Lt(20),
				expr.BoolAttr("context.emergency").Eq(false),
			},
		}},
	}); err != nil {
		t.Fatalf("narrowed typed delegation should succeed: %v", err)
	}
}

// TestP1_3_AttrSetsOverrideTopLevelResourceFields verifies that AttrSets[i]
// takes precedence over top-level Resource.{Owner,ID,Type} during multi-state evaluation.
func TestP1_3_AttrSetsOverrideTopLevelResourceFields(t *testing.T) {
	ctx := context.Background()
	reg := schema.NewRegistry()
	reg.MustRegisterAction(schema.ActionMeta{Name: "doc.transfer", Mode: schema.ModeAuthorized})
	reg.MustRegisterAction(schema.ActionMeta{Name: "doc.delete", Mode: schema.ModeAuthorized})

	store := memory.NewStore()
	store.SetPrincipal(spi.PrincipalRecord{ID: "alice", Status: spi.StatusActive})
	store.AddGrant(authz.DefaultTenant, "alice", spi.Grant{
		ID:     "g-owner",
		Source: spi.GrantDirect,
		Rules: []spi.Rule{
			spi.Allow(schema.AllFields(), "doc.transfer").WithWhen(expr.EqRef("resource.owner", "subject.id")),
			spi.Allow(schema.AllFields(), "doc.delete"),
			spi.Deny("doc.delete").WithWhen(expr.Eq("resource.owner", "bob")),
		},
	})

	eng, err := authz.New(authz.WithRegistry(reg), authz.WithTransactor(store))
	if err != nil {
		t.Fatal(err)
	}
	snap := eng.Snapshot(ctx, authz.Subject{ID: "alice"})

	transferRes := authz.Resource{
		Type:  "doc",
		ID:    "d1",
		Owner: "alice", // top-level is alice, but States[1] transfers to bob!
		States: []authz.State{
			{Attrs: map[string]string{"owner": "alice", "id": "d1", "type": "doc"}},
			{Attrs: map[string]string{"owner": "bob", "id": "d2", "type": "secret"}},
		},
	}

	// Universal quantifier: AttrSets[1].owner == "bob" != "alice" -> MUST DENY.
	if dec := snap.Decide(ctx, authz.Request{Action: "doc.transfer", Resource: transferRes}); dec.Allowed {
		t.Fatal("AttrSets[1].owner=bob must NOT be shadowed by top-level Resource.Owner=alice")
	}

	// Existential quantifier for Deny: AttrSets[1].owner == "bob" -> MUST EXPLICIT DENY.
	if dec := snap.Decide(ctx, authz.Request{Action: "doc.delete", Resource: transferRes}); dec.Allowed || dec.Reason != audit.ReasonExplicitDeny {
		t.Fatalf("expected explicit deny on AttrSets[1].owner=bob, got %+v", dec)
	}
}

// TestP1_4_StillValidWithoutRevisionStoreFailsClosed verifies that when an Engine
// has neither Transactor nor RevisionStore, StillValid disables the O(1) fast path
// and immediately reflects PolicyStore changes instead of hitting 0 == 0 forever.
func TestP1_4_StillValidWithoutRevisionStoreFailsClosed(t *testing.T) {
	ctx := context.Background()
	reg := schema.NewRegistry()
	if err := reg.RegisterAction(schema.ActionMeta{Name: "doc.read", Mode: schema.ModeAuthorized}); err != nil {
		t.Fatal(err)
	}

	store := memory.NewStore()
	store.SetPrincipal(spi.PrincipalRecord{ID: "alice", Status: spi.StatusActive})
	store.AddGrant(authz.DefaultTenant, "alice", spi.Grant{
		ID:     "g1",
		Source: spi.GrantDirect,
		Rules:  []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{"doc.read"}, Fields: schema.AllFields()}},
	})

	// Configure ONLY PolicyStore (no Transactor, no RevisionStore).
	eng, err := authz.New(
		authz.WithRegistry(reg),
		authz.WithPolicyStore(store),
	)
	if err != nil {
		t.Fatal(err)
	}

	req := authz.Request{Action: "doc.read", Resource: authz.NamedResource("doc", "1")}
	snap := eng.Snapshot(ctx, authz.Subject{ID: "alice"})
	if dec := snap.Decide(ctx, req); !dec.Allowed {
		t.Fatalf("expected initial allow, got %+v", dec)
	}

	// Revoke Alice's grant in the store.
	store.ClearGrants(authz.DefaultTenant, "alice")

	ok, fresh, dec := eng.StillValid(ctx, snap, req)
	if ok || dec.Allowed || fresh == snap {
		t.Fatalf("StillValid without RevisionStore must rebuild snapshot and deny revoked grant; got ok=%v sameSnap=%v dec=%+v", ok, fresh == snap, dec)
	}
}
