package authz_test

import (
	"context"
	"fmt"
	"math/rand"
	"testing"

	"github.com/A1rcreach/air-kit/go/authz"
	"github.com/A1rcreach/air-kit/go/authz/authztest"
	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/scope"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

// TestDifferentialInvariantsMatrix runs 640 deterministic randomized scenarios
// across SingleTenant & MultiTenant, Flat/Tree/Matrix scopes, Roles, Direct &
// Platform Grants, Multi-AttrSets, AllowedRelations, Attenuations, FieldSets,
// and Collection mode, asserting strict equivalence between:
//   - Snapshot.Decide vs Snapshot.Explain
//   - Snapshot.DecideBatch vs item-by-item Snapshot.Decide
//   - authz.Filter / authz.FilterWithDecisions vs item-by-item Snapshot.Decide
func TestDifferentialInvariantsMatrix(t *testing.T) {
	ctx := context.Background()
	reg := buildSecurityRegistry()

	store := authztest.NewMemoryStore()
	rels := authztest.NewMemoryRelations()
	tree := scope.NewStaticTree()
	matrix := scope.NewStaticMatrix()

	tenants := []string{"acme", "globex"}
	envs := []string{"dev", "staging", "prod", "restricted"}
	actions := []string{"auth.login", "account.me", "system.gc", "doc.list", "doc.read", "doc.write", "doc.purge", "unknown.act"}

	for _, ten := range tenants {
		tree.SetParent(ten, scope.Ref{Kind: "team", ID: "infra"}, scope.Ref{Kind: "dept", ID: "eng"})
		tree.SetParent(ten, scope.Ref{Kind: "dept", ID: "eng"}, scope.Ref{Kind: "org", ID: ten})
		matrix.AddParent(ten, scope.Ref{Kind: "proj", ID: "shared"}, scope.Ref{Kind: "team", ID: "infra"})
		matrix.AddParent(ten, scope.Ref{Kind: "proj", ID: "shared"}, scope.Ref{Kind: "dept", ID: "sec"})

		store.SetRole(ten, "reader", spi.Rule{
			Effect:  spi.EffectAllow,
			Actions: []string{"doc.read", "doc.list"},
			When:    []expr.Cond{expr.In("resource.env", "dev", "staging", "prod")},
			Fields:  schema.SomeFields("id", "title"),
		})
		store.SetRole(ten, "writer", spi.Rule{
			Effect:  spi.EffectAllow,
			Actions: []string{"doc.write"},
			When:    []expr.Cond{expr.Eq("resource.env", "dev")},
		})

		// Alice: active, scoped role + conditional deny on restricted.
		store.SetPrincipal(spi.PrincipalRecord{ID: "alice", Tenant: ten, Status: spi.StatusActive, Groups: []string{"eng"}})
		store.AddGrant(ten, "alice", authztest.RoleGrant("g-role-"+ten, "reader"))
		store.AddGrant(ten, "alice", authztest.DirectGrant("g-deny-"+ten,
			authztest.DenyRuleWhen([]string{"doc.*"}, expr.Eq("resource.env", "restricted")),
		))
		tree.AddMembership(ten, "alice", scope.Membership{
			At:    scope.Ref{Kind: "dept", ID: "eng"},
			Roles: []string{"writer"},
		})
		matrix.AddMembership(ten, "alice", scope.Membership{
			At:    scope.Ref{Kind: "dept", ID: "sec"},
			Roles: []string{"writer"},
		})

		// Ops: platform grant across tenants.
		store.SetPrincipal(spi.PrincipalRecord{ID: "ops", Tenant: ten, Status: spi.StatusActive})
		store.AddGrant(ten, "ops", authztest.PlatformGrant("g-plat-"+ten, spi.Rule{
			Effect:  spi.EffectAllow,
			Actions: []string{"doc.read"},
			Fields:  schema.SomeFields("id", "title", "body"),
		}))

		// Owner relation on doc-1.
		rels.Add(ten, "alice", "editor", "doc", "d1")
	}

	engFlat, _ := authz.New(authz.WithMultiTenant(), authz.WithRegistry(reg), authz.WithTransactor(store), authz.WithRelationResolver(rels), authz.WithInternalPrincipal("gc", "system.gc"))
	engTree, _ := authz.New(authz.WithMultiTenant(), authz.WithRegistry(reg), authz.WithTransactor(store), authz.WithOrgResolver(tree), authz.WithRelationResolver(rels), authz.WithInternalPrincipal("gc", "system.gc"))
	engMat, _ := authz.New(authz.WithMultiTenant(), authz.WithRegistry(reg), authz.WithTransactor(store), authz.WithOrgResolver(matrix), authz.WithRelationResolver(rels), authz.WithInternalPrincipal("gc", "system.gc"))
	engines := []*authz.Engine{engFlat, engTree, engMat}

	fNarrow := schema.SomeFields("id", "body")
	subjects := []authz.Subject{
		{ID: "alice", Tenant: "acme"},
		{ID: "alice", Tenant: "acme", Attenuations: []spi.Attenuation{{Name: "tok", Actions: []string{"doc.*"}, Fields: &fNarrow}}},
		{ID: "ops", Tenant: "acme"},
		{ID: "alice", Tenant: "globex"},
		{ID: "alice", Tenant: ""},
		{ID: ""},
		{Internal: "gc"},
	}
	scopeOptions := [][]scope.Ref{
		nil,
		{{Kind: "team", ID: "infra"}},
		{{Kind: "proj", ID: "shared"}},
		{{Kind: "dept", ID: "other"}},
	}

	rng := rand.New(rand.NewSource(20261222))
	const scenarios = 640

	for i := range scenarios {
		eng := engines[i%len(engines)]
		subj := subjects[rng.Intn(len(subjects))]
		snap := eng.Snapshot(ctx, subj)

		// Build a batch of 6 randomized requests for this snapshot.
		reqs := make([]authz.Request, 6)
		for j := range reqs {
			act := actions[rng.Intn(len(actions))]
			targetTenant := tenants[rng.Intn(len(tenants))]
			nSets := rng.Intn(3)
			var attrSets []map[string]string
			for range nSets {
				attrSets = append(attrSets, map[string]string{"env": envs[rng.Intn(len(envs))]})
			}
			owner := ""
			if rng.Intn(3) == 0 {
				owner = "alice"
			}
			reqs[j] = authz.Request{
				Action:     act,
				Collection: act == "doc.list" || rng.Intn(6) == 0,
				Resource: authz.Resource{
					Type:     "doc",
					ID:       fmt.Sprintf("d%d", rng.Intn(3)+1),
					Tenant:   targetTenant,
					Owner:    owner,
					Scopes:   scopeOptions[rng.Intn(len(scopeOptions))],
					AttrSets: attrSets,
				},
			}
		}

		// 1. Decide vs Explain strict equivalence.
		singles := make([]authz.Decision, len(reqs))
		for j, req := range reqs {
			d := snap.Decide(ctx, req)
			e, tr := snap.Explain(ctx, req)
			if d.Allowed != e.Allowed || d.Reason != e.Reason || !d.Fields.Equal(e.Fields) ||
				d.GrantID != e.GrantID || d.RuleIndex != e.RuleIndex || d.Revision != e.Revision ||
				d.NextTransitionAt != e.NextTransitionAt {
				t.Fatalf("scenario %d req %d: Decide != Explain: Decide=%+v Explain=%+v", i, j, d, e)
			}
			if tr.Allowed != e.Allowed || tr.Reason != e.Reason {
				t.Fatalf("scenario %d req %d: Explain trace outcome != Decision", i, j)
			}
			singles[j] = d
		}

		// 2. DecideBatch vs Decide strict equivalence.
		batch := snap.DecideBatch(ctx, reqs)
		if len(batch) != len(singles) {
			t.Fatalf("scenario %d: DecideBatch len %d != %d", i, len(batch), len(singles))
		}
		for j := range batch {
			if batch[j].Allowed != singles[j].Allowed || batch[j].Reason != singles[j].Reason || !batch[j].Fields.Equal(singles[j].Fields) {
				t.Fatalf("scenario %d req %d: DecideBatch != Decide", i, j)
			}
		}

		// 3. Filter & FilterWithDecisions vs Decide strict equivalence.
		indices := []int{0, 1, 2, 3, 4, 5}
		kept := authz.Filter(ctx, snap, indices, func(idx int) authz.Request { return reqs[idx] })
		kept2, decs2 := authz.FilterWithDecisions(ctx, snap, indices, func(idx int) authz.Request { return reqs[idx] })

		var wantKept []int
		for j, d := range singles {
			if d.Allowed {
				wantKept = append(wantKept, j)
			}
		}
		if len(kept) != len(wantKept) || len(kept2) != len(wantKept) {
			t.Fatalf("scenario %d: Filter len=%d FilterWithDecisions len=%d want=%d", i, len(kept), len(kept2), len(wantKept))
		}
		for k, idx := range wantKept {
			if kept[k] != idx || kept2[k] != idx || !decs2[k].Fields.Equal(singles[idx].Fields) {
				t.Fatalf("scenario %d item %d: Filter mismatch", i, k)
			}
		}
	}
}
