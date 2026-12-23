package authz_test

import (
	"context"
	"fmt"

	"github.com/A1rcreach/air-kit/go/authz"
	"github.com/A1rcreach/air-kit/go/authz/memory"
	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/scope"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

func Example_singleTenantMinimal() {
	reg := schema.NewRegistry().
		MustRegisterAction(schema.ActionMeta{
			Name:   "project.read",
			Mode:   schema.ModeAuthorized,
			Effect: schema.EffectRead,
		})

	store := memory.NewStore().
		SetPrincipal(spi.PrincipalRecord{ID: "alice"}).
		AddGrant("", "alice", spi.DirectGrant("g1",
			spi.Allow(schema.AllFields(), "project.read").WithWhen(expr.Attr("resource.env").Eq("prod")),
		))

	eng, _ := authz.New(
		authz.WithRegistry(reg),
		authz.WithTransactor(store),
	)

	dec := eng.Decide(context.Background(), authz.Subject{ID: "alice"}, authz.Request{
		Action: "project.read",
		Resource: authz.Resource{
			Type:     "project",
			ID:       "p1",
			State: authz.State{Attrs: map[string]string{"env": "prod"}},
		},
	})
	fmt.Println(dec.Allowed, dec.Reason)
	// Output: true allowed
}

func Example_multiTenantTreeOrganization() {
	reg := schema.NewRegistry().
		MustRegisterAction(schema.ActionMeta{
			Name:   "repo.deploy",
			Mode:   schema.ModeAuthorized,
			Effect: schema.EffectWrite,
		})

	org := scope.Ref{Kind: "org", ID: "acme"}
	dept := scope.Ref{Kind: "dept", ID: "eng"}
	team := scope.Ref{Kind: "team", ID: "platform"}

	tree := scope.NewStaticTree().
		SetParent("acme", dept, org).
		SetParent("acme", team, dept).
		AddMembership("acme", "alice", scope.Membership{
			At:          dept,
			Roles:       []string{"deployer"},
			Inheritance: scope.InheritDownward,
		})

	store := memory.NewStore().
		SetPrincipal(spi.PrincipalRecord{ID: "alice", Tenant: "acme"}).
		SetRole("acme", "deployer", spi.Allow(schema.AllFields(), "repo.deploy"))

	eng, _ := authz.New(
		authz.WithMultiTenant(),
		authz.WithRegistry(reg),
		authz.WithTransactor(store),
		authz.WithOrgResolver(tree),
	)

	sameTenant := eng.Decide(context.Background(), authz.Subject{ID: "alice", Tenant: "acme"}, authz.Request{
		Action:   "repo.deploy",
		Resource: authz.Resource{Type: "repo", ID: "api", Tenant: "acme", Scopes: []scope.Ref{team}},
	})
	otherTenant := eng.Decide(context.Background(), authz.Subject{ID: "alice", Tenant: "acme"}, authz.Request{
		Action:   "repo.deploy",
		Resource: authz.Resource{Type: "repo", ID: "api", Tenant: "other", Scopes: []scope.Ref{team}},
	})
	fmt.Println(sameTenant.Allowed, otherTenant.Allowed, otherTenant.Reason)
	// Output: true false cross_tenant_denied
}

func Example_matrixOrganizationDAG() {
	reg := schema.NewRegistry().
		MustRegisterAction(schema.ActionMeta{
			Name:   "dataset.read",
			Mode:   schema.ModeAuthorized,
			Effect: schema.EffectRead,
		})

	engDept := scope.Ref{Kind: "dept", ID: "eng"}
	secDept := scope.Ref{Kind: "dept", ID: "security"}
	shared := scope.Ref{Kind: "project", ID: "shared-ml"}

	matrix := scope.NewStaticMatrix().
		AddParent("corp", shared, engDept).
		AddParent("corp", shared, secDept).
		AddMembership("corp", "carol", scope.Membership{
			At:    secDept,
			Roles: []string{"auditor"},
		})

	store := memory.NewStore().
		SetPrincipal(spi.PrincipalRecord{ID: "carol", Tenant: "corp"}).
		SetRole("corp", "auditor", spi.Allow(schema.AllFields(), "dataset.read"))

	eng, _ := authz.New(
		authz.WithMultiTenant(),
		authz.WithRegistry(reg),
		authz.WithTransactor(store),
		authz.WithOrgResolver(matrix),
	)

	dec := eng.Decide(context.Background(), authz.Subject{ID: "carol", Tenant: "corp"}, authz.Request{
		Action:   "dataset.read",
		Resource: authz.Resource{Type: "dataset", ID: "logs", Tenant: "corp", Scopes: []scope.Ref{shared}},
	})
	fmt.Println(dec.Allowed, dec.Reason)
	// Output: true allowed
}
