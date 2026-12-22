package authz

import (
	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/scope"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

type config struct {
	tenantMode         TenantMode
	registry           *schema.Registry
	transactor         spi.Transactor
	policyStore        spi.PolicyStore
	principals         spi.PrincipalProvider
	revisions          spi.RevisionStore
	orgResolver        scope.OrgResolver
	relResolver        spi.RelationResolver
	clock              spi.Clock
	checkOpts          expr.CheckOptions
	internalPrincipals map[string]map[string]struct{}
}

// Option configures an Engine.
type Option func(*config)

// WithSingleTenant configures the engine for single-tenant mode (default).
// Callers may omit Tenant on principals, resources, and grants.
func WithSingleTenant() Option {
	return func(c *config) { c.tenantMode = SingleTenant }
}

// WithMultiTenant enables strict multi-tenant isolation.
// Every authenticated principal must carry a non-empty Tenant, revisions are
// tracked per tenant, and cross-tenant requests are hard-denied unless covered
// by an explicit Platform grant.
func WithMultiTenant() Option {
	return func(c *config) { c.tenantMode = MultiTenant }
}

// WithRegistry sets the static action and resource schema registry (required).
func WithRegistry(reg *schema.Registry) Option {
	return func(c *config) { c.registry = reg }
}

// WithTransactor configures a transactional ReadView provider so Snapshot reads
// revision, principal, grants, and role versions in a single consistent transaction.
func WithTransactor(tx spi.Transactor) Option {
	return func(c *config) { c.transactor = tx }
}

// WithPolicyStore sets the PolicyStore when not using a unified Transactor.
func WithPolicyStore(s spi.PolicyStore) Option {
	return func(c *config) { c.policyStore = s }
}

// WithPrincipalProvider sets the PrincipalProvider when not using a unified Transactor.
func WithPrincipalProvider(p spi.PrincipalProvider) Option {
	return func(c *config) { c.principals = p }
}

// WithRevisionStore sets the RevisionStore when not using a unified Transactor.
func WithRevisionStore(r spi.RevisionStore) Option {
	return func(c *config) { c.revisions = r }
}

// WithOrgResolver plugs in a custom or built-in (Flat, Tree, Matrix) organization
// hierarchy resolver. Defaults to scope.Flat().
func WithOrgResolver(r scope.OrgResolver) Option {
	return func(c *config) { c.orgResolver = r }
}

// WithRelationResolver plugs in an optional Zanzibar/ReBAC-style relation resolver.
func WithRelationResolver(r spi.RelationResolver) Option {
	return func(c *config) { c.relResolver = r }
}

// WithClock overrides the clock used for grant validity and StillValid checks.
// Defaults to spi.SystemClock{}.
func WithClock(clk spi.Clock) Option {
	return func(c *config) { c.clock = clk }
}

// WithCheckOptions configures condition AST validation and opaque-ref guards.
func WithCheckOptions(opts expr.CheckOptions) Option {
	return func(c *config) { c.checkOpts = opts }
}

// WithInternalPrincipal registers an internal background principal permitted to
// execute the named ModeInternal actions.
func WithInternalPrincipal(principal string, actions ...string) Option {
	return func(c *config) {
		if principal == "" || len(actions) == 0 {
			return
		}
		if c.internalPrincipals == nil {
			c.internalPrincipals = make(map[string]map[string]struct{})
		}
		m, ok := c.internalPrincipals[principal]
		if !ok {
			m = make(map[string]struct{}, len(actions))
			c.internalPrincipals[principal] = m
		}
		for _, act := range actions {
			if act != "" {
				m[act] = struct{}{}
			}
		}
	}
}
