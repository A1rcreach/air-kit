package authz

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/A1rcreach/air-kit/go/authz/audit"
	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/scope"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

// Engine is the Policy Decision Point (PDP) facade. It is safe for concurrent
// use by multiple goroutines after construction.
type Engine struct {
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

// New validates options and constructs a new Engine.
func New(opts ...Option) (*Engine, error) {
	cfg := config{
		tenantMode:  SingleTenant,
		orgResolver: scope.Flat(),
		clock:       spi.SystemClock{},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.registry == nil {
		return nil, fmt.Errorf("authz: WithRegistry is required")
	}
	if err := cfg.registry.Validate(); err != nil {
		return nil, fmt.Errorf("authz: invalid registry: %w", err)
	}
	if cfg.transactor == nil && cfg.policyStore == nil {
		return nil, fmt.Errorf("authz: either WithTransactor or WithPolicyStore is required")
	}
	if cfg.transactor != nil && (cfg.policyStore != nil || cfg.principals != nil || cfg.revisions != nil) {
		return nil, fmt.Errorf("authz: WithTransactor cannot be combined with WithPolicyStore, WithPrincipalProvider, or WithRevisionStore")
	}
	return &Engine{
		tenantMode:         cfg.tenantMode,
		registry:           cfg.registry,
		transactor:         cfg.transactor,
		policyStore:        cfg.policyStore,
		principals:         cfg.principals,
		revisions:          cfg.revisions,
		orgResolver:        cfg.orgResolver,
		relResolver:        cfg.relResolver,
		clock:              cfg.clock,
		checkOpts:          cfg.checkOpts,
		internalPrincipals: cfg.internalPrincipals,
	}, nil
}

// Registry returns the Engine's static schema registry.
func (e *Engine) Registry() *schema.Registry { return e.registry }

// TenantMode returns SingleTenant or MultiTenant.
func (e *Engine) TenantMode() TenantMode { return e.tenantMode }

func (e *Engine) now() int64 {
	if e.clock != nil {
		return e.clock.Now().Unix()
	}
	return 0
}

func (e *Engine) normalizeTenant(tenant string) (string, bool) {
	if e.tenantMode == SingleTenant {
		if strings.TrimSpace(tenant) == "" {
			return DefaultTenant, true
		}
		return tenant, true
	}
	if strings.TrimSpace(tenant) == "" || strings.ContainsAny(tenant, " \t\n\r") {
		return "", false
	}
	return tenant, true
}

func (e *Engine) readView(ctx context.Context, fn func(spi.ReadView) error) error {
	if e.transactor != nil {
		return e.transactor.Read(ctx, fn)
	}
	return fn(compositeReadView{
		revisions:  e.revisions,
		principals: e.principals,
		policies:   e.policyStore,
	})
}

// Revision returns the current monotonically increasing authorization revision
// for tenant (empty tenant normalizes to DefaultTenant in SingleTenant mode).
func (e *Engine) Revision(ctx context.Context, tenant string) (int64, error) {
	t, ok := e.normalizeTenant(tenant)
	if !ok {
		return 0, fmt.Errorf("authz: tenant is required in multi-tenant mode")
	}
	return e.revision(ctx, t)
}

func (e *Engine) revision(ctx context.Context, tenant string) (int64, error) {
	var rev int64
	err := e.readView(ctx, func(v spi.ReadView) error {
		var rerr error
		rev, rerr = v.Revision(ctx, tenant)
		return rerr
	})
	return rev, err
}

// Snapshot captures an immutable, action-indexed authorization snapshot for
// caller in a single consistent read transaction (when WithTransactor is used).
func (e *Engine) Snapshot(ctx context.Context, caller Subject) *Snapshot {
	evalOpts := expr.EvalOptions{
		KindResolver: e.checkOpts.KindResolver,
		OpaqueRefs:   e.checkOpts.OpaqueRefs,
	}

	// Internal background principal fast path.
	if caller.Internal != "" {
		return &Snapshot{
			caller:          caller,
			tenantMode:      e.tenantMode,
			internal:        caller.Internal,
			internalActions: e.internalPrincipals[caller.Internal],
			registry:        e.registry,
			evalOpts:        evalOpts,
		}
	}

	now := e.now()

	// Anonymous caller (no ID): no store lookup needed.
	if caller.ID == "" {
		tenant, _ := e.normalizeTenant(caller.Tenant)
		return &Snapshot{
			caller:      caller,
			tenant:      tenant,
			tenantMode:  e.tenantMode,
			capturedAt:  now,
			registry:    e.registry,
			orgResolver: e.orgResolver,
			relResolver: e.relResolver,
			evalOpts:    evalOpts,
		}
	}

	// Enforce tenant presence in MultiTenant mode.
	tenant, ok := e.normalizeTenant(caller.Tenant)
	if !ok {
		dec := Decision{
			Reason: audit.ReasonMissingTenant,
			Detail: "tenant is required in multi-tenant mode",
		}
		step := audit.Step{Kind: audit.StepTenant, Code: dec.Reason, Detail: dec.Detail}
		return &Snapshot{
			caller:      caller,
			tenantMode:  e.tenantMode,
			capturedAt:  now,
			refused:     &dec,
			refusedStep: &step,
			registry:    e.registry,
			evalOpts:    evalOpts,
		}
	}

	// Load organizational memberships (zero I/O for scope.Flat()).
	var memberships []scope.Membership
	if e.orgResolver != nil {
		var merr error
		memberships, merr = e.orgResolver.Memberships(ctx, tenant, caller.ID)
		if merr != nil {
			return e.unavailableSnapshot(caller, tenant, now, evalOpts, "org membership lookup failed: "+merr.Error())
		}
	}

	var snap *Snapshot
	err := e.readView(ctx, func(view spi.ReadView) error {
		var lerr error
		snap, lerr = e.loadSnapshotInView(ctx, view, caller, tenant, memberships, now, evalOpts)
		return lerr
	})
	if err != nil {
		return e.unavailableSnapshot(caller, tenant, now, evalOpts, "authorization store unavailable: "+err.Error())
	}
	return snap
}

func (e *Engine) unavailableSnapshot(caller Subject, tenant string, now int64, evalOpts expr.EvalOptions, detail string) *Snapshot {
	dec := Decision{Reason: audit.ReasonAuthzUnavailable, Detail: detail}
	step := audit.Step{Kind: audit.StepSnapshot, Code: dec.Reason, Detail: detail}
	return &Snapshot{
		caller:      caller,
		tenant:      tenant,
		tenantMode:  e.tenantMode,
		capturedAt:  now,
		refused:     &dec,
		refusedStep: &step,
		registry:    e.registry,
		evalOpts:    evalOpts,
	}
}

func (e *Engine) loadSnapshotInView(
	ctx context.Context,
	view spi.ReadView,
	caller Subject,
	tenant string,
	memberships []scope.Membership,
	now int64,
	evalOpts expr.EvalOptions,
) (*Snapshot, error) {
	rev, err := view.Revision(ctx, tenant)
	if err != nil {
		return nil, err
	}

	subj := Subject{
		ID:           caller.ID,
		Tenant:       tenant,
		Groups:       slices.Clone(caller.Groups),
		Attrs:        maps.Clone(caller.Attrs),
		IntAttrs:     maps.Clone(caller.IntAttrs),
		BoolAttrs:    maps.Clone(caller.BoolAttrs),
		BreakGlass:   caller.BreakGlass,
		Attenuations: slices.Clone(caller.Attenuations),
	}

	// Load principal status, groups, and attributes if PrincipalProvider is wired.
	if view != nil {
		rec, perr := view.GetPrincipal(ctx, tenant, caller.ID)
		if perr != nil {
			if errors.Is(perr, spi.ErrNotFound) {
				dec := Decision{
					Reason:   audit.ReasonAccountDeleted,
					Detail:   "principal " + caller.ID + " does not exist",
					Revision: rev,
				}
				step := audit.Step{Kind: audit.StepSnapshot, Code: dec.Reason, Detail: dec.Detail}
				return &Snapshot{
					caller:      caller,
					tenant:      tenant,
					tenantMode:  e.tenantMode,
					revision:    rev,
					capturedAt:  now,
					refused:     &dec,
					refusedStep: &step,
					registry:    e.registry,
					evalOpts:    evalOpts,
				}, nil
			}
			return nil, perr
		}
		switch rec.Status {
		case spi.StatusDisabled:
			dec := Decision{
				Reason:   audit.ReasonAccountDisabled,
				Detail:   "principal " + caller.ID + " is disabled",
				Revision: rev,
			}
			step := audit.Step{Kind: audit.StepSnapshot, Code: dec.Reason, Detail: dec.Detail}
			return &Snapshot{
				caller:      caller,
				tenant:      tenant,
				tenantMode:  e.tenantMode,
				revision:    rev,
				capturedAt:  now,
				refused:     &dec,
				refusedStep: &step,
				registry:    e.registry,
				evalOpts:    evalOpts,
			}, nil
		case spi.StatusDeleted:
			dec := Decision{
				Reason:   audit.ReasonAccountDeleted,
				Detail:   "principal " + caller.ID + " is deleted",
				Revision: rev,
			}
			step := audit.Step{Kind: audit.StepSnapshot, Code: dec.Reason, Detail: dec.Detail}
			return &Snapshot{
				caller:      caller,
				tenant:      tenant,
				tenantMode:  e.tenantMode,
				revision:    rev,
				capturedAt:  now,
				refused:     &dec,
				refusedStep: &step,
				registry:    e.registry,
				evalOpts:    evalOpts,
			}, nil
		}
		if rec.BreakGlass {
			subj.BreakGlass = true
		}
		if len(rec.Groups) > 0 {
			subj.Groups = mergeUniqueStrings(subj.Groups, rec.Groups)
		}
		if len(rec.Attrs) > 0 {
			if subj.Attrs == nil {
				subj.Attrs = make(map[string]string, len(rec.Attrs))
			}
			for k, v := range rec.Attrs {
				if _, exists := subj.Attrs[k]; !exists {
					subj.Attrs[k] = v
				}
			}
		}
		if len(rec.IntAttrs) > 0 {
			if subj.IntAttrs == nil {
				subj.IntAttrs = make(map[string]int64, len(rec.IntAttrs))
			}
			for k, v := range rec.IntAttrs {
				if _, exists := subj.IntAttrs[k]; !exists {
					subj.IntAttrs[k] = v
				}
			}
		}
		if len(rec.BoolAttrs) > 0 {
			if subj.BoolAttrs == nil {
				subj.BoolAttrs = make(map[string]bool, len(rec.BoolAttrs))
			}
			for k, v := range rec.BoolAttrs {
				if _, exists := subj.BoolAttrs[k]; !exists {
					subj.BoolAttrs[k] = v
				}
			}
		}
	}

	// Break-glass principals do not need grant loading.
	if subj.BreakGlass {
		return &Snapshot{
			caller:       caller,
			tenant:       tenant,
			tenantMode:   e.tenantMode,
			subject:      subj,
			revision:     rev,
			capturedAt:   now,
			attenuations: subj.Attenuations,
			usesClock:    grantsUseClock(nil, nil, subj.Attenuations),
			registry:     e.registry,
			orgResolver:  e.orgResolver,
			relResolver:  e.relResolver,
			evalOpts:     evalOpts,
		}, nil
	}

	// Load grants and compute NextTransitionAt.
	held, err := view.GrantsOf(ctx, tenant, caller.ID)
	if err != nil {
		return nil, err
	}

	var nextAt int64
	updateNext := func(ts int64) {
		if ts > now && (nextAt == 0 || ts < nextAt) {
			nextAt = ts
		}
	}

	var activeRoles []string
	var activeGrants []spi.Grant
	// pendingGrants holds grants that are not active now but become active at a
	// future NotBefore. They never take part in current decisions; they are kept
	// only so per-decision validity can see authorizations that start later.
	var pendingGrants []spi.Grant
	var roleNames []string
	for _, g := range held {
		if e.tenantMode == MultiTenant && g.Tenant != "" && g.Tenant != tenant && !g.Platform && g.Source != spi.GrantPlatform {
			continue
		}
		updateNext(g.NotBefore)
		updateNext(g.NotAfter)
		active := g.Active(now)
		pending := !active && g.Window().Valid() && g.NotBefore > now
		if !active && !pending {
			continue
		}
		if g.Source == spi.GrantRole && g.Role != "" && !slices.Contains(roleNames, g.Role) {
			roleNames = append(roleNames, g.Role)
		}
		if active {
			if g.Source == spi.GrantRole && g.Role != "" && !slices.Contains(activeRoles, g.Role) {
				activeRoles = append(activeRoles, g.Role)
			}
			activeGrants = append(activeGrants, g)
		} else {
			pendingGrants = append(pendingGrants, g)
		}
	}

	// Collect scoped roles and scope refs from organizational memberships.
	var subjectScopeRefs []string
	var membershipRoles []string
	for _, m := range memberships {
		if !m.At.IsZero() {
			subjectScopeRefs = append(subjectScopeRefs, m.At.String())
		}
		for _, r := range m.Roles {
			if r != "" && !slices.Contains(activeRoles, r) {
				activeRoles = append(activeRoles, r)
			}
			if r != "" && nextAt != 0 && !slices.Contains(membershipRoles, r) {
				membershipRoles = append(membershipRoles, r)
			}
		}
	}
	slices.Sort(activeRoles)
	slices.Sort(subjectScopeRefs)
	subjectScopeRefs = slices.Compact(subjectScopeRefs)

	// Materialize role versions into grants.
	roleRules := make(map[string][]spi.Rule, len(activeRoles))
	for _, m := range memberships {
		for _, r := range m.Roles {
			if r != "" && !slices.Contains(roleNames, r) {
				roleNames = append(roleNames, r)
			}
		}
	}
	if len(roleNames) > 0 {
		versions, err := view.RoleVersions(ctx, tenant, roleNames)
		if err != nil {
			return nil, err
		}
		for _, v := range versions {
			roleRules[v.Role] = v.Rules
		}
	}

	materialized := make([]spi.Grant, 0, len(activeGrants)+len(memberships))
	for _, g := range activeGrants {
		if g.Source == spi.GrantRole && g.Role != "" && len(g.Rules) == 0 {
			g.Rules = roleRules[g.Role]
		}
		materialized = append(materialized, g)
	}
	for i, m := range memberships {
		for _, role := range m.Roles {
			rules := roleRules[role]
			if len(rules) == 0 {
				continue
			}
			var scopes []scope.Ref
			if !m.At.IsZero() {
				scopes = []scope.Ref{m.At}
			}
			materialized = append(materialized, spi.Grant{
				ID:          fmt.Sprintf("membership:%s:%d:%s", m.At.String(), i, role),
				Tenant:      tenant,
				Source:      spi.GrantRole,
				Role:        role,
				Rules:       rules,
				Scopes:      scopes,
				Inheritance: m.Inheritance,
			})
		}
	}

	var timeline []spi.Grant
	if nextAt != 0 {
		timeline = slices.Clone(materialized)
		for _, g := range pendingGrants {
			if g.Source == spi.GrantRole && g.Role != "" && len(g.Rules) == 0 {
				g.Rules = roleRules[g.Role]
			}
			timeline = append(timeline, g)
		}
		if err := validateGrantRules(timeline); err != nil {
			return nil, err
		}
	} else {
		if err := validateGrantRules(materialized); err != nil {
			return nil, err
		}
	}

	grantIDs := make([]string, 0, len(materialized))
	for _, g := range materialized {
		if g.ID != "" {
			grantIDs = append(grantIDs, g.ID)
		}
	}

	snap := &Snapshot{
		caller:           caller,
		tenant:           tenant,
		tenantMode:       e.tenantMode,
		subject:          subj,
		roles:            activeRoles,
		grantIDs:         grantIDs,
		memberships:      memberships,
		subjectScopeRefs: subjectScopeRefs,
		revision:         rev,
		capturedAt:       now,
		nextTransitionAt: nextAt,
		timeline:         timeline,
		membershipRoles:  membershipRoles,
		usesClock:        grantsUseClock(materialized, pendingGrants, subj.Attenuations),
		attenuations:     subj.Attenuations,
		registry:         e.registry,
		orgResolver:      e.orgResolver,
		relResolver:      e.relResolver,
		evalOpts:         evalOpts,
	}
	snap.indexGrants(materialized)
	return snap, nil
}

// Decide captures a Snapshot and evaluates req.
func (e *Engine) Decide(ctx context.Context, caller Subject, req Request) Decision {
	return e.Snapshot(ctx, caller).Decide(ctx, req)
}

// Explain captures a Snapshot and evaluates req with full DecisionTrace output.
func (e *Engine) Explain(ctx context.Context, caller Subject, req Request) (Decision, audit.DecisionTrace) {
	return e.Snapshot(ctx, caller).Explain(ctx, req)
}

// StillValid checks whether a previously allowed Snapshot remains valid for a
// long-lived stream or session.
//
// O(1) Fast Path: when a revision source (Transactor or RevisionStore) is
// configured, now < snap.NextTransitionAt() (or NextTransitionAt == 0), and
// the tenant's authorization revision has not changed, StillValid re-evaluates
// req directly on snap WITHOUT reloading principals, grants, role versions, or
// org memberships.
//
// When no revision source is configured, or when the revision changes or a
// grant time-window boundary is crossed, StillValid fails closed by rebuilding
// the Snapshot and re-evaluating req.
func (e *Engine) StillValid(ctx context.Context, snap *Snapshot, req Request) (bool, *Snapshot, Decision) {
	if snap == nil {
		return false, nil, Decision{Reason: audit.ReasonAuthzUnavailable, Detail: "nil snapshot"}
	}
	if snap.internal != "" {
		dec := snap.Decide(ctx, req)
		return dec.Allowed, snap, dec
	}
	if snap.refused != nil {
		return false, snap, *snap.refused
	}

	now := e.now()
	withinWindow := snap.nextTransitionAt == 0 || now < snap.nextTransitionAt
	if withinWindow && e.hasRevisionSource() {
		rev, err := e.revision(ctx, snap.tenant)
		if err == nil && rev == snap.revision {
			reqCopy := req
			if reqCopy.Context.Now == 0 {
				reqCopy.Context.Now = now
			}
			dec := snap.Decide(ctx, reqCopy)
			return dec.Allowed, snap, dec
		}
	}

	fresh := e.Snapshot(ctx, snap.caller)
	dec := fresh.Decide(ctx, req)
	return dec.Allowed, fresh, dec
}

func (e *Engine) hasRevisionSource() bool {
	return e.transactor != nil || e.revisions != nil
}

// compositeReadView adapts standalone SPI implementations into spi.ReadView
// when a caller configures individual SPIs instead of a unified Transactor.
type compositeReadView struct {
	revisions  spi.RevisionStore
	principals spi.PrincipalProvider
	policies   spi.PolicyStore
}

func (c compositeReadView) Revision(ctx context.Context, tenant string) (int64, error) {
	if c.revisions == nil {
		return 0, nil
	}
	return c.revisions.Revision(ctx, tenant)
}

func (c compositeReadView) GetPrincipal(ctx context.Context, tenant, subjectID string) (spi.PrincipalRecord, error) {
	if c.principals == nil {
		return spi.PrincipalRecord{ID: subjectID, Tenant: tenant, Status: spi.StatusActive}, nil
	}
	return c.principals.GetPrincipal(ctx, tenant, subjectID)
}

func (c compositeReadView) GrantsOf(ctx context.Context, tenant, subjectID string) ([]spi.Grant, error) {
	if c.policies == nil {
		return nil, nil
	}
	return c.policies.GrantsOf(ctx, tenant, subjectID)
}

func (c compositeReadView) RoleVersions(ctx context.Context, tenant string, roles []string) ([]spi.RoleVersion, error) {
	if c.policies == nil {
		return nil, nil
	}
	return c.policies.RoleVersions(ctx, tenant, roles)
}

func mergeUniqueStrings(a, b []string) []string {
	out := make([]string, 0, len(a)+len(b))
	out = append(out, a...)
	out = append(out, b...)
	slices.Sort(out)
	return slices.Compact(out)
}

func validateGrantRules(grants []spi.Grant) error {
	for _, g := range grants {
		for idx, ru := range g.Rules {
			if err := ru.Validate(); err != nil {
				return fmt.Errorf("grant %q rule %d: %w", g.ID, idx, err)
			}
		}
	}
	return nil
}
