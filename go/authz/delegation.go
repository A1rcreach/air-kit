package authz

import (
	"context"
	"fmt"
	"slices"

	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/scope"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

// DelegationRequest describes a set of rules, validity window, and optional
// organizational scopes that caller wishes to delegate (grant) to another principal.
// Empty Scopes represents a tenant-wide (global) grant.
type DelegationRequest struct {
	Tenant      string
	Rules       []spi.Rule
	Window      expr.Window
	Scopes      []scope.Ref
	Inheritance scope.Inheritance
	Platform    bool
}

// DelegationError is returned when a delegation attempt would escalate privilege
// beyond what the caller holds for the requested scope, fields, or duration.
type DelegationError struct {
	Action string
	Detail string
}

func (e *DelegationError) Error() string {
	if e.Action != "" {
		return fmt.Sprintf("authz: cannot delegate %s: %s", e.Action, e.Detail)
	}
	return "authz: delegation denied: " + e.Detail
}

// AuthorizeDelegation verifies that caller holds sufficient authority to
// delegate req without privilege escalation.
func (e *Engine) AuthorizeDelegation(ctx context.Context, caller Subject, req DelegationRequest) error {
	return e.readView(ctx, func(view spi.ReadView) error {
		return e.AuthorizeDelegationInTx(ctx, view, caller, req)
	})
}

// AuthorizeDelegationInTx runs the polynomial-time attenuation proof inside the
// caller's own write transaction (ReadView), preventing TOCTOU privilege escalation.
//
// Invariants enforced:
//  1. Tenant isolation: cross-tenant or Platform delegation requires a covering
//     Platform grant (or BreakGlass).
//  2. Time-window monotonicity: only held Allow grants whose Window covers
//     req.Window participate; any Deny grant whose Window overlaps req.Window blocks.
//  3. Scope monotonicity: only held Allow grants (including organizational
//     membership grants) whose Scopes + Inheritance cover req.Scopes + req.Inheritance
//     participate; any Deny grant whose Scopes overlap req.Scopes blocks.
//  4. Conditional deny awareness: any matching held Deny blocks delegation unless
//     provably disjoint from the requested condition across all future contexts.
//  5. FieldSet monotonicity: held FieldSet must cover requested FieldSet.
//  6. Single-axis union coverage: multiple held Allow rules agreeing on all other
//     constraints may jointly cover a finite In(...) set on one attribute axis.
//  7. Attenuation awareness: caller.Attenuations narrow what caller can delegate.
func (e *Engine) AuthorizeDelegationInTx(ctx context.Context, view spi.ReadView, caller Subject, req DelegationRequest) error {
	if caller.ID == "" {
		return &DelegationError{Detail: "unauthenticated caller cannot delegate"}
	}
	callerTenant, ok := e.normalizeTenant(caller.Tenant)
	if !ok {
		return &DelegationError{Detail: "caller tenant is required in multi-tenant mode"}
	}
	if !req.Window.Valid() {
		return &DelegationError{Detail: "invalid delegation time window"}
	}
	for _, s := range req.Scopes {
		if !s.Valid() {
			return &DelegationError{Detail: fmt.Sprintf("invalid delegation scope %q", s.String())}
		}
	}
	targetTenant := req.Tenant
	if targetTenant == "" {
		targetTenant = callerTenant
	} else {
		var tok bool
		targetTenant, tok = e.normalizeTenant(targetTenant)
		if !tok {
			return &DelegationError{Detail: "invalid target tenant"}
		}
	}
	requirePlatform := req.Platform || (e.tenantMode == MultiTenant && targetTenant != callerTenant)

	// Validate all requested rules, conditions, and actions first.
	for i, ru := range req.Rules {
		if err := ru.Validate(); err != nil {
			return &DelegationError{Detail: fmt.Sprintf("invalid rule %d: %v", i, err)}
		}
		for _, c := range ru.When {
			if err := expr.CheckWith(c, e.checkOpts); err != nil {
				return &DelegationError{Detail: "invalid condition: " + err.Error()}
			}
		}
		for _, pat := range ru.Actions {
			if !schema.ValidActionPattern(pat) {
				return &DelegationError{Detail: fmt.Sprintf("invalid action pattern %q", pat)}
			}
		}
	}

	// Verify caller principal status.
	rec, err := view.GetPrincipal(ctx, callerTenant, caller.ID)
	if err != nil {
		return &DelegationError{Detail: "caller lookup failed: " + err.Error()}
	}
	if rec.Status != spi.StatusActive {
		return &DelegationError{Detail: "caller account is not active"}
	}
	breakGlass := caller.BreakGlass || rec.BreakGlass

	// Resolve ancestor paths for each requested delegation scope.
	var reqPathsByRef [][]scope.Path
	if len(req.Scopes) > 0 {
		reqPathsByRef = make([][]scope.Path, len(req.Scopes))
		for i, r := range req.Scopes {
			if e.orgResolver != nil {
				paths, err := e.orgResolver.ResolveResource(ctx, targetTenant, []scope.Ref{r})
				if err != nil {
					return &DelegationError{Detail: "failed to resolve delegation scope: " + err.Error()}
				}
				reqPathsByRef[i] = paths
			} else {
				reqPathsByRef[i] = []scope.Path{{r}}
			}
		}
	}

	// Load caller's grants, organizational memberships, and expand active roles.
	// Allow grants must cover the entire requested window AND scope;
	// Deny grants block whenever their window AND scope overlap the request.
	var allowGrants []spi.Grant
	var denyGrants []spi.Grant
	if !breakGlass {
		held, err := view.GrantsOf(ctx, callerTenant, caller.ID)
		if err != nil {
			return &DelegationError{Detail: "failed to load caller grants: " + err.Error()}
		}

		var memberships []scope.Membership
		if e.orgResolver != nil {
			memberships, err = e.orgResolver.Memberships(ctx, callerTenant, caller.ID)
			if err != nil {
				return &DelegationError{Detail: "failed to load caller memberships: " + err.Error()}
			}
		}

		candidates := make([]spi.Grant, 0, len(held)+len(memberships))
		candidates = append(candidates, held...)
		for i, m := range memberships {
			var scopes []scope.Ref
			if !m.At.IsZero() {
				scopes = []scope.Ref{m.At}
			}
			for _, role := range m.Roles {
				if role == "" {
					continue
				}
				candidates = append(candidates, spi.Grant{
					ID:          fmt.Sprintf("membership:%s:%d:%s", m.At.String(), i, role),
					Tenant:      callerTenant,
					Source:      spi.GrantRole,
					Role:        role,
					Scopes:      scopes,
					Inheritance: m.Inheritance,
				})
			}
		}

		var roleNames []string
		addRole := func(g spi.Grant) {
			if g.Source == spi.GrantRole && g.Role != "" && !slices.Contains(roleNames, g.Role) {
				roleNames = append(roleNames, g.Role)
			}
		}
		for _, g := range candidates {
			isPlatform := g.Platform || g.Source == spi.GrantPlatform
			if e.tenantMode == MultiTenant && g.Tenant != "" && g.Tenant != callerTenant && !isPlatform {
				continue
			}
			if g.Window().Overlaps(req.Window) {
				if isPlatform || !requirePlatform || req.Platform {
					if e.grantOverlapsReqScopes(ctx, targetTenant, g, req.Scopes, req.Inheritance, reqPathsByRef) {
						addRole(g)
						denyGrants = append(denyGrants, g)
					}
				}
			}
			if g.Window().Covers(req.Window) {
				if !requirePlatform || isPlatform {
					if grantCoversReqScopes(g, req.Scopes, req.Inheritance, reqPathsByRef) {
						addRole(g)
						allowGrants = append(allowGrants, g)
					}
				}
			}
		}
		if len(roleNames) > 0 {
			versions, err := view.RoleVersions(ctx, callerTenant, roleNames)
			if err != nil {
				return &DelegationError{Detail: "failed to load role versions: " + err.Error()}
			}
			byRole := make(map[string][]spi.Rule, len(versions))
			for _, v := range versions {
				byRole[v.Role] = v.Rules
			}
			fillRoles := func(gs []spi.Grant) {
				for i := range gs {
					if gs[i].Source == spi.GrantRole && gs[i].Role != "" && len(gs[i].Rules) == 0 {
						gs[i].Rules = byRole[gs[i].Role]
					}
				}
			}
			fillRoles(allowGrants)
			fillRoles(denyGrants)
		}
		if err := validateGrantRules(allowGrants); err != nil {
			return &DelegationError{Detail: "invalid caller grant: " + err.Error()}
		}
		if err := validateGrantRules(denyGrants); err != nil {
			return &DelegationError{Detail: "invalid caller grant: " + err.Error()}
		}
	}

	for _, want := range req.Rules {
		if want.Effect != spi.EffectAllow {
			continue
		}
		actions := e.registry.Expand(want.Actions)
		if len(actions) == 0 {
			return &DelegationError{Detail: "allow rule matches no delegable actions"}
		}
		for _, act := range actions {
			meta, ok := e.registry.Lookup(act)
			if !ok || !meta.Delegable() {
				return &DelegationError{Action: act, Detail: "action is not delegable"}
			}
			if err := e.registry.ValidateFields(act, want.Fields); err != nil {
				return &DelegationError{Action: act, Detail: err.Error()}
			}
			// Check caller's attenuations first (even for BreakGlass).
			if !attenuationsCoverWant(caller.Attenuations, act, meta.ExplicitOnly, want) {
				return &DelegationError{Action: act, Detail: "exceeds caller attenuation bounds"}
			}
			if breakGlass {
				continue
			}
			if !e.actionCovered(allowGrants, denyGrants, act, meta, want) {
				return &DelegationError{
					Action: act,
					Detail: "caller does not hold sufficient authority for the requested scope, fields, or duration",
				}
			}
		}
	}
	return nil
}

// grantCoversReqScopes reports whether g's organizational scope completely
// subsumes (reqScopes, reqInh). A localized grant never covers a global request.
func grantCoversReqScopes(g spi.Grant, reqScopes []scope.Ref, reqInh scope.Inheritance, reqPathsByRef [][]scope.Path) bool {
	if len(g.Scopes) == 0 {
		return true
	}
	if len(reqScopes) == 0 {
		return false
	}
	if g.Inheritance == scope.InheritExactOnly && reqInh != scope.InheritExactOnly {
		return false
	}
	for i := range reqScopes {
		if !scope.MatchesAny(g.Scopes, g.Inheritance, reqPathsByRef[i]) {
			return false
		}
	}
	return true
}

// grantOverlapsReqScopes reports whether g's organizational scope may overlap
// with (reqScopes, reqInh). Fail-closed: returns true whenever disjointness
// cannot be statically proven.
func (e *Engine) grantOverlapsReqScopes(
	ctx context.Context,
	targetTenant string,
	g spi.Grant,
	reqScopes []scope.Ref,
	reqInh scope.Inheritance,
	reqPathsByRef [][]scope.Path,
) bool {
	if len(g.Scopes) == 0 || len(reqScopes) == 0 {
		return true
	}
	for i := range reqScopes {
		if scope.MatchesAny(g.Scopes, g.Inheritance, reqPathsByRef[i]) {
			return true
		}
	}
	var gPaths []scope.Path
	if e.orgResolver != nil {
		var err error
		gPaths, err = e.orgResolver.ResolveResource(ctx, targetTenant, g.Scopes)
		if err != nil {
			return true
		}
	} else {
		gPaths = make([]scope.Path, len(g.Scopes))
		for i, s := range g.Scopes {
			gPaths[i] = scope.Path{s}
		}
	}
	return scope.MatchesAny(reqScopes, reqInh, gPaths)
}

func attenuationsCoverWant(atts []spi.Attenuation, action string, explicitOnly bool, want spi.Rule) bool {
	wantFields := want.Fields
	for _, att := range atts {
		if !att.AllowsAction(action, explicitOnly) {
			return false
		}
		if att.Fields != nil && !att.Fields.Covers(wantFields) {
			return false
		}
		if len(att.When) > 0 && !expr.CondCovers(att.When, want.When) {
			return false
		}
	}
	return true
}

func (e *Engine) actionCovered(allowGrants, denyGrants []spi.Grant, action string, meta schema.ActionMeta, want spi.Rule) bool {
	wantFields := want.Fields

	// 1. Any matching held Deny overlapping the window and scope blocks delegation
	// unless provably disjoint across all future contexts.
	for _, ru := range rulesOfEffect(denyGrants, action, meta.ExplicitOnly, spi.EffectDeny) {
		if expr.HasDisallowedOpaqueOp(ru.When, e.checkOpts.OpaqueRefs) || !expr.CondsDisjoint(ru.When, want.When) {
			return false
		}
	}

	allows := rulesOfEffect(allowGrants, action, meta.ExplicitOnly, spi.EffectAllow)
	if len(allows) == 0 {
		return false
	}

	// 2. Fast path: a single held Allow rule subsumes want completely.
	var coveringFieldConds [][]expr.Cond
	for _, ru := range allows {
		if expr.HasDisallowedOpaqueOp(ru.When, e.checkOpts.OpaqueRefs) {
			continue
		}
		if !ru.Fields.Covers(wantFields) {
			continue
		}
		if expr.CondCovers(ru.When, want.When) {
			return true
		}
		coveringFieldConds = append(coveringFieldConds, ru.When)
	}

	// 3. Single-axis union coverage: multiple held Allow rules jointly cover
	// a finite In(...) constraint on one attribute axis.
	if len(coveringFieldConds) > 1 {
		return expr.SingleAxisUnionCovers(coveringFieldConds, want.When)
	}
	return false
}

func rulesOfEffect(grants []spi.Grant, action string, explicitOnly bool, effect spi.Effect) []spi.Rule {
	var out []spi.Rule
	for _, g := range grants {
		for _, ru := range g.Rules {
			if ru.Effect == effect && ru.MatchesAction(action, explicitOnly) {
				out = append(out, ru)
			}
		}
	}
	return out
}
