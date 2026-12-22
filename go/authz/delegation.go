package authz

import (
	"context"
	"fmt"
	"slices"

	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

// DelegationRequest describes a set of rules and validity window that caller
// wishes to delegate (grant) to another principal.
type DelegationRequest struct {
	Tenant   string
	Rules    []spi.Rule
	Window   expr.Window
	Via      string
	Platform bool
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
//  2. Time-window monotonicity: only held grants whose Window covers req.Window participate.
//  3. Conditional deny awareness: any matching held Deny blocks delegation unless
//     provably disjoint from the requested condition.
//  4. FieldSet monotonicity: held FieldSet must cover requested FieldSet.
//  5. Single-axis union coverage: multiple held Allow rules agreeing on all other
//     constraints may jointly cover a finite In(...) set on one attribute axis.
//  6. Attenuation awareness: caller.Attenuations narrow what caller can delegate.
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

	// Validate all requested rule conditions and actions first.
	for _, ru := range req.Rules {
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

	// Load caller's grants and expand active roles.
	// Allow grants must cover the entire requested window; Deny grants block
	// delegation whenever their window merely overlaps the requested window.
	var allowGrants []spi.Grant
	var denyGrants []spi.Grant
	if !breakGlass {
		held, err := view.GrantsOf(ctx, callerTenant, caller.ID)
		if err != nil {
			return &DelegationError{Detail: "failed to load caller grants: " + err.Error()}
		}
		var roleNames []string
		addRole := func(g spi.Grant) {
			if g.Source == spi.GrantRole && g.Role != "" && !slices.Contains(roleNames, g.Role) {
				roleNames = append(roleNames, g.Role)
			}
		}
		for _, g := range held {
			isPlatform := g.Platform || g.Source == spi.GrantPlatform
			if e.tenantMode == MultiTenant && g.Tenant != "" && g.Tenant != callerTenant && !isPlatform {
				continue
			}
			if g.Window().Overlaps(req.Window) {
				if !requirePlatform || isPlatform {
					addRole(g)
					denyGrants = append(denyGrants, g)
				}
			}
			if g.Window().Covers(req.Window) {
				if !requirePlatform || isPlatform {
					addRole(g)
					allowGrants = append(allowGrants, g)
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
			if err := e.registry.ValidateFields(act, want.FieldSet()); err != nil {
				return &DelegationError{Action: act, Detail: err.Error()}
			}
			// Check caller's attenuations first (even for BreakGlass).
			if !attenuationsCoverWant(caller.Attenuations, act, meta.ExplicitOnly, want, req.Via) {
				return &DelegationError{Action: act, Detail: "exceeds caller attenuation bounds"}
			}
			if breakGlass {
				continue
			}
			if !e.actionCovered(allowGrants, denyGrants, act, meta, want, req.Via) {
				return &DelegationError{
					Action: act,
					Detail: "caller does not hold sufficient authority for the requested scope, fields, or duration",
				}
			}
		}
	}
	return nil
}

func attenuationsCoverWant(atts []spi.Attenuation, action string, explicitOnly bool, want spi.Rule, via string) bool {
	wantFields := want.FieldSet()
	for _, att := range atts {
		if !att.AllowsAction(action, explicitOnly) {
			return false
		}
		if att.Fields != nil && !att.Fields.Covers(wantFields) {
			return false
		}
		if len(att.When) > 0 && !expr.CondCovers(att.When, want.When, via) {
			return false
		}
	}
	return true
}

func (e *Engine) actionCovered(allowGrants, denyGrants []spi.Grant, action string, meta schema.ActionMeta, want spi.Rule, via string) bool {
	wantFields := want.FieldSet()

	// 1. Any matching held Deny overlapping the window blocks delegation unless provably disjoint.
	for _, ru := range rulesOfEffect(denyGrants, action, meta.ExplicitOnly, spi.EffectDeny) {
		if expr.HasDisallowedOpaqueOp(ru.When, e.checkOpts.OpaqueRefs) || !expr.CondsDisjoint(ru.When, want.When, via) {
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
		if !ru.FieldSet().Covers(wantFields) {
			continue
		}
		if expr.CondCovers(ru.When, want.When, via) {
			return true
		}
		coveringFieldConds = append(coveringFieldConds, ru.When)
	}

	// 3. Single-axis union coverage for finite string In(...) sets.
	if len(coveringFieldConds) > 1 {
		return expr.SingleAxisUnionCovers(coveringFieldConds, want.When, via)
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
