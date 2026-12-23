package authz

import (
	"context"
	"slices"

	"github.com/A1rcreach/air-kit/go/authz/audit"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/scope"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

func (s *Snapshot) Decide(ctx context.Context, req Request) Decision {
	return s.evaluate(ctx, req, nil)
}

// Explain evaluates req using the exact same evaluation path as Decide while
// recording a full structured DecisionTrace.
func (s *Snapshot) Explain(ctx context.Context, req Request) (Decision, audit.DecisionTrace) {
	if s == nil {
		dec := Decision{Reason: audit.ReasonAuthzUnavailable, Detail: "nil snapshot"}
		return dec, audit.DecisionTrace{Allowed: false, Reason: dec.Reason, Action: req.Action}
	}
	rec := audit.NewRecorder(s.tenant, req.Action, s.revision)
	dec := s.evaluate(ctx, req, rec)
	return dec, rec.Finish(dec.Allowed, dec.Reason)
}

// DecideBatch evaluates a slice of requests against this single snapshot.
func (s *Snapshot) DecideBatch(ctx context.Context, reqs []Request) []Decision {
	if len(reqs) == 0 {
		return nil
	}
	out := make([]Decision, len(reqs))
	for i, req := range reqs {
		out[i] = s.evaluate(ctx, req, nil)
	}
	return out
}

func (s *Snapshot) decideOnce(ctx context.Context, req Request, rec *audit.Recorder) Decision {
	if s == nil {
		return Decision{Reason: audit.ReasonAuthzUnavailable, Detail: "nil snapshot"}
	}
	base := Decision{
		Revision: s.revision,
	}

	// 1. Lookup action metadata in registry.
	meta, ok := s.registry.Lookup(req.Action)
	if !ok {
		base.Reason = audit.ReasonUnknownAction
		base.Detail = "unknown action: " + req.Action
		rec.Record(audit.Step{Kind: audit.StepMode, Code: base.Reason, Detail: base.Detail})
		return base
	}

	// 2. ModeAnonymous allows anyone before authentication.
	if meta.Mode == schema.ModeAnonymous {
		base.Allowed = true
		base.Reason = audit.ReasonAnonymousAllowed
		base.Fields = schema.AllFields()
		rec.Record(audit.Step{Kind: audit.StepMode, Code: base.Reason, Matched: true, Detail: "anonymous action"})
		return base
	}

	// 3. ModeInternal is exclusively for registered internal principals.
	if meta.Mode == schema.ModeInternal {
		if s.internal != "" {
			if _, ok := s.internalActions[req.Action]; ok {
				base.Allowed = true
				base.Reason = audit.ReasonInternalAllowed
				base.Fields = schema.AllFields()
				rec.Record(audit.Step{Kind: audit.StepMode, Code: base.Reason, Matched: true, Detail: "internal principal " + s.internal})
				return base
			}
		}
		base.Reason = audit.ReasonImplicitDeny
		base.Detail = "internal action requires registered internal principal"
		rec.Record(audit.Step{Kind: audit.StepMode, Code: base.Reason, Detail: base.Detail})
		return base
	}

	// Internal principals cannot invoke non-internal actions.
	if s.internal != "" {
		base.Reason = audit.ReasonImplicitDeny
		base.Detail = "internal principal cannot invoke non-internal action"
		rec.Record(audit.Step{Kind: audit.StepMode, Code: base.Reason, Detail: base.Detail})
		return base
	}

	// 4. Snapshot-level refusal (missing tenant, disabled/deleted account, store error).
	if s.refused != nil {
		if s.refusedStep != nil {
			rec.Record(*s.refusedStep)
		}
		return *s.refused
	}

	// Reject ambiguous resources that populate both single State and multi States.
	if !req.Resource.State.IsEmpty() && len(req.Resource.States) > 0 {
		base.Reason = audit.ReasonImplicitDeny
		base.Detail = "ambiguous resource: both State and States are populated"
		rec.Record(audit.Step{Kind: audit.StepDecision, Code: base.Reason, Detail: base.Detail})
		return base
	}

	// 5. Authentication required for ModeSelf and ModeAuthorized.
	if s.subject.ID == "" {
		base.Reason = audit.ReasonUnauthenticated
		base.Detail = "authentication required"
		rec.Record(audit.Step{Kind: audit.StepMode, Code: base.Reason, Detail: base.Detail})
		return base
	}

	// 6. ModeSelf permits any active authenticated principal.
	if meta.Mode == schema.ModeSelf {
		base.Allowed = true
		base.Reason = audit.ReasonSelfAllowed
		base.Fields = schema.AllFields()
		rec.Record(audit.Step{Kind: audit.StepMode, Code: base.Reason, Matched: true, Detail: "self action"})
		return base
	}

	// 7. Determine target tenant and cross-tenant boundary.
	targetTenant := req.Resource.Tenant
	if targetTenant == "" {
		targetTenant = req.Context.Tenant
	}
	if targetTenant == "" {
		targetTenant = s.tenant
	}
	crossTenant := s.tenantMode == MultiTenant && targetTenant != s.tenant
	if crossTenant {
		rec.Record(audit.Step{
			Kind:   audit.StepTenant,
			Detail: "cross-tenant request from " + s.tenant + " to " + targetTenant,
		})
	}

	// 8. Resolve resource scope paths (zero I/O when Flat or no resource scopes).
	var resourcePaths []scope.Path
	var resourceScopeRefs []string
	if len(req.Resource.Scopes) > 0 && s.orgResolver != nil {
		var err error
		resourcePaths, err = s.orgResolver.ResolveResource(ctx, targetTenant, req.Resource.Scopes)
		if err != nil {
			base.Reason = audit.ReasonAuthzUnavailable
			base.Detail = "scope resolution failed: " + err.Error()
			rec.Record(audit.Step{Kind: audit.StepScope, Code: base.Reason, Detail: base.Detail})
			return base
		}
		resourceScopeRefs = scope.CollectScopeRefs(resourcePaths)
	}

	collection := req.Collection || meta.Collection
	now := req.Context.Now
	if now == 0 {
		now = s.capturedAt
	}

	// Compute effective subject groups (base + matching scoped memberships).
	effectiveGroups := s.effectiveGroups(resourcePaths)

	evalCtx := &evalEnv{
		snap:              s,
		req:               &req,
		targetTenant:      targetTenant,
		now:               now,
		effectiveGroups:   effectiveGroups,
		resourcePaths:     resourcePaths,
		resourceScopeRefs: resourceScopeRefs,
	}

	// 9. Break-glass principal bypasses policy rules (still subject to Attenuations if any).
	if s.subject.BreakGlass {
		rec.Record(audit.Step{Kind: audit.StepMode, Code: audit.ReasonBreakGlass, Matched: true, Detail: "break-glass principal"})
		fields := schema.AllFields()
		if len(s.attenuations) > 0 {
			var ok bool
			fields, ok = s.applyAttenuations(req.Action, "", meta.ExplicitOnly, false, collection, fields, evalCtx, rec)
			if !ok {
				base.Reason = audit.ReasonAttenuationDenied
				base.Detail = "request narrowed out by attenuation"
				return base
			}
		}
		base.Allowed = true
		base.Reason = audit.ReasonBreakGlass
		base.Fields = fields
		return base
	}

	// 10. Pass 1: Explicit Deny (highest priority; overrides Allow AND AllowedRelations).
	if denied, grantID, ruleIdx := s.matchDeny(req.Action, meta.ExplicitOnly, crossTenant, collection, resourcePaths, evalCtx, rec); denied {
		base.Reason = audit.ReasonExplicitDeny
		base.GrantID = grantID
		base.RuleIndex = ruleIdx
		base.Detail = "explicit deny rule matched"
		return base
	}

	// 11. Pass 2: Allow rules (union of FieldSets across all matching Allow rules).
	itemAction := req.ItemAction
	if itemAction == "" {
		itemAction = meta.ItemAction
	}
	var itemExplicitOnly bool
	if itemAction != "" {
		if im, ok := s.registry.Lookup(itemAction); ok {
			itemExplicitOnly = im.ExplicitOnly
		}
	}

	allowed, grantID, ruleIdx, fields := s.matchAllowForAction(
		req.Action, meta.ExplicitOnly,
		crossTenant, collection, resourcePaths, evalCtx, rec,
	)
	reason := audit.ReasonAllowed

	// Collection opening via ItemAction: only when the collection action itself
	// had no matching allow rule. Check collection-level deny on itemAction first
	// so an explicit deny on the item action cannot be bypassed, and open the
	// collection with AllFields (item fields are enforced per item).
	if !allowed && collection && itemAction != "" && itemAction != req.Action {
		if denied, dGrantID, dRuleIdx := s.matchDeny(itemAction, itemExplicitOnly, crossTenant, collection, resourcePaths, evalCtx, rec); denied {
			base.Reason = audit.ReasonExplicitDeny
			base.GrantID = dGrantID
			base.RuleIndex = dRuleIdx
			base.Detail = "explicit deny rule matched on item action"
			return base
		}
		if itemOK, iGrantID, iRuleIdx, _ := s.matchAllowForAction(
			itemAction, itemExplicitOnly,
			crossTenant, collection, resourcePaths, evalCtx, rec,
		); itemOK {
			allowed = true
			grantID = iGrantID
			ruleIdx = iRuleIdx
			fields = schema.AllFields()
		}
	}

	// 12. Pass 3: AllowedRelations fallback (only within same tenant, non-collection, after Deny check).
	if !allowed && !crossTenant && !collection && len(meta.AllowedRelations) > 0 {
		if rel, ok, err := s.matchRelation(ctx, targetTenant, meta.AllowedRelations, req.Resource); err != nil {
			base.Reason = audit.ReasonAuthzUnavailable
			base.Detail = "relation resolution failed: " + err.Error()
			rec.Record(audit.Step{Kind: audit.StepRelation, Code: base.Reason, Detail: base.Detail})
			return base
		} else if ok {
			allowed = true
			reason = audit.ReasonRelationAllowed
			fields = schema.AllFields()
			rec.Record(audit.Step{
				Kind:    audit.StepRelation,
				Code:    reason,
				Matched: true,
				Detail:  "relation " + rel + " matched",
			})
		}
	}

	if !allowed {
		if crossTenant {
			base.Reason = audit.ReasonCrossTenantDenied
			base.Detail = "cross-tenant access denied (no matching platform grant)"
		} else {
			base.Reason = audit.ReasonImplicitDeny
			base.Detail = "no matching allow rule"
		}
		rec.Record(audit.Step{Kind: audit.StepDecision, Code: base.Reason, Detail: base.Detail})
		return base
	}

	// 13. Pass 4: Capability attenuation chain intersection (narrowing only).
	if len(s.attenuations) > 0 {
		var ok bool
		fields, ok = s.applyAttenuations(req.Action, itemAction, meta.ExplicitOnly, itemExplicitOnly, collection, fields, evalCtx, rec)
		if !ok {
			base.Reason = audit.ReasonAttenuationDenied
			base.Detail = "request denied by attenuation constraint"
			return base
		}
	}

	base.Allowed = true
	base.Reason = reason
	base.GrantID = grantID
	base.RuleIndex = ruleIdx
	base.Fields = fields
	rec.Record(audit.Step{Kind: audit.StepDecision, Code: reason, GrantID: grantID, RuleIndex: ruleIdx, Matched: true})
	return base
}

func (s *Snapshot) matchDeny(
	action string,
	explicitOnly bool,
	crossTenant bool,
	collection bool,
	resourcePaths []scope.Path,
	evalCtx *evalEnv,
	rec *audit.Recorder,
) (bool, string, int) {
	checkList := func(list []indexedRule, isWildcard bool) (bool, string, int) {
		for i := range list {
			ir := &list[i]
			if crossTenant && !ir.platform {
				continue
			}
			if isWildcard && !ir.rule.MatchesAction(action, explicitOnly) {
				continue
			}
			if !scopeMatchesRule(ir.scopes, ir.inheritance, resourcePaths, collection, true) {
				continue
			}
			if evalCtx.whenMatches(ir.rule.When, collection, true) {
				rec.Record(audit.Step{
					Kind:      audit.StepRule,
					Code:      audit.ReasonExplicitDeny,
					GrantID:   ir.grantID,
					RuleIndex: ir.ruleIndex,
					Effect:    string(spi.EffectDeny),
					Matched:   true,
					Detail:    "explicit deny matched",
				})
				return true, ir.grantID, ir.ruleIndex
			}
		}
		return false, "", 0
	}

	if ok, gid, idx := checkList(s.exactDeny[action], false); ok {
		return true, gid, idx
	}
	if !explicitOnly {
		if ok, gid, idx := checkList(s.wildcardDeny, true); ok {
			return true, gid, idx
		}
	}
	return false, "", 0
}

func (s *Snapshot) matchAllowForAction(
	action string,
	explicitOnly bool,
	crossTenant bool,
	collection bool,
	resourcePaths []scope.Path,
	evalCtx *evalEnv,
	rec *audit.Recorder,
) (allowed bool, firstGrantID string, firstRuleIdx int, fields schema.FieldSet) {
	visit := func(list []indexedRule, targetAction string, targetExplicit bool, isWildcard bool) {
		for i := range list {
			ir := &list[i]
			if crossTenant && !ir.platform {
				continue
			}
			if isWildcard && !ir.rule.MatchesAction(targetAction, targetExplicit) {
				continue
			}
			if !scopeMatchesRule(ir.scopes, ir.inheritance, resourcePaths, collection, false) {
				rec.Record(audit.Step{
					Kind:      audit.StepScope,
					Code:      audit.ReasonScopeMismatch,
					GrantID:   ir.grantID,
					RuleIndex: ir.ruleIndex,
					Effect:    string(spi.EffectAllow),
					Matched:   false,
					Detail:    "grant scope did not match resource scope",
				})
				continue
			}
			if !evalCtx.whenMatches(ir.rule.When, collection, false) {
				continue
			}
			if !allowed {
				allowed = true
				firstGrantID = ir.grantID
				firstRuleIdx = ir.ruleIndex
				fields = ir.rule.Fields
			} else {
				fields = fields.Union(ir.rule.Fields)
			}
			rec.Record(audit.Step{
				Kind:      audit.StepRule,
				Code:      audit.ReasonAllowed,
				GrantID:   ir.grantID,
				RuleIndex: ir.ruleIndex,
				Effect:    string(spi.EffectAllow),
				Matched:   true,
				Detail:    "allow rule matched",
			})
		}
	}

	visit(s.exactAllow[action], action, explicitOnly, false)
	if !explicitOnly {
		visit(s.wildcardAllow, action, explicitOnly, true)
	}
	return allowed, firstGrantID, firstRuleIdx, fields
}

func (s *Snapshot) matchRelation(ctx context.Context, tenant string, allowedRels []string, res Resource) (string, bool, error) {
	for _, rel := range allowedRels {
		if rel == "owner" && res.Owner != "" && res.Owner == s.subject.ID {
			return rel, true, nil
		}
		if res.Relations != nil && slices.Contains(res.Relations[rel], s.subject.ID) {
			return rel, true, nil
		}
		if s.relResolver != nil && res.ID != "" {
			ok, err := s.relResolver.HasRelation(ctx, tenant, s.subject.ID, rel, res.Type, res.ID)
			if err != nil {
				return "", false, err
			}
			if ok {
				return rel, true, nil
			}
		}
	}
	return "", false, nil
}

func (s *Snapshot) applyAttenuations(
	action string,
	itemAction string,
	explicitOnly bool,
	itemExplicitOnly bool,
	collection bool,
	fields schema.FieldSet,
	evalCtx *evalEnv,
	rec *audit.Recorder,
) (schema.FieldSet, bool) {
	cur := fields
	for _, att := range s.attenuations {
		actOK := att.AllowsAction(action, explicitOnly)
		if !actOK && collection && itemAction != "" {
			actOK = att.AllowsAction(itemAction, itemExplicitOnly)
		}
		if !actOK {
			rec.Record(audit.Step{
				Kind:   audit.StepAttenuation,
				Code:   audit.ReasonAttenuationDenied,
				Detail: "attenuation " + att.Name + " disallowed action " + action,
			})
			return schema.NoFields(), false
		}
		if len(att.When) > 0 && !evalCtx.whenMatches(att.When, collection, false) {
			rec.Record(audit.Step{
				Kind:   audit.StepAttenuation,
				Code:   audit.ReasonAttenuationDenied,
				Detail: "attenuation " + att.Name + " condition did not hold",
			})
			return schema.NoFields(), false
		}
		if att.Fields != nil {
			cur = cur.Intersect(*att.Fields)
			if cur.IsEmpty() {
				rec.Record(audit.Step{
					Kind:   audit.StepAttenuation,
					Code:   audit.ReasonAttenuationDenied,
					Detail: "attenuation " + att.Name + " narrowed field set to empty",
				})
				return schema.NoFields(), false
			}
		}
		rec.Record(audit.Step{
			Kind:    audit.StepAttenuation,
			Matched: true,
			Detail:  "attenuation " + att.Name + " satisfied",
		})
	}
	return cur, true
}

func (s *Snapshot) effectiveGroups(resourcePaths []scope.Path) []string {
	if len(s.memberships) == 0 {
		return s.subject.Groups
	}
	var extra []string
	for _, m := range s.memberships {
		if len(m.Groups) > 0 && m.AppliesTo(resourcePaths) {
			extra = append(extra, m.Groups...)
		}
	}
	if len(extra) == 0 {
		return s.subject.Groups
	}
	combined := make([]string, 0, len(s.subject.Groups)+len(extra))
	combined = append(combined, s.subject.Groups...)
	combined = append(combined, extra...)
	slices.Sort(combined)
	return slices.Compact(combined)
}

func scopeMatchesRule(grantScopes []scope.Ref, inh scope.Inheritance, resourcePaths []scope.Path, collection bool, isDeny bool) bool {
	if len(grantScopes) == 0 {
		return true
	}
	if collection && len(resourcePaths) == 0 {
		// In collection-open mode without resource scope hints:
		// a scoped Allow may open the collection (items will be filtered later),
		// whereas a scoped Deny does not close the entire collection.
		return !isDeny
	}
	return scope.MatchesAny(grantScopes, inh, resourcePaths)
}
