package authz

import (
	"context"
	"slices"
	"strings"

	"github.com/A1rcreach/air-kit/go/authz/audit"
	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/scope"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

type indexedRule struct {
	grantID     string
	ruleIndex   int
	rule        spi.Rule
	scopes      []scope.Ref
	inheritance scope.Inheritance
	platform    bool
}

// Snapshot is an immutable, concurrency-safe authorization snapshot for one
// caller captured at a specific revision and timestamp.
//
// Rules are pre-indexed by exact action name vs wildcard patterns at snapshot
// creation time so Decide, DecideBatch, and Filter run with minimal overhead.
type Snapshot struct {
	caller           Subject
	tenant           string
	tenantMode       TenantMode
	internal         string
	internalActions  map[string]struct{}
	subject          Subject
	roles            []string
	grantIDs         []string
	memberships      []scope.Membership
	subjectScopeRefs []string
	revision         int64
	capturedAt       int64
	nextTransitionAt int64
	attenuations     []spi.Attenuation
	exactDeny        map[string][]indexedRule
	wildcardDeny     []indexedRule
	exactAllow       map[string][]indexedRule
	wildcardAllow    []indexedRule
	refused          *Decision
	refusedStep      *audit.Step
	registry         *schema.Registry
	orgResolver      scope.OrgResolver
	relResolver      spi.RelationResolver
	evalOpts         expr.EvalOptions
}

// Revision returns the authorization revision captured by this snapshot.
func (s *Snapshot) Revision() int64 {
	if s == nil {
		return 0
	}
	return s.revision
}

// Tenant returns the normalized tenant of this snapshot.
func (s *Snapshot) Tenant() string {
	if s == nil {
		return ""
	}
	return s.tenant
}

// Roles returns a copy of the caller's active role names in this snapshot.
func (s *Snapshot) Roles() []string {
	if s == nil || len(s.roles) == 0 {
		return nil
	}
	return slices.Clone(s.roles)
}

// NextTransitionAt returns the earliest upcoming unix timestamp (> capturedAt)
// at which any grant of this caller activates or expires (0 = none).
func (s *Snapshot) NextTransitionAt() int64 {
	if s == nil {
		return 0
	}
	return s.nextTransitionAt
}

// BreakGlass reports whether the snapshot's subject is a break-glass principal.
func (s *Snapshot) BreakGlass() bool {
	return s != nil && s.subject.BreakGlass
}

// Refusal reports whether snapshot capture failed (for example because the
// principal is disabled, deleted, missing a tenant, or the store errored) and
// returns the refusal Decision without requiring a Decide call.
func (s *Snapshot) Refusal() (Decision, bool) {
	if s == nil {
		return Decision{Reason: audit.ReasonAuthzUnavailable, Detail: "nil snapshot"}, true
	}
	if s.refused != nil {
		return *s.refused, true
	}
	return Decision{}, false
}

// GrantIDs returns a copy of the active grant IDs captured in this snapshot.
func (s *Snapshot) GrantIDs() []string {
	if s == nil || len(s.grantIDs) == 0 {
		return nil
	}
	return slices.Clone(s.grantIDs)
}

// Decide evaluates req against this immutable snapshot with zero trace allocations.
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

func (s *Snapshot) indexGrants(grants []spi.Grant) {
	for _, g := range grants {
		for idx, ru := range g.Rules {
			ir := indexedRule{
				grantID:     g.ID,
				ruleIndex:   idx,
				rule:        ru,
				scopes:      g.Scopes,
				inheritance: g.Inheritance,
				platform:    g.Platform || g.Source == spi.GrantPlatform,
			}
			if ru.Effect != spi.EffectAllow && ru.Effect != spi.EffectDeny {
				continue
			}
			isDeny := ru.Effect == spi.EffectDeny
			hasWildcard := false
			for _, pat := range ru.Actions {
				if pat == "*" || strings.HasSuffix(pat, "*") {
					hasWildcard = true
					continue
				}
				if isDeny {
					if s.exactDeny == nil {
						s.exactDeny = make(map[string][]indexedRule)
					}
					s.exactDeny[pat] = append(s.exactDeny[pat], ir)
				} else {
					if s.exactAllow == nil {
						s.exactAllow = make(map[string][]indexedRule)
					}
					s.exactAllow[pat] = append(s.exactAllow[pat], ir)
				}
			}
			if hasWildcard {
				if isDeny {
					s.wildcardDeny = append(s.wildcardDeny, ir)
				} else {
					s.wildcardAllow = append(s.wildcardAllow, ir)
				}
			}
		}
	}
}

func (s *Snapshot) evaluate(ctx context.Context, req Request, rec *audit.Recorder) Decision {
	if s == nil {
		return Decision{Reason: audit.ReasonAuthzUnavailable, Detail: "nil snapshot"}
	}
	base := Decision{
		Revision:         s.revision,
		NextTransitionAt: s.nextTransitionAt,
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
				fields = ir.rule.FieldSet()
			} else {
				fields = fields.Union(ir.rule.FieldSet())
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

// evalEnv implements expr.Resolver directly over Snapshot + Request without
// allocating attribute maps on the hot path.
type evalEnv struct {
	snap              *Snapshot
	req               *Request
	targetTenant      string
	now               int64
	effectiveGroups   []string
	resourcePaths     []scope.Path
	resourceScopeRefs []string
	curAttrs          map[string]string
	curIntAttrs       map[string]int64
	curBoolAttrs      map[string]bool
}

func (e *evalEnv) whenMatches(when []expr.Cond, collection bool, isDeny bool) bool {
	if len(when) == 0 {
		return true
	}
	if collection {
		e.curAttrs = nil
		e.curIntAttrs = nil
		e.curBoolAttrs = nil
		for _, c := range when {
			st := c.EvalCollectionWith(e, e.snap.evalOpts)
			if isDeny {
				// Only a deny definitely true without item facts closes the whole collection.
				if st != expr.TriTrue {
					return false
				}
			} else {
				// Allow opens the collection unless it is definitely false.
				if st == expr.TriFalse {
					return false
				}
			}
		}
		return true
	}

	strSets := e.req.Resource.AttrSets
	intSets := e.req.Resource.IntAttrSets
	boolSets := e.req.Resource.BoolAttrSets
	n := max(len(strSets), len(intSets), len(boolSets))
	if n == 0 {
		e.curAttrs = nil
		e.curIntAttrs = nil
		e.curBoolAttrs = nil
		return e.allHold(when)
	}
	if isDeny {
		// Existential quantifier for Deny: ANY touched state matching all
		// conditions in when rejects the entire request.
		for i := 0; i < n; i++ {
			e.setCurState(i, strSets, intSets, boolSets)
			if e.allHold(when) {
				return true
			}
		}
		return false
	}
	// Universal quantifier for Allow: EVERY touched state must satisfy all
	// conditions in when.
	for i := 0; i < n; i++ {
		e.setCurState(i, strSets, intSets, boolSets)
		if !e.allHold(when) {
			return false
		}
	}
	return true
}

func (e *evalEnv) setCurState(i int, strSets []map[string]string, intSets []map[string]int64, boolSets []map[string]bool) {
	if i < len(strSets) {
		e.curAttrs = strSets[i]
	} else {
		e.curAttrs = nil
	}
	if i < len(intSets) {
		e.curIntAttrs = intSets[i]
	} else {
		e.curIntAttrs = nil
	}
	if i < len(boolSets) {
		e.curBoolAttrs = boolSets[i]
	} else {
		e.curBoolAttrs = nil
	}
}

func (e *evalEnv) allHold(when []expr.Cond) bool {
	for _, c := range when {
		if c.EvalWith(e, e.snap.evalOpts) != expr.TriTrue {
			return false
		}
	}
	return true
}

func (e *evalEnv) String(ref string) (string, bool) {
	switch ref {
	case "subject.id":
		if e.snap.subject.ID == "" {
			return "", false
		}
		return e.snap.subject.ID, true
	case "subject.tenant":
		if e.snap.tenant == "" {
			return "", false
		}
		return e.snap.tenant, true
	case "resource.id":
		if e.curAttrs != nil {
			if v, ok := e.curAttrs["id"]; ok {
				return v, true
			}
		}
		if e.req.Resource.ID != "" {
			return e.req.Resource.ID, true
		}
		return "", false
	case "resource.type":
		if e.curAttrs != nil {
			if v, ok := e.curAttrs["type"]; ok {
				return v, true
			}
		}
		if e.req.Resource.Type != "" {
			return e.req.Resource.Type, true
		}
		return "", false
	case "resource.tenant":
		if e.targetTenant == "" {
			return "", false
		}
		return e.targetTenant, true
	case "resource.owner":
		if e.curAttrs != nil {
			if v, ok := e.curAttrs["owner"]; ok {
				return v, true
			}
		}
		if e.req.Resource.Owner != "" {
			return e.req.Resource.Owner, true
		}
		return "", false
	case "context.tenant":
		if e.targetTenant == "" {
			return "", false
		}
		return e.targetTenant, true
	}
	if key, ok := strings.CutPrefix(ref, "subject."); ok {
		if e.snap.subject.Attrs != nil {
			if v, exists := e.snap.subject.Attrs[key]; exists {
				return v, true
			}
		}
		for _, m := range e.snap.memberships {
			if len(m.Attrs) == 0 || !m.AppliesTo(e.resourcePaths) {
				continue
			}
			if v, exists := m.Attrs[key]; exists {
				return v, true
			}
		}
		return "", false
	}
	if key, ok := strings.CutPrefix(ref, "resource."); ok {
		if e.curAttrs != nil {
			v, exists := e.curAttrs[key]
			return v, exists
		}
		return "", false
	}
	if key, ok := strings.CutPrefix(ref, "context."); ok {
		if e.req.Context.Attrs != nil {
			v, exists := e.req.Context.Attrs[key]
			return v, exists
		}
		return "", false
	}
	return "", false
}

func (e *evalEnv) Int(ref string) (int64, bool) {
	if ref == "context.now" {
		return e.now, true
	}
	if key, ok := strings.CutPrefix(ref, "subject."); ok {
		if e.snap.subject.IntAttrs != nil {
			v, exists := e.snap.subject.IntAttrs[key]
			return v, exists
		}
		return 0, false
	}
	if key, ok := strings.CutPrefix(ref, "resource."); ok {
		if e.curIntAttrs != nil {
			if v, exists := e.curIntAttrs[key]; exists {
				return v, true
			}
		}
		if e.req.Resource.IntAttrs != nil {
			v, exists := e.req.Resource.IntAttrs[key]
			return v, exists
		}
		return 0, false
	}
	if key, ok := strings.CutPrefix(ref, "context."); ok {
		if e.req.Context.IntAttrs != nil {
			v, exists := e.req.Context.IntAttrs[key]
			return v, exists
		}
		return 0, false
	}
	return 0, false
}

func (e *evalEnv) Bool(ref string) (bool, bool) {
	if key, ok := strings.CutPrefix(ref, "subject."); ok {
		if e.snap.subject.BoolAttrs != nil {
			v, exists := e.snap.subject.BoolAttrs[key]
			return v, exists
		}
		return false, false
	}
	if key, ok := strings.CutPrefix(ref, "resource."); ok {
		if e.curBoolAttrs != nil {
			if v, exists := e.curBoolAttrs[key]; exists {
				return v, true
			}
		}
		if e.req.Resource.BoolAttrs != nil {
			v, exists := e.req.Resource.BoolAttrs[key]
			return v, exists
		}
		return false, false
	}
	if key, ok := strings.CutPrefix(ref, "context."); ok {
		if e.req.Context.BoolAttrs != nil {
			v, exists := e.req.Context.BoolAttrs[key]
			return v, exists
		}
		return false, false
	}
	return false, false
}

func (e *evalEnv) StringSet(ref string) ([]string, bool) {
	switch ref {
	case "subject.groups":
		return e.effectiveGroups, true
	case "subject.roles":
		return e.snap.roles, true
	case "subject.scopes":
		return e.snap.subjectScopeRefs, true
	case "resource.scopes":
		return e.resourceScopeRefs, true
	default:
		return nil, false
	}
}
