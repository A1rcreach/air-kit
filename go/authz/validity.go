package authz

import (
	"context"
	"slices"

	"github.com/A1rcreach/air-kit/go/authz/audit"
	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

// evaluate decides req once and annotates the outcome with its ValidUntil.
// Decide, Explain, and DecideBatch all go through here, so they agree.
func (s *Snapshot) evaluate(ctx context.Context, req Request, rec *audit.Recorder) Decision {
	dec := s.decideOnce(ctx, req, rec)
	if s != nil {
		dec.ValidUntil = s.validUntil(ctx, req, dec)
	}
	return dec
}

// grantsUseClock reports whether any retained rule or attenuation condition
// reads context.now.
func grantsUseClock(active, pending []spi.Grant, attenuations []spi.Attenuation) bool {
	for _, set := range [][]spi.Grant{active, pending} {
		for _, g := range set {
			for _, ru := range g.Rules {
				for _, c := range ru.When {
					if c.ReferencesClock() {
						return true
					}
				}
			}
		}
	}
	for _, att := range attenuations {
		for _, c := range att.When {
			if c.ReferencesClock() {
				return true
			}
		}
	}
	return false
}

// validUntil computes Decision.ValidUntil for dec, the outcome of deciding req
// on s.
//
// The outcome can change with wall-clock time only for two reasons: a grant
// activates or expires, or a condition reads context.now (which follows the
// clock unless the request pins Context.Now). Both kinds of change happen only
// at a finite set of candidate seconds. Because the decision is a pure function
// of the active grant set and context.now, it is constant between consecutive
// candidates, so re-deciding the same request at each candidate with the same
// evaluation path (decideOnce) finds the first unsafe moment exactly.
func (s *Snapshot) validUntil(ctx context.Context, req Request, dec Decision) int64 {
	switch dec.Reason {
	case audit.ReasonUnknownAction, audit.ReasonAnonymousAllowed, audit.ReasonInternalAllowed,
		audit.ReasonUnauthenticated, audit.ReasonSelfAllowed,
		audit.ReasonMissingTenant, audit.ReasonAccountDisabled, audit.ReasonAccountDeleted:
		// Settled by action mode, authentication, or principal status; none of
		// these consult grants or conditions.
		return 0
	}
	if s.refused != nil || s.internal != "" {
		return 0
	}
	grantChanges := s.nextTransitionAt != 0 && !s.subject.BreakGlass
	clockAdvances := s.usesClock && req.Context.Now == 0
	if dec.Reason == audit.ReasonBreakGlass || dec.Reason == audit.ReasonAttenuationDenied && s.subject.BreakGlass {
		// Break-glass bypasses grants; only attenuation conditions can depend on the clock.
		grantChanges = false
		clockAdvances = clockAdvances && attenuationUsesClock(s.attenuations)
	}
	if dec.Reason == audit.ReasonAttenuationDenied && !clockAdvances {
		// The attenuation chain is fixed on the subject; unless one of its
		// conditions reads the advancing clock it keeps denying forever.
		return 0
	}
	if !grantChanges && !clockAdvances {
		return 0
	}

	base := s.capturedAt
	var candidates []int64
	if grantChanges {
		for _, g := range s.timeline {
			for _, ts := range [2]int64{g.NotBefore, g.NotAfter} {
				if ts > base {
					candidates = append(candidates, ts)
				}
			}
		}
	}
	if clockAdvances {
		candidates = s.appendClockCandidates(req, candidates)
	}
	slices.Sort(candidates)
	candidates = slices.Compact(candidates)

	for _, t := range candidates {
		if t <= base {
			continue
		}
		future := s.viewAt(t, grantChanges)
		later := future.decideOnce(ctx, req, nil)
		if !reusable(dec, later) {
			return t
		}
	}
	return 0
}

func attenuationUsesClock(atts []spi.Attenuation) bool {
	for _, att := range atts {
		for _, c := range att.When {
			if c.ReferencesClock() {
				return true
			}
		}
	}
	return false
}

// reusable reports whether the decision taken now may still be reused once the
// same request is decided as later.
func reusable(now, later Decision) bool {
	if now.Allowed {
		return later.Allowed && later.Fields.Covers(now.Fields)
	}
	return !later.Allowed
}

// viewAt returns a snapshot whose decisions equal those of a snapshot captured
// at wall-clock second t, assuming policy content is unchanged. The clock only
// affects which grants are active and, for requests that do not pin
// Context.Now, the value of context.now.
func (s *Snapshot) viewAt(t int64, grantChanges bool) *Snapshot {
	v := *s
	v.capturedAt = t
	if !grantChanges {
		return &v
	}
	v.exactDeny, v.wildcardDeny, v.exactAllow, v.wildcardAllow = nil, nil, nil, nil
	var active []spi.Grant
	roles := slices.Clone(s.membershipRoles)
	for _, g := range s.timeline {
		if !g.Active(t) {
			continue
		}
		active = append(active, g)
		if g.Source == spi.GrantRole && g.Role != "" && !slices.Contains(roles, g.Role) {
			roles = append(roles, g.Role)
		}
	}
	slices.Sort(roles)
	v.roles = roles
	v.indexGrants(active)
	return &v
}

// appendClockCandidates appends the context.now breakpoints of every retained
// rule and attenuation, resolved against req exactly as evaluation resolves
// them (per resource state, or in collection mode).
func (s *Snapshot) appendClockCandidates(req Request, dst []int64) []int64 {
	meta, ok := s.registry.Lookup(req.Action)
	if !ok {
		return dst
	}
	targetTenant := req.Resource.Tenant
	if targetTenant == "" {
		targetTenant = req.Context.Tenant
	}
	if targetTenant == "" {
		targetTenant = s.tenant
	}
	collection := req.Collection || meta.Collection
	env := &evalEnv{
		snap:         s,
		req:          &req,
		targetTenant: targetTenant,
		now:          s.capturedAt,
	}
	visit := func(when []expr.Cond) {
		for _, c := range when {
			if !c.ReferencesClock() {
				continue
			}
			if collection {
				dst = c.AppendClockBreakpoints(dst, env, true, s.evalOpts)
				continue
			}
			strSets := req.Resource.AttrSets
			intSets := req.Resource.IntAttrSets
			boolSets := req.Resource.BoolAttrSets
			n := max(len(strSets), len(intSets), len(boolSets))
			if n == 0 {
				env.curAttrs, env.curIntAttrs, env.curBoolAttrs = nil, nil, nil
				dst = c.AppendClockBreakpoints(dst, env, false, s.evalOpts)
				continue
			}
			for i := 0; i < n; i++ {
				env.setCurState(i, strSets, intSets, boolSets)
				dst = c.AppendClockBreakpoints(dst, env, false, s.evalOpts)
			}
		}
	}
	if !s.subject.BreakGlass {
		grants := s.timeline
		if s.nextTransitionAt == 0 {
			// No grant changes with time: the indexed active rules are the full set.
			for _, lists := range [][][]indexedRule{
				{s.wildcardDeny, s.wildcardAllow},
			} {
				for _, list := range lists {
					for i := range list {
						visit(list[i].rule.When)
					}
				}
			}
			for _, m := range []map[string][]indexedRule{s.exactDeny, s.exactAllow} {
				for _, list := range m {
					for i := range list {
						visit(list[i].rule.When)
					}
				}
			}
		} else {
			for _, g := range grants {
				for _, ru := range g.Rules {
					visit(ru.When)
				}
			}
		}
	}
	for _, att := range s.attenuations {
		visit(att.When)
	}
	return dst
}
