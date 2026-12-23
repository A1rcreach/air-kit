package authz

import (
	"strings"

	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/scope"
)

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
