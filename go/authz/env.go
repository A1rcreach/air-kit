package authz

import (
	"strings"

	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/scope"
)

// evalEnv implements expr.Env for a single decision against a Snapshot.
type evalEnv struct {
	snap              *Snapshot
	req               *Request
	targetTenant      string
	now               int64
	effectiveGroups   []string
	resourcePaths     []scope.Path
	resourceScopeRefs []string
	curState          *State
}

func (e *evalEnv) whenMatches(when []expr.Cond, collection bool, isDeny bool) bool {
	if len(when) == 0 {
		return true
	}
	if collection {
		e.curState = nil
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

	states := e.req.Resource.States
	if len(states) == 0 {
		e.curState = &e.req.Resource.State
		return e.allHold(when)
	}
	if isDeny {
		// Existential quantifier for Deny: ANY touched state matching all
		// conditions in when rejects the entire request.
		for i := range states {
			e.curState = &states[i]
			if e.allHold(when) {
				return true
			}
		}
		return false
	}
	// Universal quantifier for Allow: EVERY touched state must satisfy all
	// conditions in when.
	for i := range states {
		e.curState = &states[i]
		if !e.allHold(when) {
			return false
		}
	}
	return true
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
		if e.curState != nil && e.curState.Attrs != nil {
			if v, ok := e.curState.Attrs["id"]; ok {
				return v, true
			}
		}
		if e.req.Resource.ID != "" {
			return e.req.Resource.ID, true
		}
		return "", false
	case "resource.type":
		if e.curState != nil && e.curState.Attrs != nil {
			if v, ok := e.curState.Attrs["type"]; ok {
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
		if e.curState != nil && e.curState.Attrs != nil {
			if v, ok := e.curState.Attrs["owner"]; ok {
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
		if e.curState != nil && e.curState.Attrs != nil {
			v, exists := e.curState.Attrs[key]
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
		if e.curState != nil && e.curState.IntAttrs != nil {
			v, exists := e.curState.IntAttrs[key]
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
		if e.curState != nil && e.curState.BoolAttrs != nil {
			v, exists := e.curState.BoolAttrs[key]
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
