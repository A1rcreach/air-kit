package authz

import (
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
	// timeline holds every grant that is active now or becomes active later
	// (already expired grants excluded), with role rules materialized. It is
	// populated only when nextTransitionAt != 0, i.e. when the grant set can
	// still change with time, and is read only by validity computation.
	timeline []spi.Grant
	// usesClock reports whether any retained rule or attenuation condition
	// reads context.now.
	usesClock bool
	// membershipRoles are role names conferred by organizational memberships,
	// which have no time window. Recorded only together with timeline.
	membershipRoles []string
	attenuations    []spi.Attenuation
	exactDeny       map[string][]indexedRule
	wildcardDeny    []indexedRule
	exactAllow      map[string][]indexedRule
	wildcardAllow   []indexedRule
	refused         *Decision
	refusedStep     *audit.Step
	registry        *schema.Registry
	orgResolver     scope.OrgResolver
	relResolver     spi.RelationResolver
	evalOpts        expr.EvalOptions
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
