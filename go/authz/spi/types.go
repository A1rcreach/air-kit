// Package spi defines the pure storage, identity, relation, revision, and clock
// service-provider interfaces that connect air-authz to any host application.
//
// It depends only on the value-type packages (schema, expr, scope) and the Go
// standard library.
package spi

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/scope"
)

// Effect is whether a rule permits or forbids matching actions.
type Effect string

const (
	EffectAllow Effect = "allow"
	EffectDeny  Effect = "deny"
)

// Rule is a single allow or deny statement over one or more action patterns,
// guarded by typed conditions and an explicit result-field projection.
//
// Prefer Allow and Deny constructors so Effect and Fields are never left unset.
// Fields is required on the wire: JSON must carry an explicit FieldSet object
// ({"all":true}, {"list":[...]}, or {"list":[]}). Omitted fields fail decoding.
type Rule struct {
	Effect  Effect          `json:"effect"`
	Actions []string        `json:"actions"`
	When    []expr.Cond     `json:"when,omitempty"`
	Fields  schema.FieldSet `json:"fields"`
}

// Allow constructs an allow Rule with an explicit FieldSet and action patterns.
func Allow(fields schema.FieldSet, actions ...string) Rule {
	return Rule{
		Effect:  EffectAllow,
		Actions: slices.Clone(actions),
		Fields:  fields.Clone(),
	}
}

// Deny constructs a deny Rule for actions. Deny rules never project fields and
// carry schema.NoFields() so Fields is always explicitly set.
func Deny(actions ...string) Rule {
	return Rule{
		Effect:  EffectDeny,
		Actions: slices.Clone(actions),
		Fields:  schema.NoFields(),
	}
}

// WithWhen returns a copy of r with conds appended to its condition list.
func (r Rule) WithWhen(conds ...expr.Cond) Rule {
	if len(conds) == 0 {
		return r
	}
	when := make([]expr.Cond, 0, len(r.When)+len(conds))
	when = append(when, r.When...)
	when = append(when, conds...)
	r.When = when
	return r
}

// Validate checks that r has a valid effect, at least one action pattern, and
// an explicitly initialized FieldSet.
func (r Rule) Validate() error {
	if r.Effect != EffectAllow && r.Effect != EffectDeny {
		return fmt.Errorf("spi: invalid rule effect %q", r.Effect)
	}
	if len(r.Actions) == 0 {
		return fmt.Errorf("spi: rule requires at least one action")
	}
	if !r.Fields.IsSet() {
		return fmt.Errorf("spi: rule fields must be explicitly set")
	}
	return nil
}

// UnmarshalJSON requires an explicit fields object and rejects legacy encodings.
func (r *Rule) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	fieldsRaw, ok := raw["fields"]
	if !ok {
		return fmt.Errorf("spi: Rule.fields is required")
	}
	type ruleBody struct {
		Effect  Effect      `json:"effect"`
		Actions []string    `json:"actions"`
		When    []expr.Cond `json:"when"`
	}
	var body ruleBody
	if err := json.Unmarshal(data, &body); err != nil {
		return err
	}
	var fields schema.FieldSet
	if err := json.Unmarshal(fieldsRaw, &fields); err != nil {
		return err
	}
	r.Effect = body.Effect
	r.Actions = body.Actions
	r.When = body.When
	r.Fields = fields
	return nil
}

// MatchesAction reports whether any pattern in r.Actions matches action.
// When explicitOnly is true, wildcards never match.
func (r Rule) MatchesAction(action string, explicitOnly bool) bool {
	for _, pat := range r.Actions {
		if schema.MatchPattern(pat, action, explicitOnly) {
			return true
		}
	}
	return false
}

// GrantSource identifies how a Grant was issued.
type GrantSource string

const (
	GrantRole     GrantSource = "role"
	GrantDirect   GrantSource = "direct"
	GrantPlatform GrantSource = "platform"
)

// Grant attaches a role or direct rule set to a principal within a validity
// window and optional organizational scopes.
type Grant struct {
	ID          string            `json:"id"`
	Tenant      string            `json:"tenant,omitempty"`
	Source      GrantSource       `json:"source"`
	Role        string            `json:"role,omitempty"`
	Rules       []Rule            `json:"rules,omitempty"`
	Scopes      []scope.Ref       `json:"scopes,omitempty"`
	Inheritance scope.Inheritance `json:"inheritance,omitempty"`
	// Platform marks an explicit cross-tenant platform grant. Only Platform
	// grants may cross tenant boundaries in multi-tenant mode.
	Platform  bool  `json:"platform,omitempty"`
	NotBefore int64 `json:"not_before,omitempty"`
	NotAfter  int64 `json:"not_after,omitempty"`
}

// RoleGrant creates a role-backed Grant with optional organizational scopes.
func RoleGrant(id, role string, scopes ...scope.Ref) Grant {
	return Grant{
		ID:     id,
		Source: GrantRole,
		Role:   role,
		Scopes: slices.Clone(scopes),
	}
}

// DirectGrant creates a direct-rule Grant.
func DirectGrant(id string, rules ...Rule) Grant {
	return Grant{
		ID:     id,
		Source: GrantDirect,
		Rules:  slices.Clone(rules),
	}
}

// PlatformGrant creates an explicit cross-tenant Platform Grant.
func PlatformGrant(id string, rules ...Rule) Grant {
	return Grant{
		ID:       id,
		Source:   GrantPlatform,
		Platform: true,
		Rules:    slices.Clone(rules),
	}
}

// WithWindow returns a copy of g with its validity window set.
func (g Grant) WithWindow(notBefore, notAfter int64) Grant {
	g.NotBefore = notBefore
	g.NotAfter = notAfter
	return g
}

// Window returns the grant's validity interval.
func (g Grant) Window() expr.Window {
	return expr.Window{NotBefore: g.NotBefore, NotAfter: g.NotAfter}
}

// Active reports whether g is active at unix timestamp now.
func (g Grant) Active(now int64) bool {
	return g.Window().Active(now)
}

// RoleVersion is the active rule set of a named role.
type RoleVersion struct {
	Role    string `json:"role"`
	Version int64  `json:"version"`
	Rules   []Rule `json:"rules"`
}

// PrincipalStatus indicates whether an account is active, disabled, or deleted.
type PrincipalStatus uint8

const (
	StatusActive PrincipalStatus = iota
	StatusDisabled
	StatusDeleted
)

// PrincipalRecord is the identity state loaded for a subject during snapshot capture.
type PrincipalRecord struct {
	ID         string
	Tenant     string
	Status     PrincipalStatus
	Groups     []string
	Attrs      map[string]string
	IntAttrs   map[string]int64
	BoolAttrs  map[string]bool
	BreakGlass bool // e.g. local root: bypasses policy rules (still audited)
}

// Attenuation is a generic capability-narrowing layer (such as an API token
// scope, OAuth scope, or subtask delegation) intersected with Allow decisions.
// An Attenuation can ONLY narrow permissions; it can never grant new ones or
// override an explicit Deny.
type Attenuation struct {
	Name    string           `json:"name,omitempty"`
	Actions []string         `json:"actions,omitempty"` // empty = all actions allowed by grant
	When    []expr.Cond      `json:"when,omitempty"`    // all must hold
	Fields  *schema.FieldSet `json:"fields,omitempty"`  // nil = do not narrow; non-nil (incl. empty) = intersect
}

// AllowsAction reports whether a permits action (respecting explicitOnly).
func (a Attenuation) AllowsAction(action string, explicitOnly bool) bool {
	if len(a.Actions) == 0 {
		return true
	}
	for _, pat := range a.Actions {
		if schema.MatchPattern(pat, action, explicitOnly) {
			return true
		}
	}
	return false
}
