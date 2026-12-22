// Package schema defines the static authorization schema: orthogonal ActionMeta,
// explicit FieldSet projections, resource types, and compile-time/startup validation.
//
// It depends solely on the Go standard library and contains zero business-domain coupling.
package schema

import (
	"slices"
	"strings"
)

// AuthMode is the orthogonal authorization mode of an action.
type AuthMode uint8

const (
	// ModeAnonymous allows anyone before a principal is authenticated.
	ModeAnonymous AuthMode = iota + 1
	// ModeSelf acts only on the calling principal itself; any authenticated principal
	// is permitted and never delegated via grants.
	ModeSelf
	// ModeAuthorized is decided strictly by active grants (plus AllowedRelations
	// when configured on ActionMeta, always subordinate to explicit deny).
	ModeAuthorized
	// ModeInternal is reserved for explicitly registered internal system principals;
	// ordinary accounts can never invoke it.
	ModeInternal
)

var authModeNames = [...]string{"", "anonymous", "self", "authorized", "internal"}

// String returns the canonical lowercase name of the AuthMode.
func (m AuthMode) String() string {
	if !m.Valid() {
		return "invalid"
	}
	return authModeNames[m]
}

// Valid reports whether m is a defined AuthMode.
func (m AuthMode) Valid() bool {
	return m >= ModeAnonymous && m <= ModeInternal
}

// ParseAuthMode parses a canonical auth mode name.
func ParseAuthMode(s string) (AuthMode, bool) {
	for m := ModeAnonymous; m <= ModeInternal; m++ {
		if authModeNames[m] == s {
			return m, true
		}
	}
	return 0, false
}

// EffectKind classifies the operational impact of an action.
type EffectKind uint8

const (
	EffectRead EffectKind = iota + 1
	EffectWrite
	EffectAdmin
)

var effectKindNames = [...]string{"", "read", "write", "admin"}

// String returns the canonical lowercase name of the EffectKind.
func (e EffectKind) String() string {
	if !e.Valid() {
		return "invalid"
	}
	return effectKindNames[e]
}

// Valid reports whether e is a defined EffectKind.
func (e EffectKind) Valid() bool {
	return e >= EffectRead && e <= EffectAdmin
}

// ParseEffectKind parses a canonical effect kind name.
func ParseEffectKind(s string) (EffectKind, bool) {
	for e := EffectRead; e <= EffectAdmin; e++ {
		if effectKindNames[e] == s {
			return e, true
		}
	}
	return 0, false
}

// ActionMeta is the orthogonal authorization metadata of an action.
type ActionMeta struct {
	Name         string
	ResourceType string
	Mode         AuthMode
	Effect       EffectKind
	// ExplicitOnly forbids matching by "prefix.*" or "*" wildcards:
	// a rule must list the action by its exact name.
	ExplicitOnly bool
	// AllowedRelations names resource relations (e.g. "owner", "maintainer")
	// that permit the action without an explicit grant, unless a matching deny applies.
	AllowedRelations []string
	// DeclaredFields lists the known projectable fields of this action's result.
	// Empty means the action does not declare field-level projection constraints.
	DeclaredFields []string
	// Collection marks an action that operates on a collection before per-item
	// attributes are loaded.
	Collection bool
	// ItemAction optionally names a per-item read action whose allow rules may
	// also open this collection action.
	ItemAction string
}

// Delegable reports whether a role or grant rule may name an action with this metadata.
func (m ActionMeta) Delegable() bool {
	return m.Mode == ModeAuthorized
}

// Valid reports whether m has a valid name, Mode, and Effect.
func (m ActionMeta) Valid() bool {
	if m.Name == "" || strings.ContainsAny(m.Name, " \t\n\r*") {
		return false
	}
	if !m.Mode.Valid() {
		return false
	}
	if m.Effect != 0 && !m.Effect.Valid() {
		return false
	}
	return true
}

// AllowsRelation reports whether rel is in AllowedRelations.
func (m ActionMeta) AllowsRelation(rel string) bool {
	return rel != "" && slices.Contains(m.AllowedRelations, rel)
}

// ValidActionPattern reports whether pattern is a syntactically valid exact
// action name or wildcard pattern ("*" or dot-delimited "prefix.*").
func ValidActionPattern(pattern string) bool {
	if pattern == "" || strings.ContainsAny(pattern, " \t\n\r") {
		return false
	}
	if pattern == "*" {
		return true
	}
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return len(prefix) > 1 && strings.HasSuffix(prefix, ".") && !strings.Contains(prefix, "*")
	}
	return !strings.Contains(pattern, "*")
}

// MatchPattern reports whether a rule's action pattern matches action.
// When explicitOnly is true, wildcard patterns never match; only exact equality matches.
func MatchPattern(pattern, action string, explicitOnly bool) bool {
	if pattern == "" || action == "" {
		return false
	}
	if pattern == action {
		return true
	}
	if explicitOnly {
		return false
	}
	if pattern == "*" {
		return true
	}
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return len(prefix) > 1 && strings.HasSuffix(prefix, ".") && !strings.Contains(prefix, "*") && strings.HasPrefix(action, prefix)
	}
	return false
}
