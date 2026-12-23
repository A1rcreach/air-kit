// Package scope defines the pluggable organization and scope hierarchy SPI.
//
// The core authorization engine never hardcodes any organizational structure
// (company, department, team, project, workspace, etc.). Instead, callers plug
// in an OrgResolver — or use one of the built-in Flat, Tree, or Matrix (DAG)
// resolvers — to map resource scope references and subject memberships into
// canonical scope paths.
package scope

import (
	"context"
	"errors"
	"slices"
	"strings"
)

var (
	// ErrCycleDetected is returned when a hierarchy traversal encounters a cycle.
	ErrCycleDetected = errors.New("scope: cycle detected in organization hierarchy")
	// ErrMaxDepthExceeded is returned when a hierarchy exceeds the configured depth limit.
	ErrMaxDepthExceeded = errors.New("scope: organization hierarchy exceeds maximum depth")
)

// Ref uniquely identifies a scope node within a tenant (e.g. kind="dept", id="eng").
type Ref struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// IsZero reports whether r is the empty scope reference.
func (r Ref) IsZero() bool {
	return r.Kind == "" && r.ID == ""
}

// Valid reports whether r has both non-empty Kind and ID without ':' or whitespace.
func (r Ref) Valid() bool {
	if r.Kind == "" || r.ID == "" {
		return false
	}
	if strings.ContainsAny(r.Kind, ": \t\n\r") || strings.ContainsAny(r.ID, " \t\n\r") {
		return false
	}
	return true
}

// String returns the canonical "kind:id" representation.
func (r Ref) String() string {
	if r.IsZero() {
		return ""
	}
	return r.Kind + ":" + r.ID
}

// ParseRef parses a canonical "kind:id" string into a Ref.
func ParseRef(s string) (Ref, bool) {
	kind, id, ok := strings.Cut(s, ":")
	if !ok {
		return Ref{}, false
	}
	ref := Ref{Kind: kind, ID: id}
	if !ref.Valid() {
		return Ref{}, false
	}
	return ref, true
}

// Path is an ordered chain of scope Refs from root down to a target scope node.
// Example: [org:acme, dept:eng, team:infra].
type Path []Ref

// Leaf returns the deepest Ref in the path, or zero Ref if empty.
func (p Path) Leaf() Ref {
	if len(p) == 0 {
		return Ref{}
	}
	return p[len(p)-1]
}

// Contains reports whether target appears anywhere along p.
func (p Path) Contains(target Ref) bool {
	return slices.Contains(p, target)
}

// IsAncestorOf reports whether p is a prefix of other (inclusive).
func (p Path) IsAncestorOf(other Path) bool {
	if len(p) > len(other) {
		return false
	}
	for i := range p {
		if p[i] != other[i] {
			return false
		}
	}
	return true
}

// Equal reports whether p and other have identical Refs.
func (p Path) Equal(other Path) bool {
	return slices.Equal(p, other)
}

// Strings returns the canonical "kind:id" string of each Ref in p.
func (p Path) Strings() []string {
	if len(p) == 0 {
		return nil
	}
	out := make([]string, len(p))
	for i, r := range p {
		out[i] = r.String()
	}
	return out
}

// String joins the path elements with "/".
func (p Path) String() string {
	return strings.Join(p.Strings(), "/")
}

// Inheritance controls whether a scoped grant or membership cascades down to
// descendant scopes or applies only to the exact scope node.
type Inheritance uint8

const (
	// InheritDownward applies to the attached scope and all of its descendants.
	// Zero value defaults to InheritDownward for ergonomic struct literals.
	InheritDownward Inheritance = 0
	// InheritExactOnly applies strictly to resources whose leaf scope equals At.
	InheritExactOnly Inheritance = 1
)

// String returns the canonical name of the inheritance mode.
func (i Inheritance) String() string {
	if i == InheritExactOnly {
		return "exact_only"
	}
	return "downward"
}

// Matches reports whether a binding at target with inheritance mode inh applies
// to at least one of the resolved resourcePaths.
// A zero target matches unconditionally (tenant-wide scope).
func Matches(target Ref, inh Inheritance, resourcePaths []Path) bool {
	if target.IsZero() {
		return true
	}
	if len(resourcePaths) == 0 {
		return false
	}
	for _, p := range resourcePaths {
		if inh == InheritExactOnly {
			if p.Leaf() == target {
				return true
			}
		} else {
			if p.Contains(target) {
				return true
			}
		}
	}
	return false
}

// MatchesAny reports whether any Ref in targets matches resourcePaths under inh.
// An empty targets slice matches unconditionally.
func MatchesAny(targets []Ref, inh Inheritance, resourcePaths []Path) bool {
	if len(targets) == 0 {
		return true
	}
	for _, t := range targets {
		if Matches(t, inh, resourcePaths) {
			return true
		}
	}
	return false
}

// Membership binds a subject to a scope node with scoped roles, groups,
// string attributes (exposed as fallback for subject.<key> when this membership
// applies to the target resource), and an inheritance policy.
type Membership struct {
	At          Ref               `json:"at"`
	Roles       []string          `json:"roles,omitempty"`
	Groups      []string          `json:"groups,omitempty"`
	Attrs       map[string]string `json:"attrs,omitempty"`
	Inheritance Inheritance       `json:"inheritance,omitempty"`
}

// AppliesTo reports whether this membership applies to a resource whose
// resolved ancestor chains are resourcePaths.
func (m Membership) AppliesTo(resourcePaths []Path) bool {
	return Matches(m.At, m.Inheritance, resourcePaths)
}

// CollectScopeRefs returns the sorted, deduplicated "kind:id" strings across
// all Refs in paths, suitable for projecting into ABAC "resource.scopes".
func CollectScopeRefs(paths []Path) []string {
	if len(paths) == 0 {
		return nil
	}
	var out []string
	for _, p := range paths {
		for _, r := range p {
			if !r.IsZero() {
				out = append(out, r.String())
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// OrgResolver is the pluggable SPI connecting air-authz to any host application's
// organizational structure (flat, single-parent tree, or multi-parent matrix/DAG).
type OrgResolver interface {
	// ResolveResource expands each resource scope Ref into all canonical
	// root-to-leaf ancestor Paths within tenant.
	ResolveResource(ctx context.Context, tenant string, refs []Ref) ([]Path, error)
	// Memberships returns the subject's organizational memberships within tenant.
	Memberships(ctx context.Context, tenant string, subjectID string) ([]Membership, error)
}
