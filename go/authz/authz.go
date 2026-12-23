// Package authz is the root facade of air-authz: a zero-dependency,
// general-purpose Go authorization framework combining orthogonal ActionMeta,
// Kleene-K3 typed ABAC conditions, multi-tenant hard isolation, pluggable
// organization/scope hierarchies, ReBAC relations, attenuation chains,
// immutable action-indexed snapshots, O(1) StillValid fast paths, and
// polynomial-time delegation proofs.
package authz

import (
	"github.com/A1rcreach/air-kit/go/authz/scope"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

// DefaultTenant is the internal tenant identifier automatically used when the
// engine runs in SingleTenant mode so single-tenant callers never pass a tenant ID.
const DefaultTenant = "_default"

// TenantMode controls whether tenant isolation is enforced across principals,
// resources, grants, and revisions.
type TenantMode uint8

const (
	// SingleTenant (default) normalizes all empty tenants to DefaultTenant with
	// zero tenant boilerplate for callers.
	SingleTenant TenantMode = iota
	// MultiTenant requires an explicit Tenant on every authenticated principal,
	// isolates revisions per tenant, and hard-denies cross-tenant access unless
	// explicitly authorized by a Platform grant.
	MultiTenant
)

// Subject identifies the calling principal of an authorization request.
//
// Attribute resolution order for subject.<key>:
//  1. Direct Subject.Attrs / IntAttrs / BoolAttrs supplied by the caller.
//  2. PrincipalRecord.Attrs / IntAttrs / BoolAttrs loaded from PrincipalProvider.
//  3. For string attributes only: matching scope.Membership.Attrs (in membership
//     order) whose scope applies to the target resource.
type Subject struct {
	ID           string
	Tenant       string
	Groups       []string
	Attrs        map[string]string
	IntAttrs     map[string]int64
	BoolAttrs    map[string]bool
	BreakGlass   bool
	Internal     string
	Attenuations []spi.Attenuation
}

// State holds one typed attribute snapshot of a Resource (for example the
// current state of a single resource, or one state in a multi-state update or
// batch operation).
type State struct {
	Attrs     map[string]string
	IntAttrs  map[string]int64
	BoolAttrs map[string]bool
}

// IsEmpty reports whether s carries no attributes of any kind.
func (s State) IsEmpty() bool {
	return len(s.Attrs) == 0 && len(s.IntAttrs) == 0 && len(s.BoolAttrs) == 0
}

// Resource is the business-agnostic target of an authorization request.
//
// For single-state requests (the common case), populate the embedded State
// fields directly (r.Attrs, r.IntAttrs, r.BoolAttrs). For multi-state requests
// (e.g. current + proposed state on an update, or every item in a batch),
// populate States and leave the embedded State empty. Populating both State
// and States is ambiguous and fails closed.
//
// Within any evaluated State, string keys "id", "type", and "owner" take
// precedence over top-level Resource.{ID,Type,Owner}.
//
// Allow rules must satisfy EVERY state (universal quantifier); Deny rules reject
// the entire request if ANY state matches (existential quantifier).
type Resource struct {
	Type      string
	ID        string
	Tenant    string
	Owner     string
	Relations map[string][]string
	Scopes    []scope.Ref
	State
	States []State
}

// NoResource returns an empty resource with no specific target.
func NoResource() Resource { return Resource{} }

// TypedResource returns a resource representing a resource type without a specific ID.
func TypedResource(typ string) Resource {
	return Resource{Type: typ}
}

// NamedResource returns a resource with Type and ID bound.
func NamedResource(typ, id string) Resource {
	return Resource{Type: typ, ID: id}
}

// OwnedResource returns a named resource with Owner bound.
func OwnedResource(typ, id, owner string) Resource {
	return Resource{Type: typ, ID: id, Owner: owner}
}

// Context carries ambient request context readable by conditions under context.*.
// Now populates context.now (KindInt); Tenant populates context.tenant (KindString);
// Attrs, IntAttrs, and BoolAttrs populate arbitrary context.<key> references.
type Context struct {
	Now       int64
	Tenant    string
	Attrs     map[string]string
	IntAttrs  map[string]int64
	BoolAttrs map[string]bool
}

// Request is a single authorization question evaluated against a Snapshot or Engine.
type Request struct {
	Action     string
	Resource   Resource
	Context    Context
	Collection bool
	// ItemAction optionally overrides ActionMeta.ItemAction for collection opening.
	ItemAction string
}
