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

// Resource is the business-agnostic target of an authorization request.
//
// AttrSets, IntAttrSets, and BoolAttrSets hold every resource state touched by
// the request (e.g. both current and proposed state on an update, or every item
// in a batch operation). Within each state i, keys in AttrSets[i] take precedence
// over top-level Resource.{ID,Type,Owner}, and IntAttrSets[i]/BoolAttrSets[i]
// take precedence over Resource.{IntAttrs,BoolAttrs}.
//
// Allow rules must satisfy EVERY state (universal quantifier); Deny rules reject
// the entire request if ANY state matches (existential quantifier).
type Resource struct {
	Type         string
	ID           string
	Tenant       string
	Owner        string
	Relations    map[string][]string
	Scopes       []scope.Ref
	AttrSets     []map[string]string
	IntAttrs     map[string]int64
	BoolAttrs    map[string]bool
	IntAttrSets  []map[string]int64
	BoolAttrSets []map[string]bool
}

// NoResource returns an empty resource with no specific target.
func NoResource() Resource { return Resource{} }

// TypedResource returns a resource representing a resource type without a specific ID.
func TypedResource(typ string) Resource {
	return Resource{
		Type:     typ,
		AttrSets: []map[string]string{{"type": typ}},
	}
}

// NamedResource returns a resource with Type and ID bound.
func NamedResource(typ, id string) Resource {
	attrs := make(map[string]string, 2)
	if typ != "" {
		attrs["type"] = typ
	}
	if id != "" {
		attrs["id"] = id
	}
	var sets []map[string]string
	if len(attrs) > 0 {
		sets = []map[string]string{attrs}
	}
	return Resource{Type: typ, ID: id, AttrSets: sets}
}

// OwnedResource returns a named resource with Owner bound.
func OwnedResource(typ, id, owner string) Resource {
	r := NamedResource(typ, id)
	r.Owner = owner
	if owner != "" {
		if len(r.AttrSets) == 0 {
			r.AttrSets = []map[string]string{{"owner": owner}}
		} else {
			r.AttrSets[0]["owner"] = owner
		}
	}
	return r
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
