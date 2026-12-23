// Package memory provides concurrency-safe in-memory SPI implementations
// (Store and Relations) suitable for embedded/static policies, prototypes, and
// tests without importing package testing.
package memory

import (
	"context"
	"maps"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/A1rcreach/air-kit/go/authz"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

// Store is a concurrency-safe in-memory implementation of spi.ReadView and
// spi.Transactor with call counters for verifying O(1) StillValid fast paths.
type Store struct {
	mu         sync.RWMutex
	revisions  map[string]int64
	principals map[string]map[string]spi.PrincipalRecord // tenant -> subjectID -> record
	grants     map[string]map[string][]spi.Grant         // tenant -> subjectID -> grants
	roles      map[string]map[string]spi.RoleVersion     // tenant -> role -> version

	revCalls       atomic.Int64
	principalCalls atomic.Int64
	grantsCalls    atomic.Int64
	roleCalls      atomic.Int64
}

// NewStore creates an empty in-memory Store.
func NewStore() *Store {
	return &Store{
		revisions:  make(map[string]int64),
		principals: make(map[string]map[string]spi.PrincipalRecord),
		grants:     make(map[string]map[string][]spi.Grant),
		roles:      make(map[string]map[string]spi.RoleVersion),
	}
}

func normTenant(tenant string) string {
	if tenant == "" {
		return authz.DefaultTenant
	}
	return tenant
}

// SetPrincipal registers or replaces a principal record and bumps the tenant revision.
func (s *Store) SetPrincipal(rec spi.PrincipalRecord) *Store {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := normTenant(rec.Tenant)
	rec.Tenant = t
	rec.Groups = slices.Clone(rec.Groups)
	rec.Attrs = maps.Clone(rec.Attrs)
	rec.IntAttrs = maps.Clone(rec.IntAttrs)
	rec.BoolAttrs = maps.Clone(rec.BoolAttrs)
	if s.principals[t] == nil {
		s.principals[t] = make(map[string]spi.PrincipalRecord)
	}
	s.principals[t][rec.ID] = rec
	s.revisions[t]++
	return s
}

// AddGrant appends a grant to subjectID within tenant and bumps the tenant revision.
func (s *Store) AddGrant(tenant, subjectID string, g spi.Grant) *Store {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := normTenant(tenant)
	if g.Tenant == "" {
		g.Tenant = t
	}
	if s.grants[t] == nil {
		s.grants[t] = make(map[string][]spi.Grant)
	}
	s.grants[t][subjectID] = append(s.grants[t][subjectID], g)
	s.revisions[t]++
	return s
}

// ClearGrants removes all grants of subjectID within tenant and bumps the tenant revision.
func (s *Store) ClearGrants(tenant, subjectID string) *Store {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := normTenant(tenant)
	if s.grants[t] != nil {
		delete(s.grants[t], subjectID)
	}
	s.revisions[t]++
	return s
}

// SetRole sets a role's active rule version within tenant and bumps the tenant revision.
func (s *Store) SetRole(tenant, role string, rules ...spi.Rule) *Store {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := normTenant(tenant)
	if s.roles[t] == nil {
		s.roles[t] = make(map[string]spi.RoleVersion)
	}
	prev := s.roles[t][role]
	s.roles[t][role] = spi.RoleVersion{
		Role:    role,
		Version: prev.Version + 1,
		Rules:   slices.Clone(rules),
	}
	s.revisions[t]++
	return s
}

// BumpRevision manually increments tenant's authorization revision.
func (s *Store) BumpRevision(tenant string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := normTenant(tenant)
	s.revisions[t]++
	return s.revisions[t]
}

// ResetCounters resets all SPI call counters to zero.
func (s *Store) ResetCounters() {
	s.revCalls.Store(0)
	s.principalCalls.Store(0)
	s.grantsCalls.Store(0)
	s.roleCalls.Store(0)
}

func (s *Store) RevisionCalls() int64    { return s.revCalls.Load() }
func (s *Store) PrincipalCalls() int64   { return s.principalCalls.Load() }
func (s *Store) GrantsCalls() int64      { return s.grantsCalls.Load() }
func (s *Store) RoleVersionCalls() int64 { return s.roleCalls.Load() }

// Read implements spi.Transactor.
func (s *Store) Read(_ context.Context, fn func(spi.ReadView) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return fn(s)
}

// Revision implements spi.RevisionStore.
func (s *Store) Revision(_ context.Context, tenant string) (int64, error) {
	s.revCalls.Add(1)
	t := normTenant(tenant)
	return s.revisions[t], nil
}

// GetPrincipal implements spi.PrincipalProvider.
func (s *Store) GetPrincipal(_ context.Context, tenant, subjectID string) (spi.PrincipalRecord, error) {
	s.principalCalls.Add(1)
	t := normTenant(tenant)
	if m := s.principals[t]; m != nil {
		if rec, ok := m[subjectID]; ok {
			rec.Groups = slices.Clone(rec.Groups)
			rec.Attrs = maps.Clone(rec.Attrs)
			rec.IntAttrs = maps.Clone(rec.IntAttrs)
			rec.BoolAttrs = maps.Clone(rec.BoolAttrs)
			return rec, nil
		}
	}
	return spi.PrincipalRecord{}, spi.ErrNotFound
}

// GrantsOf implements spi.PolicyStore.
func (s *Store) GrantsOf(_ context.Context, tenant, subjectID string) ([]spi.Grant, error) {
	s.grantsCalls.Add(1)
	t := normTenant(tenant)
	if m := s.grants[t]; m != nil {
		return slices.Clone(m[subjectID]), nil
	}
	return nil, nil
}

// RoleVersions implements spi.PolicyStore.
func (s *Store) RoleVersions(_ context.Context, tenant string, roles []string) ([]spi.RoleVersion, error) {
	s.roleCalls.Add(1)
	t := normTenant(tenant)
	m := s.roles[t]
	if m == nil {
		return nil, nil
	}
	out := make([]spi.RoleVersion, 0, len(roles))
	for _, r := range roles {
		if v, ok := m[r]; ok {
			v.Rules = slices.Clone(v.Rules)
			out = append(out, v)
		}
	}
	return out, nil
}

// Relations is a concurrency-safe in-memory spi.RelationResolver.
type Relations struct {
	mu   sync.RWMutex
	rels map[relKey]bool
}

type relKey struct {
	tenant   string
	subject  string
	relation string
	resType  string
	resID    string
}

// NewRelations creates an empty Relations resolver.
func NewRelations() *Relations {
	return &Relations{rels: make(map[relKey]bool)}
}

// Add registers a relation tuple.
func (m *Relations) Add(tenant, subjectID, relation, resourceType, resourceID string) *Relations {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rels[relKey{
		tenant:   normTenant(tenant),
		subject:  subjectID,
		relation: relation,
		resType:  resourceType,
		resID:    resourceID,
	}] = true
	return m
}

// HasRelation implements spi.RelationResolver.
func (m *Relations) HasRelation(_ context.Context, tenant, subjectID, relation, resourceType, resourceID string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.rels[relKey{
		tenant:   normTenant(tenant),
		subject:  subjectID,
		relation: relation,
		resType:  resourceType,
		resID:    resourceID,
	}], nil
}
