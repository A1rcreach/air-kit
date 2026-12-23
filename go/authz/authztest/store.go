// Package authztest provides thread-safe in-memory SPI implementations,
// fixture builders, and assertion helpers for testing applications built on air-authz.
package authztest

import (
	"context"
	"maps"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/A1rcreach/air-kit/go/authz"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

// MemoryStore is a concurrency-safe in-memory implementation of spi.ReadView
// and spi.Transactor with call counters for verifying O(1) StillValid fast paths.
type MemoryStore struct {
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

// NewMemoryStore creates an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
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
func (s *MemoryStore) SetPrincipal(rec spi.PrincipalRecord) *MemoryStore {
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
func (s *MemoryStore) AddGrant(tenant, subjectID string, g spi.Grant) *MemoryStore {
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
func (s *MemoryStore) ClearGrants(tenant, subjectID string) *MemoryStore {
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
func (s *MemoryStore) SetRole(tenant, role string, rules ...spi.Rule) *MemoryStore {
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
func (s *MemoryStore) BumpRevision(tenant string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := normTenant(tenant)
	s.revisions[t]++
	return s.revisions[t]
}

// ResetCounters resets all SPI call counters to zero.
func (s *MemoryStore) ResetCounters() {
	s.revCalls.Store(0)
	s.principalCalls.Store(0)
	s.grantsCalls.Store(0)
	s.roleCalls.Store(0)
}

func (s *MemoryStore) RevisionCalls() int64    { return s.revCalls.Load() }
func (s *MemoryStore) PrincipalCalls() int64   { return s.principalCalls.Load() }
func (s *MemoryStore) GrantsCalls() int64      { return s.grantsCalls.Load() }
func (s *MemoryStore) RoleVersionCalls() int64 { return s.roleCalls.Load() }

// Read implements spi.Transactor.
func (s *MemoryStore) Read(_ context.Context, fn func(spi.ReadView) error) error {
	return fn(s)
}

// Revision implements spi.RevisionStore.
func (s *MemoryStore) Revision(_ context.Context, tenant string) (int64, error) {
	s.revCalls.Add(1)
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.revisions[normTenant(tenant)], nil
}

// GetPrincipal implements spi.PrincipalProvider.
func (s *MemoryStore) GetPrincipal(_ context.Context, tenant, subjectID string) (spi.PrincipalRecord, error) {
	s.principalCalls.Add(1)
	s.mu.RLock()
	defer s.mu.RUnlock()
	t := normTenant(tenant)
	rec, ok := s.principals[t][subjectID]
	if !ok {
		return spi.PrincipalRecord{}, spi.ErrNotFound
	}
	rec.Groups = slices.Clone(rec.Groups)
	rec.Attrs = maps.Clone(rec.Attrs)
	return rec, nil
}

// GrantsOf implements spi.PolicyStore.
func (s *MemoryStore) GrantsOf(_ context.Context, tenant, subjectID string) ([]spi.Grant, error) {
	s.grantsCalls.Add(1)
	s.mu.RLock()
	defer s.mu.RUnlock()
	t := normTenant(tenant)
	return slices.Clone(s.grants[t][subjectID]), nil
}

// RoleVersions implements spi.PolicyStore.
func (s *MemoryStore) RoleVersions(_ context.Context, tenant string, roles []string) ([]spi.RoleVersion, error) {
	s.roleCalls.Add(1)
	s.mu.RLock()
	defer s.mu.RUnlock()
	t := normTenant(tenant)
	out := make([]spi.RoleVersion, 0, len(roles))
	for _, r := range roles {
		if rv, ok := s.roles[t][r]; ok {
			out = append(out, rv)
		}
	}
	return out, nil
}

// MemoryRelations is a thread-safe in-memory spi.RelationResolver.
type MemoryRelations struct {
	mu   sync.RWMutex
	rels map[relKey]struct{}
}

type relKey struct {
	tenant       string
	subjectID    string
	relation     string
	resourceType string
	resourceID   string
}

// NewMemoryRelations creates an empty MemoryRelations resolver.
func NewMemoryRelations() *MemoryRelations {
	return &MemoryRelations{rels: make(map[relKey]struct{})}
}

// Add registers a relation tuple.
func (m *MemoryRelations) Add(tenant, subjectID, relation, resourceType, resourceID string) *MemoryRelations {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rels[relKey{
		tenant:       normTenant(tenant),
		subjectID:    subjectID,
		relation:     relation,
		resourceType: resourceType,
		resourceID:   resourceID,
	}] = struct{}{}
	return m
}

// HasRelation implements spi.RelationResolver.
func (m *MemoryRelations) HasRelation(_ context.Context, tenant, subjectID, relation, resourceType, resourceID string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.rels[relKey{
		tenant:       normTenant(tenant),
		subjectID:    subjectID,
		relation:     relation,
		resourceType: resourceType,
		resourceID:   resourceID,
	}]
	return ok, nil
}
