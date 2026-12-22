package scope

import (
	"context"
	"slices"
	"sync"
)

const defaultMaxDepth = 32

// ParentFunc looks up the single parent of ref within tenant.
// Return hasParent=false when ref is a root node.
type ParentFunc func(ctx context.Context, tenant string, ref Ref) (parent Ref, hasParent bool, err error)

// MembershipsFunc looks up a subject's organizational memberships within tenant.
type MembershipsFunc func(ctx context.Context, tenant string, subjectID string) ([]Membership, error)

// TreeConfig configures a single-parent hierarchical OrgResolver (e.g.
// Tenant -> Org -> Department -> Team -> Project of arbitrary depth).
type TreeConfig struct {
	Parent      ParentFunc
	Memberships MembershipsFunc
	MaxDepth    int // <= 0 defaults to 32
}

type treeResolver struct {
	parent      ParentFunc
	memberships MembershipsFunc
	maxDepth    int
}

// Tree builds an OrgResolver backed by a single-parent hierarchy with automatic
// ancestor chain resolution, cycle detection, and depth limiting.
func Tree(cfg TreeConfig) OrgResolver {
	maxDepth := cfg.MaxDepth
	if maxDepth <= 0 {
		maxDepth = defaultMaxDepth
	}
	return &treeResolver{
		parent:      cfg.Parent,
		memberships: cfg.Memberships,
		maxDepth:    maxDepth,
	}
}

func (t *treeResolver) ResolveResource(ctx context.Context, tenant string, refs []Ref) ([]Path, error) {
	if len(refs) == 0 {
		return nil, nil
	}
	out := make([]Path, 0, len(refs))
	for _, ref := range refs {
		if ref.IsZero() {
			continue
		}
		path, err := t.resolveOne(ctx, tenant, ref)
		if err != nil {
			return nil, err
		}
		out = append(out, path)
	}
	return out, nil
}

func (t *treeResolver) resolveOne(ctx context.Context, tenant string, leaf Ref) (Path, error) {
	chain := []Ref{leaf}
	seen := map[Ref]struct{}{leaf: {}}
	cur := leaf

	for t.parent != nil {
		parent, ok, err := t.parent(ctx, tenant, cur)
		if err != nil {
			return nil, err
		}
		if !ok || parent.IsZero() {
			break
		}
		if _, dup := seen[parent]; dup {
			return nil, ErrCycleDetected
		}
		if len(chain) >= t.maxDepth {
			return nil, ErrMaxDepthExceeded
		}
		seen[parent] = struct{}{}
		chain = append(chain, parent)
		cur = parent
	}
	slices.Reverse(chain)
	return Path(chain), nil
}

func (t *treeResolver) Memberships(ctx context.Context, tenant string, subjectID string) ([]Membership, error) {
	if t.memberships == nil {
		return nil, nil
	}
	return t.memberships(ctx, tenant, subjectID)
}

// StaticTree is a thread-safe in-memory tree OrgResolver useful for tests,
// examples, and static organizational structures.
type StaticTree struct {
	mu          sync.RWMutex
	parents     map[string]map[Ref]Ref             // tenant -> child -> parent
	memberships map[string]map[string][]Membership // tenant -> subjectID -> memberships
	maxDepth    int
}

// NewStaticTree creates an empty StaticTree.
func NewStaticTree() *StaticTree {
	return &StaticTree{
		parents:     make(map[string]map[Ref]Ref),
		memberships: make(map[string]map[string][]Membership),
		maxDepth:    defaultMaxDepth,
	}
}

// SetParent sets child's parent within tenant.
func (s *StaticTree) SetParent(tenant string, child, parent Ref) *StaticTree {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.parents[tenant]
	if !ok {
		m = make(map[Ref]Ref)
		s.parents[tenant] = m
	}
	m[child] = parent
	return s
}

// AddMembership adds a membership for subjectID within tenant.
func (s *StaticTree) AddMembership(tenant, subjectID string, mem Membership) *StaticTree {
	s.mu.Lock()
	defer s.mu.Unlock()
	tm, ok := s.memberships[tenant]
	if !ok {
		tm = make(map[string][]Membership)
		s.memberships[tenant] = tm
	}
	tm[subjectID] = append(tm[subjectID], mem)
	return s
}

// ResolveResource implements OrgResolver.
func (s *StaticTree) ResolveResource(ctx context.Context, tenant string, refs []Ref) ([]Path, error) {
	return Tree(TreeConfig{
		MaxDepth: s.maxDepth,
		Parent: func(_ context.Context, ten string, ref Ref) (Ref, bool, error) {
			s.mu.RLock()
			defer s.mu.RUnlock()
			p, ok := s.parents[ten][ref]
			return p, ok, nil
		},
	}).ResolveResource(ctx, tenant, refs)
}

// Memberships implements OrgResolver.
func (s *StaticTree) Memberships(_ context.Context, tenant string, subjectID string) ([]Membership, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	list := s.memberships[tenant][subjectID]
	if len(list) == 0 {
		return nil, nil
	}
	return slices.Clone(list), nil
}
