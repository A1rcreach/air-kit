package scope

import (
	"context"
	"errors"
	"slices"
	"sync"
)

const defaultMaxPaths = 256

// ErrMaxPathsExceeded is returned when a matrix DAG expands into more paths than allowed.
var ErrMaxPathsExceeded = errors.New("scope: matrix DAG path expansion exceeds maximum paths")

// ParentsFunc looks up all direct parents of ref within tenant (supporting
// multi-parent matrix organizations and cross-org shared projects).
type ParentsFunc func(ctx context.Context, tenant string, ref Ref) ([]Ref, error)

// MatrixConfig configures a multi-parent DAG OrgResolver.
type MatrixConfig struct {
	Parents     ParentsFunc
	Memberships MembershipsFunc
	MaxDepth    int // <= 0 defaults to 32
	MaxPaths    int // <= 0 defaults to 256
}

type matrixResolver struct {
	parents     ParentsFunc
	memberships MembershipsFunc
	maxDepth    int
	maxPaths    int
}

// Matrix builds an OrgResolver backed by a multi-parent DAG with per-path cycle
// detection, deduplication, and depth/path bounds.
func Matrix(cfg MatrixConfig) OrgResolver {
	maxDepth := cfg.MaxDepth
	if maxDepth <= 0 {
		maxDepth = defaultMaxDepth
	}
	maxPaths := cfg.MaxPaths
	if maxPaths <= 0 {
		maxPaths = defaultMaxPaths
	}
	return &matrixResolver{
		parents:     cfg.Parents,
		memberships: cfg.Memberships,
		maxDepth:    maxDepth,
		maxPaths:    maxPaths,
	}
}

func (m *matrixResolver) ResolveResource(ctx context.Context, tenant string, refs []Ref) ([]Path, error) {
	if len(refs) == 0 {
		return nil, nil
	}
	var out []Path
	seenPath := make(map[string]struct{})
	for _, ref := range refs {
		if ref.IsZero() {
			continue
		}
		if err := m.walk(ctx, tenant, []Ref{ref}, map[Ref]struct{}{ref: {}}, &out, seenPath); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (m *matrixResolver) walk(
	ctx context.Context,
	tenant string,
	chain []Ref,
	onStack map[Ref]struct{},
	out *[]Path,
	seenPath map[string]struct{},
) error {
	var parents []Ref
	if m.parents != nil {
		var err error
		parents, err = m.parents(ctx, tenant, chain[len(chain)-1])
		if err != nil {
			return err
		}
	}
	// Filter zero refs without mutating the slice returned by ParentsFunc.
	validParents := parents
	for _, p := range parents {
		if p.IsZero() {
			validParents = make([]Ref, 0, len(parents))
			for _, q := range parents {
				if !q.IsZero() {
					validParents = append(validParents, q)
				}
			}
			break
		}
	}
	if len(validParents) == 0 {
		p := slices.Clone(chain)
		slices.Reverse(p)
		path := Path(p)
		k := path.String()
		if _, dup := seenPath[k]; !dup {
			if len(*out) >= m.maxPaths {
				return ErrMaxPathsExceeded
			}
			seenPath[k] = struct{}{}
			*out = append(*out, path)
		}
		return nil
	}
	if len(chain) >= m.maxDepth {
		return ErrMaxDepthExceeded
	}
	for _, parent := range validParents {
		if _, cyc := onStack[parent]; cyc {
			return ErrCycleDetected
		}
		onStack[parent] = struct{}{}
		err := m.walk(ctx, tenant, append(chain, parent), onStack, out, seenPath)
		delete(onStack, parent)
		if err != nil {
			return err
		}
	}
	return nil
}

func (m *matrixResolver) Memberships(ctx context.Context, tenant string, subjectID string) ([]Membership, error) {
	if m.memberships == nil {
		return nil, nil
	}
	return m.memberships(ctx, tenant, subjectID)
}

// StaticMatrix is a thread-safe in-memory DAG OrgResolver for tests, examples,
// and matrix/cross-org setups.
type StaticMatrix struct {
	mu          sync.RWMutex
	parents     map[string]map[Ref][]Ref
	memberships map[string]map[string][]Membership
	maxDepth    int
	maxPaths    int
}

// NewStaticMatrix creates an empty StaticMatrix.
func NewStaticMatrix() *StaticMatrix {
	return &StaticMatrix{
		parents:     make(map[string]map[Ref][]Ref),
		memberships: make(map[string]map[string][]Membership),
		maxDepth:    defaultMaxDepth,
		maxPaths:    defaultMaxPaths,
	}
}

// AddParent adds parent as one of child's parents within tenant.
func (s *StaticMatrix) AddParent(tenant string, child, parent Ref) *StaticMatrix {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.parents[tenant]
	if !ok {
		m = make(map[Ref][]Ref)
		s.parents[tenant] = m
	}
	if !slices.Contains(m[child], parent) {
		m[child] = append(m[child], parent)
	}
	return s
}

// AddMembership adds a membership for subjectID within tenant.
func (s *StaticMatrix) AddMembership(tenant, subjectID string, mem Membership) *StaticMatrix {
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
func (s *StaticMatrix) ResolveResource(ctx context.Context, tenant string, refs []Ref) ([]Path, error) {
	return Matrix(MatrixConfig{
		MaxDepth: s.maxDepth,
		MaxPaths: s.maxPaths,
		Parents: func(_ context.Context, ten string, ref Ref) ([]Ref, error) {
			s.mu.RLock()
			defer s.mu.RUnlock()
			return slices.Clone(s.parents[ten][ref]), nil
		},
	}).ResolveResource(ctx, tenant, refs)
}

// Memberships implements OrgResolver.
func (s *StaticMatrix) Memberships(_ context.Context, tenant string, subjectID string) ([]Membership, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	list := s.memberships[tenant][subjectID]
	if len(list) == 0 {
		return nil, nil
	}
	return slices.Clone(list), nil
}
