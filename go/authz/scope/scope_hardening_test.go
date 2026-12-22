package scope_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/A1rcreach/air-kit/go/authz/scope"
)

func TestRefPathAndInheritanceHelpers(t *testing.T) {
	if !(scope.Ref{}).IsZero() || (scope.Ref{}).Valid() || (scope.Ref{}).String() != "" {
		t.Fatal("zero Ref checks failed")
	}
	for _, bad := range []string{"", "nocolon", ":id", "kind:", "bad kind:id", "kind:bad id"} {
		if _, ok := scope.ParseRef(bad); ok {
			t.Fatalf("ParseRef(%q) must fail", bad)
		}
	}
	r, ok := scope.ParseRef("dept:eng")
	if !ok || r.Kind != "dept" || r.ID != "eng" || r.String() != "dept:eng" {
		t.Fatalf("ParseRef(dept:eng) = (%+v, %v)", r, ok)
	}

	var empty scope.Path
	if !empty.Leaf().IsZero() || empty.Strings() != nil || empty.String() != "" {
		t.Fatal("empty Path checks failed")
	}
	p1 := scope.Path{{Kind: "org", ID: "acme"}, {Kind: "dept", ID: "eng"}}
	p2 := scope.Path{{Kind: "org", ID: "acme"}, {Kind: "dept", ID: "eng"}, {Kind: "team", ID: "infra"}}
	if !p1.IsAncestorOf(p2) || p2.IsAncestorOf(p1) || !p1.Equal(slices.Clone(p1)) {
		t.Fatal("Path IsAncestorOf/Equal failed")
	}
	if p1.String() != "org:acme/dept:eng" {
		t.Fatalf("Path.String = %q", p1.String())
	}
	if scope.InheritDownward.String() != "downward" || scope.InheritExactOnly.String() != "exact_only" {
		t.Fatal("Inheritance.String failed")
	}
	if !scope.Matches(scope.Ref{}, scope.InheritExactOnly, nil) {
		t.Fatal("zero target must match unconditionally")
	}
	if scope.Matches(r, scope.InheritDownward, nil) {
		t.Fatal("non-zero target must not match empty paths")
	}
	if !scope.MatchesAny(nil, scope.InheritDownward, nil) {
		t.Fatal("empty targets must match unconditionally")
	}
	if scope.CollectScopeRefs(nil) != nil || scope.CollectScopeRefs([]scope.Path{{scope.Ref{}}}) != nil {
		t.Fatal("CollectScopeRefs empty check failed")
	}
}

func TestFlatTreeMatrixErrorAndConcurrencyBoundaries(t *testing.T) {
	ctx := context.Background()

	flat := scope.Flat()
	if ps, err := flat.ResolveResource(ctx, "t1", nil); err != nil || ps != nil {
		t.Fatalf("Flat nil refs: (%v, %v)", ps, err)
	}
	if ps, err := flat.ResolveResource(ctx, "t1", []scope.Ref{{}, {Kind: "team", ID: "a"}}); err != nil || len(ps) != 1 {
		t.Fatalf("Flat resolve: (%v, %v)", ps, err)
	}
	if ms, err := flat.Memberships(ctx, "t1", "u1"); err != nil || ms != nil {
		t.Fatalf("Flat memberships: (%v, %v)", ms, err)
	}

	treeSelf := scope.Tree(scope.TreeConfig{
		Parent: func(_ context.Context, _ string, ref scope.Ref) (scope.Ref, bool, error) {
			return ref, true, nil
		},
	})
	if _, err := treeSelf.ResolveResource(ctx, "t1", []scope.Ref{{Kind: "n", ID: "1"}}); !errors.Is(err, scope.ErrCycleDetected) {
		t.Fatalf("expected ErrCycleDetected on self-loop, got %v", err)
	}

	treeDepth := scope.Tree(scope.TreeConfig{
		MaxDepth: 3,
		Parent: func(_ context.Context, _ string, ref scope.Ref) (scope.Ref, bool, error) {
			return scope.Ref{Kind: "n", ID: ref.ID + "x"}, true, nil
		},
	})
	if _, err := treeDepth.ResolveResource(ctx, "t1", []scope.Ref{{Kind: "n", ID: "a"}}); !errors.Is(err, scope.ErrMaxDepthExceeded) {
		t.Fatalf("expected ErrMaxDepthExceeded, got %v", err)
	}

	boom := errors.New("db down")
	treeErr := scope.Tree(scope.TreeConfig{
		Parent:      func(context.Context, string, scope.Ref) (scope.Ref, bool, error) { return scope.Ref{}, false, boom },
		Memberships: func(context.Context, string, string) ([]scope.Membership, error) { return nil, boom },
	})
	if _, err := treeErr.ResolveResource(ctx, "t1", []scope.Ref{{Kind: "n", ID: "1"}}); !errors.Is(err, boom) {
		t.Fatalf("expected error propagation, got %v", err)
	}
	if _, err := treeErr.Memberships(ctx, "t1", "u1"); !errors.Is(err, boom) {
		t.Fatalf("expected membership error propagation, got %v", err)
	}

	st := scope.NewStaticTree()
	st.AddMembership("t1", "alice", scope.Membership{At: scope.Ref{Kind: "dept", ID: "eng"}, Roles: []string{"dev"}})
	if ms, err := st.Memberships(ctx, "t1", "alice"); err != nil || len(ms) != 1 {
		t.Fatalf("StaticTree.Memberships: (%v, %v)", ms, err)
	}
	if ms, err := st.Memberships(ctx, "t1", "nobody"); err != nil || ms != nil {
		t.Fatalf("StaticTree.Memberships nobody: (%v, %v)", ms, err)
	}

	sharedParents := map[scope.Ref][]scope.Ref{
		{Kind: "p", ID: "1"}:    {{}, {Kind: "team", ID: "a"}, {}, {Kind: "team", ID: "b"}},
		{Kind: "team", ID: "a"}: {{Kind: "org", ID: "root"}},
		{Kind: "team", ID: "b"}: {{Kind: "org", ID: "root"}},
	}
	matShared := scope.Matrix(scope.MatrixConfig{
		Parents: func(_ context.Context, _ string, ref scope.Ref) ([]scope.Ref, error) {
			return sharedParents[ref], nil
		},
	})
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				paths, err := matShared.ResolveResource(ctx, "t1", []scope.Ref{{Kind: "p", ID: "1"}})
				if err != nil || len(paths) != 2 {
					t.Errorf("concurrent Matrix resolve failed: paths=%d err=%v", len(paths), err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if len(sharedParents[scope.Ref{Kind: "p", ID: "1"}]) != 4 || !sharedParents[scope.Ref{Kind: "p", ID: "1"}][0].IsZero() {
		t.Fatal("Matrix mutated caller's shared parents slice!")
	}

	matWide := scope.Matrix(scope.MatrixConfig{
		MaxPaths: 4,
		Parents: func(_ context.Context, _ string, ref scope.Ref) ([]scope.Ref, error) {
			if len(ref.ID) >= 4 {
				return nil, nil
			}
			return []scope.Ref{{Kind: "n", ID: ref.ID + "0"}, {Kind: "n", ID: ref.ID + "1"}}, nil
		},
	})
	if _, err := matWide.ResolveResource(ctx, "t1", []scope.Ref{{Kind: "n", ID: "r"}}); !errors.Is(err, scope.ErrMaxPathsExceeded) {
		t.Fatalf("expected ErrMaxPathsExceeded, got %v", err)
	}

	sm := scope.NewStaticMatrix()
	sm.AddMembership("t1", "bob", scope.Membership{At: scope.Ref{Kind: "org", ID: "x"}, Groups: []string{"g1"}})
	if ms, err := sm.Memberships(ctx, "t1", "bob"); err != nil || len(ms) != 1 {
		t.Fatalf("StaticMatrix.Memberships: (%v, %v)", ms, err)
	}
}

func FuzzTreeAndMatrixResolve(f *testing.F) {
	f.Add([]byte{0, 1, 1, 2, 2, 3, 3, 0})
	f.Add([]byte{0, 1, 0, 2, 1, 3, 2, 3, 3, 4})
	f.Add([]byte{0, 0, 1, 1})
	f.Add([]byte{})

	ctx := context.Background()
	f.Fuzz(func(t *testing.T, edges []byte) {
		const numNodes = 12
		treeParent := make(map[scope.Ref]scope.Ref)
		matParents := make(map[scope.Ref][]scope.Ref)
		for i := 0; i+1 < len(edges); i += 2 {
			u := int(edges[i]) % numNodes
			v := int(edges[i+1]) % numNodes
			child := scope.Ref{Kind: "n", ID: fmt.Sprintf("%d", u)}
			parent := scope.Ref{Kind: "n", ID: fmt.Sprintf("%d", v)}
			if _, exists := treeParent[child]; !exists {
				treeParent[child] = parent
			}
			if !slices.Contains(matParents[child], parent) {
				matParents[child] = append(matParents[child], parent)
			}
		}

		tr := scope.Tree(scope.TreeConfig{
			MaxDepth: 16,
			Parent: func(_ context.Context, _ string, ref scope.Ref) (scope.Ref, bool, error) {
				p, ok := treeParent[ref]
				return p, ok, nil
			},
		})
		mr := scope.Matrix(scope.MatrixConfig{
			MaxDepth: 16,
			MaxPaths: 64,
			Parents: func(_ context.Context, _ string, ref scope.Ref) ([]scope.Ref, error) {
				return matParents[ref], nil
			},
		})

		start := []scope.Ref{{Kind: "n", ID: "0"}, {}}
		if paths, err := tr.ResolveResource(ctx, "t1", start); err == nil {
			for _, p := range paths {
				if len(p) == 0 || len(p) > 16 {
					t.Fatalf("invalid tree path len: %d", len(p))
				}
			}
		}
		if paths, err := mr.ResolveResource(ctx, "t1", start); err == nil {
			if len(paths) > 64 {
				t.Fatalf("matrix paths exceeded bound: %d", len(paths))
			}
			for _, p := range paths {
				if len(p) == 0 || len(p) > 16 {
					t.Fatalf("invalid matrix path len: %d", len(p))
				}
			}
		}
	})
}
