package scope_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/A1rcreach/air-kit/go/authz/scope"
)

func TestFlatResolver(t *testing.T) {
	ctx := context.Background()
	r := scope.Flat()
	paths, err := r.ResolveResource(ctx, "t1", []scope.Ref{{Kind: "project", ID: "p1"}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(paths) != 1 || paths[0].String() != "project:p1" {
		t.Fatalf("got paths %v", paths)
	}
	mems, err := r.Memberships(ctx, "t1", "alice")
	if err != nil || len(mems) != 0 {
		t.Fatalf("expected empty memberships, got %v, %v", mems, err)
	}
}

func TestTreeResolverInheritanceAndCycleDetection(t *testing.T) {
	ctx := context.Background()
	org := scope.Ref{Kind: "org", ID: "acme"}
	dept := scope.Ref{Kind: "dept", ID: "eng"}
	team := scope.Ref{Kind: "team", ID: "infra"}
	proj := scope.Ref{Kind: "project", ID: "k8s"}

	tree := scope.NewStaticTree().
		SetParent("t1", dept, org).
		SetParent("t1", team, dept).
		SetParent("t1", proj, team)

	paths, err := tree.ResolveResource(ctx, "t1", []scope.Ref{proj})
	if err != nil {
		t.Fatalf("ResolveResource failed: %v", err)
	}
	if len(paths) != 1 || paths[0].String() != "org:acme/dept:eng/team:infra/project:k8s" {
		t.Fatalf("unexpected path: %v", paths)
	}

	// InheritDownward at dept:eng matches project:k8s.
	down := scope.Membership{At: dept, Inheritance: scope.InheritDownward}
	if !down.AppliesTo(paths) {
		t.Fatal("downward membership at dept:eng should match project:k8s")
	}

	// InheritExactOnly at dept:eng does NOT match project:k8s, only dept:eng itself.
	exact := scope.Membership{At: dept, Inheritance: scope.InheritExactOnly}
	if exact.AppliesTo(paths) {
		t.Fatal("exact-only membership at dept:eng must NOT match project:k8s")
	}
	deptPaths, _ := tree.ResolveResource(ctx, "t1", []scope.Ref{dept})
	if !exact.AppliesTo(deptPaths) {
		t.Fatal("exact-only membership at dept:eng must match dept:eng")
	}

	// Cycle detection.
	cycTree := scope.NewStaticTree().
		SetParent("t1", org, dept).
		SetParent("t1", dept, org)
	_, err = cycTree.ResolveResource(ctx, "t1", []scope.Ref{dept})
	if !errors.Is(err, scope.ErrCycleDetected) {
		t.Fatalf("expected ErrCycleDetected, got %v", err)
	}
}

func TestMatrixDAGResolver(t *testing.T) {
	ctx := context.Background()
	orgA := scope.Ref{Kind: "org", ID: "alpha"}
	orgB := scope.Ref{Kind: "org", ID: "beta"}
	deptEng := scope.Ref{Kind: "dept", ID: "eng"}
	deptSec := scope.Ref{Kind: "dept", ID: "sec"}
	sharedProj := scope.Ref{Kind: "project", ID: "shared-platform"}

	matrix := scope.NewStaticMatrix().
		AddParent("t1", deptEng, orgA).
		AddParent("t1", deptSec, orgB).
		AddParent("t1", sharedProj, deptEng).
		AddParent("t1", sharedProj, deptSec)

	paths, err := matrix.ResolveResource(ctx, "t1", []scope.Ref{sharedProj})
	if err != nil {
		t.Fatalf("ResolveResource failed: %v", err)
	}
	if len(paths) != 2 {
		t.Fatalf("expected 2 DAG paths, got %d: %v", len(paths), paths)
	}

	refs := scope.CollectScopeRefs(paths)
	for _, want := range []string{"org:alpha", "org:beta", "dept:eng", "dept:sec", "project:shared-platform"} {
		if !slices.Contains(refs, want) {
			t.Fatalf("expected %s in collected scope refs %v", want, refs)
		}
	}

	// Both org:alpha and org:beta members reach sharedProj.
	if !scope.Matches(orgA, scope.InheritDownward, paths) || !scope.Matches(orgB, scope.InheritDownward, paths) {
		t.Fatal("both parent orgs must match shared project in matrix DAG")
	}

	// Cycle detection in DAG.
	cyc := scope.NewStaticMatrix().
		AddParent("t1", deptEng, sharedProj).
		AddParent("t1", sharedProj, deptEng)
	_, err = cyc.ResolveResource(ctx, "t1", []scope.Ref{sharedProj})
	if !errors.Is(err, scope.ErrCycleDetected) {
		t.Fatalf("expected ErrCycleDetected, got %v", err)
	}
}
