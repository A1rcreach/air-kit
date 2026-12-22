package authztest_test

import (
	"context"
	"testing"

	"github.com/A1rcreach/air-kit/go/authz"
	"github.com/A1rcreach/air-kit/go/authz/audit"
	"github.com/A1rcreach/air-kit/go/authz/authztest"
	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

func TestMemoryStoreAndRelations(t *testing.T) {
	ctx := context.Background()
	st := authztest.NewMemoryStore()
	st.SetPrincipal(spi.PrincipalRecord{ID: "alice", Status: spi.StatusActive})
	st.SetRole("", "r1", authztest.AllowRule("doc.read"), authztest.DenyRule("doc.purge"))
	st.AddGrant("", "alice", authztest.RoleGrant("g1", "r1"))
	st.AddGrant("", "alice", authztest.DirectGrant("g2", authztest.AllowRuleWhen([]string{"doc.write"}, expr.Eq("resource.env", "dev"))))
	st.AddGrant("", "alice", authztest.PlatformGrant("g3", authztest.DenyRuleWhen([]string{"doc.write"}, expr.Eq("resource.env", "prod"))))

	if err := st.Read(ctx, func(v spi.ReadView) error {
		if _, err := v.Revision(ctx, ""); err != nil {
			return err
		}
		if _, err := v.GetPrincipal(ctx, "", "alice"); err != nil {
			return err
		}
		gs, err := v.GrantsOf(ctx, "", "alice")
		if err != nil || len(gs) != 3 {
			t.Fatalf("expected 3 grants, got %d (%v)", len(gs), err)
		}
		rvs, err := v.RoleVersions(ctx, "", []string{"r1"})
		if err != nil || len(rvs) != 1 {
			t.Fatalf("expected 1 role version, got %d (%v)", len(rvs), err)
		}
		return nil
	}); err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	if st.RevisionCalls() != 1 || st.PrincipalCalls() != 1 || st.GrantsCalls() != 1 || st.RoleVersionCalls() != 1 {
		t.Fatal("call counters mismatch")
	}
	st.ResetCounters()
	st.ClearGrants("", "alice")
	if gs, _ := st.GrantsOf(ctx, "", "alice"); len(gs) != 0 {
		t.Fatalf("ClearGrants failed: %d", len(gs))
	}
	st.BumpRevision("")

	rels := authztest.NewMemoryRelations()
	rels.Add("", "alice", "owner", "doc", "d1")
	ok, err := rels.HasRelation(ctx, "", "alice", "owner", "doc", "d1")
	if err != nil || !ok {
		t.Fatalf("HasRelation expected true: (%v, %v)", ok, err)
	}
	ok, _ = rels.HasRelation(ctx, "", "bob", "owner", "doc", "d1")
	if ok {
		t.Fatal("HasRelation expected false for bob")
	}

	authztest.AssertAllowed(t, authz.Decision{Allowed: true, Reason: audit.ReasonAllowed})
	authztest.AssertDenied(t, authz.Decision{Allowed: false, Reason: audit.ReasonImplicitDeny}, audit.ReasonImplicitDeny)
}
