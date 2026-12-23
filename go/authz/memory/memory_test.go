package memory_test

import (
	"context"
	"testing"

	"github.com/A1rcreach/air-kit/go/authz/memory"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

func TestStoreAndRelations(t *testing.T) {
	ctx := context.Background()
	st := memory.NewStore().
		SetPrincipal(spi.PrincipalRecord{ID: "alice", Groups: []string{"eng"}}).
		SetRole("", "reader", spi.Allow(schema.AllFields(), "doc.read")).
		AddGrant("", "alice", spi.RoleGrant("g1", "reader"))

	if err := st.Read(ctx, func(v spi.ReadView) error {
		rev, err := v.Revision(ctx, "")
		if err != nil || rev == 0 {
			t.Fatalf("Revision = %d, err = %v", rev, err)
		}
		p, err := v.GetPrincipal(ctx, "", "alice")
		if err != nil || p.ID != "alice" {
			t.Fatalf("GetPrincipal = %+v, err = %v", p, err)
		}
		gs, err := v.GrantsOf(ctx, "", "alice")
		if err != nil || len(gs) != 1 {
			t.Fatalf("GrantsOf = %+v, err = %v", gs, err)
		}
		rvs, err := v.RoleVersions(ctx, "", []string{"reader"})
		if err != nil || len(rvs) != 1 {
			t.Fatalf("RoleVersions = %+v, err = %v", rvs, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if st.RevisionCalls() != 1 || st.PrincipalCalls() != 1 || st.GrantsCalls() != 1 || st.RoleVersionCalls() != 1 {
		t.Fatal("call counters mismatch")
	}
	st.ResetCounters()
	if st.RevisionCalls() != 0 {
		t.Fatal("ResetCounters did not reset")
	}

	st.ClearGrants("", "alice")
	gs, _ := st.GrantsOf(ctx, "", "alice")
	if len(gs) != 0 {
		t.Fatalf("expected 0 grants after ClearGrants, got %d", len(gs))
	}

	rels := memory.NewRelations().Add("", "alice", "editor", "doc", "d1")
	ok, err := rels.HasRelation(ctx, "", "alice", "editor", "doc", "d1")
	if err != nil || !ok {
		t.Fatalf("HasRelation = %v, %v", ok, err)
	}
	ok, err = rels.HasRelation(ctx, "", "bob", "editor", "doc", "d1")
	if err != nil || ok {
		t.Fatalf("HasRelation(bob) = %v, %v", ok, err)
	}
}
