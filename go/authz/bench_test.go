package authz_test

import (
	"context"
	"testing"

	"github.com/A1rcreach/air-kit/go/authz"
	"github.com/A1rcreach/air-kit/go/authz/authztest"
	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

func BenchmarkSnapshotDecide(b *testing.B) {
	ctx := context.Background()
	store := authztest.NewMemoryStore().
		SetPrincipal(spi.PrincipalRecord{ID: "alice", Groups: []string{"eng", "sre"}}).
		AddGrant("", "alice", authztest.DirectGrant("g1",
			authztest.AllowRuleWhen([]string{"doc.read"},
				expr.Attr("resource.env").In("dev", "staging", "prod"),
				expr.SetAttr("subject.groups").Contains("eng"),
			),
		))

	eng, err := authz.New(
		authz.WithRegistry(testRegistry()),
		authz.WithTransactor(store),
	)
	if err != nil {
		b.Fatal(err)
	}
	snap := eng.Snapshot(ctx, authz.Subject{ID: "alice"})
	req := authz.Request{
		Action: "doc.read",
		Resource: authz.Resource{
			Type:     "doc",
			ID:       "d1",
			AttrSets: []map[string]string{{"env": "prod"}},
		},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if !snap.Decide(ctx, req).Allowed {
			b.Fatal("expected allowed")
		}
	}
}

func BenchmarkStillValidFastPath(b *testing.B) {
	ctx := context.Background()
	store := authztest.NewMemoryStore().
		SetPrincipal(spi.PrincipalRecord{ID: "alice"}).
		AddGrant("", "alice", authztest.DirectGrant("g1", authztest.AllowRule("doc.read")))

	eng, err := authz.New(
		authz.WithRegistry(testRegistry()),
		authz.WithTransactor(store),
	)
	if err != nil {
		b.Fatal(err)
	}
	snap := eng.Snapshot(ctx, authz.Subject{ID: "alice"})
	req := authz.Request{Action: "doc.read", Resource: authz.NamedResource("doc", "d1")}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		ok, _, _ := eng.StillValid(ctx, snap, req)
		if !ok {
			b.Fatal("expected StillValid=true")
		}
	}
}
