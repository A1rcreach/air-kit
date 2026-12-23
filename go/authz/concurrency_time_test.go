package authz_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/air-kit/go/authz"
	"github.com/A1rcreach/air-kit/go/authz/audit"
	"github.com/A1rcreach/air-kit/go/authz/authztest"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

func TestNanosecondTimeWindowAndStillValidFastPath(t *testing.T) {
	ctx := context.Background()
	const (
		tStart int64 = 1_700_001_000
		tEnd   int64 = 1_700_002_000
	)

	clock := &spi.FixedClock{Current: time.Unix(tStart, 0).Add(-1 * time.Nanosecond)} // NotBefore - 1ns
	store := authztest.NewMemoryStore()
	store.SetPrincipal(spi.PrincipalRecord{ID: "alice", Status: spi.StatusActive})
	store.AddGrant("", "alice", spi.Grant{
		ID:        "g-window",
		Source:    spi.GrantDirect,
		NotBefore: tStart,
		NotAfter:  tEnd,
		Rules: []spi.Rule{{
			Effect:  spi.EffectAllow,
			Actions: []string{"doc.read"},
			Fields:  schema.SomeFields("id", "title"),
		}},
	})

	eng, err := authz.New(
		authz.WithRegistry(buildSecurityRegistry()),
		authz.WithTransactor(store),
		authz.WithClock(clock),
	)
	if err != nil {
		t.Fatalf("authz.New: %v", err)
	}
	req := authz.Request{Action: "doc.read", Resource: authz.NamedResource("doc", "d1")}

	// 1. NotBefore - 1ns: denied, NextTransitionAt == tStart.
	snapBefore := eng.Snapshot(ctx, authz.Subject{ID: "alice"})
	if snapBefore.NextTransitionAt() != tStart {
		t.Fatalf("NextTransitionAt = %d, want %d", snapBefore.NextTransitionAt(), tStart)
	}
	authztest.AssertDenied(t, snapBefore.Decide(ctx, req), audit.ReasonImplicitDeny)

	// Fast path on denied snapshot must NOT blindly return Allowed: true!
	store.ResetCounters()
	ok, _, decBefore := eng.StillValid(ctx, snapBefore, req)
	if ok || decBefore.Allowed {
		t.Fatalf("StillValid on denied snapshot must stay denied, got ok=%v dec=%+v", ok, decBefore)
	}
	if store.GrantsCalls() != 0 {
		t.Fatalf("expected 0 GrantsCalls on fast path, got %d", store.GrantsCalls())
	}

	// 2. Advance +1ns to exact NotBefore: transitions across NextTransitionAt -> rebuilds & allows!
	clock.Advance(1 * time.Nanosecond)
	ok, snapActive, decActive := eng.StillValid(ctx, snapBefore, req)
	if !ok || !decActive.Allowed || snapActive == snapBefore {
		t.Fatalf("at exact NotBefore expected allowed rebuild, got ok=%v dec=%+v", ok, decActive)
	}
	if snapActive.NextTransitionAt() != tEnd {
		t.Fatalf("active NextTransitionAt = %d, want %d", snapActive.NextTransitionAt(), tEnd)
	}
	if !decActive.Fields.Equal(schema.SomeFields("id", "title")) {
		t.Fatalf("unexpected Fields at NotBefore: %+v", decActive.Fields)
	}

	// 3. Advance to NotAfter - 1ns: STILL inside window -> O(1) fast path, 0 Store reloads, EXACT FieldSet preserved!
	clock.Current = time.Unix(tEnd, 0).Add(-1 * time.Nanosecond)
	store.ResetCounters()
	ok, snapSame, decStill := eng.StillValid(ctx, snapActive, req)
	if !ok || !decStill.Allowed || snapSame != snapActive {
		t.Fatalf("at NotAfter-1ns expected fast-path allow, got ok=%v dec=%+v", ok, decStill)
	}
	if store.RevisionCalls() != 1 || store.PrincipalCalls() != 0 || store.GrantsCalls() != 0 || store.RoleVersionCalls() != 0 {
		t.Fatalf("expected 1 RevisionCall and 0 reloads, got rev=%d p=%d g=%d r=%d",
			store.RevisionCalls(), store.PrincipalCalls(), store.GrantsCalls(), store.RoleVersionCalls())
	}
	if !decStill.Fields.Equal(schema.SomeFields("id", "title")) {
		t.Fatalf("StillValid fast path MUST preserve restricted FieldSet, got %+v", decStill.Fields)
	}

	// 4. Advance +1ns to exact NotAfter: expires -> rebuilds & denies!
	clock.Advance(1 * time.Nanosecond)
	ok, snapExpired, decExpired := eng.StillValid(ctx, snapActive, req)
	if ok || decExpired.Allowed || snapExpired == snapActive {
		t.Fatalf("at exact NotAfter expected denial, got ok=%v dec=%+v", ok, decExpired)
	}

	// 5. Advance +1ns to NotAfter + 1ns: remains denied.
	clock.Advance(1 * time.Nanosecond)
	authztest.AssertDenied(t, eng.Decide(ctx, authz.Subject{ID: "alice"}, req), audit.ReasonImplicitDeny)
}

func TestHighConcurrencySnapshotAndMutationsRace(t *testing.T) {
	ctx := context.Background()
	store := authztest.NewMemoryStore()
	store.SetPrincipal(spi.PrincipalRecord{ID: "alice", Tenant: "acme", Status: spi.StatusActive})
	store.SetRole("acme", "reader", authztest.AllowRule("doc.read"))
	store.AddGrant("acme", "alice", authztest.RoleGrant("g-role", "reader"))

	eng, err := authz.New(
		authz.WithMultiTenant(),
		authz.WithRegistry(buildSecurityRegistry()),
		authz.WithTransactor(store),
	)
	if err != nil {
		t.Fatalf("authz.New: %v", err)
	}

	caller := authz.Subject{ID: "alice", Tenant: "acme"}
	initialSnap := eng.Snapshot(ctx, caller)
	items := []string{"d1", "d2", "d3", "d4"}

	var wg sync.WaitGroup
	// 24 concurrent readers exercising Decide, Explain, DecideBatch, Filter, StillValid.
	for i := range 24 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			snap := initialSnap
			req := authz.Request{
				Action:   "doc.read",
				Resource: authz.NamedResource("doc", fmt.Sprintf("d%d", id%4+1)),
			}
			for range 100 {
				d1 := snap.Decide(ctx, req)
				d2, _ := snap.Explain(ctx, req)
				if d1.Allowed != d2.Allowed || d1.Reason != d2.Reason {
					t.Errorf("Decide/Explain mismatch under concurrency: %+v vs %+v", d1, d2)
					return
				}
				_ = snap.DecideBatch(ctx, []authz.Request{req, req})
				_ = authz.Filter(ctx, snap, items, func(s string) authz.Request {
					return authz.Request{Action: "doc.read", Resource: authz.NamedResource("doc", s)}
				})
				_, nextSnap, _ := eng.StillValid(ctx, snap, req)
				if nextSnap != nil {
					snap = nextSnap
				}
			}
		}(i)
	}

	// 4 concurrent writers mutating grants, roles, and revisions.
	for i := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 40 {
				if (id+j)%2 == 0 {
					store.SetRole("acme", "reader", authztest.AllowRule("doc.read"))
				} else {
					store.SetRole("acme", "reader", authztest.AllowRule("doc.read"), authztest.AllowRule("doc.write"))
				}
				store.BumpRevision("acme")
			}
		}(i)
	}
	wg.Wait()

	// After all writers settle, a fresh StillValid must reflect the latest revision.
	latestRev, _ := store.Revision(ctx, "acme")
	ok, fresh, dec := eng.StillValid(ctx, initialSnap, authz.Request{
		Action:   "doc.read",
		Resource: authz.NamedResource("doc", "d1"),
	})
	if !ok || !dec.Allowed || fresh.Revision() != latestRev {
		t.Fatalf("post-race StillValid: ok=%v rev=%d want=%d dec=%+v", ok, fresh.Revision(), latestRev, dec)
	}
}
