package authz_test

import (
	"context"
	"testing"
	"time"

	"github.com/A1rcreach/air-kit/go/authz"
	"github.com/A1rcreach/air-kit/go/authz/audit"
	"github.com/A1rcreach/air-kit/go/authz/authztest"
	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

const vNow int64 = 1_000_000

type validityEnv struct {
	store *authztest.MemoryStore
	clock *spi.FixedClock
	eng   *authz.Engine
}

func newValidityEnv(t *testing.T, opts ...authz.Option) *validityEnv {
	t.Helper()
	store := authztest.NewMemoryStore()
	store.SetPrincipal(spi.PrincipalRecord{ID: "alice", Status: spi.StatusActive})
	clock := &spi.FixedClock{Current: time.Unix(vNow, 0)}
	base := []authz.Option{authz.WithRegistry(buildSecurityRegistry()), authz.WithTransactor(store), authz.WithClock(clock)}
	eng, err := authz.New(append(base, opts...)...)
	if err != nil {
		t.Fatalf("authz.New: %v", err)
	}
	return &validityEnv{store: store, clock: clock, eng: eng}
}

func allowFields(fields schema.FieldSet, when ...expr.Cond) spi.Rule {
	return spi.Rule{Effect: spi.EffectAllow, Actions: []string{"doc.read"}, When: when, Fields: fields}
}

func direct(id string, nb, na int64, rules ...spi.Rule) spi.Grant {
	return spi.Grant{ID: id, Source: spi.GrantDirect, NotBefore: nb, NotAfter: na, Rules: rules}
}

var docReq = authz.Request{Action: "doc.read", Resource: authz.NamedResource("doc", "d1")}

// checkConsistent asserts Decide, Explain, and DecideBatch agree on ValidUntil and returns it.
func (e *validityEnv) checkConsistent(t *testing.T, caller authz.Subject, req authz.Request) authz.Decision {
	t.Helper()
	ctx := context.Background()
	snap := e.eng.Snapshot(ctx, caller)
	dec := snap.Decide(ctx, req)
	ex, _ := snap.Explain(ctx, req)
	batch := snap.DecideBatch(ctx, []authz.Request{req, req})
	if ex.ValidUntil != dec.ValidUntil || batch[0].ValidUntil != dec.ValidUntil || batch[1].ValidUntil != dec.ValidUntil {
		t.Fatalf("ValidUntil differs: decide=%d explain=%d batch=%d/%d", dec.ValidUntil, ex.ValidUntil, batch[0].ValidUntil, batch[1].ValidUntil)
	}
	return dec
}

// checkAgainstFuture verifies ValidUntil by brute force: re-decide at every
// second from now+1 on fresh snapshots and find the first unsafe moment.
func (e *validityEnv) checkAgainstFuture(t *testing.T, caller authz.Subject, req authz.Request, horizon int64) {
	t.Helper()
	ctx := context.Background()
	saved := e.clock.Current
	defer func() { e.clock.Current = saved }()
	start := saved.Unix()
	now := e.eng.Snapshot(ctx, caller).Decide(ctx, req)
	want := int64(0)
	for ts := start + 1; ts <= start+horizon; ts++ {
		e.clock.Current = time.Unix(ts, 0)
		later := e.eng.Snapshot(ctx, caller).Decide(ctx, req)
		unsafe := false
		if now.Allowed {
			unsafe = !later.Allowed || !later.Fields.Covers(now.Fields)
		} else {
			unsafe = later.Allowed
		}
		if unsafe {
			want = ts
			break
		}
	}
	e.clock.Current = saved
	if now.ValidUntil != want {
		t.Fatalf("ValidUntil=%d, brute force=%d (decision %+v)", now.ValidUntil, want, now)
	}
}

var alice = authz.Subject{ID: "alice"}

func TestValidUntilUnrelatedGrantExpiryDoesNotShorten(t *testing.T) {
	e := newValidityEnv(t)
	e.store.AddGrant("", "alice", direct("g-unrelated", 0, vNow+10, spi.Rule{Effect: spi.EffectAllow, Actions: []string{"doc.write"}, Fields: schema.AllFields()}))
	e.store.AddGrant("", "alice", direct("g-read", 0, 0, allowFields(schema.AllFields())))
	dec := e.checkConsistent(t, alice, docReq)
	authztest.AssertAllowed(t, dec)
	if dec.ValidUntil != 0 {
		t.Fatalf("ValidUntil=%d, want 0", dec.ValidUntil)
	}
	if dec.NextTransitionAt != vNow+10 {
		t.Fatalf("snapshot NextTransitionAt=%d, want %d", dec.NextTransitionAt, vNow+10)
	}
	e.checkAgainstFuture(t, alice, docReq, 30)
}

func TestValidUntilSupportingAllowExpiry(t *testing.T) {
	e := newValidityEnv(t)
	e.store.AddGrant("", "alice", direct("g-read", 0, vNow+20, allowFields(schema.AllFields())))
	dec := e.checkConsistent(t, alice, docReq)
	authztest.AssertAllowed(t, dec)
	if dec.ValidUntil != vNow+20 {
		t.Fatalf("ValidUntil=%d, want %d", dec.ValidUntil, vNow+20)
	}
	e.checkAgainstFuture(t, alice, docReq, 30)
}

func TestValidUntilOverlappingAllowOutlivesOne(t *testing.T) {
	e := newValidityEnv(t)
	e.store.AddGrant("", "alice", direct("g-short", 0, vNow+20, allowFields(schema.AllFields())))
	e.store.AddGrant("", "alice", direct("g-long", 0, vNow+50, allowFields(schema.AllFields())))
	dec := e.checkConsistent(t, alice, docReq)
	if dec.ValidUntil != vNow+50 {
		t.Fatalf("ValidUntil=%d, want %d", dec.ValidUntil, vNow+50)
	}
	e.checkAgainstFuture(t, alice, docReq, 60)
}

func TestValidUntilFutureDeny(t *testing.T) {
	e := newValidityEnv(t)
	e.store.AddGrant("", "alice", direct("g-read", 0, 0, allowFields(schema.AllFields())))
	e.store.AddGrant("", "alice", direct("g-deny", vNow+15, 0, authztest.DenyRule("doc.read")))
	dec := e.checkConsistent(t, alice, docReq)
	authztest.AssertAllowed(t, dec)
	if dec.ValidUntil != vNow+15 {
		t.Fatalf("ValidUntil=%d, want %d", dec.ValidUntil, vNow+15)
	}
	e.checkAgainstFuture(t, alice, docReq, 30)
}

func TestValidUntilFutureRoleDenyLoadsRoleRules(t *testing.T) {
	e := newValidityEnv(t)
	e.store.SetRole("", "blocked", authztest.DenyRule("doc.*"))
	e.store.AddGrant("", "alice", direct("g-read", 0, 0, allowFields(schema.AllFields())))
	e.store.AddGrant("", "alice", spi.Grant{ID: "g-role", Source: spi.GrantRole, Role: "blocked", NotBefore: vNow + 12})
	dec := e.checkConsistent(t, alice, docReq)
	if dec.ValidUntil != vNow+12 {
		t.Fatalf("ValidUntil=%d, want %d", dec.ValidUntil, vNow+12)
	}
	e.checkAgainstFuture(t, alice, docReq, 30)
}

func TestValidUntilOverlappingAllowFieldShrink(t *testing.T) {
	e := newValidityEnv(t)
	e.store.AddGrant("", "alice", direct("g-all", 0, vNow+20, allowFields(schema.AllFields())))
	e.store.AddGrant("", "alice", direct("g-id", 0, vNow+40, allowFields(schema.SomeFields("id"))))
	dec := e.checkConsistent(t, alice, docReq)
	if !dec.Fields.All {
		t.Fatalf("fields=%+v, want all", dec.Fields)
	}
	if dec.ValidUntil != vNow+20 {
		t.Fatalf("ValidUntil=%d, want %d", dec.ValidUntil, vNow+20)
	}
	e.checkAgainstFuture(t, alice, docReq, 50)

	// Field growth is safe: an allow with {id} stays reusable when all fields arrive later.
	e2 := newValidityEnv(t)
	e2.store.AddGrant("", "alice", direct("g-id", 0, 0, allowFields(schema.SomeFields("id"))))
	e2.store.AddGrant("", "alice", direct("g-title", vNow+5, vNow+9, allowFields(schema.SomeFields("title"))))
	dec = e2.checkConsistent(t, alice, docReq)
	if dec.ValidUntil != 0 {
		t.Fatalf("growth ValidUntil=%d, want 0", dec.ValidUntil)
	}
	e2.checkAgainstFuture(t, alice, docReq, 20)
}

func TestValidUntilClockConditions(t *testing.T) {
	cases := []struct {
		name string
		cond expr.Cond
	}{
		{"lt", expr.Lt("context.now", vNow+7)},
		{"le", expr.Le("context.now", vNow+7)},
		{"gt", expr.Gt("context.now", vNow+7)},
		{"ge", expr.Ge("context.now", vNow+7)},
		{"eq", expr.EqInt("context.now", vNow+7)},
		{"eq-now", expr.EqInt("context.now", vNow)},
		{"not-eq", expr.Not(expr.EqInt("context.now", vNow+3))},
		{"right-side", expr.Cond{Gt: &expr.Cmp{Left: expr.Int(vNow + 4), Right: expr.Ref("context.now")}}},
		{"any", expr.Any(expr.Lt("context.now", vNow+3), expr.Ge("context.now", vNow+9))},
		{"all", expr.All(expr.Ge("context.now", vNow-3), expr.Lt("context.now", vNow+6))},
		{"deny-window", expr.All(expr.Ge("context.now", vNow+4), expr.Lt("context.now", vNow+8))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newValidityEnv(t)
			if tc.name == "deny-window" {
				e.store.AddGrant("", "alice", direct("g-read", 0, 0, allowFields(schema.AllFields())))
				e.store.AddGrant("", "alice", direct("g-deny", 0, 0, authztest.DenyRuleWhen([]string{"doc.read"}, tc.cond)))
			} else {
				e.store.AddGrant("", "alice", direct("g-read", 0, 0, allowFields(schema.AllFields(), tc.cond)))
			}
			e.checkConsistent(t, alice, docReq)
			e.checkAgainstFuture(t, alice, docReq, 20)
		})
	}
}

func TestValidUntilPinnedContextNowIgnoresClock(t *testing.T) {
	e := newValidityEnv(t)
	e.store.AddGrant("", "alice", direct("g-read", 0, 0, allowFields(schema.AllFields(), expr.Lt("context.now", vNow+5))))
	req := docReq
	req.Context.Now = vNow
	dec := e.checkConsistent(t, alice, req)
	authztest.AssertAllowed(t, dec)
	if dec.ValidUntil != 0 {
		t.Fatalf("ValidUntil=%d, want 0", dec.ValidUntil)
	}
}

func TestValidUntilDenyLaterAllowed(t *testing.T) {
	e := newValidityEnv(t)
	e.store.AddGrant("", "alice", direct("g-read", vNow+25, 0, allowFields(schema.AllFields())))
	dec := e.checkConsistent(t, alice, docReq)
	authztest.AssertDenied(t, dec, audit.ReasonImplicitDeny)
	if dec.ValidUntil != vNow+25 {
		t.Fatalf("ValidUntil=%d, want %d", dec.ValidUntil, vNow+25)
	}
	e.checkAgainstFuture(t, alice, docReq, 30)

	// Deny that stays denied while an unrelated grant expires: no bound.
	e2 := newValidityEnv(t)
	e2.store.AddGrant("", "alice", direct("g-w", 0, vNow+5, spi.Rule{Effect: spi.EffectAllow, Actions: []string{"doc.write"}, Fields: schema.AllFields()}))
	dec = e2.checkConsistent(t, alice, docReq)
	authztest.AssertDenied(t, dec, audit.ReasonImplicitDeny)
	if dec.ValidUntil != 0 {
		t.Fatalf("ValidUntil=%d, want 0", dec.ValidUntil)
	}
}

func TestValidUntilExplicitDenyExpires(t *testing.T) {
	e := newValidityEnv(t)
	e.store.AddGrant("", "alice", direct("g-read", 0, 0, allowFields(schema.AllFields())))
	e.store.AddGrant("", "alice", direct("g-deny", 0, vNow+6, authztest.DenyRule("doc.read")))
	dec := e.checkConsistent(t, alice, docReq)
	authztest.AssertDenied(t, dec, audit.ReasonExplicitDeny)
	if dec.ValidUntil != vNow+6 {
		t.Fatalf("ValidUntil=%d, want %d", dec.ValidUntil, vNow+6)
	}
	e.checkAgainstFuture(t, alice, docReq, 10)
}

func TestValidUntilRelationAllowEndsAtFutureDeny(t *testing.T) {
	e := newValidityEnv(t)
	e.store.AddGrant("", "alice", direct("g-deny", vNow+8, 0, authztest.DenyRule("doc.read")))
	req := authz.Request{Action: "doc.read", Resource: authz.OwnedResource("doc", "d1", "alice")}
	dec := e.checkConsistent(t, alice, req)
	authztest.AssertAllowed(t, dec)
	if dec.Reason != audit.ReasonRelationAllowed || dec.ValidUntil != vNow+8 {
		t.Fatalf("reason=%s ValidUntil=%d, want relation %d", dec.Reason, dec.ValidUntil, vNow+8)
	}
	e.checkAgainstFuture(t, alice, req, 12)
}

func TestValidUntilNoTimeBoundIsZero(t *testing.T) {
	e := newValidityEnv(t, authz.WithInternalPrincipal("scheduler", "system.gc"))
	e.store.AddGrant("", "alice", direct("g-read", 0, 0, allowFields(schema.AllFields())))
	dec := e.checkConsistent(t, alice, docReq)
	if dec.ValidUntil != 0 {
		t.Fatalf("ValidUntil=%d, want 0", dec.ValidUntil)
	}

	// Mode-based allows and denials ignore grant windows entirely.
	e.store.AddGrant("", "alice", direct("g-tmp", 0, vNow+3, allowFields(schema.AllFields())))
	for _, action := range []string{"auth.login", "account.me"} {
		dec = e.checkConsistent(t, alice, authz.Request{Action: action})
		authztest.AssertAllowed(t, dec)
		if dec.ValidUntil != 0 {
			t.Fatalf("%s ValidUntil=%d, want 0", action, dec.ValidUntil)
		}
	}
	dec = e.checkConsistent(t, authz.Subject{}, authz.Request{Action: "doc.read"})
	if dec.Allowed || dec.ValidUntil != 0 {
		t.Fatalf("unauthenticated: %+v", dec)
	}
	e.store.AddGrant("", "scheduler", direct("g-i", vNow+2, 0, allowFields(schema.AllFields())))
	dec = e.checkConsistent(t, authz.Subject{Internal: "scheduler"}, authz.Request{Action: "system.gc"})
	authztest.AssertAllowed(t, dec)
	dec2 := e.checkConsistent(t, authz.Subject{Internal: "scheduler"}, authz.Request{Action: "doc.read"})
	if dec2.Allowed || dec2.ValidUntil != 0 || dec.ValidUntil != 0 {
		t.Fatalf("internal ValidUntil=%d, want 0", dec.ValidUntil)
	}
}

func TestValidUntilBreakGlass(t *testing.T) {
	e := newValidityEnv(t)
	e.store.SetPrincipal(spi.PrincipalRecord{ID: "root", Status: spi.StatusActive, BreakGlass: true})
	e.store.AddGrant("", "root", direct("g-deny", vNow+4, 0, authztest.DenyRule("doc.read")))
	root := authz.Subject{ID: "root"}
	dec := e.checkConsistent(t, root, docReq)
	authztest.AssertAllowed(t, dec)
	if dec.ValidUntil != 0 {
		t.Fatalf("break-glass ValidUntil=%d, want 0", dec.ValidUntil)
	}

	root.Attenuations = []spi.Attenuation{{Name: "window", When: []expr.Cond{expr.Lt("context.now", vNow+9)}}}
	dec = e.checkConsistent(t, root, docReq)
	authztest.AssertAllowed(t, dec)
	if dec.ValidUntil != vNow+9 {
		t.Fatalf("break-glass attenuation ValidUntil=%d, want %d", dec.ValidUntil, vNow+9)
	}
	e.checkAgainstFuture(t, root, docReq, 12)
}

func TestValidUntilAttenuationClock(t *testing.T) {
	e := newValidityEnv(t)
	e.store.AddGrant("", "alice", direct("g-read", 0, 0, allowFields(schema.AllFields())))
	caller := alice
	caller.Attenuations = []spi.Attenuation{{Name: "until", When: []expr.Cond{expr.Le("context.now", vNow+5)}}}
	dec := e.checkConsistent(t, caller, docReq)
	authztest.AssertAllowed(t, dec)
	if dec.ValidUntil != vNow+6 {
		t.Fatalf("ValidUntil=%d, want %d", dec.ValidUntil, vNow+6)
	}
	e.checkAgainstFuture(t, caller, docReq, 10)
}
