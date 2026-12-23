package authz_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/A1rcreach/air-kit/go/authz"
	"github.com/A1rcreach/air-kit/go/authz/audit"
	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/memory"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

func TestNewRejectsTransactorCombinedWithSplitStores(t *testing.T) {
	reg := schema.NewRegistry().MustRegisterAction(schema.ActionMeta{
		Name: "doc.read", Mode: schema.ModeAuthorized,
	})
	st := memory.NewStore()

	cases := []struct {
		name string
		opts []authz.Option
	}{
		{"WithPolicyStore", []authz.Option{authz.WithRegistry(reg), authz.WithTransactor(st), authz.WithPolicyStore(st)}},
		{"WithPrincipalProvider", []authz.Option{authz.WithRegistry(reg), authz.WithTransactor(st), authz.WithPrincipalProvider(st)}},
		{"WithRevisionStore", []authz.Option{authz.WithRegistry(reg), authz.WithTransactor(st), authz.WithRevisionStore(st)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := authz.New(tc.opts...); err == nil {
				t.Fatalf("expected error when combining WithTransactor and %s", tc.name)
			}
		})
	}
}

func TestRuleValidationFailClosedOnSnapshotAndDelegation(t *testing.T) {
	ctx := context.Background()
	reg := schema.NewRegistry().MustRegisterAction(schema.ActionMeta{
		Name: "doc.read", Mode: schema.ModeAuthorized,
	})
	clk := &spi.FixedClock{Current: time.Unix(1000, 0)}

	badRules := []struct {
		name string
		rule spi.Rule
	}{
		{"unset_fields", spi.Rule{Effect: spi.EffectAllow, Actions: []string{"doc.read"}}},
		{"empty_effect", spi.Rule{Actions: []string{"doc.read"}, Fields: schema.AllFields()}},
		{"bogus_effect", spi.Rule{Effect: "bogus", Actions: []string{"doc.read"}, Fields: schema.AllFields()}},
		{"empty_actions", spi.Rule{Effect: spi.EffectAllow, Fields: schema.AllFields()}},
	}

	for _, tc := range badRules {
		t.Run("snapshot_active_"+tc.name, func(t *testing.T) {
			st := memory.NewStore().
				SetPrincipal(spi.PrincipalRecord{ID: "alice"}).
				AddGrant("", "alice", spi.DirectGrant("g-bad", tc.rule))
			eng, err := authz.New(authz.WithRegistry(reg), authz.WithTransactor(st), authz.WithClock(clk))
			if err != nil {
				t.Fatal(err)
			}
			dec := eng.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{Action: "doc.read"})
			assertDenied(t, dec, audit.ReasonAuthzUnavailable)
			b, err := json.Marshal(dec.Fields)
			if err != nil || string(b) != `{"list":[]}` {
				t.Fatalf("marshal denied Decision.Fields = %s, err=%v", b, err)
			}
		})

		t.Run("snapshot_pending_"+tc.name, func(t *testing.T) {
			st := memory.NewStore().
				SetPrincipal(spi.PrincipalRecord{ID: "alice"}).
				AddGrant("", "alice", spi.DirectGrant("g-good", spi.Allow(schema.AllFields(), "doc.read"))).
				AddGrant("", "alice", spi.DirectGrant("g-future-bad", tc.rule).WithWindow(2000, 0))
			eng, err := authz.New(authz.WithRegistry(reg), authz.WithTransactor(st), authz.WithClock(clk))
			if err != nil {
				t.Fatal(err)
			}
			dec := eng.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{Action: "doc.read"})
			assertDenied(t, dec, audit.ReasonAuthzUnavailable)
		})

		t.Run("delegation_req_"+tc.name, func(t *testing.T) {
			st := memory.NewStore().
				SetPrincipal(spi.PrincipalRecord{ID: "alice"}).
				AddGrant("", "alice", spi.DirectGrant("g-good", spi.Allow(schema.AllFields(), "doc.read")))
			eng, err := authz.New(authz.WithRegistry(reg), authz.WithTransactor(st), authz.WithClock(clk))
			if err != nil {
				t.Fatal(err)
			}
			if err := eng.AuthorizeDelegation(ctx, authz.Subject{ID: "alice"}, authz.DelegationRequest{
				Rules: []spi.Rule{tc.rule},
			}); err == nil {
				t.Fatal("expected delegation to reject invalid requested rule")
			}
		})

		t.Run("delegation_held_"+tc.name, func(t *testing.T) {
			st := memory.NewStore().
				SetPrincipal(spi.PrincipalRecord{ID: "alice"}).
				AddGrant("", "alice", spi.DirectGrant("g-good", spi.Allow(schema.AllFields(), "doc.read"))).
				AddGrant("", "alice", spi.DirectGrant("g-bad", tc.rule))
			eng, err := authz.New(authz.WithRegistry(reg), authz.WithTransactor(st), authz.WithClock(clk))
			if err != nil {
				t.Fatal(err)
			}
			if err := eng.AuthorizeDelegation(ctx, authz.Subject{ID: "alice"}, authz.DelegationRequest{
				Rules: []spi.Rule{spi.Allow(schema.AllFields(), "doc.read")},
			}); err == nil {
				t.Fatal("expected delegation to fail closed when caller holds invalid rule")
			}
		})
	}
}

func TestResourceAmbiguousStateAndStatesFailsClosed(t *testing.T) {
	ctx := context.Background()
	reg := schema.NewRegistry().MustRegisterAction(schema.ActionMeta{
		Name: "doc.write", Mode: schema.ModeAuthorized,
	})
	st := memory.NewStore().
		SetPrincipal(spi.PrincipalRecord{ID: "alice"}).
		AddGrant("", "alice", spi.DirectGrant("g1",
			spi.Allow(schema.AllFields(), "doc.write").WithWhen(expr.Eq("resource.env", "dev")),
		))
	eng, err := authz.New(authz.WithRegistry(reg), authz.WithTransactor(st))
	if err != nil {
		t.Fatal(err)
	}

	rSingle := authz.NamedResource("doc", "d1")
	if rSingle.Attrs != nil {
		t.Fatalf("NamedResource must not pre-populate Attrs, got %v", rSingle.Attrs)
	}
	rSingle.Attrs = map[string]string{"env": "dev"}
	assertAllowed(t, eng.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{
		Action: "doc.write", Resource: rSingle,
	}))

	assertAllowed(t, eng.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{
		Action: "doc.write",
		Resource: authz.Resource{
			Type: "doc", ID: "d1",
			States: []authz.State{
				{Attrs: map[string]string{"env": "dev"}},
				{Attrs: map[string]string{"env": "dev"}},
			},
		},
	}))

	dec := eng.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{
		Action: "doc.write",
		Resource: authz.Resource{
			Type:  "doc",
			ID:    "d1",
			State: authz.State{Attrs: map[string]string{"env": "dev"}},
			States: []authz.State{
				{Attrs: map[string]string{"env": "dev"}},
			},
		},
	})
	assertDenied(t, dec, audit.ReasonImplicitDeny)
}

func TestResourceConstructorsDoNotCopyTopLevelFieldsIntoAttrs(t *testing.T) {
	if r := authz.TypedResource("doc"); r.Attrs != nil || r.Type != "doc" {
		t.Fatalf("TypedResource unexpected: %+v", r)
	}
	if r := authz.NamedResource("doc", "d1"); r.Attrs != nil || r.Type != "doc" || r.ID != "d1" {
		t.Fatalf("NamedResource unexpected: %+v", r)
	}
	if r := authz.OwnedResource("doc", "d1", "alice"); r.Attrs != nil || r.Owner != "alice" {
		t.Fatalf("OwnedResource unexpected: %+v", r)
	}
}
