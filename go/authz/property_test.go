package authz_test

import (
	"context"
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/A1rcreach/air-kit/go/authz"
	"github.com/A1rcreach/air-kit/go/authz/audit"
	"github.com/A1rcreach/air-kit/go/authz/authztest"
	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

// Fixed seeds keep failures reproducible. On failure every test prints the
// seed and a minimal counterexample so the case can be replayed alone.

const (
	propertySeedDeny       int64 = 2025122201
	propertySeedBool       int64 = 2025122202
	propertySeedMono       int64 = 2025122203
	propertySeedDelegation int64 = 2025122204
)

// ---------------------------------------------------------------------------
// 1. Deny absolute priority
// ---------------------------------------------------------------------------

// TestPropertyDenyOverrides asserts: for any rule set, injecting one explicit
// Deny that matches the request forces a Deny decision (Deny-overrides).
func TestPropertyDenyOverrides(t *testing.T) {
	const N = 400
	seed := propertySeedDeny
	rng := rand.New(rand.NewSource(seed))
	ctx := context.Background()
	reg := buildSecurityRegistry()

	envs := []string{"dev", "staging", "prod", "restricted"}
	actions := []string{"doc.read", "doc.write", "doc.list"}
	fieldSets := []schema.FieldSet{
		schema.AllFields(),
		schema.SomeFields("id"),
		schema.SomeFields("id", "title"),
		schema.SomeFields("id", "title", "body"),
	}

	for i := 0; i < N; i++ {
		store := authztest.NewMemoryStore()
		store.SetPrincipal(spi.PrincipalRecord{ID: "alice", Status: spi.StatusActive})

		nAllows := 1 + rng.Intn(4)
		for a := 0; a < nAllows; a++ {
			act := actions[rng.Intn(len(actions))]
			fs := fieldSets[rng.Intn(len(fieldSets))]
			var when []expr.Cond
			if rng.Intn(2) == 0 {
				when = []expr.Cond{expr.In("resource.env", pickStrings(rng, envs, 1+rng.Intn(len(envs)))...)}
			}
			rule := spi.Rule{Effect: spi.EffectAllow, Actions: []string{act}, When: when, Fields: fs.Clone()}
			store.AddGrant("", "alice", authztest.DirectGrant(fmt.Sprintf("g-allow-%d", a), rule))
		}
		// Occasional unconditional allow so many requests start permitted.
		if rng.Intn(3) == 0 {
			store.AddGrant("", "alice", authztest.DirectGrant("g-wide", authztest.AllowRule("doc.read", "doc.write", "doc.list")))
		}

		eng, err := authz.New(authz.WithRegistry(reg), authz.WithTransactor(store))
		if err != nil {
			t.Fatalf("seed=%d i=%d New: %v", seed, i, err)
		}

		action := actions[rng.Intn(len(actions))]
		env := envs[rng.Intn(len(envs))]
		req := authz.Request{
			Action:   action,
			Resource: authz.NamedResource("doc", "d1"),
			Context:  authz.Context{},
		}
		req.Resource.AttrSets = []map[string]string{{"type": "doc", "id": "d1", "env": env}}

		// Inject a Deny that unconditionally matches this action.
		store.AddGrant("", "alice", authztest.DirectGrant("g-deny-inject", authztest.DenyRule(action)))

		dec := eng.Decide(ctx, authz.Subject{ID: "alice"}, req)
		if dec.Allowed {
			t.Fatalf("seed=%d i=%d: Deny-overrides violated: action=%s env=%s dec=%+v", seed, i, action, env, dec)
		}
		if dec.Reason != audit.ReasonExplicitDeny {
			t.Fatalf("seed=%d i=%d: expected ReasonExplicitDeny, got %s detail=%q", seed, i, dec.Reason, dec.Detail)
		}
	}
}

// ---------------------------------------------------------------------------
// 2. Boolean symmetry (All / Any child order)
// ---------------------------------------------------------------------------

// TestPropertyBooleanSymmetry asserts Kleene-K3 All/Any evaluation is
// commutative in child order, including TriUnknown.
func TestPropertyBooleanSymmetry(t *testing.T) {
	const N = 800
	seed := propertySeedBool
	rng := rand.New(rand.NewSource(seed))

	refs := []string{"resource.env", "resource.tier", "subject.dept", "context.region"}
	strVals := []string{"dev", "prod", "restricted", "gold", "eng", "us"}
	intRefs := []string{"context.now", "resource.size"}
	boolRefs := []string{"resource.locked", "subject.admin"}

	for i := 0; i < N; i++ {
		cond := genBoolTree(rng, refs, strVals, intRefs, boolRefs, 3)
		shuffled := shuffleBoolTree(cond, rng)
		res := genResolver(rng, refs, strVals, intRefs, boolRefs)

		a := cond.Eval(res)
		b := shuffled.Eval(res)
		if a != b {
			t.Fatalf("seed=%d i=%d: All/Any reorder changed result: %v -> %v\ncond=%s\nshuffled=%s\nresolver=%+v",
				seed, i, a, b, condSummary(cond), condSummary(shuffled), res)
		}
		// Also under Not: symmetry must survive outer negation.
		na := expr.Not(cond).Eval(res)
		nb := expr.Not(shuffled).Eval(res)
		if na != nb {
			t.Fatalf("seed=%d i=%d: Not(All/Any) reorder changed result: %v -> %v", seed, i, na, nb)
		}
	}
}

func genBoolTree(rng *rand.Rand, refs, strVals, intRefs, boolRefs []string, depth int) expr.Cond {
	if depth <= 0 || rng.Float64() < 0.45 {
		return genLeafCond(rng, refs, strVals, intRefs, boolRefs)
	}
	n := 2 + rng.Intn(4)
	kids := make([]expr.Cond, n)
	for i := range kids {
		kids[i] = genBoolTree(rng, refs, strVals, intRefs, boolRefs, depth-1)
	}
	if rng.Intn(2) == 0 {
		return expr.All(kids...)
	}
	return expr.Any(kids...)
}

func genLeafCond(rng *rand.Rand, refs, strVals, intRefs, boolRefs []string) expr.Cond {
	switch rng.Intn(8) {
	case 0:
		return expr.Eq(refs[rng.Intn(len(refs))], strVals[rng.Intn(len(strVals))])
	case 1:
		return expr.Ne(refs[rng.Intn(len(refs))], strVals[rng.Intn(len(strVals))])
	case 2:
		return expr.In(refs[rng.Intn(len(refs))], pickStrings(rng, strVals, 1+rng.Intn(3))...)
	case 3:
		return expr.Prefix(refs[rng.Intn(len(refs))], strVals[rng.Intn(len(strVals))][:1])
	case 4:
		return expr.EqInt(intRefs[rng.Intn(len(intRefs))], int64(rng.Intn(100)))
	case 5:
		return expr.Lt(intRefs[rng.Intn(len(intRefs))], int64(rng.Intn(100)))
	case 6:
		return expr.EqBool(boolRefs[rng.Intn(len(boolRefs))], rng.Intn(2) == 0)
	default:
		return expr.Exists(refs[rng.Intn(len(refs))])
	}
}

func shuffleBoolTree(c expr.Cond, rng *rand.Rand) expr.Cond {
	switch {
	case len(c.All) > 0:
		kids := append([]expr.Cond(nil), c.All...)
		rng.Shuffle(len(kids), func(i, j int) { kids[i], kids[j] = kids[j], kids[i] })
		for i := range kids {
			kids[i] = shuffleBoolTree(kids[i], rng)
		}
		return expr.All(kids...)
	case len(c.Any) > 0:
		kids := append([]expr.Cond(nil), c.Any...)
		rng.Shuffle(len(kids), func(i, j int) { kids[i], kids[j] = kids[j], kids[i] })
		for i := range kids {
			kids[i] = shuffleBoolTree(kids[i], rng)
		}
		return expr.Any(kids...)
	case c.Not != nil:
		inner := shuffleBoolTree(*c.Not, rng)
		return expr.Not(inner)
	default:
		return c
	}
}

func genResolver(rng *rand.Rand, refs, strVals, intRefs, boolRefs []string) expr.MapResolver {
	res := expr.MapResolver{
		Strings: make(map[string]string),
		Ints:    make(map[string]int64),
		Bools:   make(map[string]bool),
	}
	// Intentionally omit some refs so TriUnknown appears.
	for _, ref := range refs {
		if rng.Float64() < 0.7 {
			res.Strings[ref] = strVals[rng.Intn(len(strVals))]
		}
	}
	for _, ref := range intRefs {
		if rng.Float64() < 0.7 {
			res.Ints[ref] = int64(rng.Intn(100))
		}
	}
	for _, ref := range boolRefs {
		if rng.Float64() < 0.7 {
			res.Bools[ref] = rng.Intn(2) == 0
		}
	}
	return res
}

func condSummary(c expr.Cond) string {
	switch {
	case len(c.All) > 0:
		return fmt.Sprintf("All(%d)", len(c.All))
	case len(c.Any) > 0:
		return fmt.Sprintf("Any(%d)", len(c.Any))
	case c.Not != nil:
		return "Not(...)"
	case c.Eq != nil:
		return "Eq"
	case c.Ne != nil:
		return "Ne"
	case c.In != nil:
		return "In"
	case c.Exists != "":
		return "Exists"
	default:
		return "?"
	}
}

// ---------------------------------------------------------------------------
// 3. Allow-union monotonicity
// ---------------------------------------------------------------------------

// TestPropertyAllowUnionMonotonicity asserts: adding only Allow rules never
// revokes a previously allowed request, and visible fields only expand
// (FieldSet.Union / Covers semantics).
func TestPropertyAllowUnionMonotonicity(t *testing.T) {
	const N = 400
	seed := propertySeedMono
	rng := rand.New(rand.NewSource(seed))
	ctx := context.Background()
	reg := buildSecurityRegistry()

	envs := []string{"dev", "staging", "prod"}
	actions := []string{"doc.read", "doc.write"}
	fieldSets := []schema.FieldSet{
		schema.AllFields(),
		schema.SomeFields("id"),
		schema.SomeFields("id", "title"),
		schema.SomeFields("id", "title", "body"),
		schema.SomeFields("title", "body"),
		schema.SomeFields("id", "title", "body", "secret"),
	}

	for i := 0; i < N; i++ {
		store := authztest.NewMemoryStore()
		store.SetPrincipal(spi.PrincipalRecord{ID: "alice", Status: spi.StatusActive})

		baseRules := randomAllowRules(rng, actions, envs, fieldSets, 1+rng.Intn(3))
		store.AddGrant("", "alice", authztest.DirectGrant("g-base", baseRules...))

		eng, err := authz.New(authz.WithRegistry(reg), authz.WithTransactor(store))
		if err != nil {
			t.Fatalf("seed=%d i=%d New: %v", seed, i, err)
		}

		reqs := randomDocRequests(rng, actions, envs, 6)
		before := make([]authz.Decision, len(reqs))
		for j, req := range reqs {
			before[j] = eng.Decide(ctx, authz.Subject{ID: "alice"}, req)
		}

		extra := randomAllowRules(rng, actions, envs, fieldSets, 1+rng.Intn(3))
		store.AddGrant("", "alice", authztest.DirectGrant("g-extra", extra...))

		for j, req := range reqs {
			after := eng.Decide(ctx, authz.Subject{ID: "alice"}, req)
			b := before[j]
			if !b.Allowed {
				continue
			}
			if !after.Allowed {
				t.Fatalf("seed=%d i=%d req=%d: Allow-union shrank permission: before=%+v after=%+v action=%s",
					seed, i, j, b, after, req.Action)
			}
			if !after.Fields.Covers(b.Fields) {
				t.Fatalf("seed=%d i=%d req=%d: fields shrank: before=%+v after=%+v action=%s",
					seed, i, j, b.Fields, after.Fields, req.Action)
			}
		}
	}
}

func randomAllowRules(rng *rand.Rand, actions, envs []string, fieldSets []schema.FieldSet, n int) []spi.Rule {
	out := make([]spi.Rule, 0, n)
	for i := 0; i < n; i++ {
		act := actions[rng.Intn(len(actions))]
		fs := fieldSets[rng.Intn(len(fieldSets))]
		rule := spi.Rule{Effect: spi.EffectAllow, Actions: []string{act}, Fields: fs.Clone()}
		if rng.Intn(2) == 0 {
			rule.When = []expr.Cond{expr.In("resource.env", pickStrings(rng, envs, 1+rng.Intn(len(envs)))...)}
		}
		out = append(out, rule)
	}
	return out
}

func randomDocRequests(rng *rand.Rand, actions, envs []string, n int) []authz.Request {
	out := make([]authz.Request, n)
	for i := 0; i < n; i++ {
		env := envs[rng.Intn(len(envs))]
		r := authz.NamedResource("doc", fmt.Sprintf("d%d", rng.Intn(3)))
		r.AttrSets = []map[string]string{{"type": "doc", "id": r.ID, "env": env}}
		out[i] = authz.Request{Action: actions[rng.Intn(len(actions))], Resource: r}
	}
	return out
}

// ---------------------------------------------------------------------------
// 4. Delegation soundness
// ---------------------------------------------------------------------------

// TestPropertyDelegationSoundness asserts: when AuthorizeDelegation succeeds,
// every request the delegatee can allow under the delegated rules is also
// allowed for the holder; delegated time windows are ⊆ holder windows.
func TestPropertyDelegationSoundness(t *testing.T) {
	const N = 300
	seed := propertySeedDelegation
	rng := rand.New(rand.NewSource(seed))
	ctx := context.Background()
	reg := buildSecurityRegistry()

	envs := []string{"dev", "staging", "prod"}
	actions := []string{"doc.read", "doc.write"} // ModeAuthorized + Delegable
	fieldSets := []schema.FieldSet{
		schema.AllFields(),
		schema.SomeFields("id"),
		schema.SomeFields("id", "title"),
		schema.SomeFields("id", "title", "body"),
	}

	passed := 0
	for i := 0; i < N; i++ {
		clk := &spi.FixedClock{Current: time.Unix(1_700_000_000, 0)}
		now := clk.Current.Unix()

		store := authztest.NewMemoryStore()
		store.SetPrincipal(spi.PrincipalRecord{ID: "holder", Status: spi.StatusActive})
		store.SetPrincipal(spi.PrincipalRecord{ID: "delegatee", Status: spi.StatusActive})

		// Holder window always covers the candidate delegation window.
		holderNB, holderNA := now-100, now+10_000
		delNB, delNA := now-50, now+5_000
		if rng.Intn(4) == 0 {
			// Unbounded holder, bounded delegate.
			holderNB, holderNA = 0, 0
			delNB, delNA = now-10, now+1_000
		}

		holderRules := randomAllowRules(rng, actions, envs, fieldSets, 1+rng.Intn(3))
		// Ensure at least one unconditional broad allow often enough that
		// delegation sometimes succeeds.
		if rng.Intn(2) == 0 {
			holderRules = append(holderRules, spi.Rule{
				Effect:  spi.EffectAllow,
				Actions: []string{"doc.read", "doc.write"},
				Fields:  schema.AllFields(),
			})
		}
		hg := authztest.DirectGrant("g-holder", holderRules...)
		hg.NotBefore, hg.NotAfter = holderNB, holderNA
		store.AddGrant("", "holder", hg)

		// Candidate rules are a random subset/narrowing of common actions.
		wantRules := randomAllowRules(rng, actions, envs, fieldSets, 1+rng.Intn(2))
		// Narrow fields relative to All when holder has All — still valid attenuation.
		for j := range wantRules {
			if wantRules[j].Fields.All && rng.Intn(2) == 0 {
				wantRules[j].Fields = schema.SomeFields("id", "title")
			}
		}

		eng, err := authz.New(
			authz.WithRegistry(reg),
			authz.WithTransactor(store),
			authz.WithClock(clk),
		)
		if err != nil {
			t.Fatalf("seed=%d i=%d New: %v", seed, i, err)
		}

		delReq := authz.DelegationRequest{
			Rules:  wantRules,
			Window: expr.Window{NotBefore: delNB, NotAfter: delNA},
		}
		derr := eng.AuthorizeDelegation(ctx, authz.Subject{ID: "holder"}, delReq)
		if derr != nil {
			continue // theorem only constrains successful delegations
		}
		passed++

		// Window ⊆ check against holder's covering grants (unbounded=0 covers all).
		if holderNA > 0 && (delNA == 0 || delNA > holderNA) {
			t.Fatalf("seed=%d i=%d: delegation accepted with NotAfter outside holder window (holderNA=%d delNA=%d)",
				seed, i, holderNA, delNA)
		}
		if holderNB > 0 && (delNB == 0 || delNB < holderNB) {
			t.Fatalf("seed=%d i=%d: delegation accepted with NotBefore outside holder window (holderNB=%d delNB=%d)",
				seed, i, holderNB, delNB)
		}

		dg := authztest.DirectGrant("g-delegatee", wantRules...)
		dg.NotBefore, dg.NotAfter = delNB, delNA
		store.AddGrant("", "delegatee", dg)

		reqs := randomDocRequests(rng, actions, envs, 8)
		for j, req := range reqs {
			dDec := eng.Decide(ctx, authz.Subject{ID: "delegatee"}, req)
			if !dDec.Allowed {
				continue
			}
			hDec := eng.Decide(ctx, authz.Subject{ID: "holder"}, req)
			if !hDec.Allowed {
				t.Fatalf("seed=%d i=%d req=%d: delegation soundness violated: delegatee allowed but holder denied\n  action=%s env=%v\n  wantRules=%v\n  holderRules=%v\n  dDec=%+v hDec=%+v",
					seed, i, j, req.Action, req.Resource.AttrSets, wantRules, holderRules, dDec, hDec)
			}
			// Holder fields must cover what the delegatee received.
			if !hDec.Fields.Covers(dDec.Fields) {
				t.Fatalf("seed=%d i=%d req=%d: holder fields do not cover delegatee fields: holder=%+v delegatee=%+v",
					seed, i, j, hDec.Fields, dDec.Fields)
			}
		}
	}

	if passed < 20 {
		t.Fatalf("seed=%d: too few successful delegations to exercise soundness (%d/%d); adjust generator", seed, passed, N)
	}
	t.Logf("delegation soundness exercised on %d/%d successful AuthorizeDelegation calls", passed, N)
}

func pickStrings(rng *rand.Rand, pool []string, n int) []string {
	if n > len(pool) {
		n = len(pool)
	}
	idx := rng.Perm(len(pool))[:n]
	out := make([]string, n)
	for i, k := range idx {
		out[i] = pool[k]
	}
	return out
}
