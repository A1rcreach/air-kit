package expr_test

import (
	"encoding/json"
	"testing"

	"github.com/A1rcreach/air-kit/go/authz/expr"
)

func TestKleeneK3TruthTableAndCollection(t *testing.T) {
	// Missing attribute -> TriUnknown, Not(TriUnknown) -> TriUnknown (fail-closed!).
	c := expr.Not(expr.Attr("resource.env").Eq("prod"))
	res := expr.MapResolver{
		Strings: map[string]string{"subject.id": "alice", "context.via": "api"},
	}
	if got := c.Eval(res); got != expr.TriUnknown {
		t.Fatalf("Not(missing) = %s, want unknown", got)
	}
	if c.Holds(res) {
		t.Fatal("Holds must fail-closed on TriUnknown")
	}

	// Kleene K3: False AND Unknown == False; True OR Unknown == True.
	andCond := expr.Attr("context.via").Eq("web").And(expr.Attr("resource.env").Eq("prod"))
	if got := andCond.Eval(res); got != expr.TriFalse {
		t.Fatalf("False AND Unknown = %s, want false", got)
	}
	orCond := expr.Attr("context.via").Eq("api").Or(expr.Attr("resource.env").Eq("prod"))
	if got := orCond.Eval(res); got != expr.TriTrue {
		t.Fatalf("True OR Unknown = %s, want true", got)
	}

	// EvalCollection forces resource.* to TriUnknown even if present in resolver,
	// while subject.* and context.* evaluate normally.
	fullRes := expr.MapResolver{
		Strings: map[string]string{
			"resource.env": "prod",
			"context.via":  "api",
		},
		StringSets: map[string][]string{
			"subject.groups": {"ops"},
		},
	}
	colCond := expr.SetAttr("subject.groups").Contains("ops").And(expr.Attr("resource.env").Eq("prod"))
	if got := colCond.EvalCollection(fullRes); got != expr.TriUnknown {
		t.Fatalf("EvalCollection(true AND resource.*) = %s, want unknown", got)
	}
	deniedCol := expr.Attr("context.via").Eq("web").And(expr.Attr("resource.env").Eq("prod"))
	if got := deniedCol.EvalCollection(fullRes); got != expr.TriFalse {
		t.Fatalf("EvalCollection(false AND resource.*) = %s, want false", got)
	}
}

func TestDoSBoundsAndOpaqueRefGuard(t *testing.T) {
	// Depth > DefaultMaxDepth (8) must fail Check.
	deep := expr.Attr("resource.env").Eq("prod")
	for range 10 {
		deep = expr.Not(deep)
	}
	if err := expr.Check(deep); err == nil {
		t.Fatal("expected depth limit error")
	}

	// Nodes > DefaultMaxNodes (64) must fail Check.
	children := make([]expr.Cond, 70)
	for i := range children {
		children[i] = expr.Attr("resource.env").Eq("prod")
	}
	if err := expr.Check(expr.All(children...)); err == nil {
		t.Fatal("expected node count limit error")
	}

	// OpaqueRefs forbids prefix & ordering.
	opts := expr.CheckOptions{OpaqueRefs: []string{"context.node"}}
	if err := expr.CheckWith(expr.Prefix("context.node", "tok-"), opts); err == nil {
		t.Fatal("expected prefix on opaque ref to fail")
	}
	if err := expr.CheckWith(expr.Attr("context.node").Eq("tok-1"), opts); err != nil {
		t.Fatalf("eq on opaque ref should succeed: %v", err)
	}
}

func TestJSONRoundTripAndCanonical(t *testing.T) {
	c := expr.All(
		expr.Attr("resource.env").In("prod", "staging", "prod"),
		expr.IntAttr("context.now").Ge(1000),
		expr.SetAttr("resource.scopes").Intersects("dept:eng", "team:infra"),
	)
	if err := expr.Check(c); err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}
	var decoded expr.Cond
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}
	if expr.Key(c) != expr.Key(decoded) {
		t.Fatalf("canonical keys differ after JSON round-trip")
	}
}

func TestWindowAndConditionCoversAndDisjoint(t *testing.T) {
	// Window monotonicity.
	unbounded := expr.Window{}
	bounded := expr.Window{NotBefore: 100, NotAfter: 500}
	narrower := expr.Window{NotBefore: 200, NotAfter: 400}
	wider := expr.Window{NotBefore: 50, NotAfter: 600}

	if !unbounded.Covers(bounded) || !bounded.Covers(narrower) {
		t.Fatal("expected wider window to cover narrower window")
	}
	if bounded.Covers(unbounded) || bounded.Covers(wider) {
		t.Fatal("narrower window must NOT cover wider or unbounded window")
	}

	// Prefix & In coverage.
	held := []expr.Cond{expr.Attr("resource.name").HasPrefix("svc-")}
	want := []expr.Cond{expr.Attr("resource.name").In("svc-a", "svc-b")}
	if !expr.CondCovers(held, want, "") {
		t.Fatal("prefix svc- must cover in(svc-a, svc-b)")
	}
	badWant := []expr.Cond{expr.Attr("resource.name").In("svc-a", "db-1")}
	if expr.CondCovers(held, badWant, "") {
		t.Fatal("prefix svc- must NOT cover db-1")
	}

	// Single-axis union coverage.
	heldSets := [][]expr.Cond{
		{expr.Attr("resource.env").Eq("dev")},
		{expr.Attr("resource.env").Eq("staging")},
	}
	wantUnion := []expr.Cond{expr.Attr("resource.env").In("dev", "staging")}
	if !expr.SingleAxisUnionCovers(heldSets, wantUnion, "") {
		t.Fatal("union of dev and staging must cover in(dev, staging)")
	}
	wantExtra := []expr.Cond{expr.Attr("resource.env").In("dev", "staging", "prod")}
	if expr.SingleAxisUnionCovers(heldSets, wantExtra, "") {
		t.Fatal("union of dev and staging must NOT cover prod")
	}

	// Disjointness.
	denyCond := []expr.Cond{expr.Attr("resource.env").Eq("prod")}
	allowDev := []expr.Cond{expr.Attr("resource.env").Eq("dev")}
	if !expr.CondsDisjoint(denyCond, allowDev, "") {
		t.Fatal("env=prod and env=dev must be disjoint")
	}
	if expr.CondsDisjoint(denyCond, wantExtra, "") {
		t.Fatal("env=prod and env in (dev,staging,prod) are NOT disjoint")
	}
}

func TestRuleDiff(t *testing.T) {
	have := []expr.RuleItem{
		{Effect: "allow", Actions: []string{"doc.read", "doc.write"}},
	}
	want := []expr.RuleItem{
		{Effect: "allow", Actions: []string{"doc.read", "doc.delete"}},
	}
	added, removed := expr.Diff(have, want)
	if len(added) != 1 || len(added[0].Actions) != 1 || added[0].Actions[0] != "doc.delete" {
		t.Fatalf("unexpected added: %+v", added)
	}
	if len(removed) != 1 || len(removed[0].Actions) != 1 || removed[0].Actions[0] != "doc.write" {
		t.Fatalf("unexpected removed: %+v", removed)
	}
}
