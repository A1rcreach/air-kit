package expr_test

import (
	"encoding/json"
	"math"
	"slices"
	"testing"

	"github.com/A1rcreach/air-kit/go/authz/expr"
)

func TestTriStateAndKindAlgebra(t *testing.T) {
	if expr.TriFalse.String() != "false" || expr.TriUnknown.String() != "unknown" || expr.TriTrue.String() != "true" || expr.TriState(99).String() != "invalid" {
		t.Fatal("TriState.String failed")
	}
	if expr.TriFalse.And(expr.TriUnknown) != expr.TriFalse || expr.TriUnknown.And(expr.TriFalse) != expr.TriFalse {
		t.Fatal("False AND Unknown must be False")
	}
	if expr.TriTrue.And(expr.TriUnknown) != expr.TriUnknown || expr.TriTrue.And(expr.TriTrue) != expr.TriTrue {
		t.Fatal("True AND Unknown/True failed")
	}
	if expr.TriTrue.Or(expr.TriUnknown) != expr.TriTrue || expr.TriUnknown.Or(expr.TriTrue) != expr.TriTrue {
		t.Fatal("True OR Unknown must be True")
	}
	if expr.TriFalse.Or(expr.TriUnknown) != expr.TriUnknown || expr.TriFalse.Or(expr.TriFalse) != expr.TriFalse {
		t.Fatal("False OR Unknown/False failed")
	}
	if expr.TriTrue.Not() != expr.TriFalse || expr.TriFalse.Not() != expr.TriTrue || expr.TriUnknown.Not() != expr.TriUnknown {
		t.Fatal("TriState.Not failed")
	}

	kinds := map[expr.Kind]string{
		expr.KindString:    "string",
		expr.KindInt:       "int",
		expr.KindBool:      "bool",
		expr.KindStringSet: "string_set",
		expr.KindInvalid:   "invalid",
		expr.Kind(99):      "invalid",
	}
	for k, want := range kinds {
		if k.String() != want {
			t.Fatalf("Kind(%d).String() = %q, want %q", k, k.String(), want)
		}
	}
}

func TestFluentBuildersAndAllOperatorsEval(t *testing.T) {
	customKind := func(ref string) (expr.Kind, bool) {
		switch ref {
		case "context.flag":
			return expr.KindBool, true
		case "context.score":
			return expr.KindInt, true
		default:
			return expr.KindInvalid, false
		}
	}
	opts := expr.EvalOptions{KindResolver: customKind, OpaqueRefs: []string{"context.node"}}
	checkOpts := expr.CheckOptions{KindResolver: customKind, OpaqueRefs: []string{"context.node"}}

	res := expr.MapResolver{
		Strings: map[string]string{
			"resource.env":   "prod",
			"resource.name":  "svc-api-1",
			"subject.env":    "prod",
			"context.node":   "node-alpha",
			"resource.grade": "b",
		},
		Ints: map[string]int64{
			"context.now":   1500,
			"context.score": 42,
		},
		Bools: map[string]bool{
			"context.flag": true,
		},
		StringSets: map[string][]string{
			"subject.groups": {"ops", "sre"},
		},
	}

	cases := []struct {
		name string
		cond expr.Cond
		want expr.TriState
	}{
		{"eq_true", expr.Attr("resource.env").Eq("prod"), expr.TriTrue},
		{"eq_ref_true", expr.Attr("resource.env").EqRef("subject.env"), expr.TriTrue},
		{"ne_true", expr.Attr("resource.env").Ne("dev"), expr.TriTrue},
		{"prefix_true", expr.Attr("resource.name").HasPrefix("svc-"), expr.TriTrue},
		{"in_true", expr.Attr("resource.env").In("staging", "prod"), expr.TriTrue},
		{"in_false", expr.Attr("resource.env").In("dev", "qa"), expr.TriFalse},
		{"str_lt", expr.Attr("resource.grade").LtStr("c"), expr.TriTrue},
		{"str_gt", expr.Attr("resource.grade").GtStr("a"), expr.TriTrue},
		{"str_le", expr.Attr("resource.grade").LeStr("b"), expr.TriTrue},
		{"str_ge", expr.Attr("resource.grade").GeStr("b"), expr.TriTrue},
		{"int_eq", expr.IntAttr("context.score").Eq(42), expr.TriTrue},
		{"int_lt", expr.IntAttr("context.now").Lt(2000), expr.TriTrue},
		{"int_gt", expr.IntAttr("context.now").Gt(1000), expr.TriTrue},
		{"int_le", expr.IntAttr("context.now").Le(1500), expr.TriTrue},
		{"int_ge", expr.IntAttr("context.now").Ge(1500), expr.TriTrue},
		{"bool_eq_true", expr.EqBool("context.flag", true), expr.TriTrue},
		{"bool_eq_false", expr.EqBool("context.flag", false), expr.TriFalse},
		{"exists_str", expr.Attr("resource.env").Exists(), expr.TriTrue},
		{"exists_int", expr.Exists("context.now"), expr.TriTrue},
		{"exists_bool", expr.Exists("context.flag"), expr.TriTrue},
		{"exists_set", expr.SetAttr("subject.groups").Exists(), expr.TriTrue},
		{"exists_missing", expr.Exists("resource.missing"), expr.TriFalse},
		{"contains_true", expr.SetAttr("subject.groups").Contains("ops"), expr.TriTrue},
		{"contains_false", expr.SetAttr("subject.groups").Contains("admin"), expr.TriFalse},
		{"intersects_true", expr.SetAttr("subject.groups").Intersects("dev", "sre"), expr.TriTrue},
		{"intersects_false", expr.SetAttr("subject.groups").Intersects("dev", "qa"), expr.TriFalse},
		{"and_or_negate", expr.Eq("resource.env", "prod").And(expr.Ne("resource.env", "dev")).Or(expr.Eq("resource.env", "x")).Negate(), expr.TriFalse},
		{"missing_under_not_is_unknown", expr.Not(expr.Eq("resource.absent", "x")), expr.TriUnknown},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := expr.CheckWith(tc.cond, checkOpts); err != nil {
				t.Fatalf("CheckWith failed: %v", err)
			}
			got := tc.cond.EvalWith(res, opts)
			if got != tc.want {
				t.Fatalf("EvalWith = %v, want %v", got, tc.want)
			}
			if tc.want == expr.TriTrue && !tc.cond.Holds(res) && tc.name != "bool_eq_true" && tc.name != "int_eq" && tc.name != "exists_bool" {
				t.Fatalf("Holds should be true for %s", tc.name)
			}
		})
	}

	if st := expr.Prefix("context.node", "node-").EvalWith(res, opts); st != expr.TriUnknown {
		t.Fatalf("opaque prefix eval must return TriUnknown, got %v", st)
	}
	if st := expr.Attr("context.node").LtStr("z").EvalWith(res, opts); st != expr.TriUnknown {
		t.Fatalf("opaque order eval must return TriUnknown, got %v", st)
	}
	if st := expr.Eq("resource.env", "prod").Eval(nil); st != expr.TriUnknown {
		t.Fatalf("nil resolver Eq must yield TriUnknown, got %v", st)
	}
	if st := expr.Exists("resource.env").Eval(nil); st != expr.TriFalse {
		t.Fatalf("nil resolver Exists must yield TriFalse, got %v", st)
	}
	if st := expr.Eq("resource.env", "prod").EvalCollection(res); st != expr.TriUnknown {
		t.Fatalf("EvalCollection on resource.* must yield TriUnknown, got %v", st)
	}
	if st := expr.IntAttr("context.now").Lt(2000).EvalCollectionWith(res, opts); st != expr.TriTrue {
		t.Fatalf("EvalCollectionWith on context.now must evaluate normally, got %v", st)
	}
}

func TestCheckWithDoSAndValidationErrors(t *testing.T) {
	deep := expr.Eq("resource.env", "prod")
	for range 9 {
		deep = expr.Not(deep)
	}
	if err := expr.Check(deep); err == nil {
		t.Fatal("expected error for depth > 8")
	}

	children := make([]expr.Cond, 65)
	for i := range children {
		children[i] = expr.Eq("resource.env", "prod")
	}
	if err := expr.Check(expr.All(children...)); err == nil {
		t.Fatal("expected error for nodes > 64")
	}

	badConds := []struct {
		name string
		cond expr.Cond
		opts expr.CheckOptions
	}{
		{"empty_cond", expr.Cond{}, expr.CheckOptions{}},
		{"two_ops", expr.Cond{
			Eq:     &expr.Cmp{Left: expr.Ref("resource.env"), Right: expr.Str("a")},
			Exists: "resource.env",
		}, expr.CheckOptions{}},
		{"empty_expr", expr.Cond{Eq: &expr.Cmp{Left: expr.Expr{}, Right: expr.Str("a")}}, expr.CheckOptions{}},
		{"two_fields_expr", expr.Cond{Eq: &expr.Cmp{Left: expr.Expr{Ref: "resource.env", Str: new(string)}, Right: expr.Str("a")}}, expr.CheckOptions{}},
		{"unknown_ref", expr.Eq("unknown.field", "x"), expr.CheckOptions{}},
		{"invalid_ref_space", expr.Eq("resource.bad key", "x"), expr.CheckOptions{}},
		{"invalid_attr_leading_digit", expr.Eq("resource.1bad", "x"), expr.CheckOptions{}},
		{"eq_type_mismatch", expr.Cond{Eq: &expr.Cmp{Left: expr.Ref("context.now"), Right: expr.Str("10")}}, expr.CheckOptions{}},
		{"eq_string_set", expr.Cond{Eq: &expr.Cmp{Left: expr.Ref("subject.groups"), Right: expr.Ref("subject.roles")}}, expr.CheckOptions{}},
		{"prefix_int", expr.Cond{Prefix: &expr.Cmp{Left: expr.Ref("context.now"), Right: expr.Str("1")}}, expr.CheckOptions{}},
		{"prefix_opaque", expr.Prefix("context.node", "n"), expr.CheckOptions{OpaqueRefs: []string{"context.node"}}},
		{"lt_opaque", expr.Attr("context.node").LtStr("z"), expr.CheckOptions{OpaqueRefs: []string{"context.node"}}},
		{"lt_bool", expr.Cond{Lt: &expr.Cmp{Left: expr.Bool(true), Right: expr.Bool(false)}}, expr.CheckOptions{}},
		{"in_empty", expr.Cond{In: &expr.InCmp{Left: expr.Ref("resource.env"), Right: nil}}, expr.CheckOptions{}},
		{"in_non_string", expr.Cond{In: &expr.InCmp{Left: expr.Ref("subject.groups"), Right: []string{"a"}}}, expr.CheckOptions{}},
		{"exists_unknown", expr.Exists("bad.ref"), expr.CheckOptions{}},
		{"contains_wrong_left", expr.Contains("resource.env", "a"), expr.CheckOptions{}},
		{"intersects_empty", expr.Cond{Intersects: &expr.InCmp{Left: expr.Ref("subject.groups"), Right: nil}}, expr.CheckOptions{}},
		{"intersects_non_set", expr.Intersects("resource.env", "a"), expr.CheckOptions{}},
		{"custom_invalid_kind", expr.Exists("custom.bad"), expr.CheckOptions{KindResolver: func(string) (expr.Kind, bool) { return expr.KindInvalid, true }}},
	}
	for _, tc := range badConds {
		t.Run(tc.name, func(t *testing.T) {
			if err := expr.CheckWith(tc.cond, tc.opts); err == nil {
				t.Fatalf("expected CheckWith error for %s", tc.name)
			}
		})
	}
}

func TestWindowAlgebraAndOverflowGuards(t *testing.T) {
	invalid := []expr.Window{
		{NotBefore: -1},
		{NotAfter: -5},
		{NotBefore: 200, NotAfter: 200},
		{NotBefore: 300, NotAfter: 200},
	}
	for _, w := range invalid {
		if w.Valid() {
			t.Fatalf("Window %+v must be invalid", w)
		}
		if w.Active(200) {
			t.Fatalf("invalid Window %+v must not be active", w)
		}
		if w.Covers(expr.Window{NotBefore: 100, NotAfter: 200}) {
			t.Fatalf("invalid Window %+v must not cover anything", w)
		}
		if (expr.Window{}).Covers(w) {
			t.Fatalf("unbounded window must not cover invalid window %+v", w)
		}
		if w.Overlaps(expr.Window{}) {
			t.Fatalf("invalid window %+v must not overlap anything", w)
		}
	}

	w1 := expr.Window{NotBefore: 100, NotAfter: 200}
	w2 := expr.Window{NotBefore: 200, NotAfter: 300}
	w3 := expr.Window{NotBefore: 150, NotAfter: 250}
	if w1.Overlaps(w2) || w2.Overlaps(w1) {
		t.Fatal("adjacent half-open windows [100,200) and [200,300) must not overlap")
	}
	if !w1.Overlaps(w3) || !w3.Overlaps(w1) {
		t.Fatal("[100,200) and [150,250) must overlap")
	}
	if !w1.Overlaps(expr.Window{}) {
		t.Fatal("bounded window must overlap unbounded window")
	}

	gtMax := []expr.Cond{expr.Gt("context.now", math.MaxInt64)}
	ltMin := []expr.Cond{expr.Lt("context.now", math.MinInt64)}
	normal := []expr.Cond{expr.Ge("context.now", 0), expr.Le("context.now", 100)}
	if expr.CondCovers(gtMax, normal, "") {
		t.Fatal("Gt(MaxInt64) must NOT cover [0, 100]")
	}
	if expr.CondCovers(ltMin, normal, "") {
		t.Fatal("Lt(MinInt64) must NOT cover [0, 100]")
	}
	if !expr.CondsDisjoint(gtMax, normal, "") {
		t.Fatal("unsatisfiable Gt(MaxInt64) must be disjoint from [0, 100]")
	}
	if !expr.CondsDisjoint(ltMin, normal, "") {
		t.Fatal("unsatisfiable Lt(MinInt64) must be disjoint from [0, 100]")
	}
}

func TestCoversDisjointOpaqueAndDiff(t *testing.T) {
	heldPfx := []expr.Cond{expr.Prefix("resource.name", "svc-"), expr.Ne("resource.name", "svc-root")}
	wantExact := []expr.Cond{expr.In("resource.name", "svc-api", "svc-web")}
	wantBad := []expr.Cond{expr.In("resource.name", "svc-api", "svc-root")}
	if !expr.CondCovers(heldPfx, wantExact, "") {
		t.Fatal("prefix+ne should cover matching finite set")
	}
	if expr.CondCovers(heldPfx, wantBad, "") {
		t.Fatal("prefix+ne must NOT cover excluded value svc-root")
	}
	if !expr.CondsDisjoint([]expr.Cond{expr.Eq("resource.env", "prod")}, []expr.Cond{expr.Ne("resource.env", "prod")}, "") {
		t.Fatal("Eq(prod) and Ne(prod) must be disjoint")
	}
	if !expr.CondsDisjoint([]expr.Cond{expr.Gt("context.now", 200)}, []expr.Cond{expr.Le("context.now", 100)}, "") {
		t.Fatal("Gt(200) and Le(100) must be disjoint")
	}
	if !expr.CondsDisjoint([]expr.Cond{expr.Exists("resource.a")}, []expr.Cond{expr.Not(expr.Exists("resource.a"))}, "") {
		t.Fatal("A and Not(A) must be disjoint")
	}

	viaOnlyAPI := []expr.Cond{expr.Eq("context.via", "api")}
	if expr.CondCovers(viaOnlyAPI, []expr.Cond{expr.Eq("context.via", "api")}, "cli") {
		t.Fatal("CondCovers must fail when caller via=cli is not allowed by held context.via=api")
	}

	nestedOpaque := []expr.Cond{expr.All(expr.Any(expr.Not(expr.Prefix("context.node", "n-"))))}
	if !expr.HasDisallowedOpaqueOp(nestedOpaque, []string{"context.node"}) {
		t.Fatal("HasDisallowedOpaqueOp must detect nested opaque prefix")
	}
	if expr.HasDisallowedOpaqueOp([]expr.Cond{expr.Eq("context.node", "n-1")}, []string{"context.node"}) {
		t.Fatal("Eq on opaque ref must be allowed")
	}

	c1 := expr.All(expr.Eq("resource.b", "2"), expr.Eq("resource.a", "1"))
	c2 := expr.All(expr.Eq("resource.a", "1"), expr.Eq("resource.b", "2"))
	if expr.Key(c1) != expr.Key(c2) {
		t.Fatal("Canonical Key must be order-independent for All")
	}
	have := []expr.RuleItem{
		{Effect: "allow", Actions: []string{"doc.read", "doc.list"}, When: []expr.Cond{c1}, Fields: []string{"b", "a"}},
	}
	want := []expr.RuleItem{
		{Effect: "allow", Actions: []string{"doc.list", "doc.write"}, When: []expr.Cond{c2}, Fields: []string{"a", "b"}},
	}
	added, removed := expr.Diff(have, want)
	if len(added) != 1 || !slices.Equal(added[0].Actions, []string{"doc.write"}) {
		t.Fatalf("unexpected Diff added: %+v", added)
	}
	if len(removed) != 1 || !slices.Equal(removed[0].Actions, []string{"doc.read"}) {
		t.Fatalf("unexpected Diff removed: %+v", removed)
	}
}

func FuzzCondJSONAndEval(f *testing.F) {
	seeds := []string{
		"{\"eq\":{\"left\":{\"ref\":\"resource.env\"},\"right\":{\"str\":\"prod\"}}}",
		"{\"all\":[{\"in\":{\"left\":{\"ref\":\"resource.env\"},\"right\":[\"prod\",\"staging\"]}},{\"not\":{\"exists\":\"resource.deleted\"}}]}",
		"{\"any\":[{\"gt\":{\"left\":{\"ref\":\"context.now\"},\"right\":{\"int\":9223372036854775807}}},{\"lt\":{\"left\":{\"ref\":\"context.now\"},\"right\":{\"int\":-9223372036854775808}}}]}",
		"{\"prefix\":{\"left\":{\"ref\":\"context.node\"},\"right\":{\"str\":\"n-\"}}}",
		"{\"contains\":{\"left\":{\"ref\":\"subject.groups\"},\"right\":{\"str\":\"ops\"}}}",
		"{\"intersects\":{\"left\":{\"ref\":\"resource.scopes\"},\"right\":[\"dept:eng\",\"team:infra\"]}}",
		"{}",
		"{\"all\":[]}",
		"{\"not\":{}}",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	res := expr.MapResolver{
		Strings:    map[string]string{"resource.env": "prod", "context.node": "n-1"},
		Ints:       map[string]int64{"context.now": 1000},
		Bools:      map[string]bool{},
		StringSets: map[string][]string{"subject.groups": {"ops"}, "resource.scopes": {"dept:eng"}},
	}
	opts := expr.EvalOptions{OpaqueRefs: []string{"context.node"}}
	checkOpts := expr.CheckOptions{OpaqueRefs: []string{"context.node"}}

	f.Fuzz(func(t *testing.T, data []byte) {
		var c expr.Cond
		if err := json.Unmarshal(data, &c); err != nil {
			return
		}
		if err := expr.CheckWith(c, checkOpts); err != nil {
			return
		}
		st1 := c.EvalWith(res, opts)
		st2 := c.EvalCollectionWith(res, opts)
		if st1 > expr.TriTrue || st2 > expr.TriTrue {
			t.Fatalf("invalid TriState: %v / %v", st1, st2)
		}
		canon := expr.Canonical(c)
		if expr.Key(canon) != expr.Key(expr.Canonical(canon)) {
			t.Fatal("Canonical must be idempotent")
		}
		_ = expr.CondCovers([]expr.Cond{c}, []expr.Cond{c}, "")
		_ = expr.CondsDisjoint([]expr.Cond{c}, []expr.Cond{c}, "")
	})
}

func TestCoversProfilesAndStringIntDomainsExhaustive(t *testing.T) {
	// Window.Active boundary checks.
	w := expr.Window{NotBefore: 100, NotAfter: 200}
	if w.Active(99) || !w.Active(100) || !w.Active(199) || w.Active(200) {
		t.Fatal("Window.Active failed")
	}

	// intersectStrings via multiple In/Eq constraints on same ref.
	held := []expr.Cond{expr.In("resource.env", "dev", "staging", "prod"), expr.In("resource.env", "staging", "prod")}
	wantOK := []expr.Cond{expr.Eq("resource.env", "prod")}
	wantBad := []expr.Cond{expr.Eq("resource.env", "dev")}
	if !expr.CondCovers(held, wantOK, "") || expr.CondCovers(held, wantBad, "") {
		t.Fatal("intersected In coverage failed")
	}

	// strDomain open-vs-open prefix & notVals coverage and open-vs-closed disjointness.
	if !expr.CondCovers([]expr.Cond{expr.Prefix("resource.name", "svc-")}, []expr.Cond{expr.Prefix("resource.name", "svc-api-")}, "") {
		t.Fatal("shorter prefix must cover longer prefix")
	}
	if expr.CondCovers([]expr.Cond{expr.Prefix("resource.name", "svc-api-")}, []expr.Cond{expr.Prefix("resource.name", "svc-")}, "") {
		t.Fatal("longer prefix must not cover shorter prefix")
	}
	if !expr.CondCovers([]expr.Cond{expr.Ne("resource.env", "prod")}, []expr.Cond{expr.Ne("resource.env", "prod")}, "") {
		t.Fatal("open Ne must cover identical open Ne")
	}
	if expr.CondCovers([]expr.Cond{expr.Ne("resource.env", "prod")}, []expr.Cond{expr.Prefix("resource.env", "p")}, "") {
		t.Fatal("open Ne must not cover open domain lacking that Ne")
	}
	if !expr.CondsDisjoint([]expr.Cond{expr.Prefix("resource.name", "svc-")}, []expr.Cond{expr.In("resource.name", "db-1", "db-2")}, "") {
		t.Fatal("prefix svc- must be disjoint from {db-1, db-2}")
	}
	if expr.CondsDisjoint([]expr.Cond{expr.Prefix("resource.name", "svc-")}, []expr.Cond{expr.In("resource.name", "svc-1", "db-2")}, "") {
		t.Fatal("prefix svc- is not disjoint from {svc-1, db-2}")
	}

	// intDomain covers & disjoint & maxBound/minBound.
	heldInt := []expr.Cond{expr.Ge("context.now", 100), expr.Ge("context.now", 200), expr.Le("context.now", 1000), expr.Le("context.now", 800)}
	wantIntOK := []expr.Cond{expr.Ge("context.now", 300), expr.Le("context.now", 700)}
	wantIntWide := []expr.Cond{expr.Ge("context.now", 150), expr.Le("context.now", 700)}
	if !expr.CondCovers(heldInt, wantIntOK, "") || expr.CondCovers(heldInt, wantIntWide, "") {
		t.Fatal("intDomain coverage failed")
	}
	if !expr.CondsDisjoint([]expr.Cond{expr.Le("context.now", 100)}, []expr.Cond{expr.Ge("context.now", 200)}, "") {
		t.Fatal("disjoint int intervals failed")
	}

	// AllowsVia with Ne and Prefix on context.via.
	if expr.CondCovers([]expr.Cond{expr.Ne("context.via", "cli")}, []expr.Cond{expr.Ne("context.via", "cli")}, "cli") {
		t.Fatal("AllowsVia must reject Ne(cli) when via=cli")
	}
	if expr.CondCovers([]expr.Cond{expr.Prefix("context.via", "web-")}, []expr.Cond{expr.Prefix("context.via", "web-")}, "api") {
		t.Fatal("AllowsVia must reject Prefix(web-) when via=api")
	}

	// HasDisallowedOpaqueOp for Lt/Gt/Le/Ge.
	for _, c := range []expr.Cond{
		expr.Attr("context.node").LtStr("z"),
		expr.Attr("context.node").GtStr("a"),
		expr.Attr("context.node").LeStr("z"),
		expr.Attr("context.node").GeStr("a"),
	} {
		if !expr.HasDisallowedOpaqueOp([]expr.Cond{c}, []string{"context.node"}) {
			t.Fatalf("HasDisallowedOpaqueOp missed %+v", c)
		}
	}
}
