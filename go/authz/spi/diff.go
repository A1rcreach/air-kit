package spi

import (
	"slices"
	"strconv"
	"strings"

	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
)

// CanonicalRules returns a deterministic, normalized copy of rules with sorted
// actions, canonicalized fields, canonicalized conditions, and deterministic
// rule ordering.
func CanonicalRules(rules []Rule) []Rule {
	type keyedRule struct {
		rule Rule
		key  string
	}
	items := make([]keyedRule, 0, len(rules))
	for _, r := range rules {
		nr := Rule{
			Effect:  r.Effect,
			Actions: uniqueSortedStrings(r.Actions),
			Fields:  canonicalFieldSet(r.Fields),
		}
		if len(r.When) > 0 {
			type keyedCond struct {
				cond expr.Cond
				key  string
			}
			conds := make([]keyedCond, len(r.When))
			for i, c := range r.When {
				cc := expr.Canonical(c)
				conds[i] = keyedCond{cond: cc, key: expr.Key(cc)}
			}
			slices.SortFunc(conds, func(a, b keyedCond) int {
				return strings.Compare(a.key, b.key)
			})
			nr.When = make([]expr.Cond, len(conds))
			for i, kc := range conds {
				nr.When[i] = kc.cond
			}
		}
		items = append(items, keyedRule{rule: nr, key: ruleKey(nr)})
	}
	slices.SortFunc(items, func(a, b keyedRule) int {
		return strings.Compare(a.key, b.key)
	})
	out := make([]Rule, len(items))
	for i, it := range items {
		out[i] = it.rule
	}
	return out
}

// Diff computes the exact semantic permission delta between have and want:
// the actions (grouped by effect, condition, and fields) that are added and removed.
func Diff(have, want []Rule) (added, removed []Rule) {
	h, w := flattenPairs(have), flattenPairs(want)
	return regroupPairs(w, h), regroupPairs(h, w)
}

func flattenPairs(rules []Rule) map[string]Rule {
	out := make(map[string]Rule)
	for _, r := range CanonicalRules(rules) {
		constraint := ruleKey(Rule{Effect: r.Effect, When: r.When, Fields: r.Fields})
		for _, act := range r.Actions {
			out[pairKey(act, constraint)] = Rule{
				Effect:  r.Effect,
				Actions: []string{act},
				When:    r.When,
				Fields:  r.Fields,
			}
		}
	}
	return out
}

func regroupPairs(a, b map[string]Rule) []Rule {
	byConstraint := make(map[string]*Rule)
	for k, item := range a {
		if _, exists := b[k]; exists {
			continue
		}
		constraint := pairConstraint(k)
		if existing, ok := byConstraint[constraint]; ok {
			existing.Actions = append(existing.Actions, item.Actions[0])
		} else {
			byConstraint[constraint] = &Rule{
				Effect:  item.Effect,
				Actions: []string{item.Actions[0]},
				When:    item.When,
				Fields:  item.Fields,
			}
		}
	}
	out := make([]Rule, 0, len(byConstraint))
	for _, r := range byConstraint {
		out = append(out, *r)
	}
	return CanonicalRules(out)
}

// ruleKey returns a deterministic, injective, reflection-free encoding of r.
func ruleKey(r Rule) string {
	var b strings.Builder
	expr.AppendStringKey(&b, string(r.Effect))
	expr.AppendStringsKey(&b, r.Actions)
	appendFieldSetKey(&b, r.Fields)
	expr.AppendStringKey(&b, strconv.Itoa(len(r.When)))
	for _, c := range r.When {
		expr.AppendKey(&b, c)
	}
	return b.String()
}

func appendFieldSetKey(b *strings.Builder, f schema.FieldSet) {
	if f.IsAll() {
		b.WriteByte('A')
		return
	}
	if !f.IsSet() {
		b.WriteByte('U')
		return
	}
	b.WriteByte('L')
	expr.AppendStringsKey(b, f.Names())
}

func canonicalFieldSet(f schema.FieldSet) schema.FieldSet {
	if !f.IsSet() {
		return schema.FieldSet{}
	}
	if f.IsAll() {
		return schema.AllFields()
	}
	names := f.Names()
	if len(names) == 0 {
		return schema.NoFields()
	}
	return schema.SomeFields(names...)
}

// pairKey encodes (action, constraint) injectively so actions containing any
// byte (including NUL) can never collide with another pair.
func pairKey(action, constraint string) string {
	var b strings.Builder
	expr.AppendStringKey(&b, action)
	b.WriteString(constraint)
	return b.String()
}

// pairConstraint extracts the constraint suffix written by pairKey.
func pairConstraint(k string) string {
	colon := strings.IndexByte(k, ':')
	n, _ := strconv.Atoi(k[:colon])
	return k[colon+1+n:]
}

func uniqueSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}
