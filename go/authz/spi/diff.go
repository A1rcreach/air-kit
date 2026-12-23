package spi

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/A1rcreach/air-kit/go/authz/expr"
)

// CanonicalRules returns a deterministic, normalized copy of rules with sorted
// actions, fields, canonicalized conditions, and deterministic rule ordering.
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
			Fields:  uniqueSortedStrings(r.Fields),
		}
		if len(r.When) > 0 {
			type keyedCond struct {
				cond expr.Cond
				key  string
			}
			conds := make([]keyedCond, len(r.When))
			for i, c := range r.When {
				cc := expr.Canonical(c)
				b, _ := json.Marshal(cc)
				conds[i] = keyedCond{cond: cc, key: string(b)}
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
			out[act+"\x00"+constraint] = Rule{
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
		constraint := k[strings.IndexByte(k, 0)+1:]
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

func ruleKey(r Rule) string {
	b, _ := json.Marshal(r)
	return string(b)
}

func uniqueSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}
