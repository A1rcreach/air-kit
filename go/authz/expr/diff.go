package expr

import (
	"encoding/json"
	"slices"
	"strings"
)

// RuleItem is a minimal business-agnostic rule representation used for
// canonicalization and computing semantic diffs between two policy rule sets.
type RuleItem struct {
	Effect  string   `json:"effect"`
	Actions []string `json:"actions"`
	When    []Cond   `json:"when,omitempty"`
	Fields  []string `json:"fields,omitempty"`
}

// CanonicalRules returns a deterministic, normalized copy of rules.
func CanonicalRules(rules []RuleItem) []RuleItem {
	out := make([]RuleItem, 0, len(rules))
	for _, r := range rules {
		nr := RuleItem{
			Effect:  r.Effect,
			Actions: uniqueSortedStrings(r.Actions),
			Fields:  uniqueSortedStrings(r.Fields),
		}
		if len(r.When) > 0 {
			nr.When = make([]Cond, len(r.When))
			for i, c := range r.When {
				nr.When[i] = Canonical(c)
			}
			slices.SortFunc(nr.When, func(a, b Cond) int {
				return strings.Compare(Key(a), Key(b))
			})
		}
		out = append(out, nr)
	}
	slices.SortFunc(out, func(a, b RuleItem) int {
		return strings.Compare(ruleKey(a), ruleKey(b))
	})
	return out
}

// Diff computes the exact semantic permission delta between have and want:
// the actions (grouped by effect, condition, and fields) that are added and removed.
func Diff(have, want []RuleItem) (added, removed []RuleItem) {
	h, w := flattenPairs(have), flattenPairs(want)
	return regroupPairs(w, h), regroupPairs(h, w)
}

func flattenPairs(rules []RuleItem) map[string]RuleItem {
	out := make(map[string]RuleItem)
	for _, r := range CanonicalRules(rules) {
		constraint := ruleKey(RuleItem{Effect: r.Effect, When: r.When, Fields: r.Fields})
		for _, act := range r.Actions {
			out[act+"\x00"+constraint] = RuleItem{
				Effect:  r.Effect,
				Actions: []string{act},
				When:    r.When,
				Fields:  r.Fields,
			}
		}
	}
	return out
}

func regroupPairs(a, b map[string]RuleItem) []RuleItem {
	byConstraint := make(map[string]*RuleItem)
	for k, item := range a {
		if _, exists := b[k]; exists {
			continue
		}
		constraint := k[strings.IndexByte(k, 0)+1:]
		if existing, ok := byConstraint[constraint]; ok {
			existing.Actions = append(existing.Actions, item.Actions[0])
		} else {
			byConstraint[constraint] = &RuleItem{
				Effect:  item.Effect,
				Actions: []string{item.Actions[0]},
				When:    item.When,
				Fields:  item.Fields,
			}
		}
	}
	out := make([]RuleItem, 0, len(byConstraint))
	for _, r := range byConstraint {
		out = append(out, *r)
	}
	return CanonicalRules(out)
}

func ruleKey(r RuleItem) string {
	b, _ := json.Marshal(r)
	return string(b)
}
