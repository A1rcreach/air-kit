package authz

import "context"

// Filter filters items using a single immutable Snapshot, eliminating N+1 store
// lookups on collection/list endpoints.
func Filter[T any](ctx context.Context, snap *Snapshot, items []T, toReq func(T) Request) []T {
	if len(items) == 0 || snap == nil {
		return nil
	}
	out := make([]T, 0, len(items))
	for _, item := range items {
		if snap.Decide(ctx, toReq(item)).Allowed {
			out = append(out, item)
		}
	}
	return out
}

// FilterWithDecisions filters items using a single immutable Snapshot and
// returns both the permitted items and their corresponding Decisions (including
// per-item FieldSet projections).
func FilterWithDecisions[T any](ctx context.Context, snap *Snapshot, items []T, toReq func(T) Request) ([]T, []Decision) {
	if len(items) == 0 || snap == nil {
		return nil, nil
	}
	kept := make([]T, 0, len(items))
	decs := make([]Decision, 0, len(items))
	for _, item := range items {
		dec := snap.Decide(ctx, toReq(item))
		if dec.Allowed {
			kept = append(kept, item)
			decs = append(decs, dec)
		}
	}
	return kept, decs
}
