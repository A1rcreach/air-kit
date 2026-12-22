package scope

import "context"

type flatResolver struct{}

// Flat returns the default zero-configuration OrgResolver for flat projects
// without organizational hierarchies. Resource refs are returned as single-node
// paths with zero I/O, and Memberships returns nil.
func Flat() OrgResolver {
	return flatResolver{}
}

func (flatResolver) ResolveResource(_ context.Context, _ string, refs []Ref) ([]Path, error) {
	if len(refs) == 0 {
		return nil, nil
	}
	out := make([]Path, 0, len(refs))
	for _, r := range refs {
		if !r.IsZero() {
			out = append(out, Path{r})
		}
	}
	return out, nil
}

func (flatResolver) Memberships(_ context.Context, _ string, _ string) ([]Membership, error) {
	return nil, nil
}
