package spi

import (
	"context"
	"errors"
	"time"
)

var (
	// ErrNotFound signals that a requested principal or entity does not exist.
	ErrNotFound = errors.New("spi: not found")
)

// Clock supplies the current time for grant validity and StillValid checks.
type Clock interface {
	Now() time.Time
}

// SystemClock uses time.Now().
type SystemClock struct{}

// Now returns time.Now().
func (SystemClock) Now() time.Time { return time.Now() }

// FixedClock returns a controllable timestamp for deterministic tests.
type FixedClock struct {
	Current time.Time
}

// Now returns c.Current.
func (c *FixedClock) Now() time.Time { return c.Current }

// Advance moves c.Current forward by d.
func (c *FixedClock) Advance(d time.Duration) { c.Current = c.Current.Add(d) }

// RevisionStore returns a monotonically increasing authorization revision for a
// tenant, enabling O(1) StillValid fast-path checks without reloading grants.
type RevisionStore interface {
	Revision(ctx context.Context, tenant string) (int64, error)
}

// PrincipalProvider loads the current status, groups, and attributes of a subject.
type PrincipalProvider interface {
	GetPrincipal(ctx context.Context, tenant, subjectID string) (PrincipalRecord, error)
}

// PolicyStore loads a subject's grants and active role versions within a tenant.
type PolicyStore interface {
	GrantsOf(ctx context.Context, tenant, subjectID string) ([]Grant, error)
	RoleVersions(ctx context.Context, tenant string, roles []string) ([]RoleVersion, error)
}

// RelationResolver is an optional Zanzibar/ReBAC-style relation check SPI
// (e.g. "owner", "maintainer", "approver") evaluated when ActionMeta declares
// AllowedRelations.
type RelationResolver interface {
	HasRelation(ctx context.Context, tenant, subjectID, relation, resourceType, resourceID string) (bool, error)
}

// ReadView combines RevisionStore, PrincipalProvider, and PolicyStore into a
// single consistent read view (typically backed by one database transaction).
type ReadView interface {
	RevisionStore
	PrincipalProvider
	PolicyStore
}

// Transactor runs a ReadView callback inside a single consistent read transaction.
type Transactor interface {
	Read(ctx context.Context, fn func(ReadView) error) error
}
