package authz

import (
	"github.com/A1rcreach/air-kit/go/authz/audit"
	"github.com/A1rcreach/air-kit/go/authz/schema"
)

// Decision is the structured outcome of an authorization check.
type Decision struct {
	Allowed   bool
	Reason    audit.ReasonCode
	GrantID   string
	RuleIndex int
	Detail    string
	Fields    schema.FieldSet
	Revision  int64
	// ValidUntil is the earliest future unix second at which this decision can
	// no longer be reused safely while policy content stays unchanged: for an
	// allow, the moment it turns into a deny or its field projection stops
	// covering the fields granted now; for a deny, the moment it turns into an
	// allow. 0 means no time bound. Policy edits are detected through Revision;
	// snapshot-level grant transitions are exposed on Snapshot.NextTransitionAt().
	ValidUntil int64
}
