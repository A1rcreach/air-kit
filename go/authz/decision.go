package authz

import (
	"github.com/A1rcreach/air-kit/go/authz/audit"
	"github.com/A1rcreach/air-kit/go/authz/schema"
)

// Decision is the structured outcome of an authorization check.
type Decision struct {
	Allowed          bool
	Reason           audit.ReasonCode
	GrantID          string
	RuleIndex        int
	Detail           string
	Fields           schema.FieldSet
	Revision         int64
	NextTransitionAt int64
}
