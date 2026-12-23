package authztest

import (
	"testing"

	"github.com/A1rcreach/air-kit/go/authz"
	"github.com/A1rcreach/air-kit/go/authz/audit"
	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/scope"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

// AllowRule creates an allow spi.Rule for actions.
func AllowRule(actions ...string) spi.Rule {
	return spi.Rule{Effect: spi.EffectAllow, Actions: actions, Fields: schema.AllFields()}
}

// AllowRuleWhen creates an allow spi.Rule with conditions.
func AllowRuleWhen(actions []string, when ...expr.Cond) spi.Rule {
	return spi.Rule{Effect: spi.EffectAllow, Actions: actions, When: when, Fields: schema.AllFields()}
}

// DenyRule creates a deny spi.Rule for actions.
func DenyRule(actions ...string) spi.Rule {
	return spi.Rule{Effect: spi.EffectDeny, Actions: actions, Fields: schema.AllFields()}
}

// DenyRuleWhen creates a deny spi.Rule with conditions.
func DenyRuleWhen(actions []string, when ...expr.Cond) spi.Rule {
	return spi.Rule{Effect: spi.EffectDeny, Actions: actions, When: when, Fields: schema.AllFields()}
}

// RoleGrant creates a role-backed Grant.
func RoleGrant(id, role string, scopes ...scope.Ref) spi.Grant {
	return spi.Grant{
		ID:     id,
		Source: spi.GrantRole,
		Role:   role,
		Scopes: scopes,
	}
}

// DirectGrant creates a direct-rule Grant.
func DirectGrant(id string, rules ...spi.Rule) spi.Grant {
	return spi.Grant{
		ID:     id,
		Source: spi.GrantDirect,
		Rules:  rules,
	}
}

// PlatformGrant creates a cross-tenant Platform Grant.
func PlatformGrant(id string, rules ...spi.Rule) spi.Grant {
	return spi.Grant{
		ID:       id,
		Source:   spi.GrantPlatform,
		Platform: true,
		Rules:    rules,
	}
}

// AssertAllowed fails t if dec is not allowed.
func AssertAllowed(t *testing.T, dec authz.Decision) {
	t.Helper()
	if !dec.Allowed {
		t.Fatalf("expected Allowed=true, got Allowed=false (reason=%s, detail=%q)", dec.Reason, dec.Detail)
	}
}

// AssertDenied fails t if dec is allowed or if expectedReason is non-empty and differs.
func AssertDenied(t *testing.T, dec authz.Decision, expectedReason audit.ReasonCode) {
	t.Helper()
	if dec.Allowed {
		t.Fatalf("expected Allowed=false (reason=%s), got Allowed=true (reason=%s, grant=%s)", expectedReason, dec.Reason, dec.GrantID)
	}
	if expectedReason != "" && dec.Reason != expectedReason {
		t.Fatalf("expected Reason=%s, got %s (detail=%q)", expectedReason, dec.Reason, dec.Detail)
	}
}
