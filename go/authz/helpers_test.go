package authz_test

import (
	"testing"

	"github.com/A1rcreach/air-kit/go/authz"
	"github.com/A1rcreach/air-kit/go/authz/audit"
)

func assertAllowed(t *testing.T, dec authz.Decision) {
	t.Helper()
	if !dec.Allowed {
		t.Fatalf("expected Allowed=true, got Allowed=false (reason=%s, detail=%q)", dec.Reason, dec.Detail)
	}
}

func assertDenied(t *testing.T, dec authz.Decision, expectedReason audit.ReasonCode) {
	t.Helper()
	if dec.Allowed {
		t.Fatalf("expected Allowed=false (reason=%s), got Allowed=true (reason=%s, grant=%s)", expectedReason, dec.Reason, dec.GrantID)
	}
	if expectedReason != "" && dec.Reason != expectedReason {
		t.Fatalf("expected Reason=%s, got %s (detail=%q)", expectedReason, dec.Reason, dec.Detail)
	}
}
