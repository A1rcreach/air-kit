package audit_test

import (
	"testing"

	"github.com/A1rcreach/air-kit/go/authz/audit"
)

func TestRecorderNilSafety(t *testing.T) {
	var nilRec *audit.Recorder
	if nilRec.Enabled() {
		t.Fatal("nil Recorder must not be enabled")
	}
	// Must not panic on nil receiver.
	nilRec.Record(audit.Step{Kind: audit.StepMode, Code: audit.ReasonAllowed, Matched: true})
	tr := nilRec.Finish(true, audit.ReasonAllowed)
	if !tr.Allowed || tr.Reason != audit.ReasonAllowed || len(tr.Steps) != 0 {
		t.Fatalf("unexpected nil Finish trace: %+v", tr)
	}
}

func TestRecorderCollectsStepsAndFinishes(t *testing.T) {
	rec := audit.NewRecorder("acme", "doc.read", 42)
	if !rec.Enabled() {
		t.Fatal("constructed Recorder must be enabled")
	}
	rec.Record(audit.Step{
		Kind:      audit.StepRule,
		Code:      audit.ReasonAllowed,
		GrantID:   "g1",
		RuleIndex: 0,
		Effect:    "allow",
		Matched:   true,
		Detail:    "matched allow",
	})
	rec.Record(audit.Step{
		Kind:    audit.StepAttenuation,
		Matched: true,
		Detail:  "attenuation ok",
	})

	tr := rec.Finish(true, audit.ReasonAllowed)
	if tr.Tenant != "acme" || tr.Action != "doc.read" || tr.Revision != 42 {
		t.Fatalf("unexpected trace header: %+v", tr)
	}
	if !tr.Allowed || tr.Reason != audit.ReasonAllowed {
		t.Fatalf("unexpected trace outcome: %+v", tr)
	}
	if len(tr.Steps) != 2 {
		t.Fatalf("expected 2 steps, got %d", len(tr.Steps))
	}
	if tr.Steps[0].GrantID != "g1" || tr.Steps[1].Kind != audit.StepAttenuation {
		t.Fatalf("unexpected step contents: %+v", tr.Steps)
	}
}

func TestReasonCodesNonEmptyAndDistinct(t *testing.T) {
	codes := []audit.ReasonCode{
		audit.ReasonAllowed,
		audit.ReasonAnonymousAllowed,
		audit.ReasonSelfAllowed,
		audit.ReasonInternalAllowed,
		audit.ReasonRelationAllowed,
		audit.ReasonBreakGlass,
		audit.ReasonImplicitDeny,
		audit.ReasonExplicitDeny,
		audit.ReasonUnknownAction,
		audit.ReasonUnauthenticated,
		audit.ReasonAccountDisabled,
		audit.ReasonAccountDeleted,
		audit.ReasonMissingTenant,
		audit.ReasonCrossTenantDenied,
		audit.ReasonScopeMismatch,
		audit.ReasonAttenuationDenied,
		audit.ReasonAuthzUnavailable,
	}
	seen := make(map[audit.ReasonCode]bool, len(codes))
	for _, c := range codes {
		if c == "" {
			t.Fatal("ReasonCode must not be empty")
		}
		if seen[c] {
			t.Fatalf("duplicate ReasonCode %q", c)
		}
		seen[c] = true
	}
}
