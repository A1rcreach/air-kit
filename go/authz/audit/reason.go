// Package audit provides structured authorization reason codes and an
// on-demand, zero-allocation-when-nil decision trace recorder.
package audit

// ReasonCode is a stable, machine-readable explanation for an authorization decision.
type ReasonCode string

const (
	ReasonAllowed           ReasonCode = "allowed"
	ReasonAnonymousAllowed  ReasonCode = "anonymous_allowed"
	ReasonSelfAllowed       ReasonCode = "self_allowed"
	ReasonInternalAllowed   ReasonCode = "internal_allowed"
	ReasonBreakGlass        ReasonCode = "break_glass"
	ReasonRelationAllowed   ReasonCode = "relation_allowed"
	ReasonExplicitDeny      ReasonCode = "explicit_deny"
	ReasonImplicitDeny      ReasonCode = "implicit_deny"
	ReasonUnauthenticated   ReasonCode = "unauthenticated"
	ReasonAccountDisabled   ReasonCode = "account_disabled"
	ReasonAccountDeleted    ReasonCode = "account_deleted"
	ReasonUnknownAction     ReasonCode = "unknown_action"
	ReasonCrossTenantDenied ReasonCode = "cross_tenant_denied"
	ReasonMissingTenant     ReasonCode = "missing_tenant"
	ReasonAttenuationDenied ReasonCode = "attenuation_denied"
	ReasonScopeMismatch     ReasonCode = "scope_mismatch"
	ReasonAuthzUnavailable  ReasonCode = "authz_unavailable"
	ReasonDelegationDenied  ReasonCode = "delegation_denied"
)
