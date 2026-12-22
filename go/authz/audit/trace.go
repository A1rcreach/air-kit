package audit

// StepKind categorizes an individual step in a DecisionTrace.
type StepKind string

const (
	StepSnapshot    StepKind = "snapshot"
	StepTenant      StepKind = "tenant"
	StepMode        StepKind = "mode"
	StepScope       StepKind = "scope"
	StepRelation    StepKind = "relation"
	StepRule        StepKind = "rule"
	StepAttenuation StepKind = "attenuation"
	StepDecision    StepKind = "decision"
)

// Step is one structured node in a DecisionTrace.
type Step struct {
	Kind      StepKind          `json:"kind"`
	Code      ReasonCode        `json:"code,omitempty"`
	GrantID   string            `json:"grant_id,omitempty"`
	RuleIndex int               `json:"rule_index,omitempty"`
	Effect    string            `json:"effect,omitempty"`
	Matched   bool              `json:"matched,omitempty"`
	Detail    string            `json:"detail,omitempty"`
	Args      map[string]string `json:"args,omitempty"`
}

// DecisionTrace is the structured audit record produced by Explain.
type DecisionTrace struct {
	Allowed  bool       `json:"allowed"`
	Reason   ReasonCode `json:"reason"`
	Revision int64      `json:"revision"`
	Tenant   string     `json:"tenant"`
	Action   string     `json:"action"`
	Steps    []Step     `json:"steps"`
}

// Recorder accumulates trace steps on demand.
// A nil *Recorder is safe to call and performs zero allocations, enabling the
// evaluation core to serve both hot-path Decide and diagnostic Explain with a
// single code path.
type Recorder struct {
	trace DecisionTrace
}

// NewRecorder creates a Recorder initialized for an Explain evaluation.
func NewRecorder(tenant, action string, revision int64) *Recorder {
	return &Recorder{
		trace: DecisionTrace{
			Tenant:   tenant,
			Action:   action,
			Revision: revision,
			Steps:    make([]Step, 0, 8),
		},
	}
}

// Enabled reports whether recording is active.
func (r *Recorder) Enabled() bool {
	return r != nil
}

// Record appends a step when r is non-nil; otherwise it is a no-op.
func (r *Recorder) Record(step Step) {
	if r == nil {
		return
	}
	r.trace.Steps = append(r.trace.Steps, step)
}

// Finish records the final decision outcome and returns the completed trace.
func (r *Recorder) Finish(allowed bool, reason ReasonCode) DecisionTrace {
	if r == nil {
		return DecisionTrace{Allowed: allowed, Reason: reason}
	}
	r.trace.Allowed = allowed
	r.trace.Reason = reason
	return r.trace
}
