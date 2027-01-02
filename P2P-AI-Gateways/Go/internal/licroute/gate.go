// =============================================================================
// File: P2P-AI-Gateways/Go/internal/licroute/gate.go
// Purpose: Licence-aware model routing filter separating permissive, NC,
//          copyleft, unknown, and contradictory models (D30).
// Security:
//   - Legal compliance / fail-closed: refuses denied/conflicting licences and
//     prompts on unknown unless explicitly allowed by policy.
// =============================================================================

package licroute

import "strings"

// Class categorizes a model's declared licence posture.
type Class string

const (
	ClassPermissive    Class = "permissive"
	ClassNonCommercial Class = "non_commercial"
	ClassCopyleft      Class = "copyleft"
	ClassUnknown       Class = "unknown"
	ClassContradictory Class = "contradictory"
)

// Policy controls which licence classes may route automatically.
type Policy struct {
	AllowNonCommercial bool
	AllowCopyleft      bool
	AllowUnknown       bool
}

// Decision describes whether routing is allowed or the exact refusal code.
type Decision struct {
	Allowed bool
	Code    string
}

// Evaluate determines if a model may serve a request under Policy.
func Evaluate(classRaw string, p Policy) Decision {
	switch Class(strings.ToLower(strings.TrimSpace(classRaw))) {
	case ClassPermissive:
		return Decision{Allowed: true, Code: "ok"}
	case ClassNonCommercial:
		if p.AllowNonCommercial {
			return Decision{Allowed: true, Code: "ok"}
		}
		return Decision{Allowed: false, Code: "licence_denied"}
	case ClassCopyleft:
		if p.AllowCopyleft {
			return Decision{Allowed: true, Code: "ok"}
		}
		return Decision{Allowed: false, Code: "licence_denied"}
	case ClassContradictory:
		return Decision{Allowed: false, Code: "licence_conflict"}
	default:
		if p.AllowUnknown {
			return Decision{Allowed: true, Code: "ok"}
		}
		return Decision{Allowed: false, Code: "licence_unknown"}
	}
}
