// =============================================================================
// File: P2P-AI-Gateways/Go/internal/egresspolicy/terms.go
// Purpose: Enforces page-terms gating before external fetches: allowed fetches,
//          disallowed refuses, unknown asks, and denied blocks with audit log
//          (D28).
// Security:
//   - CWE-918 / NIST AC-4: fail-closed; never fetches on unknown/disallowed/denied.
// =============================================================================

package egresspolicy

import "strings"

// TermState categorizes target site crawling/retrieval terms.
type TermState string

const (
	TermAllowed    TermState = "allowed"
	TermDisallowed TermState = "disallowed"
	TermUnknown    TermState = "unknown"
	TermDenied     TermState = "denied"
)

// Action directs the caller's fetcher and egress log.
type Action string

const (
	ActionFetch  Action = "fetch"
	ActionAsk    Action = "ask"
	ActionRefuse Action = "refuse"
)

// Decision pairs the allowed action with an audit-ready log reason.
type Decision struct {
	Action      Action
	ShouldFetch bool
	Reason      string
}

// Evaluate maps site terms to an explicit egress decision.
func Evaluate(raw string) Decision {
	switch TermState(strings.ToLower(strings.TrimSpace(raw))) {
	case TermAllowed:
		return Decision{Action: ActionFetch, ShouldFetch: true, Reason: "terms_allowed"}
	case TermDisallowed:
		return Decision{Action: ActionRefuse, ShouldFetch: false, Reason: "terms_disallowed"}
	case TermDenied:
		return Decision{Action: ActionRefuse, ShouldFetch: false, Reason: "egress_denied"}
	default:
		return Decision{Action: ActionAsk, ShouldFetch: false, Reason: "terms_unknown_ask"}
	}
}
