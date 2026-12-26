package agent

// approval_helpers.go -- ADR-051 R-3 leaf slice extracted from gateway/agent_runs_approvals.go.
//
// Purpose: strict allow-listed request parsing for approval decisions (approve|reject with
// mandatory SHA-256 digest binding on approve).
// Security controls: CWE-20 (closed field allow-list, regex checks), CWE-345 (arguments_sha256
// required on approve).
// Dependencies: standard library only.

import "regexp"

// ParseApprovalDecision validates an approval decision payload and returns
// (approvalID, decision, digest, errMsg). Callers format unknown keys safely.
func ParseApprovalDecision(body map[string]any, idRe, digestRe *regexp.Regexp) (id, decision, digest, unknownKey, errMsg string) {
	for key := range body {
		switch key {
		case "approval_id", "decision", "arguments_sha256":
		default:
			return "", "", "", key, ""
		}
	}
	id, _ = body["approval_id"].(string)
	if !idRe.MatchString(id) {
		return "", "", "", "", "approval_id must be an approval id"
	}
	digest, _ = body["arguments_sha256"].(string)
	switch body["decision"] {
	case "approve":
		decision = ApprovalApproved
		if !digestRe.MatchString(digest) {
			return "", "", "", "", "arguments_sha256 (64 lowercase hex digits, from the GET) is required to approve"
		}
	case "reject":
		decision = ApprovalRejected
	default:
		return "", "", "", "", `decision must be "approve" or "reject"`
	}
	return id, decision, digest, "", ""
}
