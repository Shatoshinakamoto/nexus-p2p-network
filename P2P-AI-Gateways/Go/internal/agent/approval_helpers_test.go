package agent

import (
	"strings"
	"testing"
)

func TestParseApprovalDecision(t *testing.T) {
	sha := strings.Repeat("a", 64)
	id, dec, dig, uk, msg := ParseApprovalDecision(
		map[string]any{"approval_id": "apr_" + strings.Repeat("0", 32), "decision": "approve", "arguments_sha256": sha},
		ApprovalIDRe, DigestRe,
	)
	if msg != "" || uk != "" || dec != ApprovalApproved || dig != sha || id == "" {
		t.Fatalf("unexpected ok result: id=%q dec=%q dig=%q uk=%q msg=%q", id, dec, dig, uk, msg)
	}
	if _, _, _, uk, _ := ParseApprovalDecision(map[string]any{"extra": 1}, ApprovalIDRe, DigestRe); uk != "extra" {
		t.Fatalf("expected unknownKey=extra, got %q", uk)
	}
	if _, _, _, _, msg := ParseApprovalDecision(
		map[string]any{"approval_id": "apr_" + strings.Repeat("0", 32), "decision": "approve"},
		ApprovalIDRe, DigestRe,
	); msg == "" {
		t.Fatal("expected missing digest error on approve")
	}
	if _, dec, _, _, msg := ParseApprovalDecision(
		map[string]any{"approval_id": "apr_" + strings.Repeat("0", 32), "decision": "reject"},
		ApprovalIDRe, DigestRe,
	); msg != "" || dec != ApprovalRejected {
		t.Fatalf("expected reject without digest allowed, got dec=%q msg=%q", dec, msg)
	}
}
