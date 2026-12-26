package gateway

import (
	"encoding/json"
	"testing"
)

func TestBuildSARIFAuditReceiptIsDeterministicAndScopeVerifiable(t *testing.T) {
	receipt, err := BuildSARIFAuditReceipt("repo.example.test/project", []AuditFinding{
		{RuleID: "NEXUS-2", Level: "warning", Message: "unsafe input", File: "src/z.rs", StartLine: 12},
		{RuleID: "NEXUS-1", Level: "error", Message: "kernel boundary", File: "src/a.rs", StartLine: 4},
	})
	if err != nil {
		t.Fatalf("BuildSARIFAuditReceipt: %v", err)
	}
	if err := VerifyAuditReceipt([]string{"repo.example.test/project"}, receipt); err != nil {
		t.Fatalf("VerifyAuditReceipt: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(receipt.Payload, &doc); err != nil || doc["version"] != "2.1.0" {
		t.Fatalf("invalid SARIF payload: %s / %v", receipt.Payload, err)
	}
	again, err := BuildSARIFAuditReceipt("repo.example.test/project", []AuditFinding{
		{RuleID: "NEXUS-1", Level: "error", Message: "kernel boundary", File: "src/a.rs", StartLine: 4},
		{RuleID: "NEXUS-2", Level: "warning", Message: "unsafe input", File: "src/z.rs", StartLine: 12},
	})
	if err != nil || string(receipt.Payload) != string(again.Payload) {
		t.Fatalf("SARIF must be deterministic: %v", err)
	}
	if err := VerifyAuditReceipt([]string{"other-repo"}, receipt); err == nil {
		t.Fatal("expected out-of-scope SARIF receipt refusal")
	}
}

func TestBuildSARIFAuditReceiptRejectsUnsafePathsAndLevels(t *testing.T) {
	for _, finding := range []AuditFinding{
		{RuleID: "R", Level: "error", Message: "x", File: "../escape", StartLine: 1},
		{RuleID: "R", Level: "critical", Message: "x", File: "src/a.go", StartLine: 1},
		{RuleID: "R", Level: "error", Message: "x", File: "src/a.go", StartLine: 0},
	} {
		if _, err := BuildSARIFAuditReceipt("repo", []AuditFinding{finding}); err == nil {
			t.Fatalf("expected finding rejection: %+v", finding)
		}
	}
	if _, err := BuildSARIFAuditReceipt("repo", []AuditFinding{{RuleID: "R", Level: "error", Message: "\x00"}}); err == nil {
		t.Fatal("expected control character rejection")
	}
}
