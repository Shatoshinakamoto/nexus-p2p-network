package gateway

import "testing"

func TestWorkflowWorkerPolicyAndReceiptSealing(t *testing.T) {
	policy := WorkflowWorkerPolicy{
		WorkerID:      "worker-gpu-1",
		AllowedModels: []string{"nexus-orchestrator", "qwen2.5-coder:7b"},
		MaxTokens:     8192,
		MaxWallMS:     60000,
		AllowEgress:   false,
		AllowShell:    false,
	}
	lease := WorkflowTaskLease{
		TenantID:         "tenant-alpha",
		JobID:            "job-101",
		TaskID:           "task-audit",
		AttemptID:        "att-1",
		LeaseID:          "lease-xyz",
		Model:            "qwen2.5-coder:7b",
		RequestedTokens:  4096,
		RequestedWallMS:  20000,
		RequiresEgress:   false,
		RequiresShell:    false,
		LeaseExpiresAtMS: 5000,
	}

	if err := ValidateWorkflowLease(policy, lease, 1000); err != nil {
		t.Fatalf("expected valid lease: %v", err)
	}
	shellLease := lease
	shellLease.RequiresShell = true
	if err := ValidateWorkflowLease(policy, shellLease, 1000); err == nil {
		t.Fatal("expected shell request to be denied")
	}
	expiredLease := lease
	expiredLease.LeaseExpiresAtMS = 900
	if err := ValidateWorkflowLease(policy, expiredLease, 1000); err == nil {
		t.Fatal("expected expired lease to be denied")
	}

	rcpt, err := SealWorkflowReceipt(policy, lease, "audit-report.json", []byte(`{"ok":true}`), 512, 340)
	if err != nil {
		t.Fatalf("SealWorkflowReceipt: %v", err)
	}
	if len(rcpt.OutputSHA256) != 64 || rcpt.TenantID != "tenant-alpha" {
		t.Fatalf("unexpected receipt: %+v", rcpt)
	}
	if _, err := SealWorkflowReceipt(policy, lease, "../escape.json", []byte("x"), 1, 1); err == nil {
		t.Fatal("expected traversal artifact name to fail")
	}
}
