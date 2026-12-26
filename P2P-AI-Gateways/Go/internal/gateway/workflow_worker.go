// workflow_worker.go - UltraCode / workflow-v1 Go gateway worker adapter:
// Validates leased workflow-v1 task assignments against worker-local policy (allowed models,
// max tokens, max wall time, no shell escape, tenant isolation, lease expiry) and seals
// SHA-256 artifact receipts before returning results to Nexus Engine.
// Security: NIST AC-3 / AU-9 / SI-10, CWE-20, CWE-284, CWE-345.
package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// WorkflowWorkerPolicy defines local bounds enforced by each P2P worker node (WFR-8).
type WorkflowWorkerPolicy struct {
	WorkerID      string   `json:"worker_id"`
	AllowedModels []string `json:"allowed_models"`
	MaxTokens     int      `json:"max_tokens"`
	MaxWallMS     int64    `json:"max_wall_ms"`
	AllowEgress   bool     `json:"allow_egress"`
	AllowShell    bool     `json:"allow_shell"`
}

// WorkflowTaskLease is the signed/scoped assignment dispatched by Nexus Engine workflow-v1.
type WorkflowTaskLease struct {
	TenantID         string `json:"tenant_id"`
	JobID            string `json:"job_id"`
	TaskID           string `json:"task_id"`
	AttemptID        string `json:"attempt_id"`
	LeaseID          string `json:"lease_id"`
	Model            string `json:"model"`
	RequestedTokens  int    `json:"requested_tokens"`
	RequestedWallMS  int64  `json:"requested_wall_ms"`
	RequiresEgress   bool   `json:"requires_egress"`
	RequiresShell    bool   `json:"requires_shell"`
	LeaseExpiresAtMS int64  `json:"lease_expires_at_ms"`
}

// WorkflowArtifactReceipt binds worker execution output to an immutable SHA-256 digest.
type WorkflowArtifactReceipt struct {
	TenantID     string `json:"tenant_id"`
	JobID        string `json:"job_id"`
	TaskID       string `json:"task_id"`
	WorkerID     string `json:"worker_id"`
	ArtifactName string `json:"artifact_name"`
	OutputSHA256 string `json:"output_sha256"`
	TokensUsed   int    `json:"tokens_used"`
	InferenceMS  int64  `json:"inference_ms"`
}

// ValidateWorkflowLease enforces worker-local policy, expiry, and tenant/id bounds (CWE-284).
func ValidateWorkflowLease(policy WorkflowWorkerPolicy, lease WorkflowTaskLease, nowMS int64) error {
	if strings.TrimSpace(policy.WorkerID) == "" {
		return errors.New("worker_id is required")
	}
	if strings.TrimSpace(lease.TenantID) == "" || strings.TrimSpace(lease.JobID) == "" ||
		strings.TrimSpace(lease.TaskID) == "" || strings.TrimSpace(lease.LeaseID) == "" {
		return errors.New("tenant_id, job_id, task_id, and lease_id are required")
	}
	if lease.LeaseExpiresAtMS <= nowMS {
		return errors.New("workflow task lease expired")
	}
	if !slices.Contains(policy.AllowedModels, lease.Model) {
		return fmt.Errorf("model %q is not allowed on worker %q", lease.Model, policy.WorkerID)
	}
	if lease.RequestedTokens <= 0 || lease.RequestedTokens > policy.MaxTokens {
		return fmt.Errorf("requested_tokens %d exceeds worker max %d", lease.RequestedTokens, policy.MaxTokens)
	}
	if lease.RequestedWallMS <= 0 || lease.RequestedWallMS > policy.MaxWallMS {
		return fmt.Errorf("requested_wall_ms %d exceeds worker max %d", lease.RequestedWallMS, policy.MaxWallMS)
	}
	if lease.RequiresEgress && !policy.AllowEgress {
		return errors.New("worker policy denies network egress")
	}
	if lease.RequiresShell && !policy.AllowShell {
		return errors.New("worker policy denies arbitrary shell execution")
	}
	return nil
}

// SealWorkflowReceipt builds a SHA-256 artifact receipt after checking filename safety.
func SealWorkflowReceipt(policy WorkflowWorkerPolicy, lease WorkflowTaskLease, artifactName string, payload []byte, tokensUsed int, inferenceMS int64) (WorkflowArtifactReceipt, error) {
	if strings.TrimSpace(artifactName) == "" || strings.HasPrefix(artifactName, ".") ||
		strings.Contains(artifactName, "..") || strings.ContainsAny(artifactName, "/\\:") {
		return WorkflowArtifactReceipt{}, errors.New("unsafe artifact filename refused")
	}
	if tokensUsed < 0 || tokensUsed > lease.RequestedTokens {
		return WorkflowArtifactReceipt{}, errors.New("reported tokens_used out of lease bounds")
	}
	sum := sha256.Sum256(payload)
	return WorkflowArtifactReceipt{
		TenantID:     lease.TenantID,
		JobID:        lease.JobID,
		TaskID:       lease.TaskID,
		WorkerID:     policy.WorkerID,
		ArtifactName: artifactName,
		OutputSHA256: hex.EncodeToString(sum[:]),
		TokensUsed:   tokensUsed,
		InferenceMS:  inferenceMS,
	}, nil
}
