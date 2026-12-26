package agent

// approval_types.go -- pure approval identifiers, decision constants, pending view, and canonical
// arguments SHA-256 digest (moved from package gateway agent_runs_approvals.go by ADR-051 R-3,
// PRC-F-28d, 2026-12-25; no behaviour change).
//
// Security controls:
//   - ApprovalIDRe / DigestRe strictly validate approval IDs and SHA-256 hex digests (CWE-20).
//   - ArgsDigest computes SHA-256 over canonical sorted-key JSON encoding (NIST SI-7, CWE-345).
// Dependencies: standard library only.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
)

const (
	ApprovalApproved  = "approved"
	ApprovalRejected  = "rejected"
	ApprovalExpired   = "expired"
	ApprovalCancelled = "cancelled"
)

var (
	ApprovalIDRe = regexp.MustCompile(`^apr_[0-9a-f]{32}$`)
	DigestRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)

	ErrApprovalNotPending = errors.New("no such pending approval")
	ErrApprovalMismatch   = errors.New("the arguments differ from the ones shown")
)

// PendingApproval is the disk-safe summary of a pending approval (no arguments stored on disk, CWE-532).
type PendingApproval struct {
	ID        string `json:"id"`
	Step      int    `json:"step"`
	Call      int    `json:"call"`
	Tool      string `json:"tool"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
}

// ArgsDigest returns the lowercase hex SHA-256 of Go's sorted-key JSON encoding of args.
func ArgsDigest(args map[string]any) string {
	b, _ := json.Marshal(args)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
