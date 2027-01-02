package pooltier

// receipts.go — canonical per-member pool payout receipt builder and verifier
// (`NSR-25`, `P2P-NEXT-PAY-01` alignment).
//
// Security controls:
//   - Conservation of funds (CWE-682): verifies the sum of member micro-USD
//     shares equals TotalMicroUSD with overflow-safe 64-bit checks.
//   - Duplicate peer refusal (CWE-20): rejects duplicate PeerIDs and empty IDs.
//   - Deterministic canonical digest (CWE-345, NIST SI-7): sorts members by
//     PeerID before computing SHA-256 over the canonical receipt record.
//
// Dependencies: Go standard library only.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
)

// PoolReceipt binds a pool job payout to immutable per-member shares.
type PoolReceipt struct {
	ReceiptVersion int          `json:"receipt_version"`
	JobID          string       `json:"job_id"`
	PoolID         string       `json:"pool_id"`
	Model          string       `json:"model"`
	TotalMicroUSD  uint64       `json:"total_micro_usd"`
	Shares         []SplitShare `json:"shares"`
	DigestSHA256   string       `json:"digest_sha256"`
}

var (
	// ErrInvalidReceipt indicates missing fields, duplicate peers, or sum mismatch.
	ErrInvalidReceipt = errors.New("invalid pool payout receipt")
)

// BuildPoolReceipt validates exact fund conservation, sorts shares canonically,
// and attaches a deterministic SHA-256 digest (`NSR-25`).
func BuildPoolReceipt(jobID, poolID, model string, totalMicroUSD uint64, shares []SplitShare) (PoolReceipt, error) {
	if jobID == "" || poolID == "" || model == "" || len(shares) == 0 || len(shares) > MaxPoolMembers {
		return PoolReceipt{}, ErrInvalidReceipt
	}
	seen := make(map[string]bool, len(shares))
	copied := make([]SplitShare, len(shares))
	var sum uint64
	for i, s := range shares {
		if s.PeerID == "" || seen[s.PeerID] || s.Layers <= 0 || s.ActiveMS <= 0 {
			return PoolReceipt{}, ErrInvalidReceipt
		}
		seen[s.PeerID] = true
		if sum > ^uint64(0)-s.MicroUSDCent {
			return PoolReceipt{}, ErrInvalidReceipt
		}
		sum += s.MicroUSDCent
		copied[i] = s
	}
	// SECURITY: enforce exact conservation of funds before signing/recording (CWE-682).
	if sum != totalMicroUSD {
		return PoolReceipt{}, ErrInvalidReceipt
	}
	sort.Slice(copied, func(i, j int) bool { return copied[i].PeerID < copied[j].PeerID })
	rec := PoolReceipt{
		ReceiptVersion: 1,
		JobID:          jobID,
		PoolID:         poolID,
		Model:          model,
		TotalMicroUSD:  totalMicroUSD,
		Shares:         copied,
	}
	digest, err := canonicalReceiptDigest(rec)
	if err != nil {
		return PoolReceipt{}, err
	}
	rec.DigestSHA256 = digest
	return rec, nil
}

// VerifyPoolReceipt recomputes invariants and digest, failing closed on tampering.
func VerifyPoolReceipt(rec PoolReceipt) error {
	if rec.ReceiptVersion != 1 {
		return ErrInvalidReceipt
	}
	rebuilt, err := BuildPoolReceipt(rec.JobID, rec.PoolID, rec.Model, rec.TotalMicroUSD, rec.Shares)
	if err != nil {
		return err
	}
	if rebuilt.DigestSHA256 != rec.DigestSHA256 {
		return ErrInvalidReceipt
	}
	return nil
}

func canonicalReceiptDigest(rec PoolReceipt) (string, error) {
	unsigned := rec
	unsigned.DigestSHA256 = ""
	raw, err := json.Marshal(unsigned)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
