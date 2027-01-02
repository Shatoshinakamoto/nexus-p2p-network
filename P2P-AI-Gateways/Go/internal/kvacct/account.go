// =============================================================================
// File: P2P-AI-Gateways/Go/internal/kvacct/account.go
// Purpose: Exact KV-cache memory accounting using node-reported
//          kv_bytes_per_token with conservative fallback (D2).
// Security:
//   - CWE-190 / CWE-20: overflow-checked int64 multiplication; rejects negative
//     token counts or budgets fail-closed.
// =============================================================================

package kvacct

import (
	"errors"
	"math"
)

// FallbackBytesPerToken is used conservatively when a node omits kv_bytes_per_token.
const FallbackBytesPerToken int64 = 131072 // 128 KiB/token

// ErrInvalidInput is returned for negative counts/budgets or arithmetic overflow.
var ErrInvalidInput = errors.New("kvacct: invalid input or overflow")

// Estimate reports total KV bytes required, whether the node value or fallback was used,
// and whether the request fits inside freeVRAMBytes.
type Estimate struct {
	BytesPerToken int64
	TotalBytes    int64
	UsedFallback  bool
	Fits          bool
}

// Account computes exact KV memory demand with overflow checks.
func Account(reportedBytesPerToken, ctxTokens, batchSlots, freeVRAMBytes int64) (Estimate, error) {
	if reportedBytesPerToken < 0 || ctxTokens <= 0 || batchSlots <= 0 || freeVRAMBytes < 0 {
		return Estimate{}, ErrInvalidInput
	}
	bpt := reportedBytesPerToken
	fallback := false
	if bpt == 0 {
		bpt = FallbackBytesPerToken
		fallback = true
	}
	if bpt > math.MaxInt64/ctxTokens {
		return Estimate{}, ErrInvalidInput
	}
	perSlot := bpt * ctxTokens
	if perSlot > math.MaxInt64/batchSlots {
		return Estimate{}, ErrInvalidInput
	}
	total := perSlot * batchSlots
	return Estimate{
		BytesPerToken: bpt,
		TotalBytes:    total,
		UsedFallback:  fallback,
		Fits:          total <= freeVRAMBytes,
	}, nil
}
