// =============================================================================
// File: P2P-AI-Gateways/Go/internal/ctxbucket/bucket.go
// Purpose: Maps alternating context lengths (e.g., 8000 / 8192) into canonical
//          power-of-two/step buckets so engines reload once instead of N times
//          without ever truncating requested prompt tokens (D32).
// Security:
//   - CWE-20 / CWE-400: rejects <= 0 or requests exceeding maxCtx fail-closed;
//     always returns bucket >= requested.
// =============================================================================

package ctxbucket

import (
	"errors"
	"fmt"
)

// DefaultBuckets lists canonical context sizes covering typical LLM workloads.
var DefaultBuckets = []int{2048, 4096, 8192, 16384, 32768, 65536, 131072}

var (
	// ErrInvalidRequest is returned for non-positive requests or empty bucket tables.
	ErrInvalidRequest = errors.New("ctxbucket: invalid context request")
	// ErrExceedsMax is returned when requested tokens exceed the largest configured bucket.
	ErrExceedsMax = errors.New("ctxbucket: requested context exceeds maximum bucket")
)

// Select returns the smallest configured bucket >= requested, guaranteeing zero truncation.
func Select(requested int, buckets []int) (int, error) {
	if requested <= 0 {
		return 0, fmt.Errorf("%w: requested must be > 0", ErrInvalidRequest)
	}
	if len(buckets) == 0 {
		buckets = DefaultBuckets
	}
	best := 0
	for _, b := range buckets {
		if b >= requested && (best == 0 || b < best) {
			best = b
		}
	}
	if best == 0 {
		return 0, fmt.Errorf("%w: %d tokens", ErrExceedsMax, requested)
	}
	return best, nil
}
