// bench_helpers.go -- pure benchmark-queue route, idempotent job ID, and integer-field helpers
// (moved from package gateway bench_queue.go by ADR-051 R-3, PRC-F-28c, 2026-12-25;
// no behaviour change).
//
// Security controls:
//   - CWE-20: BenchWhole requires an exact JSON integer within [lo, hi].
//
// Dependencies: Go standard library only.
package api

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// BenchRoutePrefix is the HTTP path prefix for the benchmark queue API.
const BenchRoutePrefix = "/v1/bench/"

// IsBenchRoute reports whether path p belongs to the benchmark queue API.
func IsBenchRoute(p string) bool { return strings.HasPrefix(p, BenchRoutePrefix) || p == "/v1/bench" }

// BenchJobID makes the idempotent job id: the same key asking for the same model, suite, tier and
// request id always gets the same job (a retried POST never queues twice).
func BenchJobID(keyID, model, suite, tier, reqID string) string {
	h := sha256.Sum256([]byte(strings.Join([]string{"nexus-bench-job-v1", keyID, model, suite, tier, reqID}, "\x00")))
	return "bj_" + hex.EncodeToString(h[:16])
}

// BenchWhole reads an optional integer JSON field in [lo, hi]. Missing fields return (0, lo <= 0).
func BenchWhole(body map[string]any, name string, lo, hi int64) (int64, bool) {
	v, has := body[name]
	if !has {
		return 0, lo <= 0
	}
	f, isNum := v.(float64)
	return int64(f), isNum && f == float64(int64(f)) && int64(f) >= lo && int64(f) <= hi
}
