// Package sharddrift implements prompt/response drift checks and deterministic
// redundant-sampling verification for distributed shard stage outputs (`PRC-F-37`).
//
// Purpose: extend canary and duplicate checks beyond single public nodes to
// multi-stage shard pipelines by comparing a primary stage output against a
// redundant shadow stage output across exact SHA-256 token digests and bounded
// float activation vectors (cosine similarity + max absolute delta).
//
// Security controls:
//   - Integrity (NIST SI-7, CWE-345): compares primary and shadow stage outputs
//     deterministically and fails closed on NaN, Inf, dimension mismatch, or
//     threshold breaches.
//   - Deterministic sampling (CWE-338): uses SHA-256(requestID) rather than
//     non-reproducible randomness so audit logs can replay sampling decisions.
//   - Bounded resources (CWE-400): caps vector lengths and rejects empty inputs.
//
// Dependencies: Go standard library only.
package sharddrift

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
)

// MaxActivationElems caps activation vector slices compared in one drift check (CWE-400).
const MaxActivationElems = 65_536

// SampleReport describes the deterministic drift verification result for one stage.
type SampleReport struct {
	Sampled     bool
	TokenMatch  bool
	CosineSim   float64
	MaxAbsDelta float64
	Passed      bool
	Reason      string
}

var (
	// ErrInvalidRate indicates sampleRate outside [0, 1] or NaN/Inf.
	ErrInvalidRate = errors.New("sample rate must be finite in [0.0, 1.0]")
	// ErrInvalidVector indicates empty, oversized, mismatched, or non-finite vectors.
	ErrInvalidVector = errors.New("invalid activation vectors for drift check")
)

// ShouldSample returns a deterministic boolean for requestID at sampleRate in [0, 1].
func ShouldSample(requestID string, sampleRate float64) (bool, error) {
	if math.IsNaN(sampleRate) || math.IsInf(sampleRate, 0) || sampleRate < 0 || sampleRate > 1 {
		return false, ErrInvalidRate
	}
	if requestID == "" || sampleRate == 0 {
		return false, nil
	}
	if sampleRate == 1 {
		return true, nil
	}
	sum := sha256.Sum256([]byte("P2P-SHARD-DRIFT-SAMPLE-V1\x00" + requestID))
	bucket := binary.BigEndian.Uint64(sum[:8]) % 10_000
	cutoff := uint64(math.Round(sampleRate * 10_000))
	return bucket < cutoff, nil
}

// CompareStageOutputs compares primary and shadow shard digests plus activation vectors.
// Fails closed if token digests differ or if cosine similarity / max abs delta breach bounds.
func CompareStageOutputs(
	primaryDigest, shadowDigest string,
	primaryAct, shadowAct []float64,
	minCosine, maxAllowedDelta float64,
) (SampleReport, error) {
	if len(primaryAct) == 0 || len(primaryAct) != len(shadowAct) || len(primaryAct) > MaxActivationElems {
		return SampleReport{}, ErrInvalidVector
	}
	if math.IsNaN(minCosine) || math.IsInf(minCosine, 0) || minCosine < -1 || minCosine > 1 ||
		math.IsNaN(maxAllowedDelta) || math.IsInf(maxAllowedDelta, 0) || maxAllowedDelta < 0 {
		return SampleReport{}, ErrInvalidVector
	}
	tokenMatch := primaryDigest != "" && primaryDigest == shadowDigest
	var dot, normA, normB, maxDelta float64
	for i := range primaryAct {
		a, b := primaryAct[i], shadowAct[i]
		if math.IsNaN(a) || math.IsInf(a, 0) || math.IsNaN(b) || math.IsInf(b, 0) {
			return SampleReport{}, ErrInvalidVector
		}
		dot += a * b
		normA += a * a
		normB += b * b
		if d := math.Abs(a - b); d > maxDelta {
			maxDelta = d
		}
	}
	var cosine float64
	denom := math.Sqrt(normA) * math.Sqrt(normB)
	if denom == 0 {
		if normA == 0 && normB == 0 {
			cosine = 1.0
		} else {
			cosine = 0.0
		}
	} else {
		cosine = dot / denom
	}
	rep := SampleReport{
		Sampled:     true,
		TokenMatch:  tokenMatch,
		CosineSim:   cosine,
		MaxAbsDelta: maxDelta,
		Passed:      true,
		Reason:      "ok",
	}
	switch {
	case !tokenMatch:
		rep.Passed, rep.Reason = false, "token_digest_mismatch"
	case cosine < minCosine:
		rep.Passed, rep.Reason = false, "cosine_drift_exceeded"
	case maxDelta > maxAllowedDelta:
		rep.Passed, rep.Reason = false, "abs_delta_exceeded"
	}
	return rep, nil
}
