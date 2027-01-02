// =============================================================================
// File: P2P-AI-Gateways/Go/internal/paritycheck/parity.go
// Purpose: Compares distributed pipeline output tokens and optional quantized
//          logit margins against a single-machine baseline (NEXT_TODO.md:378).
// Security:
//   - CWE-20: rejects empty slices, missing version provenance, or negative
//     tolerance bounds fail-closed.
//   - NIST AU-10: exact integer micro-unit comparisons with recorded model,
//     runtime, and compiler versions (zero float drift across hosts).
// =============================================================================

package paritycheck

import (
	"errors"
	"fmt"
	"strings"
)

// MicroScale represents 1.0 in fixed-point integer micro-units.
const MicroScale int64 = 1_000_000

// ErrInvalidInput is returned for missing version tags, empty runs, or invalid tolerances.
var ErrInvalidInput = errors.New("paritycheck: invalid input")

// Provenance pins the exact versions used for baseline or distributed execution.
type Provenance struct {
	ModelVersion    string `json:"model_version"`
	RuntimeVersion  string `json:"runtime_version"`
	CompilerVersion string `json:"compiler_version"`
}

// Run captures generated tokens and optional top-1 logit values (micro-units).
type Run struct {
	Provenance Provenance
	Tokens     []int64
	LogitsMic  []int64
}

// Tolerance sets fail-closed parity acceptance thresholds.
type Tolerance struct {
	MaxMismatchRateMicro int64
	MaxLogitDeltaMicro   int64
	RequireExactLength   bool
}

// Report summarizes token and numeric divergence against the baseline run.
type Report struct {
	Baseline           Provenance `json:"baseline"`
	Distributed        Provenance `json:"distributed"`
	BaselineLen        int        `json:"baseline_len"`
	DistributedLen     int        `json:"distributed_len"`
	Compared           int        `json:"compared"`
	MismatchedTokens   int        `json:"mismatched_tokens"`
	MismatchRateMicro  int64      `json:"mismatch_rate_micro"`
	FirstDivergenceIdx int        `json:"first_divergence_idx"`
	MaxLogitDeltaMicro int64      `json:"max_logit_delta_micro"`
	VersionsMatch      bool       `json:"versions_match"`
	WithinTokenBound   bool       `json:"within_token_bound"`
	WithinLogitBound   bool       `json:"within_logit_bound"`
	Passed             bool       `json:"passed"`
}

func validProv(p Provenance) bool {
	return strings.TrimSpace(p.ModelVersion) != "" &&
		strings.TrimSpace(p.RuntimeVersion) != "" &&
		strings.TrimSpace(p.CompilerVersion) != ""
}

// Compare evaluates a distributed run against a single-machine baseline run.
func Compare(baseline, distributed Run, tol Tolerance) (Report, error) {
	if !validProv(baseline.Provenance) || !validProv(distributed.Provenance) {
		return Report{}, fmt.Errorf("%w: model, runtime, and compiler versions are required", ErrInvalidInput)
	}
	if len(baseline.Tokens) == 0 || len(distributed.Tokens) == 0 {
		return Report{}, fmt.Errorf("%w: token slices must be non-empty", ErrInvalidInput)
	}
	if tol.MaxMismatchRateMicro < 0 || tol.MaxMismatchRateMicro > MicroScale || tol.MaxLogitDeltaMicro < 0 {
		return Report{}, fmt.Errorf("%w: tolerance out of range", ErrInvalidInput)
	}
	if len(baseline.LogitsMic) > 0 && len(baseline.LogitsMic) != len(baseline.Tokens) {
		return Report{}, fmt.Errorf("%w: baseline logits length mismatch", ErrInvalidInput)
	}
	if len(distributed.LogitsMic) > 0 && len(distributed.LogitsMic) != len(distributed.Tokens) {
		return Report{}, fmt.Errorf("%w: distributed logits length mismatch", ErrInvalidInput)
	}

	totalLen := len(baseline.Tokens)
	if len(distributed.Tokens) > totalLen {
		totalLen = len(distributed.Tokens)
	}
	minLen := len(baseline.Tokens)
	if len(distributed.Tokens) < minLen {
		minLen = len(distributed.Tokens)
	}

	mismatches := totalLen - minLen
	firstDiv := -1
	var maxDelta int64
	hasLogits := len(baseline.LogitsMic) == len(baseline.Tokens) && len(distributed.LogitsMic) == len(distributed.Tokens)

	for i := 0; i < minLen; i++ {
		if baseline.Tokens[i] != distributed.Tokens[i] {
			if firstDiv == -1 {
				firstDiv = i
			}
			mismatches++
		}
		if hasLogits {
			d := baseline.LogitsMic[i] - distributed.LogitsMic[i]
			if d < 0 {
				d = -d
			}
			if d > maxDelta {
				maxDelta = d
			}
		}
	}
	if firstDiv == -1 && len(baseline.Tokens) != len(distributed.Tokens) {
		firstDiv = minLen
	}

	rateMicro := (int64(mismatches) * MicroScale) / int64(totalLen)
	lenOK := !tol.RequireExactLength || len(baseline.Tokens) == len(distributed.Tokens)
	withinTok := lenOK && rateMicro <= tol.MaxMismatchRateMicro
	withinLogit := !hasLogits || maxDelta <= tol.MaxLogitDeltaMicro
	verMatch := baseline.Provenance == distributed.Provenance

	return Report{
		Baseline:           baseline.Provenance,
		Distributed:        distributed.Provenance,
		BaselineLen:        len(baseline.Tokens),
		DistributedLen:     len(distributed.Tokens),
		Compared:           minLen,
		MismatchedTokens:   mismatches,
		MismatchRateMicro:  rateMicro,
		FirstDivergenceIdx: firstDiv,
		MaxLogitDeltaMicro: maxDelta,
		VersionsMatch:      verMatch,
		WithinTokenBound:   withinTok,
		WithinLogitBound:   withinLogit,
		Passed:             withinTok && withinLogit,
	}, nil
}
