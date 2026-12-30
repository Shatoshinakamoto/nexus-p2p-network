// =============================================================================
// File: P2P-AI-Gateways/Go/internal/pipelinestage/validate.go
// Purpose: Validates 3+ stage pipeline topologies before enabling tensor
//          parallelism (NEXT_TODO.md:381, 402).
// Security:
//   - CWE-20: rejects duplicate peers, layer gaps, overlaps, negative memory,
//     or unmeasured stages fail-closed.
//   - NIST AU-10: refuses tensor parallelism until 3+ pipeline stages pass
//     validation with a measured positive baseline tokens/s.
// =============================================================================

package pipelinestage

import (
	"errors"
	"fmt"
	"sort"
)

// MinStagesForTP is the minimum validated pipeline stage count required by NEXT_TODO.md:381.
const MinStagesForTP = 3

// ErrInvalidTopology is returned when stages violate coverage, uniqueness, or budget invariants.
var ErrInvalidTopology = errors.New("pipelinestage: invalid pipeline topology")

// Stage describes one assigned slice of layers on a peer.
type Stage struct {
	Index      int
	PeerID     string
	StartLayer int
	EndLayer   int
	UsedMB     int64
	BudgetMB   int64
	Healthy    bool
}

// ValidationReport records whether the topology is valid and gates tensor parallelism.
type ValidationReport struct {
	StageCount               int
	TotalLayers              int
	MeasuredBaselineTokPerS  int64
	AllHealthy               bool
	TensorParallelismAllowed bool
}

// Validate checks full contiguous coverage of [0, totalLayers) across distinct healthy peers
// within memory budgets, gating tensor parallelism on >= 3 stages and a measured baseline.
func Validate(totalLayers int, stages []Stage, measuredBaselineMilliTokPerS int64) (ValidationReport, error) {
	if totalLayers <= 0 || len(stages) == 0 {
		return ValidationReport{}, fmt.Errorf("%w: totalLayers and stages must be positive", ErrInvalidTopology)
	}
	ordered := append([]Stage(nil), stages...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].StartLayer < ordered[j].StartLayer })

	seenPeers := make(map[string]struct{}, len(ordered))
	expectedStart := 0
	allHealthy := true
	for i, s := range ordered {
		if s.PeerID == "" {
			return ValidationReport{}, fmt.Errorf("%w: stage %d missing peer id", ErrInvalidTopology, i)
		}
		if _, dup := seenPeers[s.PeerID]; dup {
			return ValidationReport{}, fmt.Errorf("%w: duplicate peer %q in pipeline", ErrInvalidTopology, s.PeerID)
		}
		seenPeers[s.PeerID] = struct{}{}
		if s.StartLayer != expectedStart || s.EndLayer <= s.StartLayer || s.EndLayer > totalLayers {
			return ValidationReport{}, fmt.Errorf("%w: stage %d layer range [%d,%d) breaks coverage", ErrInvalidTopology, i, s.StartLayer, s.EndLayer)
		}
		if s.UsedMB <= 0 || s.BudgetMB <= 0 || s.UsedMB > s.BudgetMB {
			return ValidationReport{}, fmt.Errorf("%w: stage %d exceeds memory budget", ErrInvalidTopology, i)
		}
		if !s.Healthy {
			allHealthy = false
		}
		expectedStart = s.EndLayer
	}
	if expectedStart != totalLayers {
		return ValidationReport{}, fmt.Errorf("%w: pipeline stops at layer %d of %d", ErrInvalidTopology, expectedStart, totalLayers)
	}
	tpOK := allHealthy && len(ordered) >= MinStagesForTP && measuredBaselineMilliTokPerS > 0
	return ValidationReport{
		StageCount:               len(ordered),
		TotalLayers:              totalLayers,
		MeasuredBaselineTokPerS:  measuredBaselineMilliTokPerS,
		AllHealthy:               allHealthy,
		TensorParallelismAllowed: tpOK,
	}, nil
}
