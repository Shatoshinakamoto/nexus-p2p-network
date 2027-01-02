// Package tpcollect evaluates tensor-parallel ring collectives (all-reduce,
// all-gather, reduce-scatter) against a measured pipeline-parallel baseline
// (`NEXT_TODO.md:402`).
//
// Security & honesty controls:
//   - Never permit tensor parallelism until pipeline parallelism is verified
//     and measured on the same fleet (`PipelineMeasured == true`).
//   - Fails closed on invalid tensor sizes, non-finite bandwidth/RTT, or rank
//     counts outside [2, MaxRanks] (`CWE-20`, `CWE-400`).
//
// Dependencies: Go standard library only.
package tpcollect

import (
	"errors"
	"math"
)

// MaxRanks bounds the participants allowed in one ring collective (`CWE-400`).
const MaxRanks = 64

// Op identifies a supported ring collective operation.
type Op string

const (
	OpAllReduce     Op = "all_reduce"
	OpAllGather     Op = "all_gather"
	OpReduceScatter Op = "reduce_scatter"
)

// Spec describes one candidate tensor-parallel collective evaluation.
type Spec struct {
	Op                Op
	Ranks             int
	TensorBytes       int64
	LinkBandwidthMbps float64
	LinkRTTMS         float64
	PipelineMeasured  bool
	PipelineStepMS    float64
	ComputeSavingMS   float64
}

// Assessment reports the ring collective cost and whether TP is justified.
type Assessment struct {
	Recommended    bool
	Reason         string
	BytesPerRank   float64
	CollectiveMS   float64
	NetEstimatedMS float64
}

// ErrInvalidSpec indicates malformed collective parameters.
var ErrInvalidSpec = errors.New("invalid tensor-parallel collective spec")

// Evaluate computes exact ring-collective step traffic and time:
//   - all_gather / reduce_scatter: (N-1)/N * tensor bytes, (N-1) latency rounds
//   - all_reduce (ring): 2*(N-1)/N * tensor bytes, 2*(N-1) latency rounds
//
// Returns Recommended=true strictly when pipeline parallelism is already
// measured AND the ring collective + remaining compute beats PipelineStepMS.
func Evaluate(s Spec) (Assessment, error) {
	if s.Ranks < 2 || s.Ranks > MaxRanks || s.TensorBytes <= 0 {
		return Assessment{}, ErrInvalidSpec
	}
	if !finitePos(s.LinkBandwidthMbps) || !finiteNonNeg(s.LinkRTTMS) || !finiteNonNeg(s.ComputeSavingMS) {
		return Assessment{}, ErrInvalidSpec
	}
	var rounds float64
	switch s.Op {
	case OpAllGather, OpReduceScatter:
		rounds = float64(s.Ranks - 1)
	case OpAllReduce:
		rounds = float64(2 * (s.Ranks - 1))
	default:
		return Assessment{}, ErrInvalidSpec
	}
	// Ring transfer bytes per rank: rounds * (TensorBytes / Ranks).
	bytesPerRank := rounds * (float64(s.TensorBytes) / float64(s.Ranks))
	txMS := (bytesPerRank * 8.0) / (s.LinkBandwidthMbps * 1000.0)
	latencyMS := rounds * s.LinkRTTMS
	collMS := txMS + latencyMS
	if math.IsNaN(collMS) || math.IsInf(collMS, 0) {
		return Assessment{}, ErrInvalidSpec
	}

	// SECURITY / honesty gate: never approve TP before pipeline parallelism is measured.
	if !s.PipelineMeasured || !finitePos(s.PipelineStepMS) {
		return Assessment{
			Recommended:  false,
			Reason:       "pipeline_not_measured",
			BytesPerRank: bytesPerRank,
			CollectiveMS: collMS,
		}, nil
	}
	netMS := s.PipelineStepMS - s.ComputeSavingMS + collMS
	if netMS < s.PipelineStepMS {
		return Assessment{
			Recommended:    true,
			Reason:         "faster_than_pipeline",
			BytesPerRank:   bytesPerRank,
			CollectiveMS:   collMS,
			NetEstimatedMS: netMS,
		}, nil
	}
	return Assessment{
		Recommended:    false,
		Reason:         "collective_overhead_exceeds_saving",
		BytesPerRank:   bytesPerRank,
		CollectiveMS:   collMS,
		NetEstimatedMS: netMS,
	}, nil
}

func finitePos(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v > 0
}

func finiteNonNeg(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0
}
