package gateway

// eta.go -- ETA from measured tokens/s and prompt size in the `: p2p` SSE status comment (PRC-G-06, R-015).
//
// Purpose: the status comment of a stream carried only a stage-based eta_s (average stage time times the stages
// left). With a measured generation speed the gateway can say more: the time to read the prompt (before the first
// token) plus the time to generate what is left of the answer's output limit. The number is an upper bound on the
// generation part (the answer may stop earlier) and is labelled with eta_basis "tokens_per_s".
//
// Inputs: the node scheduler's tokens/s EWMA per node (sched.tps, measured by the gateway from jobs, with a node's
// own report capped at maxTokenRate, genStats), the prompt size (EstimateTokens) and the request's output limit
// (num_predict, already capped by capOutput). No client number is used.
//
// Security controls: CWE-20 / CWE-190 (every input is bounded: speed 0..maxTokenRate, tokens 0..1e9, result
// 0..maxETASeconds, NaN and Inf refused), CWE-200 (only the job's own stream receives the comment, as before; no
// node id or address is added). When no node has a measured speed the old stage-based value stays.
//
// Dependencies: Go standard library only.

import (
	"math"
	"sort"
)

const (
	// promptSpeedup is an assumption: prompt processing runs about this many times faster than generation.
	promptSpeedup = 8.0
	// maxETASeconds is the largest ETA reported (one day); beyond it the number is not meaningful.
	maxETASeconds = 86400.0
)

// measuredTPS is the median measured tokens/s of the online nodes that serve model; 0 when none has one.
func (r *Registry) measuredTPS(model string) float64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	var v []float64
	for _, n := range r.Nodes {
		if r.online(n) && n.hasModel(model) {
			if t := n.sched.tps; t > 0 && t <= maxTokenRate && !math.IsNaN(t) {
				v = append(v, t)
			}
		}
	}
	if len(v) == 0 {
		return 0
	}
	sort.Float64s(v)
	return v[len(v)/2]
}

// etaSeconds is the ETA of a stream: prompt reading (only until the first token) plus the output tokens left.
// ok is false when tps is not a usable measured speed.
func etaSeconds(promptTokens, outLimit, produced int, tps float64, firstTokenSeen bool) (float64, bool) {
	if math.IsNaN(tps) || tps <= 0 || tps > maxTokenRate {
		return 0, false
	}
	clamp := func(n int) float64 {
		if n < 0 {
			return 0
		}
		return math.Min(float64(n), 1e9)
	}
	left := clamp(outLimit) - clamp(produced)
	if left < 0 {
		left = 0
	}
	eta := left / tps
	if !firstTokenSeen {
		eta += clamp(promptTokens) / (tps * promptSpeedup)
	}
	if math.IsNaN(eta) || eta < 0 {
		return 0, false
	}
	return math.Min(eta, maxETASeconds), true
}

// measuredETA is the ETA of this stream from the measured speed, or ok=false (keep the stage-based value).
func (s *streamOut) measuredETA() (eta, tps float64, ok bool) {
	tps = s.g.Reg.measuredTPS(s.c.Model)
	limit := int(s.budget)
	if s.budget < 0 || s.budget > 1e9 || math.IsNaN(s.budget) {
		limit = 0
	}
	eta, ok = etaSeconds(EstimateTokens(msgText(s.c.Messages)), limit, s.n, tps, s.firstSeen)
	return eta, tps, ok
}
