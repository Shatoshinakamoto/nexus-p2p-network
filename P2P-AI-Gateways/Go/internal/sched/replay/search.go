package replay

// search.go -- EV-2 stub: the interface an evolutionary weight search will implement.
//
// Purpose: fixes the seam now (EV-1 harness = the fitness function) so EV-2 can plug in CMA-ES, golden-section
// per weight or LLM-proposed variants without changing the simulator. NO search is implemented here.
// Security: a Searcher only PROPOSES Weights; every proposal must pass Weights.Validate and be scored by
// Simulate, and acceptance needs a held-out tail (EV-1 guardrail, ADR-022). Nothing is applied to the gateway.

import "errors"

// ErrNotImplemented is returned by the placeholder searcher.
var ErrNotImplemented = errors.New("replay: EV-2 search is not implemented yet")

// Scored is one evaluated candidate.
type Scored struct {
	Weights Weights
	Metrics Metrics
}

// Objective turns Metrics into a number to minimise (default: p95 latency).
type Objective func(Metrics) float64

// P95Objective scores by p95 latency, the EV-1 acceptance metric.
func P95Objective(m Metrics) float64 { return m.LatencyP95Ms }

// Searcher proposes the next batch of candidate weights from the history so far. Implementations must be
// deterministic given their seed and must bound the batch size (CWE-400).
type Searcher interface {
	Propose(base Weights, history []Scored) ([]Weights, error)
}

// NoSearch is the EV-2 placeholder.
type NoSearch struct{}

// Propose always returns ErrNotImplemented.
func (NoSearch) Propose(Weights, []Scored) ([]Weights, error) { return nil, ErrNotImplemented }

// SplitHeldOut splits a time-ordered trace into the first frac (train) and the rest (held-out), mirroring the
// EV-1 70/30 rule. frac is clamped to (0,1); both parts are non-empty when len(trace) >= 2.
func SplitHeldOut(trace []Request, frac float64) (train, held []Request) {
	if !(frac > 0 && frac < 1) {
		frac = 0.7
	}
	k := int(float64(len(trace)) * frac)
	if k < 1 {
		k = 1
	}
	if k >= len(trace) {
		k = len(trace) - 1
	}
	if k < 1 {
		return trace, nil
	}
	return trace[:k], trace[k:]
}
