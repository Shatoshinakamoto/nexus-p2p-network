package replay

// es.go -- EV-2: deterministic seeded (1+lambda) evolution strategy over scheduler Weights (PRC-G-29a).
//
// Purpose: searches for weights that beat today's hand-set ones on a recorded trace, using Simulate as fitness,
// and ACCEPTS a candidate only if it also beats the baseline on a held-out trace tail (overfitting guard, ADR-022).
// Inputs / trust boundaries: an already-parsed trace and fleet (untrusted, validated by the Parse functions and
// again by Simulate) plus an ESConfig whose every field is range-checked here.
// Security controls: CWE-400 (caps on lambda, generations and total simulated work), CWE-20 (config validation),
// CWE-190 (bounded counts), NIST SI-10, SC-5. Output only PROPOSES weights; nothing is applied to a gateway.
// RANDOMNESS NOTE: math/rand with an explicit seed is used on purpose. The search is not security-relevant
// (no secret, no key, no auth decision); reproducibility from the seed is the requirement, so a CSPRNG would be wrong.
// Dependencies: standard library only.

import (
	"errors"
	"fmt"
	"math"
	"math/rand" // #nosec G404 -- deterministic seeded search, not security-relevant (see header)
)

// Search caps (CWE-400).
const (
	MaxLambda      = 64
	MaxGenerations = 200
	MaxSearchWork  = 400_000_000 // evaluations x train requests x nodes
	MaxSigma       = 100.0
)

// ESConfig configures the search. Zero fields take the documented defaults.
type ESConfig struct {
	Seed        int64     // explicit seed; same seed + inputs = same result
	Lambda      int       // children per generation, default 8, max MaxLambda
	Generations int       // default 30, max MaxGenerations
	Sigma       float64   // initial mutation step in weight units, default 5, annealed x0.95 per generation
	HeldFrac    float64   // train fraction, default 0.7
	MinGain     float64   // required relative held-out improvement, default 0.01 (1%)
	Objective   Objective // default P95Objective
}

func (c *ESConfig) defaults() error {
	if c.Lambda == 0 {
		c.Lambda = 8
	}
	if c.Generations == 0 {
		c.Generations = 30
	}
	if c.Sigma == 0 {
		c.Sigma = 5
	}
	if c.HeldFrac == 0 {
		c.HeldFrac = 0.7
	}
	if c.MinGain == 0 {
		c.MinGain = 0.01
	}
	if c.Objective == nil {
		c.Objective = P95Objective
	}
	if c.Lambda < 1 || c.Lambda > MaxLambda || c.Generations < 1 || c.Generations > MaxGenerations ||
		!finite(c.Sigma) || c.Sigma <= 0 || c.Sigma > MaxSigma ||
		!finite(c.HeldFrac) || c.HeldFrac <= 0 || c.HeldFrac >= 1 ||
		!finite(c.MinGain) || c.MinGain < 0 || c.MinGain >= 1 {
		return errors.New("search config out of range")
	}
	return nil
}

// ESSearcher implements Searcher as a (1+lambda)-ES: the parent is the best of history (or base), children are
// Gaussian mutations clamped to [0, MaxWeight]. Deterministic: the RNG is re-seeded from Seed and the history length.
type ESSearcher struct {
	Seed      int64
	Lambda    int
	Sigma     float64
	Objective Objective
}

// Propose returns Lambda validated candidates (CWE-400: bounded batch). Security: every child is clamped into the
// valid range so Weights.Validate always passes; NaN cannot arise (finite inputs, finite normal draws).
func (s ESSearcher) Propose(base Weights, history []Scored) ([]Weights, error) {
	if err := base.Validate(); err != nil {
		return nil, err
	}
	lam := s.Lambda
	if lam < 1 || lam > MaxLambda {
		return nil, fmt.Errorf("lambda must be 1..%d", MaxLambda)
	}
	obj := s.Objective
	if obj == nil {
		obj = P95Objective
	}
	parent := base
	bestV := math.Inf(1)
	for _, h := range history { // strict < : earliest best wins ties (determinism)
		if v := obj(h.Metrics); v < bestV {
			bestV, parent = v, h.Weights
		}
	}
	gen := len(history) / lam
	sigma := s.Sigma * math.Pow(0.95, float64(gen))
	rng := rand.New(rand.NewSource(s.Seed + int64(len(history)))) // #nosec G404
	out := make([]Weights, 0, lam)
	for i := 0; i < lam; i++ {
		v := [6]float64{parent.Affinity, parent.Headroom, parent.Queue, parent.Speed, parent.Health, parent.Latency}
		forced := rng.Intn(6) // at least one coordinate always mutates
		for j := range v {
			if j == forced || rng.Intn(2) == 0 {
				v[j] = math.Min(MaxWeight, math.Max(0, v[j]+rng.NormFloat64()*sigma))
			}
		}
		out = append(out, Weights{Affinity: v[0], Headroom: v[1], Queue: v[2], Speed: v[3], Health: v[4], Latency: v[5]})
	}
	return out, nil
}

// SearchResult reports the outcome. Proposed equals Baseline when Accepted is false.
type SearchResult struct {
	Baseline     Weights `json:"baseline"`
	Proposed     Weights `json:"proposed"`
	Accepted     bool    `json:"accepted"`
	Reason       string  `json:"reason"`
	TrainBase    Metrics `json:"train_baseline"`
	TrainBest    Metrics `json:"train_best"`
	HeldBase     Metrics `json:"held_out_baseline"`
	HeldBest     Metrics `json:"held_out_best"`
	Evaluations  int     `json:"evaluations"`
	Seed         int64   `json:"seed"`
	TrainRecords int     `json:"train_requests"`
	HeldRecords  int     `json:"held_out_requests"`
}

// Search runs the ES on the training head of trace and accepts the winner only if it beats the baseline on the
// held-out tail by at least MinGain. Security: work-capped before any simulation (CWE-400); inputs revalidated by
// Simulate. Output is a proposal; never applied.
func Search(trace []Request, fleet Fleet, base Weights, cfg ESConfig) (SearchResult, error) {
	if err := cfg.defaults(); err != nil {
		return SearchResult{}, err
	}
	if err := base.Validate(); err != nil {
		return SearchResult{}, err
	}
	if err := fleet.Validate(); err != nil {
		return SearchResult{}, err
	}
	// time-order first so the tail really is the later part of the trace
	ordered := append([]Request(nil), trace...)
	sortByAt(ordered)
	train, held := SplitHeldOut(ordered, cfg.HeldFrac)
	if len(held) == 0 {
		return SearchResult{}, errors.New("trace too short for a held-out tail (need >= 2 requests)")
	}
	evals := 1 + cfg.Lambda*cfg.Generations
	if int64(evals)*int64(len(train))*int64(len(fleet.Nodes)) > MaxSearchWork {
		return SearchResult{}, errors.New("search exceeds the work cap; lower generations/lambda or trim the trace")
	}
	r := SearchResult{Baseline: base, Proposed: base, Seed: cfg.Seed, TrainRecords: len(train), HeldRecords: len(held)}
	var err error
	if r.TrainBase, err = Simulate(train, fleet, base); err != nil {
		return r, err
	}
	hist := []Scored{{Weights: base, Metrics: r.TrainBase}}
	es := ESSearcher{Seed: cfg.Seed, Lambda: cfg.Lambda, Sigma: cfg.Sigma, Objective: cfg.Objective}
	for g := 0; g < cfg.Generations; g++ {
		cands, err := es.Propose(base, hist)
		if err != nil {
			return r, err
		}
		for _, w := range cands {
			m, err := Simulate(train, fleet, w)
			if err != nil {
				return r, err
			}
			hist = append(hist, Scored{Weights: w, Metrics: m})
		}
	}
	r.Evaluations = len(hist)
	best := hist[0]
	for _, h := range hist[1:] {
		if cfg.Objective(h.Metrics) < cfg.Objective(best.Metrics) {
			best = h
		}
	}
	r.TrainBest = best.Metrics
	if r.HeldBase, err = Simulate(held, fleet, base); err != nil {
		return r, err
	}
	if r.HeldBest, err = Simulate(held, fleet, best.Weights); err != nil {
		return r, err
	}
	hb, hc := cfg.Objective(r.HeldBase), cfg.Objective(r.HeldBest)
	switch {
	case best.Weights == base:
		r.Reason = "no candidate beat the baseline on the training head"
	case hc < hb*(1-cfg.MinGain):
		r.Accepted, r.Proposed = true, best.Weights
		r.Reason = "beats baseline on the held-out tail"
	default:
		r.Reason = "rejected: no sufficient gain on the held-out tail (overfit guard)"
	}
	return r, nil
}
