// Package evict is EV-4: model-eviction policies replayed on a trace, comparing LRU, the Belady oracle and a
// learned Belady-imitation policy by RELOAD count (PRC-G-29c, G-26).
//
// Purpose: a node keeps at most K models resident; a request for a non-resident model is a reload (cold first
// loads are counted separately). Belady (evict the model used farthest in the future) is the offline optimum;
// the learned policy is a linear ranker trained to imitate it, then judged on a held-out tail.
// Inputs / trust boundaries: the model-label sequence of an already-parsed replay trace (untrusted, validated by
// replay.ParseTrace) and a capacity K. Output: counts only. Proposal input; nothing is applied to a gateway.
// Security controls: CWE-400 (K<=MaxCapacity, sequence <= replay.MaxTraceLines, fixed epochs), CWE-20, CWE-190,
// NIST SI-10, SC-5. Deterministic: no randomness (training is a fixed-order perceptron), no clock, no goroutines.
// Dependencies: standard library and internal/sched/replay (for Request and caps).
package evict

import (
	"errors"
	"fmt"
	"math"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/sched/replay"
)

// Caps (CWE-400).
const (
	MaxCapacity = 64
	Epochs      = 8
	NF          = 4
)

// Result counts misses for one policy over one sequence.
type Result struct {
	Policy string `json:"policy"`
	Cold   int    `json:"cold_loads"` // first-ever load of a model
	Reload int    `json:"reloads"`    // load of a model that was seen before but is not resident
}

// Report compares policies on the held-out tail.
type Report struct {
	Capacity        int         `json:"capacity"`
	TrainLen        int         `json:"train_requests"`
	HeldLen         int         `json:"held_out_requests"`
	LRU             Result      `json:"lru"`
	Belady          Result      `json:"belady"`
	Learned         Result      `json:"learned"`
	Weights         [NF]float64 `json:"learned_weights"`
	LearnedBeatsLRU bool        `json:"learned_beats_lru"`
}

// Sequence extracts the model labels (empty labels skipped) in arrival order.
func Sequence(trace []replay.Request) []string {
	ord := append([]replay.Request(nil), trace...)
	stableSortByAt(ord) // same ordering as replay.Simulate
	var out []string
	for _, q := range ord {
		if q.Model != "" {
			out = append(out, q.Model)
		}
	}
	return out
}

type entry struct {
	last, first, count int // positions and access count
	next               int // index of next use (len(seq) = never)
	prevGap            int
}

func feats(e entry, now int) [NF]float64 {
	age := float64(now - e.last)
	return [NF]float64{math.Log1p(age), math.Log1p(float64(e.count)), math.Log1p(float64(e.prevGap)), 1}
}

// nextUse[i] = index of the next occurrence of seq[i] after i, or len(seq).
func nextUse(seq []string) []int {
	nu := make([]int, len(seq))
	pos := map[string]int{}
	for i := len(seq) - 1; i >= 0; i-- {
		if p, ok := pos[seq[i]]; ok {
			nu[i] = p
		} else {
			nu[i] = len(seq)
		}
		pos[seq[i]] = i
	}
	return nu
}

// run simulates one policy. victim chooses a key to evict from res at time now. train, if non-nil, is called at
// every eviction with the residents and the Belady victim so the learner can update.
func run(seq []string, k int, name string, victim func(res map[string]*entry, now int) string,
	onEvict func(res map[string]*entry, now int, oracle string)) Result {
	nu := nextUse(seq)
	res := map[string]*entry{}
	seen := map[string]bool{}
	r := Result{Policy: name}
	for i, m := range seq {
		if e, ok := res[m]; ok {
			e.prevGap = i - e.last
			e.last, e.count, e.next = i, e.count+1, nu[i]
			continue
		}
		if seen[m] {
			r.Reload++
		} else {
			r.Cold++
			seen[m] = true
		}
		if len(res) >= k {
			if onEvict != nil {
				onEvict(res, i, beladyVictim(res))
			}
			delete(res, victim(res, i))
		}
		res[m] = &entry{last: i, first: i, count: 1, next: nu[i]}
	}
	return r
}

// beladyVictim: farthest next use; ties broken by name (map order must not leak).
func beladyVictim(res map[string]*entry) string {
	best, bn := "", -1
	for k, e := range res {
		if e.next > bn || (e.next == bn && k < best) {
			best, bn = k, e.next
		}
	}
	return best
}

func lruVictim(res map[string]*entry, _ int) string {
	best, bl := "", math.MaxInt
	for k, e := range res {
		if e.last < bl || (e.last == bl && k < best) {
			best, bl = k, e.last
		}
	}
	return best
}

func learnedVictim(w [NF]float64) func(map[string]*entry, int) string {
	return func(res map[string]*entry, now int) string {
		best, bs := "", math.Inf(-1)
		for k, e := range res {
			f := feats(*e, now)
			s := 0.0
			for i := range f {
				s += w[i] * f[i]
			}
			if s > bs || (s == bs && k < best) {
				best, bs = k, s
			}
		}
		return best
	}
}

// Train fits the linear victim-ranker (higher score = evict first) by pairwise perceptron against the Belady
// oracle, over Epochs fixed passes, starting from an LRU-equivalent weight (age only).
func Train(seq []string, k int) ([NF]float64, error) {
	if err := check(seq, k); err != nil {
		return [NF]float64{}, err
	}
	w := [NF]float64{1, 0, 0, 0}
	// Keep the best-on-train weights seen (starting with LRU-equivalent), so the learned policy is never worse than
	// LRU on the training head even when the perceptron oscillates.
	best, bestMiss := w, run(seq, k, "t", learnedVictim(w), nil).Reload
	lr := 0.1
	for ep := 0; ep < Epochs; ep++ {
		run(seq, k, "train", func(res map[string]*entry, now int) string { return learnedVictim(w)(res, now) }, func(res map[string]*entry, now int, oracle string) {
			fo := feats(*res[oracle], now)
			keys := sortedKeys(res)
			for _, kname := range keys {
				if kname == oracle {
					continue
				}
				fe := feats(*res[kname], now)
				var so, se float64
				for i := range w {
					so += w[i] * fo[i]
					se += w[i] * fe[i]
				}
				if so <= se { // oracle victim must outrank the other resident
					for i := range w {
						w[i] += lr * (fo[i] - fe[i])
					}
				}
			}
		})
		lr *= 0.7
		if miss := run(seq, k, "t", learnedVictim(w), nil).Reload; miss < bestMiss {
			best, bestMiss = w, miss
		}
	}
	w = best
	for _, v := range w {
		if !finite(v) {
			return [NF]float64{}, errors.New("training diverged")
		}
	}
	return w, nil
}

func finite(f float64) bool { return !math.IsNaN(f) && !math.IsInf(f, 0) }

func check(seq []string, k int) error {
	if k < 1 || k > MaxCapacity {
		return fmt.Errorf("capacity must be 1..%d", MaxCapacity)
	}
	if len(seq) < 2 || len(seq) > replay.MaxTraceLines {
		return fmt.Errorf("need 2..%d model-labelled requests", replay.MaxTraceLines)
	}
	return nil
}

// Compare trains on the first frac of the sequence and reports reloads of LRU, Belady and the learned policy on
// the held-out tail (each started cold). frac outside (0,1) uses 0.7.
func Compare(seq []string, k int, frac float64) (Report, error) {
	if err := check(seq, k); err != nil {
		return Report{}, err
	}
	if !(frac > 0 && frac < 1) {
		frac = 0.7
	}
	cut := int(float64(len(seq)) * frac)
	if cut < 1 || cut >= len(seq) {
		cut = len(seq) / 2
	}
	train, held := seq[:cut], seq[cut:]
	var w [NF]float64
	var err error
	if len(train) >= 2 {
		if w, err = Train(train, k); err != nil {
			return Report{}, err
		}
	} else {
		w = [NF]float64{1, 0, 0, 0}
	}
	rep := Report{Capacity: k, TrainLen: len(train), HeldLen: len(held), Weights: w}
	rep.LRU = run(held, k, "lru", lruVictim, nil)
	rep.Belady = run(held, k, "belady", func(res map[string]*entry, _ int) string { return beladyVictim(res) }, nil)
	rep.Learned = run(held, k, "learned", learnedVictim(w), nil)
	rep.LearnedBeatsLRU = rep.Learned.Reload < rep.LRU.Reload
	return rep, nil
}
