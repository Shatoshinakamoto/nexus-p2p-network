// Package pooltier implements the opt-in pooled small-device tier contract
// (`NSR-20..26`, docs/features/network-selection-and-9router-plan.md §5).
//
// Purpose: combine several small peers that hold disjoint model layer ranges
// into one virtual group with a speed-gated tier placement, fast member-loss
// health checks, min-member concurrency, proportional micro-USD/credit splits,
// and lowest-member trust enforcement. Off by default until `NSR-27` real
// multi-machine benchmarks justify turning it on.
//
// Security controls:
//   - Lowest-member trust (`NSR-26`, NIST AC-4, CWE-863): a group's trust level
//     is strictly the minimum of its members; private requests never route to
//     mixed-trust groups.
//   - Speed gate (`NSR-21`): slow pools cannot claim higher tiers by VRAM alone.
//   - Fail fast (`NSR-23`, CWE-636): any unhealthy or missing member marks the
//     entire group unavailable so the caller replans immediately.
//   - Concurrency cap (`NSR-24`, CWE-400): group concurrency equals the minimum
//     member slot count.
//   - Conservation of funds (`NSR-25`, CWE-682): integer remainder-safe split of
//     micro-USD rewards weighted by `layers * active_ms` with zero rounding drift.
//
// Dependencies: Go standard library only.
package pooltier

import (
	"errors"
	"math"
	"math/bits"
	"sort"
)

// TrustLevel matches the gateway's trust ordering (public < trusted < private).
type TrustLevel int

const (
	TrustPublic TrustLevel = iota
	TrustTrusted
	TrustPrivate
)

// MaxPoolMembers bounds the peers allowed inside one virtual pool group (CWE-400).
const MaxPoolMembers = 16

// MemberContribution describes one peer's assigned contiguous layer slice.
type MemberContribution struct {
	PeerID         string
	LayerStart     int // inclusive
	LayerEnd       int // exclusive
	VRAMGB         float64
	MaxConcurrency int
	Trust          TrustLevel
	Healthy        bool
	MeasuredTPS    float64 // 0 if unmeasured
}

// TierRule defines the minimum summed VRAM and measured speed needed for a tier.
type TierRule struct {
	Name      string
	MinVRAMGB float64
	MinTPS    float64
}

// PoolGroup is the virtual device assembled from contiguous layer slices (`NSR-20`).
type PoolGroup struct {
	ID             string
	Model          string
	TotalLayers    int
	Members        []MemberContribution
	SumVRAMGB      float64
	MeasuredTPS    float64
	MaxConcurrency int
	Trust          TrustLevel
	MixedTrust     bool
	Healthy        bool
	Tier           string
}

// SplitShare is one member's active work and computed credit/payment share (`NSR-25`).
type SplitShare struct {
	PeerID       string
	Layers       int
	ActiveMS     int64
	MicroUSDCent uint64 // exact integer micro-USD allocated to this member
}

var (
	// ErrInvalidPool indicates missing metadata, empty members, or invalid bounds.
	ErrInvalidPool = errors.New("invalid pool group specification")
	// ErrIncompleteCover indicates the assigned slices do not cover [0, TotalLayers) without gaps or overlaps.
	ErrIncompleteCover = errors.New("member layer slices must cover [0, total_layers) without gaps or overlaps")
	// ErrInvalidSplit indicates negative/zero weights or overflow in payout calculation.
	ErrInvalidSplit = errors.New("invalid credit split inputs")
)

// BuildPoolGroup validates a candidate set of slices, enforces contiguous cover,
// computes summed VRAM, bottleneck speed, min concurrency, health, lowest trust,
// and speed-gated tier placement (`NSR-20`, `NSR-21`, `NSR-23`, `NSR-24`, `NSR-26`).
func BuildPoolGroup(id, model string, totalLayers int, members []MemberContribution, rules []TierRule) (PoolGroup, error) {
	if id == "" || model == "" || totalLayers <= 0 || len(members) == 0 || len(members) > MaxPoolMembers {
		return PoolGroup{}, ErrInvalidPool
	}
	sorted := make([]MemberContribution, len(members))
	copy(sorted, members)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].LayerStart != sorted[j].LayerStart {
			return sorted[i].LayerStart < sorted[j].LayerStart
		}
		return sorted[i].PeerID < sorted[j].PeerID
	})

	seen := make(map[string]bool, len(sorted))
	cursor := 0
	var sumVRAM float64
	minConc := math.MaxInt
	minTrust := sorted[0].Trust
	maxTrust := sorted[0].Trust
	healthy := true
	minTPS := math.Inf(1)
	allMeasured := true

	for _, m := range sorted {
		if m.PeerID == "" || seen[m.PeerID] || m.LayerEnd <= m.LayerStart || m.VRAMGB <= 0 || math.IsNaN(m.VRAMGB) || math.IsInf(m.VRAMGB, 0) || m.MaxConcurrency <= 0 || m.MeasuredTPS < 0 || math.IsNaN(m.MeasuredTPS) || math.IsInf(m.MeasuredTPS, 0) {
			return PoolGroup{}, ErrInvalidPool
		}
		seen[m.PeerID] = true
		if m.LayerStart != cursor {
			return PoolGroup{}, ErrIncompleteCover
		}
		cursor = m.LayerEnd
		sumVRAM += m.VRAMGB
		if m.MaxConcurrency < minConc {
			minConc = m.MaxConcurrency
		}
		if m.Trust < minTrust {
			minTrust = m.Trust
		}
		if m.Trust > maxTrust {
			maxTrust = m.Trust
		}
		if !m.Healthy {
			healthy = false
		}
		if m.MeasuredTPS == 0 {
			allMeasured = false
		} else if m.MeasuredTPS < minTPS {
			minTPS = m.MeasuredTPS
		}
	}
	if cursor != totalLayers {
		return PoolGroup{}, ErrIncompleteCover
	}
	effTPS := 0.0
	if allMeasured && !math.IsInf(minTPS, 1) {
		effTPS = minTPS
	}

	return PoolGroup{
		ID:             id,
		Model:          model,
		TotalLayers:    totalLayers,
		Members:        sorted,
		SumVRAMGB:      sumVRAM,
		MeasuredTPS:    effTPS,
		MaxConcurrency: minConc,
		Trust:          minTrust,
		MixedTrust:     minTrust != maxTrust,
		Healthy:        healthy,
		Tier:           PlaceTier(sumVRAM, effTPS, rules),
	}, nil
}

// PlaceTier returns the highest tier rule whose VRAM AND measured speed gates are both met (`NSR-21`).
func PlaceTier(sumVRAMGB, measuredTPS float64, rules []TierRule) string {
	bestName := ""
	bestVRAM := -1.0
	for _, r := range rules {
		if r.Name == "" || r.MinVRAMGB <= 0 || r.MinTPS < 0 {
			continue
		}
		if sumVRAMGB >= r.MinVRAMGB && measuredTPS >= r.MinTPS && r.MinVRAMGB >= bestVRAM {
			bestName = r.Name
			bestVRAM = r.MinVRAMGB
		}
	}
	return bestName
}

// EligibleForTrust enforces `NSR-26`: group must be healthy, meet required trust,
// and never mix trust classes for private requests.
func (g PoolGroup) EligibleForTrust(need TrustLevel) bool {
	if !g.Healthy || g.Trust < need {
		return false
	}
	if need == TrustPrivate && g.MixedTrust {
		return false
	}
	return true
}

// SplitCredits distributes totalMicroUSD across members strictly in proportion
// to `layers * active_ms`, assigning remainder micro-USD deterministically so
// the sum of shares ALWAYS equals totalMicroUSD (`NSR-25`, CWE-682).
func SplitCredits(totalMicroUSD uint64, work []SplitShare) ([]SplitShare, error) {
	if len(work) == 0 {
		return nil, ErrInvalidSplit
	}
	weights := make([]uint64, len(work))
	var totalWeight uint64
	for i, w := range work {
		if w.PeerID == "" || w.Layers <= 0 || w.ActiveMS <= 0 {
			return nil, ErrInvalidSplit
		}
		prod := uint64(w.Layers) * uint64(w.ActiveMS)
		if prod/uint64(w.Layers) != uint64(w.ActiveMS) {
			return nil, ErrInvalidSplit
		}
		if math.MaxUint64-totalWeight < prod {
			return nil, ErrInvalidSplit
		}
		weights[i] = prod
		totalWeight += prod
	}
	if totalWeight == 0 {
		return nil, ErrInvalidSplit
	}

	out := make([]SplitShare, len(work))
	type remEntry struct {
		idx int
		rem uint64
		id  string
	}
	rems := make([]remEntry, len(work))
	var distributed uint64

	for i, w := range work {
		out[i] = SplitShare{PeerID: w.PeerID, Layers: w.Layers, ActiveMS: w.ActiveMS}
		// Exact 128-bit (r * weights[i]) / totalWeight; since r < totalWeight and weights[i] <= totalWeight,
		// hi < totalWeight always holds so bits.Div64 never overflows (CWE-190, CWE-682).
		q := totalMicroUSD / totalWeight
		r := totalMicroUSD % totalWeight
		hi, lo := bits.Mul64(r, weights[i])
		frac, rem := bits.Div64(hi, lo, totalWeight)
		part := q*weights[i] + frac
		out[i].MicroUSDCent = part
		distributed += part
		rems[i] = remEntry{idx: i, rem: rem, id: w.PeerID}
	}

	leftover := totalMicroUSD - distributed
	sort.Slice(rems, func(i, j int) bool {
		if rems[i].rem != rems[j].rem {
			return rems[i].rem > rems[j].rem
		}
		return rems[i].id < rems[j].id
	})
	for i := uint64(0); i < leftover; i++ {
		out[rems[i%uint64(len(rems))].idx].MicroUSDCent++
	}
	return out, nil
}
