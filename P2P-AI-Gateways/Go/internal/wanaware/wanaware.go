// =============================================================================
// File: P2P-AI-Gateways/Go/internal/wanaware/wanaware.go
// Purpose: WAN-aware pipeline placement admission evaluator (RTT, jitter,
//          packet loss, effective throughput, activation-tensor wire budget)
//          rejecting impractical cross-WAN splits and strictly preferring
//          local and LAN tiers (NEXT_TODO.md:400, 4-Corner Square Gate,
//          Black-Hole v7.1).
//
// Capability contract:
//   - needs: none (Go standard library only)
//   - fails: ErrInvalidBudget, ErrTooManyCandidates, ErrNoViablePlacement
//   - provide: Tier, LinkSample, Budget, DefaultBudget, Admission, Evaluate,
//              SelectPlacement, PickBest
//
// Security:
//   - CWE-20: rejects empty/control-char peer IDs, unmeasured links, stale
//     telemetry, non-finite/negative floats, and packet loss outside 0..100%.
//   - CWE-190: computes per-request activation wire budgets with overflow-safe
//     math/bits.Mul64.
//   - CWE-400: bounds candidate count (MaxCandidates) and rejects placements
//     exceeding per-step latency or per-request activation wire budgets.
// =============================================================================

package wanaware

import (
	"errors"
	"fmt"
	"math"
	"math/bits"
	"sort"
)

// Tier orders link locality so placement always prefers local > LAN > WAN.
type Tier int

const (
	// TierLocal indicates same-host loopback or intra-machine interconnect.
	TierLocal Tier = iota
	// TierLAN indicates controlled local-area network peers.
	TierLAN
	// TierWAN indicates cross-WAN internet links (disabled by default for splits).
	TierWAN
)

// String returns the canonical label for a Tier.
func (t Tier) String() string {
	switch t {
	case TierLocal:
		return "local"
	case TierLAN:
		return "lan"
	case TierWAN:
		return "wan"
	default:
		return "unknown"
	}
}

const (
	// MaxCandidates bounds candidate evaluations per placement pass (CWE-400).
	MaxCandidates = 256
	// MaxPeerIDBytes bounds peer identifier length (CWE-20).
	MaxPeerIDBytes = 128
	// DefaultActivationBytes is a 512 KiB activation tensor frame per step.
	DefaultActivationBytes int64 = 512 << 10
	// DefaultTokensPerRequest is the default step count for wire budget checks.
	DefaultTokensPerRequest = 256
	// DefaultMaxWireBytesPerRequest caps cumulative activation bytes (128 MiB).
	DefaultMaxWireBytesPerRequest int64 = 128 << 20
	// DefaultMaxSampleAgeSec rejects stale link measurements older than 5 min.
	DefaultMaxSampleAgeSec = 300.0
)

var (
	// ErrInvalidBudget indicates invalid latency, loss, or wire budget gates.
	ErrInvalidBudget = errors.New("wanaware: invalid placement budget")
	// ErrTooManyCandidates indicates candidate slice exceeded MaxCandidates.
	ErrTooManyCandidates = errors.New("wanaware: candidate count exceeds bound")
	// ErrNoViablePlacement indicates no candidate passed admission gates.
	ErrNoViablePlacement = errors.New("wanaware: no viable placement candidate")
)

// LinkSample carries empirically measured telemetry for one peer link.
type LinkSample struct {
	PeerID         string
	Tier           Tier
	Measured       bool
	SampleAgeSec   float64
	RTTMS          float64
	JitterMS       float64
	PacketLossPct  float64 // 0..100
	ThroughputMbps float64 // measured raw throughput before loss derating
}

// Budget defines admission gates and activation-tensor wire budgets.
type Budget struct {
	ActivationBytes        int64
	CompressionRatio       float64 // >= 1.0 (e.g. 1.0 for identity)
	TokensPerRequest       int
	MaxWireBytesPerRequest int64
	MaxRTTMS               float64
	MaxJitterMS            float64
	MaxPacketLossPct       float64
	MinEffectiveMbps       float64
	MaxStepMS              float64
	MaxSampleAgeSec        float64
	AllowCrossWANSplit     bool
}

// DefaultBudget returns conservative defaults rejecting cross-WAN splits until
// explicitly enabled and proven viable by live measurements.
func DefaultBudget() Budget {
	return Budget{
		ActivationBytes:        DefaultActivationBytes,
		CompressionRatio:       1.0,
		TokensPerRequest:       DefaultTokensPerRequest,
		MaxWireBytesPerRequest: DefaultMaxWireBytesPerRequest,
		MaxRTTMS:               40.0,
		MaxJitterMS:            10.0,
		MaxPacketLossPct:       0.5,
		MinEffectiveMbps:       50.0,
		MaxStepMS:              100.0,
		MaxSampleAgeSec:        DefaultMaxSampleAgeSec,
		AllowCrossWANSplit:     false,
	}
}

// Admission records the evaluated outcome and derived wire metrics for one peer.
type Admission struct {
	PeerID              string
	Tier                Tier
	Admitted            bool
	Reason              string
	WireActivationBytes int64
	RequestWireBytes    int64
	EffectiveMbps       float64
	EstimatedStepMS     float64
}

func finiteNonNeg(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0
}

func validTier(t Tier) bool {
	return t == TierLocal || t == TierLAN || t == TierWAN
}

func validPeerID(id string) bool {
	if id == "" || len(id) > MaxPeerIDBytes {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func validateBudget(b Budget) error {
	if b.ActivationBytes <= 0 || b.TokensPerRequest <= 0 || b.MaxWireBytesPerRequest <= 0 {
		return ErrInvalidBudget
	}
	if math.IsNaN(b.CompressionRatio) || math.IsInf(b.CompressionRatio, 0) ||
		b.CompressionRatio < 1.0 || b.CompressionRatio > 20.0 {
		return ErrInvalidBudget
	}
	if !finiteNonNeg(b.MaxRTTMS) || !finiteNonNeg(b.MaxJitterMS) ||
		!finiteNonNeg(b.MaxPacketLossPct) || b.MaxPacketLossPct > 100.0 ||
		!finiteNonNeg(b.MinEffectiveMbps) || b.MinEffectiveMbps <= 0 ||
		!finiteNonNeg(b.MaxStepMS) || b.MaxStepMS <= 0 ||
		!finiteNonNeg(b.MaxSampleAgeSec) {
		return ErrInvalidBudget
	}
	return nil
}

// Evaluate checks one measured link against Budget and fails closed on missing,
// stale, malformed, or impractical cross-WAN telemetry.
func Evaluate(sample LinkSample, budget Budget) Admission {
	adm := Admission{
		PeerID: sample.PeerID,
		Tier:   sample.Tier,
	}
	if !validPeerID(sample.PeerID) {
		adm.Reason = "invalid_peer_id"
		return adm
	}
	if err := validateBudget(budget); err != nil {
		adm.Reason = "invalid_budget"
		return adm
	}
	if !validTier(sample.Tier) {
		adm.Reason = "unknown_tier"
		return adm
	}
	if !sample.Measured {
		adm.Reason = "unmeasured_link"
		return adm
	}
	if !finiteNonNeg(sample.SampleAgeSec) || !finiteNonNeg(sample.RTTMS) ||
		!finiteNonNeg(sample.JitterMS) || !finiteNonNeg(sample.PacketLossPct) ||
		!finiteNonNeg(sample.ThroughputMbps) || sample.PacketLossPct > 100.0 {
		adm.Reason = "invalid_metrics"
		return adm
	}
	if budget.MaxSampleAgeSec > 0 && sample.SampleAgeSec > budget.MaxSampleAgeSec {
		adm.Reason = "stale_telemetry"
		return adm
	}

	wirePerStep := int64(math.Ceil(float64(budget.ActivationBytes) / budget.CompressionRatio))
	if wirePerStep < 1 {
		wirePerStep = 1
	}
	adm.WireActivationBytes = wirePerStep

	hi, lo := bits.Mul64(uint64(wirePerStep), uint64(budget.TokensPerRequest))
	if hi != 0 || lo > math.MaxInt64 {
		adm.Reason = "wire_budget_exceeded"
		return adm
	}
	adm.RequestWireBytes = int64(lo)
	if adm.RequestWireBytes > budget.MaxWireBytesPerRequest {
		adm.Reason = "wire_budget_exceeded"
		return adm
	}

	// Refuse cross-WAN pipeline splits unless explicitly opted in.
	if sample.Tier == TierWAN && !budget.AllowCrossWANSplit {
		adm.Reason = "wan_split_disabled"
		return adm
	}
	if sample.PacketLossPct > budget.MaxPacketLossPct {
		adm.Reason = "loss_too_high"
		return adm
	}

	effective := sample.ThroughputMbps * (1.0 - sample.PacketLossPct/100.0)
	adm.EffectiveMbps = effective
	if math.IsNaN(effective) || math.IsInf(effective, 0) || effective <= 0 || effective < budget.MinEffectiveMbps {
		adm.Reason = "throughput_too_low"
		return adm
	}
	if sample.RTTMS > budget.MaxRTTMS {
		adm.Reason = "rtt_too_high"
		return adm
	}
	if sample.JitterMS > budget.MaxJitterMS {
		adm.Reason = "jitter_too_high"
		return adm
	}

	// Conservative transfer estimate: serialized wire bytes + RTT + 2x jitter margin.
	txMS := (float64(wirePerStep) * 8.0) / (effective * 1000.0)
	stepMS := txMS + sample.RTTMS + 2.0*sample.JitterMS
	adm.EstimatedStepMS = stepMS
	if math.IsNaN(stepMS) || math.IsInf(stepMS, 0) || stepMS > budget.MaxStepMS {
		adm.Reason = "step_budget_exceeded"
		return adm
	}

	adm.Admitted = true
	adm.Reason = "ok"
	return adm
}

// SelectPlacement evaluates all bounded candidates and returns them sorted with
// admitted links first, strictly preferring local > LAN > WAN, then lower
// EstimatedStepMS, higher EffectiveMbps, and ascending PeerID. Rejected links
// follow in deterministic PeerID order so callers retain refusal reasons.
func SelectPlacement(candidates []LinkSample, budget Budget) ([]Admission, error) {
	if err := validateBudget(budget); err != nil {
		return nil, err
	}
	if len(candidates) > MaxCandidates {
		return nil, fmt.Errorf("%w: %d > %d", ErrTooManyCandidates, len(candidates), MaxCandidates)
	}
	out := make([]Admission, len(candidates))
	for i, c := range candidates {
		out[i] = Evaluate(c, budget)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Admitted != b.Admitted {
			return a.Admitted
		}
		if !a.Admitted {
			return a.PeerID < b.PeerID
		}
		if a.Tier != b.Tier {
			return a.Tier < b.Tier
		}
		if a.EstimatedStepMS != b.EstimatedStepMS {
			return a.EstimatedStepMS < b.EstimatedStepMS
		}
		if a.EffectiveMbps != b.EffectiveMbps {
			return a.EffectiveMbps > b.EffectiveMbps
		}
		return a.PeerID < b.PeerID
	})
	return out, nil
}

// PickBest returns the highest-ranked admitted candidate (preferring local/LAN
// over WAN) or ErrNoViablePlacement when every candidate is rejected.
func PickBest(candidates []LinkSample, budget Budget) (Admission, error) {
	ranked, err := SelectPlacement(candidates, budget)
	if err != nil {
		return Admission{}, err
	}
	if len(ranked) == 0 || !ranked[0].Admitted {
		return Admission{}, ErrNoViablePlacement
	}
	return ranked[0], nil
}
