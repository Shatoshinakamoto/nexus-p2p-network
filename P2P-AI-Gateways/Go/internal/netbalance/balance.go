// =============================================================================
// File: P2P-AI-Gateways/Go/internal/netbalance/balance.go
// Purpose: Pure, zero-network Go port of Black-Hole Whitepaper v3 §2.9-2.10
//   matching nexus-router NXR-14 (open-sse/nexus/nexusLoadBalancer.js):
//   - ClassifyNetworkTier: consumer_asymmetric / fiber_symmetric / datacenter
//     with bufferbloat-safe uplink caps (CCR-1 / CCR-5) and mirror gating.
//   - EstimateTransferSeconds: SI decimal-GB transfer time with TCP efficiency.
//   - UpdateEWMA: bounded EWMA latency smoother.
//   - CheckQueueStability: Little's Law & M/M/c saturation knee (rho >= 0.8).
//   - HysteresisAdmit: dual-threshold deadband admission gate (CCR-1 / CCR-5).
//   - PickPowerOfTwo: O(1) Power-of-Two-Choices selector skipping saturated,
//     blocked, and pickle-serialized peers.
//
// Security controls: CWE-20 (strict finite bounds validation), zero I/O,
// network, or shell calls. Go standard library only.
// =============================================================================

package netbalance

import (
	"errors"
	"math"
)

const (
	// DefaultTCPEfficiency is the midpoint WAN framing/AEAD/ACK efficiency from §2.9.
	DefaultTCPEfficiency = 0.85
	// DefaultEWMAAlpha is the default EWMA smoothing factor matching NXR-14.
	DefaultEWMAAlpha = 0.25
	// SaturationKnee is the M/M/c utilization threshold above which wait explodes (§2.10).
	SaturationKnee = 0.8
	// ConsumerSafeUplinkRatio caps residential background uploads at 50% (CCR-1 / CCR-5).
	ConsumerSafeUplinkRatio = 0.5
	// FiberSafeUplinkRatio caps symmetric fiber background uploads at 50% (CCR-1 / CCR-5).
	FiberSafeUplinkRatio = 0.5
	// DatacenterSafeUplinkRatio reserves 15% headroom on datacenter links.
	DatacenterSafeUplinkRatio = 0.85
	// DefaultHysteresisLow is the resume threshold for background admission (§2.10).
	DefaultHysteresisLow = 0.55
	// DefaultHysteresisHigh is the pause threshold for background admission (§2.10).
	DefaultHysteresisHigh = 0.75

	// TierConsumerAsymmetric marks residential or asymmetric links (<500 Mbps symmetric).
	TierConsumerAsymmetric = "consumer_asymmetric"
	// TierFiberSymmetric marks symmetric fiber links (>=500 Mbps and <5 Gbps).
	TierFiberSymmetric = "fiber_symmetric"
	// TierDatacenter marks datacenter/colo links (>=5 Gbps symmetric).
	TierDatacenter = "datacenter"
)

// TierInfo describes a peer link classification and bufferbloat-safe uplink budget.
type TierInfo struct {
	Tier                  string  `json:"tier"`
	DownMbps              float64 `json:"down_mbps"`
	UpMbps                float64 `json:"up_mbps"`
	AsymmetryRatio        float64 `json:"asymmetry_ratio"`
	MaxSafeUplinkMbps     float64 `json:"max_safe_uplink_mbps"`
	AllowMonolithicMirror bool    `json:"allow_monolithic_mirror"`
}

// QueueInfo describes Little's Law & M/M/c utilization and stability metrics.
type QueueInfo struct {
	Rho                float64 `json:"rho"`
	Stable             bool    `json:"stable"`
	Saturated          bool    `json:"saturated"`
	CapacityPerSec     float64 `json:"capacity_per_sec"`
	HeadroomPerSec     float64 `json:"headroom_per_sec"`
	MeanServiceTimeSec float64 `json:"mean_service_time_sec"`
	ExpectedInService  float64 `json:"expected_in_service"`
}

// PeerLoad describes a candidate peer for Power-of-Two-Choices selection.
type PeerLoad struct {
	PeerID              string  `json:"peer_id"`
	InFlight            float64 `json:"in_flight"`
	EWMAMs              float64 `json:"ewma_ms"`
	Saturated           bool    `json:"saturated,omitempty"`
	Blocked             bool    `json:"blocked,omitempty"`
	Status              string  `json:"status,omitempty"`
	SerializationSafety string  `json:"serialization_safety,omitempty"`
	Pickle              bool    `json:"pickle,omitempty"`
}

// ClassifyNetworkTier classifies a peer link into consumer_asymmetric,
// fiber_symmetric, or datacenter matching NXR-14 thresholds.
func ClassifyNetworkTier(downMbps, upMbps float64) (TierInfo, error) {
	if !isFinitePos(downMbps) {
		return TierInfo{}, errors.New("down_mbps must be finite > 0")
	}
	if !isFinitePos(upMbps) {
		return TierInfo{}, errors.New("up_mbps must be finite > 0")
	}

	var tier string
	var safeRatio float64
	var allowMirror bool

	switch {
	case downMbps >= 5000 && upMbps >= 5000:
		tier = TierDatacenter
		safeRatio = DatacenterSafeUplinkRatio
		allowMirror = true
	case downMbps >= 500 && upMbps >= 500:
		tier = TierFiberSymmetric
		safeRatio = FiberSafeUplinkRatio
		allowMirror = false
	default:
		tier = TierConsumerAsymmetric
		safeRatio = ConsumerSafeUplinkRatio
		allowMirror = false
	}

	return TierInfo{
		Tier:                  tier,
		DownMbps:              round3(downMbps),
		UpMbps:                round3(upMbps),
		AsymmetryRatio:        round3(downMbps / upMbps),
		MaxSafeUplinkMbps:     round3(upMbps * safeRatio),
		AllowMonolithicMirror: allowMirror,
	}, nil
}

// EstimateTransferSeconds returns wire serialization time in seconds for an SI
// decimal-GB payload (1 GB = 10^9 bytes) over bandwidthMbps (1 Mbps = 10^6 bit/s)
// adjusted by tcpEfficiency in (0, 1].
func EstimateTransferSeconds(sizeGB, bandwidthMbps, tcpEfficiency float64) (float64, error) {
	if !isFiniteNonNeg(sizeGB) {
		return 0, errors.New("size_gb must be finite >= 0")
	}
	if !isFinitePos(bandwidthMbps) {
		return 0, errors.New("bandwidth_mbps must be finite > 0")
	}
	if !isFinitePos(tcpEfficiency) || tcpEfficiency > 1 {
		return 0, errors.New("tcp_efficiency must be finite in (0, 1]")
	}
	return round3((8 * sizeGB * 1000) / (bandwidthMbps * tcpEfficiency)), nil
}

// UpdateEWMA updates an exponentially weighted moving average latency estimate.
// When hasPrev is false, sampleMs seeds the estimate after validation.
func UpdateEWMA(prevMs float64, hasPrev bool, sampleMs, alpha float64) (float64, error) {
	if !isFiniteNonNeg(sampleMs) {
		return 0, errors.New("sample_ms must be finite >= 0")
	}
	if !isFinitePos(alpha) || alpha > 1 {
		return 0, errors.New("alpha must be finite in (0, 1]")
	}
	if !hasPrev {
		return round3(sampleMs), nil
	}
	if !isFiniteNonNeg(prevMs) {
		return 0, errors.New("prev_ms must be finite >= 0")
	}
	return round3(alpha*sampleMs + (1-alpha)*prevMs), nil
}

// CheckQueueStability evaluates Little's Law and M/M/c utilization rho = lambda/(c*mu),
// flagging saturation at the raw (unrounded) knee rho >= 0.8.
func CheckQueueStability(lambda, mu float64, concurrency int) (QueueInfo, error) {
	if !isFiniteNonNeg(lambda) {
		return QueueInfo{}, errors.New("lambda must be finite >= 0")
	}
	if !isFinitePos(mu) {
		return QueueInfo{}, errors.New("mu must be finite > 0")
	}
	if concurrency < 1 {
		return QueueInfo{}, errors.New("concurrency must be >= 1")
	}

	capacityPerSec := float64(concurrency) * mu
	rawRho := lambda / capacityPerSec
	expectedInService := lambda / mu

	return QueueInfo{
		Rho:                round4(rawRho),
		Stable:             rawRho < 1,
		Saturated:          rawRho >= SaturationKnee,
		CapacityPerSec:     round3(capacityPerSec),
		HeadroomPerSec:     round3(math.Max(0, capacityPerSec-lambda)),
		MeanServiceTimeSec: round3(1 / mu),
		ExpectedInService:  round3(expectedInService),
	}, nil
}

// HysteresisAdmit gates background admission with a dual-threshold deadband
// (lowThresh < highThresh) to prevent flapping on noisy links (CCR-1 / CCR-5).
// Boundary rule (fail-safe for foreground UX): when admitting, pauses at
// util >= highThresh; when paused, resumes only once util <= lowThresh.
func HysteresisAdmit(currentlyAdmitting bool, util, lowThresh, highThresh float64) (bool, error) {
	if !isFiniteNonNeg(util) {
		return false, errors.New("util must be finite >= 0")
	}
	if !isFiniteNonNeg(lowThresh) || !isFiniteNonNeg(highThresh) || lowThresh >= highThresh {
		return false, errors.New("thresholds must be finite >= 0 with low_thresh < high_thresh")
	}
	if currentlyAdmitting {
		return util < highThresh, nil
	}
	return util <= lowThresh, nil
}

// PickPowerOfTwo filters out saturated, blocked, pickle-serialized, or invalid
// peers, picks two distinct eligible peers from normalized [0, 1) draws r1 and
// r2, and returns a copy of the peer with lower inFlight + ewmaMs/1000.
// Returns (nil, nil) when no eligible peers exist.
func PickPowerOfTwo(peers []PeerLoad, r1, r2 float64) (*PeerLoad, error) {
	if !isUnitDraw(r1) || !isUnitDraw(r2) {
		return nil, errors.New("r1 and r2 must be finite in [0, 1)")
	}

	eligible := make([]PeerLoad, 0, len(peers))
	for _, p := range peers {
		if isEligiblePeer(p) {
			eligible = append(eligible, p)
		}
	}
	if len(eligible) == 0 {
		return nil, nil
	}
	if len(eligible) == 1 {
		only := eligible[0]
		return &only, nil
	}

	n := len(eligible)
	i := int(math.Floor(r1 * float64(n)))
	if i >= n {
		i = n - 1
	}
	offset := int(math.Floor(r2 * float64(n-1)))
	if offset >= n-1 {
		offset = n - 2
	}
	j := offset
	if offset >= i {
		j = offset + 1
	}

	first := eligible[i]
	second := eligible[j]
	winner := first
	if effectiveLoad(second) < effectiveLoad(first) {
		winner = second
	}
	return &winner, nil
}

func isEligiblePeer(p PeerLoad) bool {
	if p.Saturated || p.Blocked || p.Pickle {
		return false
	}
	if p.Status == "saturated" || p.Status == "blocked" {
		return false
	}
	if p.SerializationSafety == "pickle" {
		return false
	}
	return isFiniteNonNeg(p.InFlight) && isFiniteNonNeg(p.EWMAMs)
}

func effectiveLoad(p PeerLoad) float64 {
	return p.InFlight + p.EWMAMs/1000.0
}

func isFinitePos(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v > 0
}

func isFiniteNonNeg(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0
}

func isUnitDraw(v float64) bool {
	return isFiniteNonNeg(v) && v < 1
}

func round3(v float64) float64 {
	return math.Round(v*1000) / 1000
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}

// AIMDStep updates a token-bucket pacing rate (Mbps) using delay-triggered
// additive-increase / multiplicative-decrease (Whitepaper v3/v5 §2.10).
func AIMDStep(currentRateMbps, minRateMbps, maxRateMbps, rttDeltaMs, rttThresholdMs, addStepMbps, beta float64, packetLoss bool) (float64, error) {
	if !isFinitePos(currentRateMbps) || !isFinitePos(minRateMbps) || !isFinitePos(maxRateMbps) || minRateMbps > maxRateMbps {
		return 0, errors.New("rate bounds must be finite > 0 with min <= max")
	}
	if !isFiniteNonNeg(rttDeltaMs) || !isFiniteNonNeg(rttThresholdMs) || !isFinitePos(addStepMbps) || !isFinitePos(beta) || beta >= 1 {
		return 0, errors.New("invalid AIMD control parameters")
	}
	if packetLoss || rttDeltaMs > rttThresholdMs {
		next := currentRateMbps * beta
		if next < minRateMbps {
			next = minRateMbps
		}
		return round3(next), nil
	}
	next := currentRateMbps + addStepMbps
	if next > maxRateMbps {
		next = maxRateMbps
	}
	return round3(next), nil
}

// RetryStormAmplification returns total load multiplier (1 - p^(m+1))/(1 - p)
// for failure probability p in [0, 1) and maxRetries m >= 0 (§2.15).
func RetryStormAmplification(failProb float64, maxRetries int) (float64, error) {
	if !isFiniteNonNeg(failProb) || failProb >= 1 || maxRetries < 0 || maxRetries > 32 {
		return 0, errors.New("fail_prob must be in [0, 1) and max_retries in 0..32")
	}
	if failProb == 0 {
		return 1, nil
	}
	return round4((1 - math.Pow(failProb, float64(maxRetries+1))) / (1 - failProb)), nil
}

// MonthlyCapAllowanceGB computes daily safe byte budget for an ISP cap (e.g.,
// 1,200 GB/mo * 10% share / 30 days = 4.0 GB/day; default 0 for metered opt-out).
func MonthlyCapAllowanceGB(monthlyCapGB, optInFraction float64, daysInMonth int) (float64, error) {
	if !isFiniteNonNeg(monthlyCapGB) || !isFiniteNonNeg(optInFraction) || optInFraction > 1 || daysInMonth < 28 || daysInMonth > 31 {
		return 0, errors.New("invalid monthly cap parameters")
	}
	return round3((monthlyCapGB * optInFraction) / float64(daysInMonth)), nil
}

// WeightedHRWScore computes weighted Rendezvous (HRW) score -weight / ln(u)
// for uniform hash draw u in (0, 1) so higher-capacity peers hold proportionally
// larger shard slices with O(1/N) churn relocation (§2.15).
func WeightedHRWScore(weight, uniformHashDraw float64) (float64, error) {
	if !isFinitePos(weight) || !isFinitePos(uniformHashDraw) || uniformHashDraw >= 1 {
		return 0, errors.New("weight must be > 0 and uniform_hash_draw in (0, 1)")
	}
	return round4(-weight / math.Log(uniformHashDraw)), nil
}
