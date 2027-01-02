// Package wanplace evaluates measured peer-to-peer link telemetry (bandwidth,
// RTT, jitter, packet loss) before permitting multi-stage shard placement across
// links (`NEXT_TODO.md:400`).
//
// Security & honesty controls:
//   - Never assume WAN viability without measurements (fail closed on missing
//     or non-finite telemetry, CWE-20).
//   - Rejects placements whose estimated per-step transfer + RTT + jitter + loss
//     exceeds the caller's latency budget or reliability ceiling.
//
// Dependencies: Go standard library only.
package wanplace

import (
	"math"
	"sort"
)

// LinkMetrics holds empirically measured peer-to-peer link stats.
type LinkMetrics struct {
	PeerID        string
	BandwidthMbps float64
	RTTMS         float64
	JitterMS      float64
	PacketLossPct float64 // 0..100
	Measured      bool
}

// Limits defines hard acceptance gates for cross-link pipeline stages.
type Limits struct {
	MaxRTTMS          float64
	MaxJitterMS       float64
	MaxPacketLossPct  float64
	MinBandwidthMbps  float64
	MaxStepTransferMS float64
	ActivationBytes   int64
}

// DefaultLimits returns conservative defaults matching LAN/fast-WAN viability.
func DefaultLimits() Limits {
	return Limits{
		MaxRTTMS:          80.0,
		MaxJitterMS:       20.0,
		MaxPacketLossPct:  1.0,
		MinBandwidthMbps:  25.0,
		MaxStepTransferMS: 250.0,
		ActivationBytes:   512 * 1024, // 512 KiB activation tensor step
	}
}

// Decision records whether a link is viable, its estimated step delay, and any
// fixed refusal code.
type Decision struct {
	PeerID          string
	Viable          bool
	Reason          string
	EstimatedStepMS float64
}

func finiteNonNeg(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0
}

// Evaluate checks one measured link against Limits and returns a fail-closed
// Decision with deterministic estimated step latency in milliseconds.
func Evaluate(m LinkMetrics, lim Limits) Decision {
	if m.PeerID == "" {
		return Decision{Viable: false, Reason: "missing_peer_id"}
	}
	// SECURITY: refuse unmeasured or malformed telemetry (never assume WAN viability).
	if !m.Measured {
		return Decision{PeerID: m.PeerID, Viable: false, Reason: "unmeasured_link"}
	}
	if !finiteNonNeg(m.BandwidthMbps) || !finiteNonNeg(m.RTTMS) || !finiteNonNeg(m.JitterMS) || !finiteNonNeg(m.PacketLossPct) {
		return Decision{PeerID: m.PeerID, Viable: false, Reason: "invalid_metrics"}
	}
	if m.PacketLossPct > 100.0 || lim.ActivationBytes <= 0 {
		return Decision{PeerID: m.PeerID, Viable: false, Reason: "invalid_metrics"}
	}
	if m.BandwidthMbps < lim.MinBandwidthMbps || m.BandwidthMbps <= 0 {
		return Decision{PeerID: m.PeerID, Viable: false, Reason: "bandwidth_too_low"}
	}
	if m.RTTMS > lim.MaxRTTMS {
		return Decision{PeerID: m.PeerID, Viable: false, Reason: "rtt_too_high"}
	}
	if m.JitterMS > lim.MaxJitterMS {
		return Decision{PeerID: m.PeerID, Viable: false, Reason: "jitter_too_high"}
	}
	if m.PacketLossPct > lim.MaxPacketLossPct {
		return Decision{PeerID: m.PeerID, Viable: false, Reason: "loss_too_high"}
	}
	bits := float64(lim.ActivationBytes) * 8.0
	txMS := bits / (m.BandwidthMbps * 1000.0) // Mbps -> bits/ms = * 1000
	lossPenalty := 1.0 / (1.0 - m.PacketLossPct/100.0)
	estMS := (txMS + m.RTTMS + m.JitterMS) * lossPenalty
	if math.IsNaN(estMS) || math.IsInf(estMS, 0) || estMS > lim.MaxStepTransferMS {
		return Decision{PeerID: m.PeerID, Viable: false, Reason: "step_budget_exceeded", EstimatedStepMS: estMS}
	}
	return Decision{PeerID: m.PeerID, Viable: true, Reason: "ok", EstimatedStepMS: estMS}
}

// RankViable evaluates all links, filters to viable ones, and sorts by lowest
// EstimatedStepMS then PeerID ascending.
func RankViable(links []LinkMetrics, lim Limits) []Decision {
	out := make([]Decision, 0, len(links))
	for _, l := range links {
		d := Evaluate(l, lim)
		if d.Viable {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].EstimatedStepMS != out[j].EstimatedStepMS {
			return out[i].EstimatedStepMS < out[j].EstimatedStepMS
		}
		return out[i].PeerID < out[j].PeerID
	})
	return out
}
