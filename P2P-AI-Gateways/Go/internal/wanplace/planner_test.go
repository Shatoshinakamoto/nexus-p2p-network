package wanplace

import (
	"math"
	"testing"
)

func TestEvaluateAndRankViable(t *testing.T) {
	lim := DefaultLimits()
	lan := LinkMetrics{PeerID: "peer-lan", Measured: true, BandwidthMbps: 900, RTTMS: 1.5, JitterMS: 0.3, PacketLossPct: 0.0}
	okWan := LinkMetrics{PeerID: "peer-wan-ok", Measured: true, BandwidthMbps: 100, RTTMS: 45, JitterMS: 8, PacketLossPct: 0.2}
	badLoss := LinkMetrics{PeerID: "peer-loss", Measured: true, BandwidthMbps: 200, RTTMS: 10, JitterMS: 1, PacketLossPct: 3.5}
	badRTT := LinkMetrics{PeerID: "peer-rtt", Measured: true, BandwidthMbps: 200, RTTMS: 180, JitterMS: 2, PacketLossPct: 0.0}
	unmeasured := LinkMetrics{PeerID: "peer-unknown", Measured: false, BandwidthMbps: 1000, RTTMS: 0.5}
	nanLink := LinkMetrics{PeerID: "peer-nan", Measured: true, BandwidthMbps: math.NaN(), RTTMS: 1}

	if d := Evaluate(unmeasured, lim); d.Viable || d.Reason != "unmeasured_link" {
		t.Fatalf("unmeasured link must fail closed, got %+v", d)
	}
	if d := Evaluate(nanLink, lim); d.Viable || d.Reason != "invalid_metrics" {
		t.Fatalf("NaN link must fail closed, got %+v", d)
	}
	if d := Evaluate(badLoss, lim); d.Viable || d.Reason != "loss_too_high" {
		t.Fatalf("high-loss link must be refused, got %+v", d)
	}
	if d := Evaluate(badRTT, lim); d.Viable || d.Reason != "rtt_too_high" {
		t.Fatalf("high-RTT link must be refused, got %+v", d)
	}

	ranked := RankViable([]LinkMetrics{okWan, badLoss, unmeasured, lan, badRTT}, lim)
	if len(ranked) != 2 || ranked[0].PeerID != "peer-lan" || ranked[1].PeerID != "peer-wan-ok" {
		t.Fatalf("unexpected viable ranking: %+v", ranked)
	}
	if ranked[0].EstimatedStepMS >= ranked[1].EstimatedStepMS {
		t.Fatalf("LAN step estimate must beat WAN: %+v", ranked)
	}
}
