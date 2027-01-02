// =============================================================================
// File: P2P-AI-Gateways/Go/internal/rsmath/rsmath.go
// Purpose: Black-Hole Whitepaper v2 pure analytical calculators:
//   - Reed-Solomon RS(k, m) erasure-coded network storage vs. 3x vs. monolithic
//   - CPU/PU roofline effective throughput & decode tok/s ceiling
//   - Energy-per-token (J/tok) estimator for CCR-5 idle-friendly scheduling
// Security: CWE-20 (strict finite positive bounds), zero I/O or network calls.
// =============================================================================

package rsmath

import (
	"errors"
	"math"
)

type StoragePlan struct {
	LogicalGB             float64 `json:"logical_gb"`
	RSNetworkGB           float64 `json:"rs_network_gb"`
	Repl3NetworkGB        float64 `json:"repl3_network_gb"`
	RSOverheadFactor      float64 `json:"rs_overhead_factor"`
	RSGBPerPeer           float64 `json:"rs_gb_per_peer"`
	ReductionVsMonolithic float64 `json:"reduction_vs_monolithic,omitempty"`
}

func EstimateRSStorage(logicalGB, monolithicGB float64, dataShards, parityShards, peerCount int) (StoragePlan, error) {
	if math.IsNaN(logicalGB) || math.IsInf(logicalGB, 0) || logicalGB <= 0 {
		return StoragePlan{}, errors.New("logical_gb must be finite > 0")
	}
	if dataShards < 1 || dataShards > 64 || parityShards < 0 || parityShards > 64 || peerCount < 1 {
		return StoragePlan{}, errors.New("data_shards in 1..64, parity_shards in 0..64, peer_count >= 1")
	}
	factor := float64(dataShards+parityShards) / float64(dataShards)
	rsNet := logicalGB * factor
	red := 0.0
	if !math.IsNaN(monolithicGB) && !math.IsInf(monolithicGB, 0) && monolithicGB > 0 {
		red = monolithicGB / rsNet
	}
	return StoragePlan{
		LogicalGB:             logicalGB,
		RSNetworkGB:           rsNet,
		Repl3NetworkGB:        logicalGB * 3.0,
		RSOverheadFactor:      factor,
		RSGBPerPeer:           rsNet / float64(peerCount),
		ReductionVsMonolithic: red,
	}, nil
}

type RooflineResult struct {
	RidgeIntensity    float64 `json:"ridge_intensity"`
	EffectiveGflops   float64 `json:"effective_gflops"`
	Bottleneck        string  `json:"bottleneck"`
	DecodeTokSCeiling float64 `json:"decode_tok_s_ceiling"`
}

func EvaluateRoofline(peakGflops, memBandwidthGBs, arithmeticIntensity, activeBytesGB float64) (RooflineResult, error) {
	for _, v := range []float64{peakGflops, memBandwidthGBs, arithmeticIntensity, activeBytesGB} {
		if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
			return RooflineResult{}, errors.New("all roofline inputs must be finite > 0")
		}
	}
	memBound := arithmeticIntensity * memBandwidthGBs
	eff := math.Min(peakGflops, memBound)
	bneck := "compute"
	if memBound < peakGflops {
		bneck = "memory_bandwidth"
	}
	return RooflineResult{
		RidgeIntensity:    peakGflops / memBandwidthGBs,
		EffectiveGflops:   eff,
		Bottleneck:        bneck,
		DecodeTokSCeiling: memBandwidthGBs / activeBytesGB,
	}, nil
}

func EnergyPerToken(pue, totalWatts, tokensPerSec float64) (float64, error) {
	if math.IsNaN(pue) || math.IsInf(pue, 0) || pue < 1.0 || pue > 5.0 {
		return 0, errors.New("pue must be finite in [1.0, 5.0]")
	}
	if math.IsNaN(totalWatts) || math.IsInf(totalWatts, 0) || totalWatts < 0 {
		return 0, errors.New("total_watts must be finite >= 0")
	}
	if math.IsNaN(tokensPerSec) || math.IsInf(tokensPerSec, 0) || tokensPerSec <= 0 {
		return 0, errors.New("tokens_per_sec must be finite > 0")
	}
	return (pue * totalWatts) / tokensPerSec, nil
}

// BatchKVIntensity computes batch-amortized arithmetic intensity I(B, T) in
// FLOP/byte including hot resident KV cache bytes (Whitepaper v5.0 §2.14).
func BatchKVIntensity(activeParamsB, weightBytesPerParam float64, batchSize int, hotKVBytesPerSeqGB float64) (float64, error) {
	if !finitePos(activeParamsB) || !finitePos(weightBytesPerParam) || batchSize < 1 || !finiteNonNeg(hotKVBytesPerSeqGB) {
		return 0, errors.New("invalid I(B,T) inputs: active_params_b > 0, weight_bytes_per_param > 0, batch_size >= 1, hot_kv_bytes_per_seq_gb >= 0")
	}
	weightGB := activeParamsB * weightBytesPerParam
	totalBytesGB := weightGB + float64(batchSize)*hotKVBytesPerSeqGB
	if !finitePos(totalBytesGB) {
		return 0, errors.New("computed total bytes overflowed finite bounds")
	}
	intensity := (2.0 * float64(batchSize) * activeParamsB) / totalBytesGB
	if !finitePos(intensity) {
		return 0, errors.New("computed intensity overflowed finite bounds")
	}
	return intensity, nil
}

// MTTDLResult reports independent permanent-loss reliability for an RS(k, m) model.
type MTTDLResult struct {
	StripeMTTDLDays float64 `json:"stripe_mttdl_days"`
	ModelMTTDLDays  float64 `json:"model_mttdl_days"`
	ModelMTTDLYears float64 `json:"model_mttdl_years"`
	MeetsYearFloor  bool    `json:"meets_year_floor"`
}

// EstimateMTTDL computes the Patterson-Gibson-Katz independent-failure MTTDL
// approximation for RS(k, m) across numStripes independent stripes (§2.15).
// Correlated/common-mode outages are NOT captured and require M_origin >= 2.
func EstimateMTTDL(dataShards, parityShards int, mttfDays, mttrDays float64, numStripes int) (MTTDLResult, error) {
	if dataShards < 1 || dataShards > 64 || parityShards < 1 || parityShards > 64 {
		return MTTDLResult{}, errors.New("data_shards and parity_shards must be in 1..64")
	}
	if !finitePos(mttfDays) || !finitePos(mttrDays) || numStripes < 1 {
		return MTTDLResult{}, errors.New("mttf_days > 0, mttr_days > 0, and num_stripes >= 1 required")
	}
	n := dataShards + parityShards
	binom := 1.0
	for i := 1; i <= parityShards; i++ {
		binom = binom * float64(n-i) / float64(i)
	}
	// Compute MTTF * (MTTF / MTTR)^m / (n * binom) to reduce overflow risk.
	ratio := mttfDays / mttrDays
	stripeDays := (mttfDays / (float64(n) * binom)) * math.Pow(ratio, float64(parityShards))
	if !finitePos(stripeDays) {
		return MTTDLResult{}, errors.New("mttdl overflowed finite bounds")
	}
	modelDays := stripeDays / float64(numStripes)
	modelYears := modelDays / 365.25
	return MTTDLResult{
		StripeMTTDLDays: stripeDays,
		ModelMTTDLDays:  modelDays,
		ModelMTTDLYears: modelYears,
		MeetsYearFloor:  modelYears >= 10.0,
	}, nil
}

// StockFlowBudget separates static storage stock (GB) from daily network flow
// (GB/day) and evaluates horizon-consistent cumulative bytes (v5.0 §2.15).
type StockFlowBudget struct {
	RSNetworkGB         float64 `json:"rs_network_gb"`
	OriginStorageGB     float64 `json:"origin_storage_gb"`
	StaticMetaGB        float64 `json:"static_meta_gb"`
	BoundedLedgerGB     float64 `json:"bounded_ledger_gb"`
	StockGB             float64 `json:"stock_gb"`
	DailyRepairGB       float64 `json:"daily_repair_gb"`
	DailyControlPlaneGB float64 `json:"daily_control_plane_gb"`
	FlowGBPerDay        float64 `json:"flow_gb_per_day"`
	CumulativeGB        float64 `json:"cumulative_gb"`
	MonolithicStockGB   float64 `json:"monolithic_stock_gb"`
	IsNetStockWin       bool    `json:"is_net_stock_win"`
}

// EstimateStockFlow computes dimensionally sound stock (GB) and flow (GB/day)
// costs with P2PB1 32 B/chunk default framing, repair amplification alpha_rep,
// canonical origins, and epoch-bounded append-only ledger growth.
func EstimateStockFlow(
	modelSizeGB float64,
	peerCount int,
	dataShards, parityShards int,
	originCopies int,
	chunkSizeMB float64,
	aeadOverheadBytes int,
	dailyChurnRate float64,
	repairAlpha float64,
	heartbeatBytesPerPeerDay float64,
	ledgerGBPerPeerDay float64,
	epochDays float64,
	horizonDays float64,
	globalIndexGB float64,
) (StockFlowBudget, error) {
	if !finitePos(modelSizeGB) || peerCount < 1 || dataShards < 1 || dataShards > 64 || parityShards < 0 || parityShards > 64 {
		return StockFlowBudget{}, errors.New("invalid model/peer/RS parameters")
	}
	if originCopies < 0 || !finitePos(chunkSizeMB) || aeadOverheadBytes < 0 {
		return StockFlowBudget{}, errors.New("invalid origin/chunk/aead parameters")
	}
	if !finiteNonNeg(dailyChurnRate) || dailyChurnRate > 1 || !finitePos(repairAlpha) {
		return StockFlowBudget{}, errors.New("daily_churn_rate must be in [0,1] and repair_alpha > 0")
	}
	if !finiteNonNeg(heartbeatBytesPerPeerDay) || !finiteNonNeg(ledgerGBPerPeerDay) || !finiteNonNeg(epochDays) || !finiteNonNeg(horizonDays) || !finiteNonNeg(globalIndexGB) {
		return StockFlowBudget{}, errors.New("control/ledger/epoch/horizon/index values must be finite >= 0")
	}
	rsNet := modelSizeGB * (float64(dataShards+parityShards) / float64(dataShards))
	originGB := float64(originCopies) * modelSizeGB
	chunks := math.Max(1, math.Ceil((rsNet*1e9)/(chunkSizeMB*1e6)))
	aeadGB := (chunks * float64(aeadOverheadBytes)) / 1e9
	merkleTreeGB := (2.0 * chunks * 32.0) / 1e9
	staticMetaGB := aeadGB + merkleTreeGB + globalIndexGB
	ledgerDays := math.Min(horizonDays, epochDays)
	boundedLedgerGB := ledgerDays * float64(peerCount) * ledgerGBPerPeerDay
	stockGB := rsNet + originGB + staticMetaGB + boundedLedgerGB
	dailyRepairGB := repairAlpha * dailyChurnRate * rsNet
	dailyCtrlGB := (float64(peerCount) * heartbeatBytesPerPeerDay) / 1e9
	flowGB := dailyRepairGB + dailyCtrlGB
	cumulativeGB := stockGB + horizonDays*flowGB
	monoStockGB := float64(peerCount) * modelSizeGB
	if !finiteNonNeg(stockGB) || !finiteNonNeg(flowGB) || !finiteNonNeg(cumulativeGB) || !finiteNonNeg(monoStockGB) {
		return StockFlowBudget{}, errors.New("stock/flow budget overflowed finite bounds")
	}
	return StockFlowBudget{
		RSNetworkGB:         rsNet,
		OriginStorageGB:     originGB,
		StaticMetaGB:        staticMetaGB,
		BoundedLedgerGB:     boundedLedgerGB,
		StockGB:             stockGB,
		DailyRepairGB:       dailyRepairGB,
		DailyControlPlaneGB: dailyCtrlGB,
		FlowGBPerDay:        flowGB,
		CumulativeGB:        cumulativeGB,
		MonolithicStockGB:   monoStockGB,
		IsNetStockWin:       stockGB < monoStockGB,
	}, nil
}

func finitePos(v float64) bool    { return !math.IsNaN(v) && !math.IsInf(v, 0) && v > 0 }
func finiteNonNeg(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 }
