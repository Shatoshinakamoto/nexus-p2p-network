// =============================================================================
// File: P2P-AI-Gateways/Go/internal/physicstelem/telemetry.go
// Purpose: NXH-PROD-03/04 Black-Hole v7.1 & 4-Corner Square Gate physics
//          telemetry evaluator: M/G/1 utilization & Pollaczek-Khinchine queue
//          wait (default c_s^2 = 5.06), 429 Retry-After load shedding at
//          rho >= 0.8, HHI provider concentration check, stock [GB] vs flow
//          [GB/day] accounting, overflow-safe 4-bucket KV memory sum (weights,
//          ssm, hot_kv, cold_ssd), FLM-05 1024 MiB OS RAM floor, NVMe 16 GiB
//          write-buffer floor, and Dory 2.0 homogeneous k-pool batching guard.
//
// Capability contract:
//   - needs: none (Go standard library only)
//   - fails: ErrInvalidInput, ErrLimitExceeded, ErrOverflow, ErrInvalidEnvelope,
//            ErrInvalidUnit
//   - provide: PhysicsTelemetrySchemaV1, DefaultMG1Cs2, RhoLoadShedThreshold,
//              MinFreeOSRAMMiB, MinNVMeWriteBufferGiB, DefaultMaxHHI,
//              KVBuckets, TelemetryInput, TelemetryEvaluation,
//              EvaluateMG1Wait, ComputeHHI, CheckKPoolHomogeneous,
//              ValidateStockFlowUnits, Evaluate, UnmarshalTelemetryInput,
//              WriteLoadShedHeaders
//
// Security:
//   - CWE-20: rejects NaN/Inf/negative metrics, unknown JSON fields, trailing
//     tokens, and confused stock/flow unit strings fail-closed.
//   - CWE-190: overflow-safe uint64 4-bucket KV sum via math/bits.Add64.
//   - CWE-400: hard caps on batch loop counts (1024), provider shares (256),
//     and JSON envelope size (32 KiB); Retry-After bounded to 1..=60 s.
// =============================================================================

package physicstelem

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"net/http"
	"strconv"
)

const (
	// PhysicsTelemetrySchemaV1 is the canonical cross-language telemetry schema.
	PhysicsTelemetrySchemaV1 = "nexus.physics_telemetry.v1"
	// DefaultMG1Cs2 is the Black-Hole v7.1 heavy-tail service-time squared CV.
	DefaultMG1Cs2 = 5.06
	// RhoLoadShedThreshold triggers HTTP 429 Retry-After shedding at rho >= 0.8.
	RhoLoadShedThreshold = 0.8
	// MinFreeOSRAMMiB is the FLM-05 1 GiB free OS RAM floor.
	MinFreeOSRAMMiB uint64 = 1024
	// MinNVMeWriteBufferGiB is the DRV-13 16 GiB NVMe write-buffer floor.
	MinNVMeWriteBufferGiB uint64 = 16
	// DefaultMaxHHI is the DOJ/FTC normalized high-concentration threshold (2500 / 10000).
	DefaultMaxHHI = 0.25
	// MaxBatchLoops bounds Dory 2.0 k-pool batch inspection size (CWE-400).
	MaxBatchLoops = 1024
	// MaxProviderShares bounds provider share vector length for HHI (CWE-400).
	MaxProviderShares = 256
	// MaxRetryAfterSecs caps emitted HTTP Retry-After backoff seconds.
	MaxRetryAfterSecs = 60
	// MaxTelemetryBytes caps strict JSON telemetry payloads (CWE-400).
	MaxTelemetryBytes = 32 * 1024
)

var (
	// ErrInvalidInput indicates malformed, negative, NaN, or infinite numeric input.
	ErrInvalidInput = errors.New("physicstelem: invalid input")
	// ErrLimitExceeded indicates a batch, provider list, or payload cap was exceeded.
	ErrLimitExceeded = errors.New("physicstelem: limit exceeded")
	// ErrOverflow indicates unsigned 64-bit KV bucket summation overflow (CWE-190).
	ErrOverflow = errors.New("physicstelem: kv bucket byte overflow")
	// ErrInvalidEnvelope indicates schema mismatch or strict JSON decode failure.
	ErrInvalidEnvelope = errors.New("physicstelem: invalid nexus.physics_telemetry.v1 envelope")
	// ErrInvalidUnit indicates confused or unsupported stock [GB] / flow [GB/day] units.
	ErrInvalidUnit = errors.New("physicstelem: invalid stock/flow unit")
)

// KVBuckets reports all 4 honest KV memory buckets in bytes (HKV/issues/1).
type KVBuckets struct {
	Weights uint64 `json:"weights"`
	SSM     uint64 `json:"ssm"`
	HotKV   uint64 `json:"hot_kv"`
	ColdSSD uint64 `json:"cold_ssd"`
}

// TotalBytes returns the overflow-checked sum of all 4 KV buckets (CWE-190).
func (b KVBuckets) TotalBytes() (uint64, error) {
	sum, c1 := bits.Add64(b.Weights, b.SSM, 0)
	sum, c2 := bits.Add64(sum, b.HotKV, 0)
	sum, c3 := bits.Add64(sum, b.ColdSSD, 0)
	if c1 != 0 || c2 != 0 || c3 != 0 {
		return 0, ErrOverflow
	}
	return sum, nil
}

// TelemetryInput captures one Black-Hole v7.1 & 4-Corner Square Gate sample.
type TelemetryInput struct {
	Schema            string    `json:"schema,omitempty"`
	UtilizationRho    float64   `json:"utilization_rho"`
	Cs2               *float64  `json:"cs2,omitempty"`
	MeanServiceMs     *float64  `json:"mean_service_ms,omitempty"`
	FreeOSRAMMiB      uint64    `json:"free_os_ram_mib"`
	NVMeFreeGiB       uint64    `json:"nvme_free_gib"`
	LoopCountsInBatch []uint32  `json:"loop_counts_in_batch"`
	KVBucketsBytes    KVBuckets `json:"kv_buckets_bytes"`
	ProviderShares    []float64 `json:"provider_shares,omitempty"`
	StockGB           *float64  `json:"stock_gb,omitempty"`
	StockUnit         string    `json:"stock_unit,omitempty"`
	FlowInGBPerDay    *float64  `json:"flow_in_gb_per_day,omitempty"`
	FlowOutGBPerDay   *float64  `json:"flow_out_gb_per_day,omitempty"`
	FlowUnit          string    `json:"flow_unit,omitempty"`
}

// TelemetryEvaluation is the deterministic admission & physics telemetry output.
type TelemetryEvaluation struct {
	Schema           string   `json:"schema"`
	UtilizationRho   float64  `json:"utilization_rho"`
	Cs2              float64  `json:"cs2"`
	QueueWaitFactor  *float64 `json:"queue_wait_factor,omitempty"`
	QueueWaitMs      *float64 `json:"queue_wait_ms,omitempty"`
	Saturated        bool     `json:"saturated"`
	LoadShed429      bool     `json:"load_shed_429"`
	RetryAfterSecs   int      `json:"retry_after_secs"`
	HHI              float64  `json:"hhi"`
	HHIConcentrated  bool     `json:"hhi_concentrated"`
	TotalKVBytes     uint64   `json:"total_kv_bytes"`
	FLM05Paused      bool     `json:"flm05_paused"`
	NVMeThrottle     bool     `json:"nvme_throttle"`
	KPoolHomogeneous bool     `json:"k_pool_homogeneous"`
	PoolK            uint32   `json:"pool_k"`
	NetFlowGBPerDay  *float64 `json:"net_flow_gb_per_day,omitempty"`
	Admitted         bool     `json:"admitted"`
	AlertReasons     []string `json:"alert_reasons"`
}

func isFiniteNonNeg(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0
}

// ValidateStockFlowUnits enforces strict separation between stock [GB] and flow [GB/day].
func ValidateStockFlowUnits(stockUnit, flowUnit string) error {
	if stockUnit != "" && stockUnit != "GB" {
		return fmt.Errorf("%w: stock_unit must be %q, got %q", ErrInvalidUnit, "GB", stockUnit)
	}
	if flowUnit != "" && flowUnit != "GB/day" {
		return fmt.Errorf("%w: flow_unit must be %q, got %q", ErrInvalidUnit, "GB/day", flowUnit)
	}
	return nil
}

// EvaluateMG1Wait computes the Pollaczek-Khinchine queue wait factor
// W_q / E[S] = rho * (1 + c_s^2) / (2 * (1 - rho)) and overload shed state.
// When rho >= 1.0, saturated is true and wait pointers are nil so JSON encoding
// never emits non-finite numbers.
func EvaluateMG1Wait(rho, cs2, meanServiceMs float64) (factor, waitMs *float64, saturated, shed429 bool, retryAfterSecs int, err error) {
	if !isFiniteNonNeg(rho) || !isFiniteNonNeg(cs2) || !isFiniteNonNeg(meanServiceMs) {
		return nil, nil, false, false, 0, fmt.Errorf("%w: rho, cs2, and mean_service_ms must be finite and >= 0", ErrInvalidInput)
	}
	shed429 = rho >= RhoLoadShedThreshold
	if shed429 {
		// Deterministic backoff ramp from 1 s at rho=0.80 up to 60 s at rho>=1.0.
		if rho >= 1.0 {
			retryAfterSecs = MaxRetryAfterSecs
		} else {
			raw := int(math.Ceil(1.0 + (rho-RhoLoadShedThreshold)*50.0))
			if raw < 1 {
				raw = 1
			}
			if raw > MaxRetryAfterSecs {
				raw = MaxRetryAfterSecs
			}
			retryAfterSecs = raw
		}
	}
	if rho >= 1.0 {
		return nil, nil, true, true, retryAfterSecs, nil
	}
	f := (rho * (1.0 + cs2)) / (2.0 * (1.0 - rho))
	factor = &f
	if meanServiceMs > 0 {
		w := f * meanServiceMs
		waitMs = &w
	}
	return factor, waitMs, false, shed429, retryAfterSecs, nil
}

// ComputeHHI computes the normalized Herfindahl-Hirschman Index in [0, 1] over
// non-negative provider share weights. Returns 0, false for empty input.
func ComputeHHI(shares []float64) (float64, bool, error) {
	if len(shares) == 0 {
		return 0, false, nil
	}
	if len(shares) > MaxProviderShares {
		return 0, false, fmt.Errorf("%w: provider_shares length %d exceeds %d cap", ErrLimitExceeded, len(shares), MaxProviderShares)
	}
	var total float64
	for _, s := range shares {
		if !isFiniteNonNeg(s) {
			return 0, false, fmt.Errorf("%w: provider share must be finite and >= 0", ErrInvalidInput)
		}
		total += s
	}
	if total <= 0 || math.IsInf(total, 0) || math.IsNaN(total) {
		return 0, false, fmt.Errorf("%w: provider shares sum must be finite and > 0", ErrInvalidInput)
	}
	var hhi float64
	for _, s := range shares {
		p := s / total
		hhi += p * p
	}
	return hhi, hhi > DefaultMaxHHI, nil
}

// CheckKPoolHomogeneous enforces Dory 2.0 homogeneous loop-count batching so
// divergent loop depths never stall inside the same GPU/CPU batch (173->67 tok/s cliff).
func CheckKPoolHomogeneous(loopCounts []uint32) (bool, uint32, error) {
	if len(loopCounts) > MaxBatchLoops {
		return false, 0, fmt.Errorf("%w: loop_counts_in_batch %d exceeds %d cap", ErrLimitExceeded, len(loopCounts), MaxBatchLoops)
	}
	if len(loopCounts) == 0 {
		return true, 0, nil
	}
	first := loopCounts[0]
	if first == 0 {
		return false, 0, fmt.Errorf("%w: loop count must be >= 1", ErrInvalidInput)
	}
	for i := 1; i < len(loopCounts); i++ {
		if loopCounts[i] == 0 {
			return false, 0, fmt.Errorf("%w: loop count must be >= 1", ErrInvalidInput)
		}
		if loopCounts[i] != first {
			return false, 0, nil
		}
	}
	return true, first, nil
}

// Evaluate runs all Black-Hole v7.1 and 4-Corner Square Gate checks on input.
func Evaluate(in TelemetryInput) (TelemetryEvaluation, error) {
	if in.Schema != "" && in.Schema != PhysicsTelemetrySchemaV1 {
		return TelemetryEvaluation{}, fmt.Errorf("%w: schema must be %q", ErrInvalidEnvelope, PhysicsTelemetrySchemaV1)
	}
	cs2 := DefaultMG1Cs2
	if in.Cs2 != nil {
		cs2 = *in.Cs2
	}
	meanSvc := 0.0
	if in.MeanServiceMs != nil {
		meanSvc = *in.MeanServiceMs
	}
	waitFactor, waitMs, saturated, shed429, retryAfter, err := EvaluateMG1Wait(in.UtilizationRho, cs2, meanSvc)
	if err != nil {
		return TelemetryEvaluation{}, err
	}

	totalKV, err := in.KVBucketsBytes.TotalBytes()
	if err != nil {
		return TelemetryEvaluation{}, err
	}

	hhi, hhiConcentrated, err := ComputeHHI(in.ProviderShares)
	if err != nil {
		return TelemetryEvaluation{}, err
	}

	homogeneous, poolK, err := CheckKPoolHomogeneous(in.LoopCountsInBatch)
	if err != nil {
		return TelemetryEvaluation{}, err
	}

	if err := ValidateStockFlowUnits(in.StockUnit, in.FlowUnit); err != nil {
		return TelemetryEvaluation{}, err
	}
	if in.StockGB != nil && !isFiniteNonNeg(*in.StockGB) {
		return TelemetryEvaluation{}, fmt.Errorf("%w: stock_gb must be finite and >= 0", ErrInvalidInput)
	}
	var netFlow *float64
	if in.FlowInGBPerDay != nil || in.FlowOutGBPerDay != nil {
		var flowIn, flowOut float64
		if in.FlowInGBPerDay != nil {
			if !isFiniteNonNeg(*in.FlowInGBPerDay) {
				return TelemetryEvaluation{}, fmt.Errorf("%w: flow_in_gb_per_day must be finite and >= 0", ErrInvalidInput)
			}
			flowIn = *in.FlowInGBPerDay
		}
		if in.FlowOutGBPerDay != nil {
			if !isFiniteNonNeg(*in.FlowOutGBPerDay) {
				return TelemetryEvaluation{}, fmt.Errorf("%w: flow_out_gb_per_day must be finite and >= 0", ErrInvalidInput)
			}
			flowOut = *in.FlowOutGBPerDay
		}
		nf := flowIn - flowOut
		netFlow = &nf
	}

	flm05Paused := in.FreeOSRAMMiB < MinFreeOSRAMMiB
	nvmeThrottle := in.NVMeFreeGiB < MinNVMeWriteBufferGiB

	alerts := []string{}
	if shed429 {
		alerts = append(alerts, "mg1_load_shed_429")
	}
	if flm05Paused {
		alerts = append(alerts, "flm05_ram_floor_breach")
	}
	if nvmeThrottle {
		alerts = append(alerts, "nvme_buffer_below_16gib")
	}
	if !homogeneous {
		alerts = append(alerts, "dory2_mixed_k_pool_rejected")
	}
	if hhiConcentrated {
		alerts = append(alerts, "hhi_provider_concentration_alert")
	}

	admitted := !shed429 && !flm05Paused && !nvmeThrottle && homogeneous

	return TelemetryEvaluation{
		Schema:           PhysicsTelemetrySchemaV1,
		UtilizationRho:   in.UtilizationRho,
		Cs2:              cs2,
		QueueWaitFactor:  waitFactor,
		QueueWaitMs:      waitMs,
		Saturated:        saturated,
		LoadShed429:      shed429,
		RetryAfterSecs:   retryAfter,
		HHI:              hhi,
		HHIConcentrated:  hhiConcentrated,
		TotalKVBytes:     totalKV,
		FLM05Paused:      flm05Paused,
		NVMeThrottle:     nvmeThrottle,
		KPoolHomogeneous: homogeneous,
		PoolK:            poolK,
		NetFlowGBPerDay:  netFlow,
		Admitted:         admitted,
		AlertReasons:     alerts,
	}, nil
}

// UnmarshalTelemetryInput strictly decodes a bounded JSON TelemetryInput payload.
func UnmarshalTelemetryInput(raw []byte) (TelemetryInput, error) {
	if len(raw) == 0 {
		return TelemetryInput{}, fmt.Errorf("%w: empty payload", ErrInvalidEnvelope)
	}
	if len(raw) > MaxTelemetryBytes {
		return TelemetryInput{}, fmt.Errorf("%w: payload %d bytes exceeds %d cap", ErrLimitExceeded, len(raw), MaxTelemetryBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	// SECURITY: reject unknown fields so malformed telemetry payloads fail closed (CWE-20).
	dec.DisallowUnknownFields()
	var in TelemetryInput
	if err := dec.Decode(&in); err != nil {
		return TelemetryInput{}, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return TelemetryInput{}, fmt.Errorf("%w: trailing JSON data", ErrInvalidEnvelope)
	}
	return in, nil
}

// WriteLoadShedHeaders writes HTTP 429 Retry-After headers when load shedding
// is active and returns the recommended HTTP status code (200 or 429).
func WriteLoadShedHeaders(h http.Header, eval TelemetryEvaluation) int {
	if !eval.LoadShed429 {
		return http.StatusOK
	}
	secs := eval.RetryAfterSecs
	if secs < 1 {
		secs = 1
	}
	if secs > MaxRetryAfterSecs {
		secs = MaxRetryAfterSecs
	}
	if h != nil {
		h.Set("Retry-After", strconv.Itoa(secs))
	}
	return http.StatusTooManyRequests
}
