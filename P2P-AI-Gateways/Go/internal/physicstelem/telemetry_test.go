package physicstelem

import (
	"errors"
	"math"
	"net/http"
	"strings"
	"testing"
)

func TestEvaluateHealthyPhysicsSample(t *testing.T) {
	cs2 := DefaultMG1Cs2
	meanSvc := 10.0
	stock := 120.0
	flowIn := 25.0
	flowOut := 10.0

	eval, err := Evaluate(TelemetryInput{
		Schema:            PhysicsTelemetrySchemaV1,
		UtilizationRho:    0.55,
		Cs2:               &cs2,
		MeanServiceMs:     &meanSvc,
		FreeOSRAMMiB:      4096,
		NVMeFreeGiB:       64,
		LoopCountsInBatch: []uint32{2, 2, 2},
		KVBucketsBytes: KVBuckets{
			Weights: 2147483648,
			SSM:     33554432,
			HotKV:   268435456,
			ColdSSD: 1073741824,
		},
		ProviderShares:  []float64{25, 25, 25, 25},
		StockGB:         &stock,
		StockUnit:       "GB",
		FlowInGBPerDay:  &flowIn,
		FlowOutGBPerDay: &flowOut,
		FlowUnit:        "GB/day",
	})
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if !eval.Admitted || eval.LoadShed429 || eval.FLM05Paused || eval.NVMeThrottle || !eval.KPoolHomogeneous || eval.PoolK != 2 {
		t.Fatalf("unexpected evaluation: %+v", eval)
	}
	if eval.TotalKVBytes != 3523215360 {
		t.Fatalf("expected 3523215360 total KV bytes, got %d", eval.TotalKVBytes)
	}
	// W_q/E[S] = 0.55 * (1 + 5.06) / (2 * 0.45) = 3.703333...
	wantFactor := (0.55 * (1.0 + 5.06)) / (2.0 * 0.45)
	if eval.QueueWaitFactor == nil || math.Abs(*eval.QueueWaitFactor-wantFactor) > 1e-9 {
		t.Fatalf("expected queue wait factor %.6f, got %v", wantFactor, eval.QueueWaitFactor)
	}
	if eval.QueueWaitMs == nil || math.Abs(*eval.QueueWaitMs-wantFactor*10.0) > 1e-8 {
		t.Fatalf("unexpected queue wait ms: %v", eval.QueueWaitMs)
	}
	if math.Abs(eval.HHI-0.25) > 1e-9 || eval.HHIConcentrated {
		t.Fatalf("expected HHI=0.25 non-concentrated, got %.4f concentrated=%v", eval.HHI, eval.HHIConcentrated)
	}
	if eval.NetFlowGBPerDay == nil || math.Abs(*eval.NetFlowGBPerDay-15.0) > 1e-9 {
		t.Fatalf("expected net flow 15 GB/day, got %v", eval.NetFlowGBPerDay)
	}
	h := make(http.Header)
	if code := WriteLoadShedHeaders(h, eval); code != http.StatusOK || h.Get("Retry-After") != "" {
		t.Fatalf("expected 200 without Retry-After, got %d (%q)", code, h.Get("Retry-After"))
	}
}

func TestEvaluateNegativeGatesAndOverload(t *testing.T) {
	// 1. M/G/1 saturation knee shed at rho = 0.82 -> HTTP 429 Retry-After.
	shed, err := Evaluate(TelemetryInput{
		UtilizationRho:    0.82,
		FreeOSRAMMiB:      4096,
		NVMeFreeGiB:       64,
		LoopCountsInBatch: []uint32{2, 2},
	})
	if err != nil {
		t.Fatalf("shed eval: %v", err)
	}
	if !shed.LoadShed429 || shed.Admitted || shed.RetryAfterSecs < 1 {
		t.Fatalf("expected 429 shed, got %+v", shed)
	}
	h := make(http.Header)
	if code := WriteLoadShedHeaders(h, shed); code != http.StatusTooManyRequests || h.Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d (%q)", code, h.Get("Retry-After"))
	}

	// 2. rho >= 1.0 remains JSON-safe (nil wait pointers, saturated=true, Retry-After capped at 60).
	sat, err := Evaluate(TelemetryInput{UtilizationRho: 1.25, FreeOSRAMMiB: 4096, NVMeFreeGiB: 64})
	if err != nil {
		t.Fatalf("saturated eval: %v", err)
	}
	if !sat.Saturated || !sat.LoadShed429 || sat.QueueWaitFactor != nil || sat.RetryAfterSecs != MaxRetryAfterSecs {
		t.Fatalf("unexpected saturated output: %+v", sat)
	}

	// 3. FLM-05 RAM floor breach (< 1024 MiB).
	ramLow, err := Evaluate(TelemetryInput{UtilizationRho: 0.3, FreeOSRAMMiB: 512, NVMeFreeGiB: 64})
	if err != nil || !ramLow.FLM05Paused || ramLow.Admitted {
		t.Fatalf("expected FLM-05 pause, got %+v err=%v", ramLow, err)
	}

	// 4. NVMe write buffer floor breach (< 16 GiB).
	nvmeLow, err := Evaluate(TelemetryInput{UtilizationRho: 0.3, FreeOSRAMMiB: 2048, NVMeFreeGiB: 12})
	if err != nil || !nvmeLow.NVMeThrottle || nvmeLow.Admitted {
		t.Fatalf("expected NVMe throttle, got %+v err=%v", nvmeLow, err)
	}

	// 5. Dory 2.0 mixed k-pool rejected.
	mixedK, err := Evaluate(TelemetryInput{UtilizationRho: 0.3, FreeOSRAMMiB: 2048, NVMeFreeGiB: 64, LoopCountsInBatch: []uint32{2, 4, 2}})
	if err != nil || mixedK.KPoolHomogeneous || mixedK.Admitted {
		t.Fatalf("expected mixed k-pool rejection, got %+v err=%v", mixedK, err)
	}

	// 6. HHI concentration alert when dominant provider holds > 50% share.
	conc, err := Evaluate(TelemetryInput{UtilizationRho: 0.3, FreeOSRAMMiB: 2048, NVMeFreeGiB: 64, ProviderShares: []float64{80, 10, 10}})
	if err != nil || !conc.HHIConcentrated || conc.HHI <= DefaultMaxHHI {
		t.Fatalf("expected HHI concentrated alert, got %+v err=%v", conc, err)
	}

	// 7. KV bucket overflow check (CWE-190).
	if _, err := (KVBuckets{Weights: math.MaxUint64, SSM: 1}).TotalBytes(); !errors.Is(err, ErrOverflow) {
		t.Fatalf("expected ErrOverflow, got %v", err)
	}

	// 8. Confused stock/flow units rejected.
	if err := ValidateStockFlowUnits("GB/day", "GB/day"); !errors.Is(err, ErrInvalidUnit) {
		t.Fatalf("expected ErrInvalidUnit for stock unit GB/day, got %v", err)
	}
	if err := ValidateStockFlowUnits("GB", "GB"); !errors.Is(err, ErrInvalidUnit) {
		t.Fatalf("expected ErrInvalidUnit for flow unit GB, got %v", err)
	}

	// 9. NaN / negative rho and zero loop count fail closed.
	if _, err := Evaluate(TelemetryInput{UtilizationRho: math.NaN(), FreeOSRAMMiB: 2048, NVMeFreeGiB: 64}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for NaN rho, got %v", err)
	}
	if _, _, err := CheckKPoolHomogeneous([]uint32{2, 0}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for 0 loop count, got %v", err)
	}

	// 10. Strict JSON decode rejects unknown fields and oversized inputs.
	if _, err := UnmarshalTelemetryInput([]byte(`{"utilization_rho":0.5,"unknown":1}`)); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("expected ErrInvalidEnvelope for unknown field, got %v", err)
	}
	if _, err := UnmarshalTelemetryInput([]byte(strings.Repeat(" ", MaxTelemetryBytes+1))); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded for oversized payload, got %v", err)
	}
}
