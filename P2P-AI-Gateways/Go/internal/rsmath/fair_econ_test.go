package rsmath

import (
	"math"
	"slices"
	"testing"
)

func TestComputeUnitCostPer1MEdgeCases(t *testing.T) {
	// Include capex, power/PUE, egress, SSD wear, and metadata overheads.
	cost, err := ComputeUnitCostPer1M(2628, 26280, 500, 1.2, 0.20, 100, 0.5, 0.2, 0.05, 0.01, 0.005)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// nodeHours = 1e6 / (3600 * 100 * 0.5) = 1e6 / 180000 = 5.555555...
	// hourly = 0.10 + 1.2 * 0.5 * 0.20 = 0.22
	// total = (1e6/180000)*0.22 + 0.01 + 0.01 + 0.005
	want := (1e6/180000.0)*0.22 + 0.025
	if math.Abs(cost-want) > 1e-12 {
		t.Fatalf("cost = %.12f, want %.12f", cost, want)
	}

	// Zero variable costs are permitted and produce 0.
	zero, err := ComputeUnitCostPer1M(0, 1000, 0, 1.0, 0, 10, 0.01, 0, 0, 0, 0)
	if err != nil || zero != 0 {
		t.Fatalf("expected 0 cost at valid lower bounds, got %v %v", zero, err)
	}

	// Upper bounds for PUE (5.0) and utilization (1.0) pass.
	if _, err := ComputeUnitCostPer1M(100, 1000, 100, 5.0, 0.10, 50, 1.0, 0, 0, 0, 0); err != nil {
		t.Fatalf("valid upper bounds rejected: %v", err)
	}

	nan := math.NaN()
	inf := math.Inf(1)
	ninf := math.Inf(-1)
	cases := []struct {
		name string
		args [11]float64
	}{
		{"negative capex", [11]float64{-1, 1000, 100, 1.2, 0.1, 100, 0.5, 0, 0, 0, 0}},
		{"nan capex", [11]float64{nan, 1000, 100, 1.2, 0.1, 100, 0.5, 0, 0, 0, 0}},
		{"zero lifespan", [11]float64{100, 0, 100, 1.2, 0.1, 100, 0.5, 0, 0, 0, 0}},
		{"inf lifespan", [11]float64{100, inf, 100, 1.2, 0.1, 100, 0.5, 0, 0, 0, 0}},
		{"negative watts", [11]float64{100, 1000, -1, 1.2, 0.1, 100, 0.5, 0, 0, 0, 0}},
		{"pue below 1", [11]float64{100, 1000, 100, 0.99, 0.1, 100, 0.5, 0, 0, 0, 0}},
		{"pue above 5", [11]float64{100, 1000, 100, 5.01, 0.1, 100, 0.5, 0, 0, 0, 0}},
		{"nan pue", [11]float64{100, 1000, 100, nan, 0.1, 100, 0.5, 0, 0, 0, 0}},
		{"negative elec", [11]float64{100, 1000, 100, 1.2, -0.01, 100, 0.5, 0, 0, 0, 0}},
		{"zero tok/s", [11]float64{100, 1000, 100, 1.2, 0.1, 0, 0.5, 0, 0, 0, 0}},
		{"ninf tok/s", [11]float64{100, 1000, 100, 1.2, 0.1, ninf, 0.5, 0, 0, 0, 0}},
		{"util below 0.01", [11]float64{100, 1000, 100, 1.2, 0.1, 100, 0.009, 0, 0, 0, 0}},
		{"util above 1.0", [11]float64{100, 1000, 100, 1.2, 0.1, 100, 1.01, 0, 0, 0, 0}},
		{"nan util", [11]float64{100, 1000, 100, 1.2, 0.1, 100, nan, 0, 0, 0, 0}},
		{"negative egress gb", [11]float64{100, 1000, 100, 1.2, 0.1, 100, 0.5, -1, 0, 0, 0}},
		{"negative egress usd", [11]float64{100, 1000, 100, 1.2, 0.1, 100, 0.5, 0, -1, 0, 0}},
		{"negative wear", [11]float64{100, 1000, 100, 1.2, 0.1, 100, 0.5, 0, 0, -1, 0}},
		{"inf meta", [11]float64{100, 1000, 100, 1.2, 0.1, 100, 0.5, 0, 0, 0, inf}},
		{"overflow", [11]float64{math.MaxFloat64, 1, math.MaxFloat64, 1.0, 1.0, 1, 1.0, 0, 0, 0, 0}},
	}
	for _, tc := range cases {
		a := tc.args
		if _, err := ComputeUnitCostPer1M(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10]); err == nil {
			t.Errorf("%s: expected error", tc.name)
		}
	}
}

func TestCheckFairCorridorBoundariesAndViolations(t *testing.T) {
	// Exact allowed upper boundaries: price = 1.50*unitCost, takeRate = 0.15, overageMult = 1.15.
	res, err := CheckFairCorridor(1.0, 1.50, 0.15, 1.15, true, true, true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.InViableCorridor || len(res.Violations) != 0 {
		t.Fatalf("expected viable boundary corridor, got %+v", res)
	}
	if math.Abs(res.HostNetUSDPer1M-1.275) > 1e-12 || math.Abs(res.PriceToUnitRatio-1.50) > 1e-12 {
		t.Fatalf("unexpected boundary metrics: %+v", res)
	}

	// Single-violation isolation checks.
	violationCases := []struct {
		name     string
		unitCost float64
		price    float64
		takeRate float64
		overage  float64
		freeCore bool
		refund   bool
		throttle bool
		wantCode string
	}{
		{"missing free core", 1.0, 1.30, 0.05, 1.0, false, true, true, "always_free_core_missing"},
		{"bankruptcy floor", 1.0, 1.20, 0.10, 1.0, true, true, true, "provider_bankruptcy_risk"},
		{"greed ceiling", 1.0, 1.51, 0.05, 1.0, true, true, true, "greed_price_ceiling"},
		{"greedy take rate", 1.0, 1.40, 0.1501, 1.0, true, true, true, "greedy_take_rate"},
		{"overage gouging", 1.0, 1.30, 0.05, 1.16, true, true, true, "overage_gouging"},
		{"non refundable breakage", 1.0, 1.30, 0.05, 1.0, true, false, true, "non_refundable_breakage"},
		{"hard cliff lockout", 1.0, 1.30, 0.05, 1.0, true, true, false, "hard_cliff_lockout"},
	}
	for _, tc := range violationCases {
		got, err := CheckFairCorridor(tc.unitCost, tc.price, tc.takeRate, tc.overage, tc.freeCore, tc.refund, tc.throttle)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if got.InViableCorridor {
			t.Errorf("%s: expected non-viable corridor", tc.name)
		}
		if !slices.Contains(got.Violations, tc.wantCode) {
			t.Errorf("%s: violations %v missing %q", tc.name, got.Violations, tc.wantCode)
		}
	}

	// Invalid inputs fail closed with error.
	badInputs := []struct {
		name                            string
		unitCost, price, takeRate, over float64
	}{
		{"zero unit cost", 0, 1, 0.1, 1.0},
		{"negative unit cost", -1, 1, 0.1, 1.0},
		{"nan unit cost", math.NaN(), 1, 0.1, 1.0},
		{"negative price", 1, -0.01, 0.1, 1.0},
		{"inf price", 1, math.Inf(1), 0.1, 1.0},
		{"take rate negative", 1, 1, -0.01, 1.0},
		{"take rate over 1", 1, 1, 1.01, 1.0},
		{"nan take rate", 1, 1, math.NaN(), 1.0},
		{"negative overage", 1, 1, 0.1, -0.1},
		{"inf overage", 1, 1, 0.1, math.Inf(1)},
		{"ratio overflow", 1e-10, math.MaxFloat64, 0.1, 1.0},
	}
	for _, tc := range badInputs {
		if _, err := CheckFairCorridor(tc.unitCost, tc.price, tc.takeRate, tc.over, true, true, true); err == nil {
			t.Errorf("%s: expected error", tc.name)
		}
	}
}

func TestConcentrationHHIEdgeCases(t *testing.T) {
	// Competitive: 10 equal operators -> HHI = 0.10.
	hhi, status, err := ConcentrationHHI([]float64{1, 1, 1, 1, 1, 1, 1, 1, 1, 1})
	if err != nil || math.Abs(hhi-0.10) > 1e-12 || status != "competitive" {
		t.Fatalf("competitive: got %v %q %v", hhi, status, err)
	}
	// Moderate: 5 equal operators -> HHI = 0.20 (in [0.15, 0.25), maxShare = 0.20 <= 0.33).
	hhi, status, err = ConcentrationHHI([]float64{20, 20, 20, 20, 20})
	if err != nil || math.Abs(hhi-0.20) > 1e-12 || status != "moderate_concentration" {
		t.Fatalf("moderate: got %v %q %v", hhi, status, err)
	}
	// Critical by HHI boundary: 4 equal operators -> HHI = 0.25.
	hhi, status, err = ConcentrationHHI([]float64{25, 25, 25, 25})
	if err != nil || math.Abs(hhi-0.25) > 1e-12 || status != "critical_concentration" {
		t.Fatalf("critical hhi=0.25: got %v %q %v", hhi, status, err)
	}
	// Critical by single operator > 0.33 even when HHI < 0.25.
	hhi, status, err = ConcentrationHHI([]float64{34, 16.5, 16.5, 16.5, 16.5})
	if err != nil || hhi >= 0.25 || status != "critical_concentration" {
		t.Fatalf("critical maxShare>0.33: got %v %q %v", hhi, status, err)
	}
	// Invalid inputs.
	for name, shares := range map[string][]float64{
		"empty":    {},
		"all zero": {0, 0, 0},
		"negative": {0.5, -0.1, 0.6},
		"nan":      {math.NaN(), 1},
		"inf":      {math.Inf(1), 1},
		"overflow": {math.MaxFloat64, math.MaxFloat64},
	} {
		if _, _, err := ConcentrationHHI(shares); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestBatchKVIntensityEdgeCases(t *testing.T) {
	// Zero hot KV simplifies to 2*B / weightBytesPerParam.
	got, err := BatchKVIntensity(7.0, 0.5, 4, 0)
	if err != nil || math.Abs(got-16.0) > 1e-12 {
		t.Fatalf("zero KV: got %v %v", got, err)
	}
	bad := []struct {
		name              string
		active, wb, hotKV float64
		batch             int
	}{
		{"zero active", 0, 0.5, 0, 1},
		{"nan active", math.NaN(), 0.5, 0, 1},
		{"zero wb", 4, 0, 0, 1},
		{"inf wb", 4, math.Inf(1), 0, 1},
		{"zero batch", 4, 0.5, 0, 0},
		{"negative batch", 4, 0.5, 0, -2},
		{"negative kv", 4, 0.5, -0.1, 1},
		{"nan kv", 4, 0.5, math.NaN(), 1},
		{"total bytes overflow", math.MaxFloat64, 10, 0, 1},
		{"numerator overflow", math.MaxFloat64, 1, 0, 1},
	}
	for _, tc := range bad {
		if _, err := BatchKVIntensity(tc.active, tc.wb, tc.batch, tc.hotKV); err == nil {
			t.Errorf("%s: expected error", tc.name)
		}
	}
}

func TestEstimateMTTDLEdgeCases(t *testing.T) {
	// Valid shard bounds 1 and 64.
	if _, err := EstimateMTTDL(1, 1, 180, 1, 1); err != nil {
		t.Fatalf("RS(1,1) failed: %v", err)
	}
	if _, err := EstimateMTTDL(64, 1, 180, 1, 1); err != nil {
		t.Fatalf("RS(64,1) failed: %v", err)
	}
	bad := []struct {
		name         string
		k, m, stripe int
		mttf, mttr   float64
	}{
		{"k=0", 0, 4, 10, 180, 1},
		{"k=65", 65, 4, 10, 180, 1},
		{"m=0", 8, 0, 10, 180, 1},
		{"m=65", 8, 65, 10, 180, 1},
		{"mttf=0", 8, 4, 10, 0, 1},
		{"nan mttf", 8, 4, 10, math.NaN(), 1},
		{"mttr=0", 8, 4, 10, 180, 0},
		{"inf mttr", 8, 4, 10, 180, math.Inf(1)},
		{"stripes=0", 8, 4, 0, 180, 1},
		{"overflow", 8, 10, 1, 1e200, 1},
	}
	for _, tc := range bad {
		if _, err := EstimateMTTDL(tc.k, tc.m, tc.mttf, tc.mttr, tc.stripe); err == nil {
			t.Errorf("%s: expected error", tc.name)
		}
	}
}

func TestEstimateStockFlowEdgeCases(t *testing.T) {
	// Horizon shorter than epoch bounds ledger growth to horizonDays.
	sf, err := EstimateStockFlow(100, 10, 8, 0, 0, 4, 0, 0, 1.0, 0, 0.5, 30, 10, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if math.Abs(sf.BoundedLedgerGB-50.0) > 1e-12 || sf.OriginStorageGB != 0 || sf.RSNetworkGB != 100 {
		t.Fatalf("unexpected short-horizon budget: %+v", sf)
	}
	if _, err := EstimateStockFlow(100, 10, 8, 4, 2, 4, 32, 1.01, 4.0, 0, 0, 30, 365, 0); err == nil {
		t.Error("daily_churn_rate > 1 accepted")
	}
	if _, err := EstimateStockFlow(100, 10, 8, 4, 2, 4, 32, 0.05, 0, 0, 0, 30, 365, 0); err == nil {
		t.Error("repair_alpha = 0 accepted")
	}
	if _, err := EstimateStockFlow(100, 10, 8, 4, -1, 4, 32, 0.05, 4.0, 0, 0, 30, 365, 0); err == nil {
		t.Error("negative originCopies accepted")
	}
	if _, err := EstimateStockFlow(100, 10, 8, 4, 2, 0, 32, 0.05, 4.0, 0, 0, 30, 365, 0); err == nil {
		t.Error("chunkSizeMB = 0 accepted")
	}
	if _, err := EstimateStockFlow(100, 10, 8, 4, 2, 4, -1, 0.05, 4.0, 0, 0, 30, 365, 0); err == nil {
		t.Error("negative aeadOverheadBytes accepted")
	}
	if _, err := EstimateStockFlow(100, 10, 8, 4, 2, 4, 32, math.NaN(), 4.0, 0, 0, 30, 365, 0); err == nil {
		t.Error("NaN churn accepted")
	}
	if _, err := EstimateStockFlow(math.MaxFloat64, 10, 8, 4, 2, 4, 32, 0.05, 4.0, 0, 0, 30, 365, 0); err == nil {
		t.Error("overflow modelSizeGB accepted")
	}
}

func TestCheckFairCorridorMicroUSDEdgeCases(t *testing.T) {
	// Exact upper boundary: 1.50x price, 1500 bps take-rate, 11500 bps overage.
	res, err := CheckFairCorridorMicroUSD(200_000, 300_000, 1500, 11500, true, true, true)
	if err != nil || !res.InViableCorridor || len(res.Violations) != 0 {
		t.Fatalf("expected viable exact micro-USD boundary: res=%+v err=%v", res, err)
	}
	// Exact integer overflow-safe check: 1501 bps fails, 11501 bps fails, 1 micro-USD above 1.50x fails.
	badFee, err := CheckFairCorridorMicroUSD(200_000, 300_000, 1501, 10000, true, true, true)
	if err != nil || badFee.InViableCorridor || !slices.Contains(badFee.Violations, "greedy_take_rate") {
		t.Fatalf("expected greedy_take_rate: %+v %v", badFee, err)
	}
	badOv, err := CheckFairCorridorMicroUSD(200_000, 280_000, 500, 11501, true, true, true)
	if err != nil || badOv.InViableCorridor || !slices.Contains(badOv.Violations, "overage_gouging") {
		t.Fatalf("expected overage_gouging: %+v %v", badOv, err)
	}
	badCeil, err := CheckFairCorridorMicroUSD(200_000, 300_001, 0, 10000, true, true, true)
	if err != nil || badCeil.InViableCorridor || !slices.Contains(badCeil.Violations, "greed_price_ceiling") {
		t.Fatalf("expected greed_price_ceiling: %+v %v", badCeil, err)
	}
	// Invalid integer arguments fail closed with error.
	if _, err := CheckFairCorridorMicroUSD(0, 100, 0, 10000, true, true, true); err == nil {
		t.Error("zero unitCostMicroUSD accepted")
	}
	if _, err := CheckFairCorridorMicroUSD(100, 140, -1, 10000, true, true, true); err == nil {
		t.Error("negative takeRateBPS accepted")
	}
	if _, err := CheckFairCorridorMicroUSD(100, 140, 10001, 10000, true, true, true); err == nil {
		t.Error("takeRateBPS > 10000 accepted")
	}
	if _, err := CheckFairCorridorMicroUSD(100, 140, 0, -1, true, true, true); err == nil {
		t.Error("negative overageMultBPS accepted")
	}
}
