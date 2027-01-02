package gateway

import (
	"slices"
	"strings"
	"testing"
)

func validFairCorridorPolicy() PayFairCorridorPolicy {
	return PayFairCorridorPolicy{
		UnitCostMicroUSDPer1M: 250_000,
		FeeBPS:                PayMaxTakeRateBPS, // 1500 bps = 15% exact cap
		OverageMultBPS:        10000,             // 1.00x
		AlwaysFreeCore:        PayAlwaysFreeCore,
		RefundableUnused:      true,
		SoftThrottle:          true,
	}
}

func TestCheckPayQuoteFairCorridor(t *testing.T) {
	if PayMaxTakeRateBPS != 1500 {
		t.Fatalf("PayMaxTakeRateBPS = %d, want 1500", PayMaxTakeRateBPS)
	}
	if !PayAlwaysFreeCore {
		t.Fatal("PayAlwaysFreeCore must remain true")
	}

	// fee_bps = 1500 passes at 1.40x unit cost (host net = 0.35 * 0.85 = 0.2975 >= 0.2875).
	res, err := CheckPayQuoteFairCorridor(validFairCorridorPolicy(), 350_000)
	if err != nil {
		t.Fatalf("fee_bps=1500 rejected: %v", err)
	}
	if !res.InViableCorridor || len(res.Violations) != 0 {
		t.Fatalf("expected viable corridor at 1500 bps, got %+v", res)
	}

	// fee_bps = 1501 fails closed with greedy_take_rate.
	greedyFee := validFairCorridorPolicy()
	greedyFee.FeeBPS = 1501
	res, err = CheckPayQuoteFairCorridor(greedyFee, 350_000)
	if err == nil || res.InViableCorridor || !slices.Contains(res.Violations, "greedy_take_rate") {
		t.Fatalf("fee_bps=1501 should fail closed with greedy_take_rate, got res=%+v err=%v", res, err)
	}

	// Greed ceiling (> 1.50x unit cost) fails closed.
	res, err = CheckPayQuoteFairCorridor(validFairCorridorPolicy(), 376_000)
	if err == nil || res.InViableCorridor || !slices.Contains(res.Violations, "greed_price_ceiling") {
		t.Fatalf("greed price ceiling should fail closed, got res=%+v err=%v", res, err)
	}

	// Provider bankruptcy floor (host net < 1.15x unit cost) fails closed.
	res, err = CheckPayQuoteFairCorridor(validFairCorridorPolicy(), 330_000) // 0.33 * 0.85 = 0.2805 < 0.2875
	if err == nil || res.InViableCorridor || !slices.Contains(res.Violations, "provider_bankruptcy_risk") {
		t.Fatalf("provider bankruptcy floor should fail closed, got res=%+v err=%v", res, err)
	}

	// Non-refundable breakage fails closed.
	noRefund := validFairCorridorPolicy()
	noRefund.RefundableUnused = false
	res, err = CheckPayQuoteFairCorridor(noRefund, 350_000)
	if err == nil || res.InViableCorridor || !slices.Contains(res.Violations, "non_refundable_breakage") {
		t.Fatalf("non-refundable breakage should fail closed, got res=%+v err=%v", res, err)
	}

	// Missing always-free core fails closed.
	noFree := validFairCorridorPolicy()
	noFree.AlwaysFreeCore = false
	res, err = CheckPayQuoteFairCorridor(noFree, 350_000)
	if err == nil || res.InViableCorridor || !slices.Contains(res.Violations, "always_free_core_missing") {
		t.Fatalf("missing always_free_core should fail closed, got res=%+v err=%v", res, err)
	}

	// Hard cliff lockout fails closed.
	hardCliff := validFairCorridorPolicy()
	hardCliff.SoftThrottle = false
	res, err = CheckPayQuoteFairCorridor(hardCliff, 350_000)
	if err == nil || res.InViableCorridor || !slices.Contains(res.Violations, "hard_cliff_lockout") {
		t.Fatalf("hard cliff lockout should fail closed, got res=%+v err=%v", res, err)
	}

	// Overage boundary: 11500 bps (1.15x) passes, 11501 bps (1.1501x) fails closed.
	ov := validFairCorridorPolicy()
	ov.OverageMultBPS = PayMaxOverageMultBPS
	if _, err := CheckPayQuoteFairCorridor(ov, 350_000); err != nil {
		t.Fatalf("overage_mult_bps=11500 rejected: %v", err)
	}
	ov.OverageMultBPS = PayMaxOverageMultBPS + 1
	res, err = CheckPayQuoteFairCorridor(ov, 350_000)
	if err == nil || !slices.Contains(res.Violations, "overage_gouging") {
		t.Fatalf("overage_mult_bps=11501 should fail closed with overage_gouging, got res=%+v err=%v", res, err)
	}
	ov.OverageMultBPS = -1
	if _, err := CheckPayQuoteFairCorridor(ov, 350_000); err == nil {
		t.Fatal("negative overage_mult_bps accepted")
	}

	// Invalid policy bounds fail closed.
	badFee := validFairCorridorPolicy()
	badFee.FeeBPS = -1
	if _, err := CheckPayQuoteFairCorridor(badFee, 350_000); err == nil {
		t.Fatal("negative fee_bps accepted")
	}
	badFee.FeeBPS = 10001
	if _, err := CheckPayQuoteFairCorridor(badFee, 350_000); err == nil {
		t.Fatal("fee_bps > 10000 accepted")
	}
	zeroCost := validFairCorridorPolicy()
	zeroCost.UnitCostMicroUSDPer1M = 0
	if _, err := CheckPayQuoteFairCorridor(zeroCost, 350_000); err == nil {
		t.Fatal("zero unit_cost_micro_usd_per_1m accepted")
	}
}

func TestPayQuotesFileAndPriceOfFairCorridor(t *testing.T) {
	// Opt-in behavior: nil FairCorridor keeps default price list valid.
	def := testPriceList()
	if err := def.validate(); err != nil {
		t.Fatalf("default price list without fair_corridor rejected: %v", err)
	}

	// Valid opt-in fair_corridor policy passes validate().
	okList := testPriceList()
	okList.RateCard.OutputPer1MMicroUSD = 350_000
	fc := validFairCorridorPolicy()
	okList.FairCorridor = &fc
	if err := okList.validate(); err != nil {
		t.Fatalf("valid fair_corridor price list rejected: %v", err)
	}

	// fee_bps = 1501 fails validate().
	badFee := okList
	badPol := validFairCorridorPolicy()
	badPol.FeeBPS = 1501
	badFee.FairCorridor = &badPol
	if err := badFee.validate(); err == nil || !strings.Contains(err.Error(), "greedy_take_rate") {
		t.Fatalf("expected greedy_take_rate validation failure, got %v", err)
	}

	// Greed ceiling fails validate().
	greed := okList
	greed.RateCard.OutputPer1MMicroUSD = 400_000
	if err := greed.validate(); err == nil || !strings.Contains(err.Error(), "greed_price_ceiling") {
		t.Fatalf("expected greed_price_ceiling validation failure, got %v", err)
	}

	// Non-refundable breakage fails validate().
	noRefund := okList
	nrPol := validFairCorridorPolicy()
	nrPol.RefundableUnused = false
	noRefund.FairCorridor = &nrPol
	if err := noRefund.validate(); err == nil || !strings.Contains(err.Error(), "non_refundable_breakage") {
		t.Fatalf("expected non_refundable_breakage validation failure, got %v", err)
	}

	// Missing always_free_core fails validate().
	noFree := okList
	nfPol := validFairCorridorPolicy()
	nfPol.AlwaysFreeCore = false
	noFree.FairCorridor = &nfPol
	if err := noFree.validate(); err == nil || !strings.Contains(err.Error(), "always_free_core_missing") {
		t.Fatalf("expected always_free_core_missing validation failure, got %v", err)
	}

	// Free strategy still enforces fee_bps <= 1500 and always_free_core = true.
	freeList := testPriceList()
	freeList.RateCard = ProviderRateCard{Strategy: "free"}
	freeList.FairCorridor = &fc
	if err := freeList.validate(); err != nil {
		t.Fatalf("valid free fair_corridor rejected: %v", err)
	}
	freeList.FairCorridor = &badPol
	if err := freeList.validate(); err == nil {
		t.Fatal("free fair_corridor with fee_bps=1501 accepted")
	}

	// Exact integer gateway fee cap in priceOf() when FairCorridor is set.
	// price = 1_000_000 prompt? Use Input=0, Output=850_000 on 1_000_000 tokens -> price=850_000, fee=150_000 -> total=1_000_000 (15.00% exact).
	capList := testPriceList()
	capList.RateCard = ProviderRateCard{Strategy: "per_token_linear", InputPer1MMicroUSD: 0, OutputPer1MMicroUSD: 850_000}
	capList.GatewayFeeMicroUSD = 150_000
	capList.FairCorridor = &fc
	pq := newTestQuoter(t, capList)
	if _, _, err := pq.priceOf(payQuoteRequest{Model: "m", MaxPromptTokens: 1, MaxCompletionTokens: 1_000_000}); err != nil {
		t.Fatalf("exact 15%% gateway fee rejected: %v", err)
	}
	capList.GatewayFeeMicroUSD = 150_001
	pq2 := newTestQuoter(t, capList)
	if _, _, err := pq2.priceOf(payQuoteRequest{Model: "m", MaxPromptTokens: 1, MaxCompletionTokens: 1_000_000}); err == nil {
		t.Fatal("15.0001%% gateway fee accepted")
	}
	// Overflow-free boundary check on helper.
	if payFeeExceedsTakeRateCap(1500, 10000) {
		t.Fatal("1500/10000 flagged as exceeding cap")
	}
	if !payFeeExceedsTakeRateCap(1501, 10000) {
		t.Fatal("1501/10000 not flagged as exceeding cap")
	}
	if !payFeeExceedsTakeRateCap(1, 0) {
		t.Fatal("fee>0 with total=0 not flagged as exceeding cap")
	}
	if !payFeeExceedsTakeRateCap(^uint64(0), ^uint64(0)) {
		t.Fatal("100%% take-rate at MaxUint64 not flagged")
	}
}
