package netbalance

import (
	"math"
	"testing"
)

func TestClassifyNetworkTier(t *testing.T) {
	consumer, err := ClassifyNetworkTier(300, 30)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if consumer.Tier != TierConsumerAsymmetric ||
		consumer.AsymmetryRatio != 10 ||
		consumer.MaxSafeUplinkMbps != 15 ||
		consumer.AllowMonolithicMirror {
		t.Fatalf("unexpected consumer tier: %+v", consumer)
	}

	asymmetricGig, err := ClassifyNetworkTier(1000, 40)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if asymmetricGig.Tier != TierConsumerAsymmetric ||
		asymmetricGig.MaxSafeUplinkMbps != 20 ||
		asymmetricGig.AllowMonolithicMirror {
		t.Fatalf("unexpected asymmetric gig tier: %+v", asymmetricGig)
	}

	fiber, err := ClassifyNetworkTier(1000, 1000)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if fiber.Tier != TierFiberSymmetric ||
		fiber.MaxSafeUplinkMbps != 500 ||
		fiber.AllowMonolithicMirror {
		t.Fatalf("unexpected fiber tier: %+v", fiber)
	}

	fiberEdge, err := ClassifyNetworkTier(500, 500)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if fiberEdge.Tier != TierFiberSymmetric || fiberEdge.AllowMonolithicMirror {
		t.Fatalf("unexpected fiber edge tier: %+v", fiberEdge)
	}

	dcEdge, err := ClassifyNetworkTier(5000, 5000)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if dcEdge.Tier != TierDatacenter || !dcEdge.AllowMonolithicMirror {
		t.Fatalf("unexpected datacenter edge tier: %+v", dcEdge)
	}

	dc, err := ClassifyNetworkTier(10000, 10000)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if dc.Tier != TierDatacenter ||
		dc.MaxSafeUplinkMbps != 8500 ||
		!dc.AllowMonolithicMirror {
		t.Fatalf("unexpected datacenter tier: %+v", dc)
	}

	for _, bad := range [][2]float64{
		{0, 30},
		{-10, 30},
		{300, 0},
		{300, math.NaN()},
		{math.Inf(1), 30},
	} {
		if _, err := ClassifyNetworkTier(bad[0], bad[1]); err == nil {
			t.Fatalf("expected error for down=%v up=%v", bad[0], bad[1])
		}
	}
}

func TestEstimateTransferSeconds(t *testing.T) {
	consumer, err := ClassifyNetworkTier(300, 30)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	deltaOnHome, err := EstimateTransferSeconds(2, consumer.MaxSafeUplinkMbps, DefaultTCPEfficiency)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	monoOnHome, err := EstimateTransferSeconds(510, consumer.MaxSafeUplinkMbps, DefaultTCPEfficiency)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if deltaOnHome != 1254.902 || monoOnHome != 320000 || monoOnHome/deltaOnHome <= 250 {
		t.Fatalf("unexpected transfer times: delta=%v mono=%v", deltaOnHome, monoOnHome)
	}

	mono1G, err := EstimateTransferSeconds(510, 1000, DefaultTCPEfficiency)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	mono10G, err := EstimateTransferSeconds(510, 10000, DefaultTCPEfficiency)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mono1G != 4800 || mono10G != 480 {
		t.Fatalf("unexpected fiber/dc times: 1G=%v 10G=%v", mono1G, mono10G)
	}

	zero, err := EstimateTransferSeconds(0, 100, DefaultTCPEfficiency)
	if err != nil || zero != 0 {
		t.Fatalf("expected 0, got %v err=%v", zero, err)
	}

	for _, bad := range [][3]float64{
		{-1, 100, 0.85},
		{2, 0, 0.85},
		{2, 100, 0},
		{2, 100, 1.5},
		{math.NaN(), 100, 0.85},
		{2, math.Inf(1), 0.85},
	} {
		if _, err := EstimateTransferSeconds(bad[0], bad[1], bad[2]); err == nil {
			t.Fatalf("expected error for %v", bad)
		}
	}
}

func TestUpdateEWMA(t *testing.T) {
	v, err := UpdateEWMA(999, false, 42.5, DefaultEWMAAlpha)
	if err != nil || v != 42.5 {
		t.Fatalf("seed failed: v=%v err=%v", v, err)
	}
	v, err = UpdateEWMA(100, true, 200, DefaultEWMAAlpha)
	if err != nil || v != 125 {
		t.Fatalf("default alpha failed: v=%v err=%v", v, err)
	}
	v, err = UpdateEWMA(100, true, 200, 0.5)
	if err != nil || v != 150 {
		t.Fatalf("alpha=0.5 failed: v=%v err=%v", v, err)
	}

	for _, tc := range []struct {
		prev    float64
		hasPrev bool
		sample  float64
		alpha   float64
	}{
		{-1, true, 50, 0.25},
		{50, true, -1, 0.25},
		{50, false, -1, 0.25},
		{50, true, 100, 0},
		{50, true, 100, 1.1},
		{math.Inf(1), true, 10, 0.25},
		{50, false, 10, math.NaN()},
	} {
		if _, err := UpdateEWMA(tc.prev, tc.hasPrev, tc.sample, tc.alpha); err == nil {
			t.Fatalf("expected error for %+v", tc)
		}
	}
}

func TestCheckQueueStability(t *testing.T) {
	below, err := CheckQueueStability(7.9, 2, 5)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if below.Rho != 0.79 || !below.Stable || below.Saturated ||
		below.ExpectedInService != 3.95 || below.CapacityPerSec != 10 || below.HeadroomPerSec != 2.1 ||
		below.MeanServiceTimeSec != 0.5 {
		t.Fatalf("unexpected below-knee queue info: %+v", below)
	}

	atKnee, err := CheckQueueStability(8, 2, 5)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if atKnee.Rho != 0.8 || !atKnee.Stable || !atKnee.Saturated {
		t.Fatalf("unexpected at-knee queue info: %+v", atKnee)
	}

	nearKneeBelow, err := CheckQueueStability(7.9996, 2, 5)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if nearKneeBelow.Saturated {
		t.Fatalf("expected raw rho < 0.8 not saturated: %+v", nearKneeBelow)
	}

	overloaded, err := CheckQueueStability(12, 2, 5)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if overloaded.Rho != 1.2 || overloaded.Stable || !overloaded.Saturated || overloaded.HeadroomPerSec != 0 {
		t.Fatalf("unexpected overloaded queue info: %+v", overloaded)
	}

	for _, tc := range []struct {
		lambda      float64
		mu          float64
		concurrency int
	}{
		{-1, 2, 1},
		{1, 0, 1},
		{1, 2, 0},
		{math.NaN(), 2, 1},
		{1, math.Inf(1), 1},
	} {
		if _, err := CheckQueueStability(tc.lambda, tc.mu, tc.concurrency); err == nil {
			t.Fatalf("expected error for %+v", tc)
		}
	}
}

func TestHysteresisAdmit(t *testing.T) {
	cases := []struct {
		name      string
		admitting bool
		util      float64
		want      bool
	}{
		{"admitting below low", true, 0.40, true},
		{"admitting inside deadband stays true", true, 0.65, true},
		{"admitting just below high stays true", true, 0.749, true},
		{"admitting at high pauses", true, 0.75, false},
		{"admitting above high pauses", true, 0.90, false},
		{"paused above high stays false", false, 0.85, false},
		{"paused inside deadband stays false", false, 0.65, false},
		{"paused just above low stays false", false, 0.551, false},
		{"paused at low resumes", false, 0.55, true},
		{"paused below low resumes", false, 0.40, true},
	}
	for _, tc := range cases {
		got, err := HysteresisAdmit(tc.admitting, tc.util, DefaultHysteresisLow, DefaultHysteresisHigh)
		if err != nil || got != tc.want {
			t.Fatalf("%s: got (%v, %v), want %v", tc.name, got, err, tc.want)
		}
	}

	for _, tc := range []struct {
		util float64
		low  float64
		high float64
	}{
		{-0.1, 0.55, 0.75},
		{0.5, 0.75, 0.55},
		{0.5, 0.60, 0.60},
		{0.5, -0.1, 0.5},
		{math.NaN(), 0.55, 0.75},
		{0.5, 0.55, math.Inf(1)},
	} {
		if _, err := HysteresisAdmit(true, tc.util, tc.low, tc.high); err == nil {
			t.Fatalf("expected error for %+v", tc)
		}
	}
}

func TestPickPowerOfTwo(t *testing.T) {
	peers := []PeerLoad{
		{PeerID: "sat", InFlight: 0, EWMAMs: 1, Saturated: true},
		{PeerID: "blk", InFlight: 0, EWMAMs: 1, Blocked: true},
		{PeerID: "pkl", InFlight: 0, EWMAMs: 1, SerializationSafety: "pickle"},
		{PeerID: "pkl-bool", InFlight: 0, EWMAMs: 1, Pickle: true},
		{PeerID: "status-blk", InFlight: 0, EWMAMs: 1, Status: "blocked"},
		{PeerID: "status-sat", InFlight: 0, EWMAMs: 1, Status: "saturated"},
		{PeerID: "bad-nan", InFlight: math.NaN(), EWMAMs: 1},
		{PeerID: "bad-neg", InFlight: 0, EWMAMs: -5},
		{PeerID: "heavy", InFlight: 2, EWMAMs: 500},
		{PeerID: "light", InFlight: 1, EWMAMs: 200},
		{PeerID: "medium", InFlight: 2, EWMAMs: 100},
	}

	// r1=0 selects index 0 (heavy); r2=0 selects offset 0 -> index 1 (light); returns light.
	picked, err := PickPowerOfTwo(peers, 0, 0)
	if err != nil || picked == nil || picked.PeerID != "light" {
		t.Fatalf("expected light, got (%+v, %v)", picked, err)
	}
	// Mutating returned copy must not affect input slice.
	picked.PeerID = "mutated"
	if peers[9].PeerID != "light" {
		t.Fatalf("returned peer aliased input slice")
	}

	// r1=0.9999999999999999 (Nextafter 1.0) selects index 2 (medium); r2=0.9999999999999999 selects index 1 (light).
	maxUnit := math.Nextafter(1.0, 0.0)
	picked, err = PickPowerOfTwo(peers, maxUnit, maxUnit)
	if err != nil || picked == nil || picked.PeerID != "light" {
		t.Fatalf("expected light at upper unit boundary, got (%+v, %v)", picked, err)
	}

	// Single eligible peer returns it cleanly.
	single, err := PickPowerOfTwo([]PeerLoad{
		{PeerID: "bad", Saturated: true},
		{PeerID: "only", InFlight: 0, EWMAMs: 10},
	}, 0.5, 0.5)
	if err != nil || single == nil || single.PeerID != "only" {
		t.Fatalf("expected only, got (%+v, %v)", single, err)
	}

	// Zero eligible peers returns nil without error.
	none, err := PickPowerOfTwo([]PeerLoad{
		{PeerID: "sat", Saturated: true},
		{PeerID: "blk", Blocked: true},
		{PeerID: "pkl", SerializationSafety: "pickle"},
	}, 0.1, 0.2)
	if err != nil || none != nil {
		t.Fatalf("expected (nil, nil), got (%+v, %v)", none, err)
	}

	// Invalid RNG draws fail closed.
	for _, bad := range [][2]float64{
		{-0.1, 0.2},
		{0.2, 1.0},
		{1.0, 0.0},
		{math.NaN(), 0.5},
		{0.5, math.Inf(1)},
	} {
		if _, err := PickPowerOfTwo(peers, bad[0], bad[1]); err == nil {
			t.Fatalf("expected error for r1=%v r2=%v", bad[0], bad[1])
		}
	}
}

func TestWhitepaperV5ControlHelpers(t *testing.T) {
	// AIMD: additive increase under low RTT delta; multiplicative decrease on bloat or loss.
	inc, err := AIMDStep(10, 1, 15, 5, 20, 1.5, 0.5, false)
	if err != nil || inc != 11.5 {
		t.Fatalf("expected AIMD increase 11.5, got %v err=%v", inc, err)
	}
	dec, err := AIMDStep(10, 1, 15, 25, 20, 1.5, 0.5, false)
	if err != nil || dec != 5 {
		t.Fatalf("expected AIMD decrease 5, got %v err=%v", dec, err)
	}
	lossDec, err := AIMDStep(1.5, 1, 15, 0, 20, 1.5, 0.5, true)
	if err != nil || lossDec != 1 {
		t.Fatalf("expected AIMD floor 1, got %v err=%v", lossDec, err)
	}

	// Retry storm amplification: p=0.5, m=3 -> 1.875; p=0.8, m=3 -> 2.952.
	a5, err := RetryStormAmplification(0.5, 3)
	if err != nil || a5 != 1.875 {
		t.Fatalf("expected 1.875, got %v err=%v", a5, err)
	}
	a8, err := RetryStormAmplification(0.8, 3)
	if err != nil || a8 != 2.952 {
		t.Fatalf("expected 2.952, got %v err=%v", a8, err)
	}

	// ISP cap allowance: 1200 GB/mo * 10% / 30d = 4.0 GB/day.
	capGB, err := MonthlyCapAllowanceGB(1200, 0.10, 30)
	if err != nil || capGB != 4 {
		t.Fatalf("expected 4.0 GB/day, got %v err=%v", capGB, err)
	}

	// Weighted HRW score scales linearly with peer weight.
	s1, err := WeightedHRWScore(1, 0.5)
	if err != nil {
		t.Fatal(err)
	}
	s10, err := WeightedHRWScore(10, 0.5)
	if err != nil || math.Abs(s10-10*s1) > 0.002 {
		t.Fatalf("expected linear HRW scaling, got s1=%v s10=%v err=%v", s1, s10, err)
	}
	if _, err := RetryStormAmplification(1.0, 3); err == nil {
		t.Fatal("expected error for failProb=1.0")
	}
	if _, err := WeightedHRWScore(1, 1.0); err == nil {
		t.Fatal("expected error for hashDraw=1.0")
	}
}
