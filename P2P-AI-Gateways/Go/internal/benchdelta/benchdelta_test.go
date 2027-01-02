package benchdelta

import (
	"errors"
	"math"
	"strings"
	"testing"
)

func testDigest(ch string) string {
	return strings.Repeat(ch, 64)
}

func validThresholds() SquareThresholds {
	return SquareThresholds{
		MaxLatencyMs:  500,
		MinAccuracy:   0.90,
		MaxUsageRatio: 0.85,
		MinVRAMMB:     8192,
		MinRAMMB:      16384,
	}
}

func sampleRun(id string, phase Phase, topo Topology, lat, tok, acc, usage float64) RunSample {
	return RunSample{
		RunID:             id,
		ModelSHA256:       testDigest("a"),
		Topology:          topo,
		Phase:             phase,
		Config:            RunConfig{Quantization: "Q4_K_M", ActivationDType: "fp16", Compression: "zstd", BatchSize: 4, KVStrategy: "paged"},
		PeerCount:         2,
		LatencyMs:         lat,
		TokensPerSec:      tok,
		Accuracy:          acc,
		UsageRatio:        usage,
		VRAMMB:            16384,
		RAMMB:             32768,
		RawArtifactSHA256: testDigest("b"),
	}
}

func TestCompareReport_ValidDualPhaseAndDigestOrderInvariance(t *testing.T) {
	wanNet := &NetworkMeasurement{
		RTTMs:            42.5,
		JitterMs:         3.2,
		LossPct:          0.1,
		BandwidthMbps:    120.0,
		SampleCount:      200,
		MeasuredAtUnixMs: 1_700_000_000_000,
	}
	coldBase := sampleRun("cold-base", PhaseCold, TopologyLAN, 400, 18, 0.94, 0.60)
	coldZstd := sampleRun("cold-wan", PhaseCold, TopologyWAN, 460, 15, 0.93, 0.65)
	coldZstd.Network = wanNet
	coldZstd.Config.Compression = "lz4"
	warmBase := sampleRun("warm-base", PhaseWarm, TopologyLAN, 120, 45, 0.95, 0.55)
	warmFast := sampleRun("warm-fast", PhaseWarm, TopologyLAN, 100, 54, 0.95, 0.58)

	r1 := Report{
		ReportID:               "bench-2027-01-01",
		BaselineRunID:          "cold-base",
		SecondaryBaselineRunID: "warm-base",
		Runs:                   []RunSample{warmFast, coldZstd, coldBase, warmBase},
		ClaimsWANViability:     true,
		Limitations:            []string{"No CUDA host tested", "Two-peer synthetic load"},
		Thresholds:             validThresholds(),
	}
	r2 := r1
	r2.Runs = []RunSample{coldBase, warmBase, coldZstd, warmFast}
	r2.Limitations = []string{"Two-peer synthetic load", "No CUDA host tested"}

	c1, err := CompareReport(r1)
	if err != nil {
		t.Fatalf("CompareReport(r1) failed: %v", err)
	}
	c2, err := CompareReport(r2)
	if err != nil {
		t.Fatalf("CompareReport(r2) failed: %v", err)
	}
	if c1.ReportDigest != c2.ReportDigest {
		t.Fatalf("digest mismatch across reordered inputs: %s vs %s", c1.ReportDigest, c2.ReportDigest)
	}
	if !c1.OverallSquare.Admitted || !c1.OverallSquare.Honest {
		t.Fatalf("expected honest admitted square verdict, got %+v", c1.OverallSquare)
	}
	if !c1.WANMeasured || c1.ColdStats == nil || c1.WarmStats == nil {
		t.Fatalf("expected measured WAN and separated cold/warm stats: %+v", c1)
	}
	if math.Abs(c1.ColdStats.MeanLatencyMs-430) > 1e-9 {
		t.Fatalf("unexpected cold mean latency: %v", c1.ColdStats.MeanLatencyMs)
	}
	if math.Abs(c1.WarmStats.MeanLatencyMs-110) > 1e-9 {
		t.Fatalf("unexpected warm mean latency: %v", c1.WarmStats.MeanLatencyMs)
	}
}

func TestCompareReport_RefusesWANViabilityWithoutMeasurements(t *testing.T) {
	r := Report{
		ReportID:           "wan-unmeasured",
		BaselineRunID:      "lan-1",
		Runs:               []RunSample{sampleRun("lan-1", PhaseWarm, TopologyWAN, 200, 30, 0.94, 0.6)},
		ClaimsWANViability: true,
		Limitations:        []string{"WAN unmeasured"},
		Thresholds:         validThresholds(),
	}
	_, err := CompareReport(r)
	if !errors.Is(err, ErrMissingWANMeasurements) {
		t.Fatalf("expected ErrMissingWANMeasurements, got %v", err)
	}
}

func TestAverageSinglePhase_RefusesMixedColdWarm(t *testing.T) {
	runs := []RunSample{
		sampleRun("c1", PhaseCold, TopologyLAN, 400, 15, 0.92, 0.5),
		sampleRun("w1", PhaseWarm, TopologyLAN, 100, 45, 0.92, 0.5),
	}
	_, err := AverageSinglePhase(runs)
	if !errors.Is(err, ErrMixedPhase) {
		t.Fatalf("expected ErrMixedPhase, got %v", err)
	}
}

func TestCompareReport_RefusesMixedPhasesWithoutSecondaryBaseline(t *testing.T) {
	r := Report{
		ReportID:      "mixed-no-secondary",
		BaselineRunID: "c1",
		Runs: []RunSample{
			sampleRun("c1", PhaseCold, TopologyLAN, 400, 15, 0.92, 0.5),
			sampleRun("w1", PhaseWarm, TopologyLAN, 100, 45, 0.92, 0.5),
		},
		Limitations: []string{"Missing warm baseline"},
		Thresholds:  validThresholds(),
	}
	_, err := CompareReport(r)
	if !errors.Is(err, ErrPhaseMismatch) {
		t.Fatalf("expected ErrPhaseMismatch, got %v", err)
	}
}

func TestCompareReport_SquareGateFailsAllFourCornersHonestly(t *testing.T) {
	bad := sampleRun("bad-1", PhaseWarm, TopologyLAN, 900, 5, 0.70, 0.95)
	bad.VRAMMB = 2048
	bad.RAMMB = 4096

	r := Report{
		ReportID:      "square-fail",
		BaselineRunID: "bad-1",
		Runs:          []RunSample{bad},
		Limitations:   []string{"Single failing run"},
		Thresholds:    validThresholds(),
	}
	comp, err := CompareReport(r)
	if err != nil {
		t.Fatalf("CompareReport failed: %v", err)
	}
	if comp.OverallSquare.Admitted {
		t.Fatal("expected square gate rejection")
	}
	if len(comp.OverallSquare.FailedCorners) != 4 {
		t.Fatalf("expected 4 failed corners, got %v", comp.OverallSquare.FailedCorners)
	}
}

func TestValidateReport_RejectsInvalidBoundsAndNaN(t *testing.T) {
	nanRun := sampleRun("nan-1", PhaseCold, TopologyLAN, math.NaN(), 10, 0.95, 0.5)
	r := Report{
		ReportID:      "nan-report",
		BaselineRunID: "nan-1",
		Runs:          []RunSample{nanRun},
		Limitations:   []string{"None"},
		Thresholds:    validThresholds(),
	}
	if err := ValidateReport(r); !errors.Is(err, ErrInvalidReport) {
		t.Fatalf("expected ErrInvalidReport for NaN latency, got %v", err)
	}

	dupRun := sampleRun("dup-1", PhaseWarm, TopologyLAN, 100, 40, 0.95, 0.5)
	rDup := Report{
		ReportID:      "dup-report",
		BaselineRunID: "dup-1",
		Runs:          []RunSample{dupRun, dupRun},
		Limitations:   []string{"Duplicate test"},
		Thresholds:    validThresholds(),
	}
	if err := ValidateReport(rDup); !errors.Is(err, ErrDuplicateRun) {
		t.Fatalf("expected ErrDuplicateRun, got %v", err)
	}

	badID := rDup
	badID.Runs = []RunSample{dupRun}
	badID.ReportID = "bad id with spaces"
	if err := ValidateReport(badID); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("expected ErrInvalidID, got %v", err)
	}
}
