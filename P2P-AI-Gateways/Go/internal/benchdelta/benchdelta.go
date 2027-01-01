// =============================================================================
// File: P2P-AI-Gateways/Go/internal/benchdelta/benchdelta.go
// Purpose: Raw benchmark report validator, strict cold/warm phase delta
//          comparator, and honest 4-Corner Square Gate verdict emitter
//          (NEXT_TODO.md:382, NEXT_TODO.md:392).
//
// Capability contract:
//   - needs: Go standard library only (crypto/sha256, encoding/binary,
//            encoding/hex, errors, fmt, math, sort, strconv, strings)
//   - fails: ErrInvalidReport, ErrInvalidID, ErrMixedPhase,
//            ErrMissingWANMeasurements, ErrDuplicateRun, ErrInvalidThresholds,
//            ErrPhaseMismatch
//   - provide: DigestDomain, MaxRuns, MaxLimitations, Phase, PhaseCold,
//              PhaseWarm, Topology, TopologySingleMachine,
//              TopologyMultiGPUSameHost, TopologyLAN, TopologyWAN, Corner,
//              CornerSpeed, CornerAccuracy, CornerUsage, CornerHardwareFloor,
//              NetworkMeasurement, RunConfig, RunSample, SquareThresholds,
//              SquareVerdict, PhaseStats, DeltaEntry, Report,
//              ComparisonReport, ValidateThresholds, ValidateReport,
//              AverageSinglePhase, EvaluateSquareGate, ComparePhaseSlice,
//              CompareReport, ComputeDigest
//
// Security:
//   - CWE-20: strict ASCII allow-list for identifiers, closed enums for Phase
//     and Topology, lowercase 64-hex SHA-256 checks for model and raw artifact
//     digests, NaN/Inf rejection on all floating-point inputs.
//   - CWE-400: caps run count, limitation count, string lengths, and batch
//     size to keep validation and comparison memory bounded.
//   - Honesty invariants: refuses any WAN viability claim lacking measured
//     RTT/loss/bandwidth samples; refuses averaging cold and warm runs
//     together; compares deltas only within matching phases.
//   - Zero integer-width narrowing casts (gosec G115 clean); canonical
//     SHA-256 hashing uses netstring length framing.
// =============================================================================

package benchdelta

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

const (
	// DigestDomain domain-separates canonical benchmark comparison digests.
	DigestDomain = "P2P-AI-BENCHDELTA-V1"

	// MaxRuns caps benchmark runs per report (CWE-400).
	MaxRuns = 256
	// MaxLimitations caps limitation strings per report (CWE-400).
	MaxLimitations = 64
	// MaxIDLen caps identifier fields.
	MaxIDLen = 128
	// MaxTextLen caps limitation and label fields.
	MaxTextLen = 512
	// MaxConfigTokenLen caps quantization, dtype, compression, and KV labels.
	MaxConfigTokenLen = 64
	// MaxBatchSize caps benchmark batch size values.
	MaxBatchSize = 4096
	// MaxPeerCount caps peer counts in a benchmark run.
	MaxPeerCount = 1024
	// MaxNetworkSamples caps recorded network sample counts.
	MaxNetworkSamples = 1_000_000
	// sha256HexLen is the exact length of a lowercase hex SHA-256 digest.
	sha256HexLen = 64
)

var (
	ErrInvalidReport          = errors.New("benchdelta: invalid report")
	ErrInvalidID              = errors.New("benchdelta: invalid identifier")
	ErrMixedPhase             = errors.New("benchdelta: mixed cold and warm phases forbidden")
	ErrMissingWANMeasurements = errors.New("benchdelta: wan viability claim requires measured rtt/loss/bandwidth")
	ErrDuplicateRun           = errors.New("benchdelta: duplicate run id")
	ErrInvalidThresholds      = errors.New("benchdelta: invalid square gate thresholds")
	ErrPhaseMismatch          = errors.New("benchdelta: baseline phase mismatch")
)

// Phase distinguishes cold-start measurements from warm steady-state ones.
type Phase string

const (
	PhaseCold Phase = "cold"
	PhaseWarm Phase = "warm"
)

// Topology identifies the hardware and network layout of a benchmark run.
type Topology string

const (
	TopologySingleMachine    Topology = "single_machine"
	TopologyMultiGPUSameHost Topology = "multi_gpu_same_host"
	TopologyLAN              Topology = "lan"
	TopologyWAN              Topology = "wan"
)

// Corner identifies one of the 4 Square Gate admission corners.
type Corner string

const (
	CornerSpeed         Corner = "speed"
	CornerAccuracy      Corner = "accuracy"
	CornerUsage         Corner = "usage"
	CornerHardwareFloor Corner = "hardware_floor"
)

// NetworkMeasurement holds empirical network observations for a run.
type NetworkMeasurement struct {
	RTTMs            float64
	JitterMs         float64
	LossPct          float64
	BandwidthMbps    float64
	SampleCount      int
	MeasuredAtUnixMs int64
}

// RunConfig records the strategy tuple required for NEXT_TODO.md:392 sweeps.
type RunConfig struct {
	Quantization    string
	ActivationDType string
	Compression     string
	BatchSize       int
	KVStrategy      string
}

// RunSample captures one raw benchmark execution without pre-aggregation.
type RunSample struct {
	RunID             string
	ModelSHA256       string
	Topology          Topology
	Phase             Phase
	Config            RunConfig
	PeerCount         int
	LatencyMs         float64
	TokensPerSec      float64
	Accuracy          float64
	UsageRatio        float64
	VRAMMB            int
	RAMMB             int
	Network           *NetworkMeasurement
	RawArtifactSHA256 string
}

// SquareThresholds defines the 4-Corner Square Gate admission bounds.
type SquareThresholds struct {
	MaxLatencyMs  float64
	MinAccuracy   float64
	MaxUsageRatio float64
	MinVRAMMB     int
	MinRAMMB      int
}

// SquareVerdict reports an honest 4-Corner Square Gate decision.
type SquareVerdict struct {
	Admitted       bool
	FailedCorners  []Corner
	Reasons        []string
	EvaluatedPhase Phase
	Honest         bool
}

// PhaseStats holds single-phase descriptive statistics (never mixed cold/warm).
type PhaseStats struct {
	Phase            Phase
	Count            int
	MeanLatencyMs    float64
	MinLatencyMs     float64
	MaxLatencyMs     float64
	MeanTokensPerSec float64
	MeanAccuracy     float64
	MeanUsageRatio   float64
}

// DeltaEntry compares one run against a same-phase baseline run.
type DeltaEntry struct {
	RunID            string
	BaselineRunID    string
	Phase            Phase
	Config           RunConfig
	LatencyDeltaMs   float64
	LatencyPctChange float64
	TokPerSecDelta   float64
	TokPerSecPct     float64
	AccuracyDelta    float64
	UsageRatioDelta  float64
	Square           SquareVerdict
}

// Report represents a raw benchmark submission ready for validation and comparison.
type Report struct {
	ReportID               string
	BaselineRunID          string
	SecondaryBaselineRunID string
	Runs                   []RunSample
	ClaimsWANViability     bool
	Limitations            []string
	Thresholds             SquareThresholds
}

// ComparisonReport is the deterministic output of CompareReport.
type ComparisonReport struct {
	ReportID           string
	ReportDigest       string
	BaselineRunID      string
	ColdStats          *PhaseStats
	WarmStats          *PhaseStats
	WANMeasured        bool
	ClaimsWANViability bool
	Limitations        []string
	Deltas             []DeltaEntry
	OverallSquare      SquareVerdict
}

// ValidateThresholds checks that SquareThresholds are finite and in range.
func ValidateThresholds(t SquareThresholds) error {
	if !isFinite(t.MaxLatencyMs) || t.MaxLatencyMs <= 0 {
		return fmt.Errorf("%w: MaxLatencyMs must be finite and > 0", ErrInvalidThresholds)
	}
	if !isFinite(t.MinAccuracy) || t.MinAccuracy < 0 || t.MinAccuracy > 1 {
		return fmt.Errorf("%w: MinAccuracy must be finite and in [0, 1]", ErrInvalidThresholds)
	}
	if !isFinite(t.MaxUsageRatio) || t.MaxUsageRatio <= 0 || t.MaxUsageRatio > 1 {
		return fmt.Errorf("%w: MaxUsageRatio must be finite and in (0, 1]", ErrInvalidThresholds)
	}
	if t.MinVRAMMB < 0 || t.MinRAMMB < 0 {
		return fmt.Errorf("%w: hardware floor values must be >= 0", ErrInvalidThresholds)
	}
	return nil
}

// ValidateReport validates raw benchmark data, bounds, digests, and WAN honesty.
func ValidateReport(r Report) error {
	if err := validateID(r.ReportID, "report_id"); err != nil {
		return err
	}
	if err := validateID(r.BaselineRunID, "baseline_run_id"); err != nil {
		return err
	}
	if r.SecondaryBaselineRunID != "" {
		if err := validateID(r.SecondaryBaselineRunID, "secondary_baseline_run_id"); err != nil {
			return err
		}
		if r.SecondaryBaselineRunID == r.BaselineRunID {
			return fmt.Errorf("%w: secondary baseline duplicates primary baseline", ErrInvalidReport)
		}
	}
	if len(r.Runs) == 0 || len(r.Runs) > MaxRuns {
		return fmt.Errorf("%w: runs count %d out of range [1, %d]", ErrInvalidReport, len(r.Runs), MaxRuns)
	}
	if len(r.Limitations) == 0 || len(r.Limitations) > MaxLimitations {
		return fmt.Errorf("%w: limitations count %d out of range [1, %d]", ErrInvalidReport, len(r.Limitations), MaxLimitations)
	}
	for i, lim := range r.Limitations {
		trimmed := strings.TrimSpace(lim)
		if trimmed == "" || len(lim) > MaxTextLen || hasControlChars(lim) {
			return fmt.Errorf("%w: invalid limitation at index %d", ErrInvalidReport, i)
		}
	}
	if err := ValidateThresholds(r.Thresholds); err != nil {
		return err
	}

	byID := make(map[string]RunSample, len(r.Runs))
	wanMeasured := false
	for _, run := range r.Runs {
		if err := validateRun(run); err != nil {
			return err
		}
		if _, exists := byID[run.RunID]; exists {
			return fmt.Errorf("%w: %s", ErrDuplicateRun, run.RunID)
		}
		byID[run.RunID] = run
		if run.Topology == TopologyWAN && hasMeasuredWAN(run.Network) {
			wanMeasured = true
		}
	}

	primary, ok := byID[r.BaselineRunID]
	if !ok {
		return fmt.Errorf("%w: primary baseline %q not found in runs", ErrInvalidReport, r.BaselineRunID)
	}

	hasCold, hasWarm := false, false
	for _, run := range r.Runs {
		if run.Phase == PhaseCold {
			hasCold = true
		} else if run.Phase == PhaseWarm {
			hasWarm = true
		}
	}

	if r.SecondaryBaselineRunID != "" {
		secondary, ok := byID[r.SecondaryBaselineRunID]
		if !ok {
			return fmt.Errorf("%w: secondary baseline %q not found in runs", ErrInvalidReport, r.SecondaryBaselineRunID)
		}
		if secondary.Phase == primary.Phase {
			return fmt.Errorf("%w: secondary baseline must belong to the opposite phase of primary baseline", ErrPhaseMismatch)
		}
	} else if hasCold && hasWarm {
		return fmt.Errorf("%w: report mixes cold and warm runs without a same-phase secondary baseline", ErrPhaseMismatch)
	}

	if r.ClaimsWANViability && !wanMeasured {
		return ErrMissingWANMeasurements
	}
	return nil
}

// AverageSinglePhase computes descriptive stats for runs sharing one exact Phase.
// It refuses mixed cold and warm slices with ErrMixedPhase.
func AverageSinglePhase(runs []RunSample) (PhaseStats, error) {
	if len(runs) == 0 || len(runs) > MaxRuns {
		return PhaseStats{}, fmt.Errorf("%w: runs count %d out of range [1, %d]", ErrInvalidReport, len(runs), MaxRuns)
	}
	var targetPhase Phase
	var sumLat, sumTok, sumAcc, sumUsage float64
	minLat := math.Inf(1)
	maxLat := math.Inf(-1)

	for i, run := range runs {
		if err := validateRun(run); err != nil {
			return PhaseStats{}, err
		}
		if i == 0 {
			targetPhase = run.Phase
		} else if run.Phase != targetPhase {
			return PhaseStats{}, fmt.Errorf("%w: got %q and %q", ErrMixedPhase, targetPhase, run.Phase)
		}
		sumLat += run.LatencyMs
		sumTok += run.TokensPerSec
		sumAcc += run.Accuracy
		sumUsage += run.UsageRatio
		if run.LatencyMs < minLat {
			minLat = run.LatencyMs
		}
		if run.LatencyMs > maxLat {
			maxLat = run.LatencyMs
		}
	}

	denom := float64(len(runs))
	return PhaseStats{
		Phase:            targetPhase,
		Count:            len(runs),
		MeanLatencyMs:    sumLat / denom,
		MinLatencyMs:     minLat,
		MaxLatencyMs:     maxLat,
		MeanTokensPerSec: sumTok / denom,
		MeanAccuracy:     sumAcc / denom,
		MeanUsageRatio:   sumUsage / denom,
	}, nil
}

// EvaluateSquareGate evaluates all 4 Square Gate corners for a single run.
func EvaluateSquareGate(sample RunSample, th SquareThresholds) (SquareVerdict, error) {
	if err := ValidateThresholds(th); err != nil {
		return SquareVerdict{}, err
	}
	if err := validateRun(sample); err != nil {
		return SquareVerdict{}, err
	}

	var failed []Corner
	var reasons []string

	if sample.LatencyMs > th.MaxLatencyMs {
		failed = append(failed, CornerSpeed)
		reasons = append(reasons, fmt.Sprintf("speed: latency %.2fms exceeds max %.2fms", sample.LatencyMs, th.MaxLatencyMs))
	}
	if sample.Accuracy < th.MinAccuracy {
		failed = append(failed, CornerAccuracy)
		reasons = append(reasons, fmt.Sprintf("accuracy: %.4f below min %.4f", sample.Accuracy, th.MinAccuracy))
	}
	if sample.UsageRatio > th.MaxUsageRatio {
		failed = append(failed, CornerUsage)
		reasons = append(reasons, fmt.Sprintf("usage: ratio %.4f exceeds max %.4f", sample.UsageRatio, th.MaxUsageRatio))
	}
	if sample.VRAMMB < th.MinVRAMMB || sample.RAMMB < th.MinRAMMB {
		failed = append(failed, CornerHardwareFloor)
		reasons = append(reasons, fmt.Sprintf("hardware_floor: (VRAM=%dMB, RAM=%dMB) below (VRAM=%dMB, RAM=%dMB)",
			sample.VRAMMB, sample.RAMMB, th.MinVRAMMB, th.MinRAMMB))
	}

	return SquareVerdict{
		Admitted:       len(failed) == 0,
		FailedCorners:  failed,
		Reasons:        reasons,
		EvaluatedPhase: sample.Phase,
		Honest:         true,
	}, nil
}

// ComparePhaseSlice validates a homogeneous-phase slice, computes its stats,
// and emits deterministic deltas relative to baselineRunID.
func ComparePhaseSlice(runs []RunSample, baselineRunID string, th SquareThresholds) ([]DeltaEntry, PhaseStats, error) {
	if err := ValidateThresholds(th); err != nil {
		return nil, PhaseStats{}, err
	}
	if err := validateID(baselineRunID, "baseline_run_id"); err != nil {
		return nil, PhaseStats{}, err
	}
	stats, err := AverageSinglePhase(runs)
	if err != nil {
		return nil, PhaseStats{}, err
	}

	seen := make(map[string]RunSample, len(runs))
	for _, run := range runs {
		if _, dup := seen[run.RunID]; dup {
			return nil, PhaseStats{}, fmt.Errorf("%w: %s", ErrDuplicateRun, run.RunID)
		}
		seen[run.RunID] = run
	}
	baseline, ok := seen[baselineRunID]
	if !ok {
		return nil, PhaseStats{}, fmt.Errorf("%w: baseline %q not found in %s slice", ErrInvalidReport, baselineRunID, stats.Phase)
	}

	sortedRuns := append([]RunSample(nil), runs...)
	sort.Slice(sortedRuns, func(i, j int) bool {
		return sortedRuns[i].RunID < sortedRuns[j].RunID
	})

	deltas := make([]DeltaEntry, 0, len(sortedRuns))
	for _, run := range sortedRuns {
		verdict, err := EvaluateSquareGate(run, th)
		if err != nil {
			return nil, PhaseStats{}, err
		}
		latDelta := run.LatencyMs - baseline.LatencyMs
		latPct := (latDelta / baseline.LatencyMs) * 100.0
		tokDelta := run.TokensPerSec - baseline.TokensPerSec
		tokPct := 0.0
		if baseline.TokensPerSec > 0 {
			tokPct = (tokDelta / baseline.TokensPerSec) * 100.0
		}
		deltas = append(deltas, DeltaEntry{
			RunID:            run.RunID,
			BaselineRunID:    baseline.RunID,
			Phase:            run.Phase,
			Config:           run.Config,
			LatencyDeltaMs:   latDelta,
			LatencyPctChange: latPct,
			TokPerSecDelta:   tokDelta,
			TokPerSecPct:     tokPct,
			AccuracyDelta:    run.Accuracy - baseline.Accuracy,
			UsageRatioDelta:  run.UsageRatio - baseline.UsageRatio,
			Square:           verdict,
		})
	}
	return deltas, stats, nil
}

// ComputeDigest computes an order-invariant canonical SHA-256 digest for r.
func ComputeDigest(r Report) (string, error) {
	if err := ValidateReport(r); err != nil {
		return "", err
	}
	return hashReport(r), nil
}

// CompareReport validates r, separates cold and warm runs, computes same-phase
// deltas, emits an honest 4-Corner Square Gate verdict, and seals the digest.
func CompareReport(r Report) (ComparisonReport, error) {
	if err := ValidateReport(r); err != nil {
		return ComparisonReport{}, err
	}

	var coldRuns, warmRuns []RunSample
	byID := make(map[string]RunSample, len(r.Runs))
	wanMeasured := false
	for _, run := range r.Runs {
		byID[run.RunID] = run
		if run.Phase == PhaseCold {
			coldRuns = append(coldRuns, run)
		} else {
			warmRuns = append(warmRuns, run)
		}
		if run.Topology == TopologyWAN && hasMeasuredWAN(run.Network) {
			wanMeasured = true
		}
	}

	baselines := map[Phase]string{
		byID[r.BaselineRunID].Phase: r.BaselineRunID,
	}
	if r.SecondaryBaselineRunID != "" {
		baselines[byID[r.SecondaryBaselineRunID].Phase] = r.SecondaryBaselineRunID
	}

	var coldStats, warmStats *PhaseStats
	allDeltas := make([]DeltaEntry, 0, len(r.Runs))

	if len(coldRuns) > 0 {
		deltas, stats, err := ComparePhaseSlice(coldRuns, baselines[PhaseCold], r.Thresholds)
		if err != nil {
			return ComparisonReport{}, err
		}
		s := stats
		coldStats = &s
		allDeltas = append(allDeltas, deltas...)
	}
	if len(warmRuns) > 0 {
		deltas, stats, err := ComparePhaseSlice(warmRuns, baselines[PhaseWarm], r.Thresholds)
		if err != nil {
			return ComparisonReport{}, err
		}
		s := stats
		warmStats = &s
		allDeltas = append(allDeltas, deltas...)
	}

	sort.Slice(allDeltas, func(i, j int) bool {
		if allDeltas[i].Phase != allDeltas[j].Phase {
			return allDeltas[i].Phase < allDeltas[j].Phase
		}
		return allDeltas[i].RunID < allDeltas[j].RunID
	})

	failedSet := make(map[Corner]bool)
	var reasons []string
	for _, d := range allDeltas {
		if d.Square.Admitted {
			continue
		}
		for _, c := range d.Square.FailedCorners {
			failedSet[c] = true
		}
		for _, reason := range d.Square.Reasons {
			reasons = append(reasons, fmt.Sprintf("%s (%s): %s", d.RunID, d.Phase, reason))
		}
	}

	failedCorners := make([]Corner, 0, len(failedSet))
	for _, c := range []Corner{CornerSpeed, CornerAccuracy, CornerUsage, CornerHardwareFloor} {
		if failedSet[c] {
			failedCorners = append(failedCorners, c)
		}
	}

	evalPhase := byID[r.BaselineRunID].Phase
	if coldStats != nil && warmStats != nil {
		evalPhase = ""
	}

	lims := append([]string(nil), r.Limitations...)
	sort.Strings(lims)

	return ComparisonReport{
		ReportID:           r.ReportID,
		ReportDigest:       hashReport(r),
		BaselineRunID:      r.BaselineRunID,
		ColdStats:          coldStats,
		WarmStats:          warmStats,
		WANMeasured:        wanMeasured,
		ClaimsWANViability: r.ClaimsWANViability,
		Limitations:        lims,
		Deltas:             allDeltas,
		OverallSquare: SquareVerdict{
			Admitted:       len(failedCorners) == 0,
			FailedCorners:  failedCorners,
			Reasons:        reasons,
			EvaluatedPhase: evalPhase,
			Honest:         true,
		},
	}, nil
}

func validateRun(run RunSample) error {
	if err := validateID(run.RunID, "run_id"); err != nil {
		return err
	}
	if !isSHA256Hex(run.ModelSHA256) {
		return fmt.Errorf("%w: run %q invalid model_sha256", ErrInvalidReport, run.RunID)
	}
	if !isSHA256Hex(run.RawArtifactSHA256) {
		return fmt.Errorf("%w: run %q invalid raw_artifact_sha256", ErrInvalidReport, run.RunID)
	}
	if !validPhase(run.Phase) {
		return fmt.Errorf("%w: run %q invalid phase %q", ErrInvalidReport, run.RunID, run.Phase)
	}
	if !validTopology(run.Topology) {
		return fmt.Errorf("%w: run %q invalid topology %q", ErrInvalidReport, run.RunID, run.Topology)
	}
	if err := validateConfig(run.Config, run.RunID); err != nil {
		return err
	}
	if run.PeerCount < 1 || run.PeerCount > MaxPeerCount {
		return fmt.Errorf("%w: run %q peer_count %d out of range [1, %d]", ErrInvalidReport, run.RunID, run.PeerCount, MaxPeerCount)
	}
	if !isFinite(run.LatencyMs) || run.LatencyMs <= 0 {
		return fmt.Errorf("%w: run %q latency_ms must be finite and > 0", ErrInvalidReport, run.RunID)
	}
	if !isFinite(run.TokensPerSec) || run.TokensPerSec < 0 {
		return fmt.Errorf("%w: run %q tokens_per_sec must be finite and >= 0", ErrInvalidReport, run.RunID)
	}
	if !isFinite(run.Accuracy) || run.Accuracy < 0 || run.Accuracy > 1 {
		return fmt.Errorf("%w: run %q accuracy must be finite and in [0, 1]", ErrInvalidReport, run.RunID)
	}
	if !isFinite(run.UsageRatio) || run.UsageRatio < 0 || run.UsageRatio > 1 {
		return fmt.Errorf("%w: run %q usage_ratio must be finite and in [0, 1]", ErrInvalidReport, run.RunID)
	}
	if run.VRAMMB < 0 || run.RAMMB < 0 {
		return fmt.Errorf("%w: run %q memory values must be >= 0", ErrInvalidReport, run.RunID)
	}
	if run.Network != nil {
		if err := validateNetwork(run.Network, run.RunID); err != nil {
			return err
		}
	}
	return nil
}

func validateConfig(cfg RunConfig, runID string) error {
	if err := validateConfigToken(cfg.Quantization, "quantization", runID); err != nil {
		return err
	}
	if err := validateConfigToken(cfg.ActivationDType, "activation_dtype", runID); err != nil {
		return err
	}
	if err := validateConfigToken(cfg.Compression, "compression", runID); err != nil {
		return err
	}
	if err := validateConfigToken(cfg.KVStrategy, "kv_strategy", runID); err != nil {
		return err
	}
	if cfg.BatchSize < 1 || cfg.BatchSize > MaxBatchSize {
		return fmt.Errorf("%w: run %q batch_size %d out of range [1, %d]", ErrInvalidReport, runID, cfg.BatchSize, MaxBatchSize)
	}
	return nil
}

func validateConfigToken(v, field, runID string) error {
	if len(v) == 0 || len(v) > MaxConfigTokenLen || hasControlChars(v) || strings.TrimSpace(v) != v {
		return fmt.Errorf("%w: run %q invalid %s", ErrInvalidReport, runID, field)
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.'
		if !ok {
			return fmt.Errorf("%w: run %q invalid char in %s", ErrInvalidReport, runID, field)
		}
	}
	return nil
}

func validateNetwork(n *NetworkMeasurement, runID string) error {
	if n.SampleCount < 1 || n.SampleCount > MaxNetworkSamples {
		return fmt.Errorf("%w: run %q network sample_count %d out of range [1, %d]", ErrInvalidReport, runID, n.SampleCount, MaxNetworkSamples)
	}
	if !isFinite(n.RTTMs) || n.RTTMs <= 0 {
		return fmt.Errorf("%w: run %q network rtt_ms must be finite and > 0", ErrInvalidReport, runID)
	}
	if !isFinite(n.JitterMs) || n.JitterMs < 0 {
		return fmt.Errorf("%w: run %q network jitter_ms must be finite and >= 0", ErrInvalidReport, runID)
	}
	if !isFinite(n.LossPct) || n.LossPct < 0 || n.LossPct > 100 {
		return fmt.Errorf("%w: run %q network loss_pct must be finite and in [0, 100]", ErrInvalidReport, runID)
	}
	if !isFinite(n.BandwidthMbps) || n.BandwidthMbps <= 0 {
		return fmt.Errorf("%w: run %q network bandwidth_mbps must be finite and > 0", ErrInvalidReport, runID)
	}
	if n.MeasuredAtUnixMs <= 0 {
		return fmt.Errorf("%w: run %q network measured_at_unix_ms must be > 0", ErrInvalidReport, runID)
	}
	return nil
}

func hasMeasuredWAN(n *NetworkMeasurement) bool {
	if n == nil {
		return false
	}
	return n.SampleCount > 0 && n.MeasuredAtUnixMs > 0 &&
		isFinite(n.RTTMs) && n.RTTMs > 0 &&
		isFinite(n.JitterMs) && n.JitterMs >= 0 &&
		isFinite(n.LossPct) && n.LossPct >= 0 && n.LossPct <= 100 &&
		isFinite(n.BandwidthMbps) && n.BandwidthMbps > 0
}

func validPhase(p Phase) bool {
	return p == PhaseCold || p == PhaseWarm
}

func validTopology(t Topology) bool {
	switch t {
	case TopologySingleMachine, TopologyMultiGPUSameHost, TopologyLAN, TopologyWAN:
		return true
	default:
		return false
	}
}

func validateID(id, field string) error {
	if len(id) == 0 || len(id) > MaxIDLen {
		return fmt.Errorf("%w: %s length %d out of range [1, %d]", ErrInvalidID, field, len(id), MaxIDLen)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == ':'
		if !ok {
			return fmt.Errorf("%w: %s contains disallowed char", ErrInvalidID, field)
		}
	}
	return nil
}

func isSHA256Hex(s string) bool {
	if len(s) != sha256HexLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func isFinite(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

func hashReport(r Report) string {
	h := sha256.New()
	writeNetString(h, DigestDomain)
	writeNetString(h, r.ReportID)
	writeNetString(h, r.BaselineRunID)
	writeNetString(h, r.SecondaryBaselineRunID)
	writeBool(h, r.ClaimsWANViability)
	writeF64(h, r.Thresholds.MaxLatencyMs)
	writeF64(h, r.Thresholds.MinAccuracy)
	writeF64(h, r.Thresholds.MaxUsageRatio)
	writeInt(h, r.Thresholds.MinVRAMMB)
	writeInt(h, r.Thresholds.MinRAMMB)

	lims := append([]string(nil), r.Limitations...)
	sort.Strings(lims)
	writeInt(h, len(lims))
	for _, lim := range lims {
		writeNetString(h, lim)
	}

	runs := append([]RunSample(nil), r.Runs...)
	sort.Slice(runs, func(i, j int) bool {
		return runs[i].RunID < runs[j].RunID
	})
	writeInt(h, len(runs))
	for _, run := range runs {
		writeNetString(h, run.RunID)
		writeNetString(h, run.ModelSHA256)
		writeNetString(h, string(run.Topology))
		writeNetString(h, string(run.Phase))
		writeNetString(h, run.Config.Quantization)
		writeNetString(h, run.Config.ActivationDType)
		writeNetString(h, run.Config.Compression)
		writeInt(h, run.Config.BatchSize)
		writeNetString(h, run.Config.KVStrategy)
		writeInt(h, run.PeerCount)
		writeF64(h, run.LatencyMs)
		writeF64(h, run.TokensPerSec)
		writeF64(h, run.Accuracy)
		writeF64(h, run.UsageRatio)
		writeInt(h, run.VRAMMB)
		writeInt(h, run.RAMMB)
		writeNetString(h, run.RawArtifactSHA256)
		if run.Network != nil {
			writeBool(h, true)
			writeF64(h, run.Network.RTTMs)
			writeF64(h, run.Network.JitterMs)
			writeF64(h, run.Network.LossPct)
			writeF64(h, run.Network.BandwidthMbps)
			writeInt(h, run.Network.SampleCount)
			writeI64(h, run.Network.MeasuredAtUnixMs)
		} else {
			writeBool(h, false)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func writeNetString(h interface{ Write([]byte) (int, error) }, s string) {
	_, _ = h.Write([]byte(strconv.Itoa(len(s))))
	_, _ = h.Write([]byte{':'})
	_, _ = h.Write([]byte(s))
	_, _ = h.Write([]byte{','})
}

func writeInt(h interface{ Write([]byte) (int, error) }, v int) {
	writeNetString(h, strconv.Itoa(v))
}

func writeI64(h interface{ Write([]byte) (int, error) }, v int64) {
	writeNetString(h, strconv.FormatInt(v, 10))
}

func writeF64(h interface{ Write([]byte) (int, error) }, v float64) {
	if v == 0 {
		v = 0
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], math.Float64bits(v))
	_, _ = h.Write(buf[:])
}

func writeBool(h interface{ Write([]byte) (int, error) }, v bool) {
	if v {
		_, _ = h.Write([]byte{1})
	} else {
		_, _ = h.Write([]byte{0})
	}
}
