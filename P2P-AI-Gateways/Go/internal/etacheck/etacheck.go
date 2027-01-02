// =============================================================================
// File: P2P-AI-Gateways/Go/internal/etacheck/etacheck.go
// Purpose: Bounded ETA accuracy residual tracker (MAE, P90, signed bias without
//          NaN/Inf, honest estimate-vs-actual labeling) and tier-output quality
//          comparison checker against baseline prompt/response metrics
//          (R-012, R-015).
//
// Capability contract:
//   - needs: Go standard library only (errors, fmt, math, sort, strings, sync)
//   - fails: ErrInvalidConfig, ErrInvalidSample, ErrNonFiniteValue,
//            ErrNoSamples, ErrInvalidMetrics, ErrPromptMismatch,
//            ErrUncalibratedJudge
//   - provide: Policy, DefaultPolicy, Sample, Report, Tracker, NewTracker,
//              BaselineMetrics, CandidateMetrics, ComparePolicy,
//              DefaultComparePolicy, Comparison, CompareTierOutput
//
// Security:
//   - CWE-20 / CWE-369: validates non-empty bounded identifiers, 64-char
//     lower-hex non-zero SHA-256 prompt digests, finite non-negative estimates,
//     strictly positive actual durations, and [0,1] normalized score ranges
//     before any arithmetic or division.
//   - CWE-400: hard ceiling on ring-buffer sample capacity (MaxAllowedSamples)
//     and response byte counters (MaxResponseBytes) prevents unbounded memory
//     growth.
//   - Honest reporting (R-012 / R-015): reports explicitly separate runtime ETA
//     estimates from measured actuals and never mixes ETA regression metrics
//     into task-quality comparisons.
// =============================================================================

package etacheck

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
)

const (
	// DefaultMaxSamples is the default bounded ring-buffer capacity.
	DefaultMaxSamples = 1024
	// MaxAllowedSamples is the hard upper bound on retained ETA samples (CWE-400).
	MaxAllowedSamples = 16384
	// MaxIDBytes bounds request IDs and tier identifiers.
	MaxIDBytes = 128
	// MaxDurationMs bounds a single ETA estimate or measured duration (24 h).
	MaxDurationMs = 86_400_000.0
	// MaxResponseBytes bounds prompt/response size metrics (64 MiB).
	MaxResponseBytes int64 = 64 << 20

	// RoleETARegression identifies ETA tracker reports as latency regression only.
	RoleETARegression = "eta_estimate_vs_actual"
	// LabelEstimate identifies predicted ETA values.
	LabelEstimate = "predicted_eta_estimate"
	// LabelActual identifies measured wall-clock actuals.
	LabelActual = "measured_actual_latency"
	// RoleTierComparison identifies tier-output quality comparison reports.
	RoleTierComparison = "tier_output_vs_baseline"

	// DefaultMaxMAEMs is the default mean absolute error threshold (ms).
	DefaultMaxMAEMs = 250.0
	// DefaultMaxP90Ms is the default P90 absolute error threshold (ms).
	DefaultMaxP90Ms = 500.0
	// DefaultMaxAbsBiasMs is the default absolute signed bias threshold (ms).
	DefaultMaxAbsBiasMs = 150.0

	// DefaultMaxQualityDrop is the default allowed drop in normalized quality.
	DefaultMaxQualityDrop = 0.05
	// DefaultMaxRuleDrop is the default allowed drop in deterministic rule pass rate.
	DefaultMaxRuleDrop = 0.0
	// DefaultMaxGroundedDrop is the default allowed drop in groundedness score.
	DefaultMaxGroundedDrop = 0.05
	// DefaultMaxLatencyRatio caps candidate latency relative to baseline latency.
	DefaultMaxLatencyRatio = 2.0
	// DefaultMinCalibratedWeight requires a positive calibrated judge weight.
	DefaultMinCalibratedWeight = 0.5

	sha256HexLen = 64
)

var (
	// ErrInvalidConfig indicates invalid tracker or comparison policy bounds.
	ErrInvalidConfig = errors.New("etacheck: invalid configuration")
	// ErrInvalidSample indicates invalid request ID, negative/zero duration, or cap breach.
	ErrInvalidSample = errors.New("etacheck: invalid eta sample")
	// ErrNonFiniteValue indicates NaN or Inf in input or derived metrics.
	ErrNonFiniteValue = errors.New("etacheck: non-finite floating-point value")
	// ErrNoSamples indicates report generation was attempted with zero samples.
	ErrNoSamples = errors.New("etacheck: no samples recorded")
	// ErrInvalidMetrics indicates malformed baseline or candidate quality metrics.
	ErrInvalidMetrics = errors.New("etacheck: invalid quality metrics")
	// ErrPromptMismatch indicates baseline and candidate prompt digests differ.
	ErrPromptMismatch = errors.New("etacheck: prompt digest mismatch")
	// ErrUncalibratedJudge indicates quality fallback lacks a calibrated judge.
	ErrUncalibratedJudge = errors.New("etacheck: uncalibrated judge refused")
)

// Policy configures bounded ETA accuracy evaluation thresholds.
type Policy struct {
	MaxSamples   int
	MaxMAEMs     float64
	MaxP90Ms     float64
	MaxAbsBiasMs float64
}

// DefaultPolicy returns conservative default thresholds for ETA tracking.
func DefaultPolicy() Policy {
	return Policy{
		MaxSamples:   DefaultMaxSamples,
		MaxMAEMs:     DefaultMaxMAEMs,
		MaxP90Ms:     DefaultMaxP90Ms,
		MaxAbsBiasMs: DefaultMaxAbsBiasMs,
	}
}

// Sample pairs an estimated duration with its measured actual duration (ms).
// Residual is defined as EstimateMs - ActualMs (positive = overestimate,
// negative = underestimate).
type Sample struct {
	RequestID  string
	EstimateMs float64
	ActualMs   float64
}

// Report summarizes bounded ETA residual accuracy without mixing task scores.
type Report struct {
	Role                  string
	EstimateLabel         string
	ActualLabel           string
	MixesWithTaskAccuracy bool
	WindowCount           int
	TotalRecorded         uint64
	EvictedCount          uint64
	MAEMs                 float64
	P90Ms                 float64
	BiasMs                float64
	MaxAbsErrMs           float64
	BiasDirection         string
	Passed                bool
	Reason                string
}

// Tracker maintains a bounded, concurrency-safe ring buffer of ETA residuals.
type Tracker struct {
	mu      sync.Mutex
	policy  Policy
	buf     []Sample
	head    int
	count   int
	total   uint64
	evicted uint64
}

// NewTracker validates policy and returns a bounded ETA residual tracker.
func NewTracker(policy Policy) (*Tracker, error) {
	if policy.MaxSamples == 0 {
		policy.MaxSamples = DefaultMaxSamples
	}
	if policy.MaxSamples < 1 || policy.MaxSamples > MaxAllowedSamples {
		return nil, ErrInvalidConfig
	}
	if !isFiniteNonNeg(policy.MaxMAEMs) ||
		!isFiniteNonNeg(policy.MaxP90Ms) ||
		!isFiniteNonNeg(policy.MaxAbsBiasMs) {
		return nil, ErrInvalidConfig
	}
	return &Tracker{
		policy: policy,
		buf:    make([]Sample, policy.MaxSamples),
	}, nil
}

// Record validates and stores one estimate-vs-actual observation in the ring buffer.
func (t *Tracker) Record(s Sample) error {
	if t == nil {
		return ErrInvalidConfig
	}
	if !validID(s.RequestID) {
		return ErrInvalidSample
	}
	if !isFinite(s.EstimateMs) || !isFinite(s.ActualMs) {
		return ErrNonFiniteValue
	}
	if s.EstimateMs < 0 || s.EstimateMs > MaxDurationMs {
		return ErrInvalidSample
	}
	if s.ActualMs <= 0 || s.ActualMs > MaxDurationMs {
		return ErrInvalidSample
	}
	residual := s.EstimateMs - s.ActualMs
	if !isFinite(residual) {
		return ErrNonFiniteValue
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.count == len(t.buf) {
		t.evicted++
	} else {
		t.count++
	}
	t.buf[t.head] = s
	t.head = (t.head + 1) % len(t.buf)
	t.total++
	return nil
}

// Evaluate computes MAE, nearest-rank P90 absolute error, and signed mean bias
// over the currently retained window, guaranteeing finite outputs.
func (t *Tracker) Evaluate() (Report, error) {
	if t == nil {
		return Report{}, ErrInvalidConfig
	}
	t.mu.Lock()
	n := t.count
	if n == 0 {
		t.mu.Unlock()
		return Report{}, ErrNoSamples
	}
	snapshot := make([]Sample, n)
	start := 0
	if n == len(t.buf) {
		start = t.head
	}
	for i := 0; i < n; i++ {
		snapshot[i] = t.buf[(start+i)%len(t.buf)]
	}
	total := t.total
	evicted := t.evicted
	policy := t.policy
	t.mu.Unlock()

	absErrs := make([]float64, n)
	var sumAbs float64
	var sumSigned float64
	var maxAbs float64

	for i, s := range snapshot {
		if !isFinite(s.EstimateMs) || !isFinite(s.ActualMs) {
			return Report{}, ErrNonFiniteValue
		}
		residual := s.EstimateMs - s.ActualMs
		absErr := math.Abs(residual)
		if !isFinite(residual) || !isFinite(absErr) {
			return Report{}, ErrNonFiniteValue
		}
		absErrs[i] = absErr
		sumAbs += absErr
		sumSigned += residual
		if !isFinite(sumAbs) || !isFinite(sumSigned) {
			return Report{}, ErrNonFiniteValue
		}
		if absErr > maxAbs {
			maxAbs = absErr
		}
	}

	denom := float64(n)
	mae := sumAbs / denom
	bias := sumSigned / denom
	if !isFinite(mae) || !isFinite(bias) || !isFinite(maxAbs) {
		return Report{}, ErrNonFiniteValue
	}

	sort.Float64s(absErrs)
	// Nearest-rank P90 index: ceil(0.90 * n) - 1, clamped within [0, n-1].
	p90Idx := int(math.Ceil(0.90*denom)) - 1
	if p90Idx < 0 {
		p90Idx = 0
	}
	if p90Idx >= n {
		p90Idx = n - 1
	}
	p90 := absErrs[p90Idx]
	if !isFinite(p90) {
		return Report{}, ErrNonFiniteValue
	}

	direction := "unbiased"
	switch {
	case bias > 0:
		direction = "overestimate"
	case bias < 0:
		direction = "underestimate"
	}

	reasons := make([]string, 0, 3)
	if mae > policy.MaxMAEMs {
		reasons = append(reasons, "mae_exceeded")
	}
	if p90 > policy.MaxP90Ms {
		reasons = append(reasons, "p90_exceeded")
	}
	if math.Abs(bias) > policy.MaxAbsBiasMs {
		reasons = append(reasons, "bias_exceeded")
	}
	passed := len(reasons) == 0
	reason := "within_bounds"
	if !passed {
		reason = strings.Join(reasons, ",")
	}

	return Report{
		Role:                  RoleETARegression,
		EstimateLabel:         LabelEstimate,
		ActualLabel:           LabelActual,
		MixesWithTaskAccuracy: false,
		WindowCount:           n,
		TotalRecorded:         total,
		EvictedCount:          evicted,
		MAEMs:                 mae,
		P90Ms:                 p90,
		BiasMs:                bias,
		MaxAbsErrMs:           maxAbs,
		BiasDirection:         direction,
		Passed:                passed,
		Reason:                reason,
	}, nil
}

// BaselineMetrics captures reference prompt/response metrics for a task.
type BaselineMetrics struct {
	PromptDigest  string
	Tier          string
	RulePassRate  float64
	QualityScore  float64
	GroundedScore float64
	LatencyMs     float64
	PromptBytes   int64
	ResponseBytes int64
}

// CandidateMetrics captures a tier's observed prompt/response metrics against
// the same baseline prompt digest.
type CandidateMetrics struct {
	PromptDigest     string
	Tier             string
	RulePassRate     float64
	QualityScore     float64
	GroundedScore    float64
	LatencyMs        float64
	PromptBytes      int64
	ResponseBytes    int64
	CalibratedWeight float64
}

// ComparePolicy configures tolerances for tier-output comparison vs baseline.
type ComparePolicy struct {
	MaxQualityDrop      float64
	MaxRuleDrop         float64
	MaxGroundedDrop     float64
	MaxLatencyRatio     float64
	MinCalibratedWeight float64
}

// DefaultComparePolicy returns fail-closed comparison thresholds.
func DefaultComparePolicy() ComparePolicy {
	return ComparePolicy{
		MaxQualityDrop:      DefaultMaxQualityDrop,
		MaxRuleDrop:         DefaultMaxRuleDrop,
		MaxGroundedDrop:     DefaultMaxGroundedDrop,
		MaxLatencyRatio:     DefaultMaxLatencyRatio,
		MinCalibratedWeight: DefaultMinCalibratedWeight,
	}
}

// Comparison reports the outcome of comparing a tier output against baseline.
type Comparison struct {
	Role           string
	PromptDigest   string
	BaselineTier   string
	CandidateTier  string
	QualityDelta   float64
	RulePassDelta  float64
	GroundedDelta  float64
	LatencyRatio   float64
	ByteDelta      int64
	Passed         bool
	Reason         string
	UsedRubricGate bool
}

// CompareTierOutput checks candidate prompt/response metrics against baseline
// metrics for the identical prompt digest. Fails closed on non-finite values,
// mismatched prompt digests, uncalibrated judges, or tolerance regressions.
func CompareTierOutput(policy ComparePolicy, base BaselineMetrics, cand CandidateMetrics) (Comparison, error) {
	if err := validateComparePolicy(policy); err != nil {
		return Comparison{}, err
	}
	if err := validateBaseline(base); err != nil {
		return Comparison{}, err
	}
	if err := validateCandidate(cand); err != nil {
		return Comparison{}, err
	}
	if base.PromptDigest != cand.PromptDigest {
		return Comparison{}, ErrPromptMismatch
	}
	if base.PromptBytes != cand.PromptBytes {
		return Comparison{}, fmt.Errorf("%w: prompt byte count mismatch", ErrPromptMismatch)
	}

	qualityDelta := cand.QualityScore - base.QualityScore
	ruleDelta := cand.RulePassRate - base.RulePassRate
	groundedDelta := cand.GroundedScore - base.GroundedScore
	latencyRatio := cand.LatencyMs / base.LatencyMs
	if !isFinite(qualityDelta) || !isFinite(ruleDelta) || !isFinite(groundedDelta) || !isFinite(latencyRatio) {
		return Comparison{}, ErrNonFiniteValue
	}

	cmp := Comparison{
		Role:          RoleTierComparison,
		PromptDigest:  base.PromptDigest,
		BaselineTier:  base.Tier,
		CandidateTier: cand.Tier,
		QualityDelta:  qualityDelta,
		RulePassDelta: ruleDelta,
		GroundedDelta: groundedDelta,
		LatencyRatio:  latencyRatio,
		ByteDelta:     cand.ResponseBytes - base.ResponseBytes,
	}

	// Deterministic rule pass check comes first; only rubric/quality fallback
	// needs a calibrated judge weight.
	if ruleDelta < -policy.MaxRuleDrop {
		cmp.Passed = false
		cmp.Reason = "rule_pass_regressed"
		return cmp, nil
	}
	if latencyRatio > policy.MaxLatencyRatio {
		cmp.Passed = false
		cmp.Reason = "latency_ratio_exceeded"
		return cmp, nil
	}

	// Require a calibrated judge whenever non-rule scores are relied upon.
	if cand.CalibratedWeight < policy.MinCalibratedWeight {
		return cmp, ErrUncalibratedJudge
	}
	cmp.UsedRubricGate = true

	switch {
	case qualityDelta < -policy.MaxQualityDrop:
		cmp.Passed = false
		cmp.Reason = "quality_regressed"
	case groundedDelta < -policy.MaxGroundedDrop:
		cmp.Passed = false
		cmp.Reason = "groundedness_regressed"
	default:
		cmp.Passed = true
		cmp.Reason = "within_baseline_bounds"
	}
	return cmp, nil
}

func validateComparePolicy(p ComparePolicy) error {
	if !isUnitFinite(p.MaxQualityDrop) ||
		!isUnitFinite(p.MaxRuleDrop) ||
		!isUnitFinite(p.MaxGroundedDrop) ||
		!isFinite(p.MaxLatencyRatio) || p.MaxLatencyRatio <= 0 ||
		!isUnitFinite(p.MinCalibratedWeight) || p.MinCalibratedWeight <= 0 {
		return ErrInvalidConfig
	}
	return nil
}

func validateBaseline(b BaselineMetrics) error {
	if !validNonZeroHex64(b.PromptDigest) || !validID(b.Tier) {
		return ErrInvalidMetrics
	}
	if !isUnitFinite(b.RulePassRate) || !isUnitFinite(b.QualityScore) || !isUnitFinite(b.GroundedScore) {
		return ErrInvalidMetrics
	}
	if !isFinite(b.LatencyMs) || b.LatencyMs <= 0 || b.LatencyMs > MaxDurationMs {
		return ErrInvalidMetrics
	}
	if b.PromptBytes <= 0 || b.PromptBytes > MaxResponseBytes ||
		b.ResponseBytes < 0 || b.ResponseBytes > MaxResponseBytes {
		return ErrInvalidMetrics
	}
	return nil
}

func validateCandidate(c CandidateMetrics) error {
	if !validNonZeroHex64(c.PromptDigest) || !validID(c.Tier) {
		return ErrInvalidMetrics
	}
	if !isUnitFinite(c.RulePassRate) || !isUnitFinite(c.QualityScore) || !isUnitFinite(c.GroundedScore) {
		return ErrInvalidMetrics
	}
	if !isUnitFinite(c.CalibratedWeight) {
		return ErrInvalidMetrics
	}
	if !isFinite(c.LatencyMs) || c.LatencyMs < 0 || c.LatencyMs > MaxDurationMs {
		return ErrInvalidMetrics
	}
	if c.PromptBytes <= 0 || c.PromptBytes > MaxResponseBytes ||
		c.ResponseBytes < 0 || c.ResponseBytes > MaxResponseBytes {
		return ErrInvalidMetrics
	}
	return nil
}

func isFinite(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

func isFiniteNonNeg(v float64) bool {
	return isFinite(v) && v >= 0
}

func isUnitFinite(v float64) bool {
	return isFinite(v) && v >= 0 && v <= 1
}

func validID(s string) bool {
	if s == "" || len(s) > MaxIDBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':' {
			continue
		}
		return false
	}
	return true
}

func validNonZeroHex64(s string) bool {
	if len(s) != sha256HexLen {
		return false
	}
	allZero := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			if c != '0' {
				allZero = false
			}
			continue
		}
		return false
	}
	return !allZero
}
