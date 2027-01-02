// =============================================================================
// File: P2P-AI-Gateways/Go/internal/embedrank/embedrank.go
// Purpose: Cosine-similarity embedding tool shortlist ranker with strict
//          NaN/Inf/dimension/norm guards, deterministic tie-breaking, and a
//          scorecard-improvement promotion gate over the lexical baseline
//          (docs/features/tool-capability-plan.md:170).
//          Complements the minimal internal/toolrank helper with full input
//          bounds, scaled norm computation, duplicate-ID rejection, and
//          multi-metric promotion checks.
//
// Capability contract:
//   - needs: Go standard library only (errors, fmt, math, sort, strings)
//   - fails: ErrInvalidConfig, ErrInvalidQuery, ErrInvalidCandidate,
//            ErrDuplicateID, ErrDimMismatch, ErrNonFiniteValue,
//            ErrInvalidScorecard
//   - provide: Config, DefaultConfig, ValidateConfig, Candidate, RankedTool,
//              Cosine, Rank, Scorecard, PromotionDecision, EvaluatePromotion
//
// Security:
//   - CWE-20 / CWE-369: rejects empty/control-char IDs, duplicate candidate
//     IDs, empty or mismatched-dimension vectors, NaN/Inf values, out-of-range
//     similarity floors, and malformed scorecard probabilities.
//   - CWE-400: enforces hard ceilings on vector dimension (MaxDimension),
//     candidate slice size (MaxCandidates), ID/model length (MaxIDLen /
//     MaxModelLen), and returned shortlist size (MaxTopK).
//   - Honest promotion gate (tool-capability-plan.md item 6): refuses to
//     replace the lexical baseline unless the embedding scorecard strictly
//     improves without error-rate or MRR regression.
// =============================================================================

package embedrank

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
)

const (
	// MaxDimension caps embedding vector length to prevent excessive CPU/RAM use (CWE-400).
	MaxDimension = 4096
	// MaxCandidates caps the number of candidate tools ranked in one call (CWE-400).
	MaxCandidates = 2048
	// MaxTopK caps the shortlist size returned to the prompt builder (CWE-400).
	MaxTopK = 256
	// MaxIDLen caps tool identifier length (CWE-20 / CWE-400).
	MaxIDLen = 128
	// MaxModelLen caps embedding model identifier length (CWE-20 / CWE-400).
	MaxModelLen = 128

	// RankerLexical identifies the baseline word-match ranker.
	RankerLexical = "lexical"
	// RankerEmbedding identifies the candidate embedding-similarity ranker.
	RankerEmbedding = "embedding"
)

var (
	// ErrInvalidConfig is returned when Config bounds or floors are invalid.
	ErrInvalidConfig = errors.New("embedrank: invalid config")
	// ErrInvalidQuery is returned when the query vector or topK is invalid.
	ErrInvalidQuery = errors.New("embedrank: invalid query")
	// ErrInvalidCandidate is returned when a candidate list or entry is invalid.
	ErrInvalidCandidate = errors.New("embedrank: invalid candidate")
	// ErrDuplicateID is returned when two candidates share the same ID.
	ErrDuplicateID = errors.New("embedrank: duplicate candidate id")
	// ErrDimMismatch is returned when vector dimensions do not match.
	ErrDimMismatch = errors.New("embedrank: vector dimension mismatch")
	// ErrNonFiniteValue is returned when a vector or scorecard contains NaN or Inf.
	ErrNonFiniteValue = errors.New("embedrank: non-finite float value")
	// ErrInvalidScorecard is returned when scorecard metrics or ranker labels are invalid.
	ErrInvalidScorecard = errors.New("embedrank: invalid scorecard")
)

// Config bounds ranking inputs and controls filtering behavior.
type Config struct {
	MaxCandidates      int
	MaxDimension       int
	MaxTopK            int
	MinSimilarity      float64
	RequireNonZeroNorm bool
}

// DefaultConfig returns conservative bounds suitable for gateway tool shortlisting.
func DefaultConfig() Config {
	return Config{
		MaxCandidates:      512,
		MaxDimension:       MaxDimension,
		MaxTopK:            64,
		MinSimilarity:      -1.0,
		RequireNonZeroNorm: false,
	}
}

// Candidate pairs a tool identifier with its embedding vector and optional lexical rank.
type Candidate struct {
	ID          string
	Embedding   []float64
	LexicalRank int
}

// RankedTool records one shortlisted tool and its cosine similarity score.
type RankedTool struct {
	ID          string
	Score       float64
	Rank        int
	LexicalRank int
}

// Scorecard captures offline evaluation metrics for a single ranker configuration.
type Scorecard struct {
	Ranker    string
	ModelID   string
	HitRate   float64
	MRR       float64
	ErrorRate float64
	Samples   int
}

// PromotionDecision reports whether embedding ranking may replace the lexical baseline.
type PromotionDecision struct {
	Promote        bool
	SelectedRanker string
	Reason         string
	HitRateDelta   float64
	MRRDelta       float64
	ErrorRateDelta float64
}

// ValidateConfig checks all Config bounds before ranking begins.
// Security: fails closed on zero, negative, oversized, or non-finite thresholds (CWE-20, CWE-400).
func ValidateConfig(cfg Config) error {
	if cfg.MaxCandidates < 1 || cfg.MaxCandidates > MaxCandidates {
		return fmt.Errorf("%w: MaxCandidates=%d out of [1,%d]", ErrInvalidConfig, cfg.MaxCandidates, MaxCandidates)
	}
	if cfg.MaxDimension < 1 || cfg.MaxDimension > MaxDimension {
		return fmt.Errorf("%w: MaxDimension=%d out of [1,%d]", ErrInvalidConfig, cfg.MaxDimension, MaxDimension)
	}
	if cfg.MaxTopK < 1 || cfg.MaxTopK > MaxTopK {
		return fmt.Errorf("%w: MaxTopK=%d out of [1,%d]", ErrInvalidConfig, cfg.MaxTopK, MaxTopK)
	}
	if math.IsNaN(cfg.MinSimilarity) || math.IsInf(cfg.MinSimilarity, 0) {
		return fmt.Errorf("%w: MinSimilarity must be finite", ErrNonFiniteValue)
	}
	if cfg.MinSimilarity < -1.0 || cfg.MinSimilarity > 1.0 {
		return fmt.Errorf("%w: MinSimilarity=%g out of [-1,1]", ErrInvalidConfig, cfg.MinSimilarity)
	}
	return nil
}

// validASCIIID enforces non-empty printable ASCII without whitespace or control chars.
// SECURITY: prevents control-char log injection and oversized identifiers (CWE-20, CWE-117).
func validASCIIID(raw string, maxLen int) bool {
	if len(raw) == 0 || len(raw) > maxLen {
		return false
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b <= 0x20 || b >= 0x7f {
			return false
		}
	}
	return true
}

// scaledMaxAbs validates finiteness and finds the maximum absolute element for overflow-safe norms.
func scaledMaxAbs(v []float64) (float64, error) {
	var maxAbs float64
	for i, x := range v {
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return 0, fmt.Errorf("%w: element %d is not finite", ErrNonFiniteValue, i)
		}
		ax := math.Abs(x)
		if ax > maxAbs {
			maxAbs = ax
		}
	}
	return maxAbs, nil
}

// Cosine computes the cosine similarity between equal-length finite vectors in [-1, 1].
// It scales each vector by its maximum element magnitude so extreme finite float64
// values do not overflow to +Inf or yield NaN during dot/norm accumulation.
//
// Security:
//   - Rejects empty vectors, lengths above maxDim, dimension mismatches, and NaN/Inf.
//   - When requireNonZero is true, zero-norm vectors fail closed with ErrInvalidCandidate.
func Cosine(a, b []float64, maxDim int, requireNonZero bool) (float64, error) {
	if maxDim < 1 || maxDim > MaxDimension {
		return 0, fmt.Errorf("%w: maxDim=%d out of [1,%d]", ErrInvalidConfig, maxDim, MaxDimension)
	}
	if len(a) == 0 || len(b) == 0 {
		return 0, fmt.Errorf("%w: empty vector", ErrInvalidQuery)
	}
	if len(a) > maxDim || len(b) > maxDim {
		return 0, fmt.Errorf("%w: vector length exceeds %d", ErrInvalidQuery, maxDim)
	}
	if len(a) != len(b) {
		return 0, fmt.Errorf("%w: %d != %d", ErrDimMismatch, len(a), len(b))
	}

	maxA, err := scaledMaxAbs(a)
	if err != nil {
		return 0, err
	}
	maxB, err := scaledMaxAbs(b)
	if err != nil {
		return 0, err
	}
	if maxA == 0 || maxB == 0 {
		if requireNonZero {
			return 0, fmt.Errorf("%w: zero-norm vector", ErrInvalidCandidate)
		}
		return 0, nil
	}

	var dot, normA, normB float64
	for i := range a {
		sa := a[i] / maxA
		sb := b[i] / maxB
		dot += sa * sb
		normA += sa * sa
		normB += sb * sb
	}
	denom := math.Sqrt(normA) * math.Sqrt(normB)
	if denom == 0 || math.IsNaN(denom) || math.IsInf(denom, 0) {
		return 0, fmt.Errorf("%w: degenerate cosine denominator", ErrNonFiniteValue)
	}
	score := dot / denom
	if math.IsNaN(score) || math.IsInf(score, 0) {
		return 0, fmt.Errorf("%w: non-finite cosine result", ErrNonFiniteValue)
	}
	// Clamp minor IEEE-754 rounding drift back into the exact mathematical range [-1, 1].
	if score > 1.0 {
		score = 1.0
	} else if score < -1.0 {
		score = -1.0
	}
	return score, nil
}

// Rank scores candidate tools against query using cosine similarity and returns up
// to topK results ordered by descending Score with deterministic ascending ID tie-breaks.
//
// Security:
//   - Validates cfg, query bounds, candidate count, unique printable ASCII IDs,
//     equal dimensions, and finite values before returning any shortlist entry.
//   - Does not mutate caller slices.
func Rank(cfg Config, query []float64, candidates []Candidate, topK int) ([]RankedTool, error) {
	if err := ValidateConfig(cfg); err != nil {
		return nil, err
	}
	if topK < 1 || topK > cfg.MaxTopK {
		return nil, fmt.Errorf("%w: topK=%d out of [1,%d]", ErrInvalidQuery, topK, cfg.MaxTopK)
	}
	if len(query) == 0 || len(query) > cfg.MaxDimension {
		return nil, fmt.Errorf("%w: query length=%d out of [1,%d]", ErrInvalidQuery, len(query), cfg.MaxDimension)
	}
	maxQ, err := scaledMaxAbs(query)
	if err != nil {
		return nil, err
	}
	if cfg.RequireNonZeroNorm && maxQ == 0 {
		return nil, fmt.Errorf("%w: zero-norm query vector", ErrInvalidQuery)
	}
	if len(candidates) == 0 || len(candidates) > cfg.MaxCandidates {
		return nil, fmt.Errorf("%w: candidate count=%d out of [1,%d]", ErrInvalidCandidate, len(candidates), cfg.MaxCandidates)
	}

	seen := make(map[string]struct{}, len(candidates))
	scored := make([]RankedTool, 0, len(candidates))
	for i, c := range candidates {
		if !validASCIIID(c.ID, MaxIDLen) {
			return nil, fmt.Errorf("%w: candidate %d has invalid id", ErrInvalidCandidate, i)
		}
		if c.LexicalRank < 0 {
			return nil, fmt.Errorf("%w: candidate %q has negative lexical rank", ErrInvalidCandidate, c.ID)
		}
		if _, exists := seen[c.ID]; exists {
			return nil, fmt.Errorf("%w: %q", ErrDuplicateID, c.ID)
		}
		seen[c.ID] = struct{}{}

		score, err := Cosine(query, c.Embedding, cfg.MaxDimension, cfg.RequireNonZeroNorm)
		if err != nil {
			return nil, err
		}
		if score < cfg.MinSimilarity {
			continue
		}
		scored = append(scored, RankedTool{
			ID:          c.ID,
			Score:       score,
			LexicalRank: c.LexicalRank,
		})
	}

	// Deterministic ordering: higher cosine similarity first, then lexicographical ID.
	sort.Slice(scored, func(i, j int) bool {
		if scored[i].Score != scored[j].Score {
			return scored[i].Score > scored[j].Score
		}
		return scored[i].ID < scored[j].ID
	})

	if topK < len(scored) {
		scored = scored[:topK]
	}
	for i := range scored {
		scored[i].Rank = i + 1
	}
	return scored, nil
}

func validateProbability(name string, v float64) error {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return fmt.Errorf("%w: %s must be finite", ErrNonFiniteValue, name)
	}
	if v < 0.0 || v > 1.0 {
		return fmt.Errorf("%w: %s=%g out of [0,1]", ErrInvalidScorecard, name, v)
	}
	return nil
}

func validateScorecard(s Scorecard, expectedRanker string) error {
	if strings.TrimSpace(s.Ranker) != expectedRanker {
		return fmt.Errorf("%w: expected ranker %q, got %q", ErrInvalidScorecard, expectedRanker, s.Ranker)
	}
	if len(s.ModelID) > MaxModelLen {
		return fmt.Errorf("%w: ModelID exceeds %d bytes", ErrInvalidScorecard, MaxModelLen)
	}
	if s.ModelID != "" && !validASCIIID(s.ModelID, MaxModelLen) {
		return fmt.Errorf("%w: ModelID contains invalid characters", ErrInvalidScorecard)
	}
	if s.Samples < 1 {
		return fmt.Errorf("%w: Samples=%d must be >= 1", ErrInvalidScorecard, s.Samples)
	}
	if err := validateProbability("HitRate", s.HitRate); err != nil {
		return err
	}
	if err := validateProbability("MRR", s.MRR); err != nil {
		return err
	}
	if err := validateProbability("ErrorRate", s.ErrorRate); err != nil {
		return err
	}
	return nil
}

// EvaluatePromotion decides whether an embedding-ranked tool shortlister may
// replace the lexical baseline. It fails closed to the lexical baseline on ties,
// insufficient evaluation samples, missing model ID, error-rate regression, or
// MRR regression.
//
// Security: rejects malformed, NaN/Inf, or mislabeled scorecards (CWE-20).
func EvaluatePromotion(lexical, embedding Scorecard, minSamples int) (PromotionDecision, error) {
	if minSamples < 1 {
		return PromotionDecision{}, fmt.Errorf("%w: minSamples=%d must be >= 1", ErrInvalidScorecard, minSamples)
	}
	if err := validateScorecard(lexical, RankerLexical); err != nil {
		return PromotionDecision{}, err
	}
	if err := validateScorecard(embedding, RankerEmbedding); err != nil {
		return PromotionDecision{}, err
	}

	decision := PromotionDecision{
		Promote:        false,
		SelectedRanker: RankerLexical,
		HitRateDelta:   embedding.HitRate - lexical.HitRate,
		MRRDelta:       embedding.MRR - lexical.MRR,
		ErrorRateDelta: embedding.ErrorRate - lexical.ErrorRate,
	}

	if lexical.Samples < minSamples || embedding.Samples < minSamples {
		decision.Reason = "kept_lexical_insufficient_samples"
		return decision, nil
	}
	if strings.TrimSpace(embedding.ModelID) == "" {
		decision.Reason = "kept_lexical_model_missing"
		return decision, nil
	}
	if embedding.ErrorRate > lexical.ErrorRate {
		decision.Reason = "kept_lexical_error_regression"
		return decision, nil
	}
	if embedding.HitRate < lexical.HitRate {
		decision.Reason = "kept_lexical_no_gain"
		return decision, nil
	}
	if embedding.MRR < lexical.MRR {
		decision.Reason = "kept_lexical_mrr_regression"
		return decision, nil
	}
	if embedding.HitRate == lexical.HitRate && embedding.MRR == lexical.MRR {
		decision.Reason = "kept_lexical_tie"
		return decision, nil
	}

	decision.Promote = true
	decision.SelectedRanker = RankerEmbedding
	decision.Reason = "promoted_score_improved"
	return decision, nil
}
