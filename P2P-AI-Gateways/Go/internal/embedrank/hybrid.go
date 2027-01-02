// =============================================================================
// File: P2P-AI-Gateways/Go/internal/embedrank/hybrid.go
// Purpose: Deterministic cosine/hybrid embedding tool shortlist ranker with
//          explicit fallback to lexical word ranking whenever query or
//          candidate embeddings are unavailable (docs/features/tool-capability-plan.md:170).
//
// Capability contract:
//   - needs: Go standard library only (via internal/embedrank package)
//   - fails: ErrInvalidConfig, ErrInvalidQuery, ErrInvalidCandidate,
//            ErrDuplicateID, ErrNonFiniteValue
//   - provide: HybridConfig, DefaultHybridConfig, ValidateHybridConfig,
//              HybridCandidate, HybridRankedTool, HybridResult,
//              ModeHybrid, ModeEmbedding, ModeLexicalFallback, HybridRank
//
// Security:
//   - CWE-20 / CWE-400: enforces all embedrank Config ceilings, printable ASCII
//     unique tool IDs, finite non-negative lexical scores, and finite vector
//     elements (never silently swallows NaN/Inf on fallback).
//   - Fail-safe availability: missing embeddings, dimension mismatch, or
//     zero-norm vectors cleanly fall back to deterministic lexical ordering
//     with an explicit FallbackReason so telemetry never mislabels lexical
//     ranking as embedding ranking.
// =============================================================================

package embedrank

import (
	"errors"
	"fmt"
	"math"
	"sort"
)

const (
	// ModeHybrid blends normalized cosine similarity and normalized lexical score.
	ModeHybrid = "hybrid"
	// ModeEmbedding uses cosine similarity only (EmbeddingWeight == 1).
	ModeEmbedding = "embedding"
	// ModeLexicalFallback indicates word ranking was used because embeddings were unavailable.
	ModeLexicalFallback = "lexical_fallback"

	// DefaultEmbeddingWeight favors embeddings while preserving lexical tie-strength.
	DefaultEmbeddingWeight = 0.7
)

// HybridConfig bounds ranking inputs and configures the embedding vs lexical blend.
type HybridConfig struct {
	Base            Config
	EmbeddingWeight float64 // [0, 1]; 0 = lexical only, 1 = embedding only
}

// DefaultHybridConfig returns conservative defaults for hybrid tool shortlisting.
func DefaultHybridConfig() HybridConfig {
	return HybridConfig{
		Base:            DefaultConfig(),
		EmbeddingWeight: DefaultEmbeddingWeight,
	}
}

// ValidateHybridConfig checks Base bounds and that EmbeddingWeight is finite in [0, 1].
func ValidateHybridConfig(cfg HybridConfig) error {
	if err := ValidateConfig(cfg.Base); err != nil {
		return err
	}
	if math.IsNaN(cfg.EmbeddingWeight) || math.IsInf(cfg.EmbeddingWeight, 0) {
		return fmt.Errorf("%w: EmbeddingWeight must be finite", ErrNonFiniteValue)
	}
	if cfg.EmbeddingWeight < 0.0 || cfg.EmbeddingWeight > 1.0 {
		return fmt.Errorf("%w: EmbeddingWeight=%g out of [0,1]", ErrInvalidConfig, cfg.EmbeddingWeight)
	}
	return nil
}

// HybridCandidate pairs a tool ID with an optional embedding vector and its lexical signal.
type HybridCandidate struct {
	ID           string
	Embedding    []float64 // optional; empty triggers clean lexical fallback
	LexicalScore float64   // finite, >= 0 word-overlap score from agent.ToolWordScore
	LexicalRank  int       // >= 0; 0 means unranked
}

// HybridRankedTool records one shortlisted tool together with component scores.
type HybridRankedTool struct {
	ID             string
	Score          float64
	EmbeddingScore float64
	LexicalNorm    float64
	Rank           int
	LexicalRank    int
}

// HybridResult returns the ranked shortlist alongside the exact mode actually used.
type HybridResult struct {
	Tools             []HybridRankedTool
	UsedMode          string
	FallbackReason    string
	EmbeddingCoverage int
}

func validateHybridInputs(cfg HybridConfig, query []float64, candidates []HybridCandidate, topK int) (maxLex float64, err error) {
	if err := ValidateHybridConfig(cfg); err != nil {
		return 0, err
	}
	if topK < 1 || topK > cfg.Base.MaxTopK {
		return 0, fmt.Errorf("%w: topK=%d out of [1,%d]", ErrInvalidQuery, topK, cfg.Base.MaxTopK)
	}
	if len(query) > cfg.Base.MaxDimension {
		return 0, fmt.Errorf("%w: query length=%d exceeds %d", ErrInvalidQuery, len(query), cfg.Base.MaxDimension)
	}
	if _, err := scaledMaxAbs(query); err != nil {
		return 0, err
	}
	if len(candidates) == 0 || len(candidates) > cfg.Base.MaxCandidates {
		return 0, fmt.Errorf("%w: candidate count=%d out of [1,%d]", ErrInvalidCandidate, len(candidates), cfg.Base.MaxCandidates)
	}

	seen := make(map[string]struct{}, len(candidates))
	for i, c := range candidates {
		if !validASCIIID(c.ID, MaxIDLen) {
			return 0, fmt.Errorf("%w: candidate %d has invalid id", ErrInvalidCandidate, i)
		}
		if c.LexicalRank < 0 {
			return 0, fmt.Errorf("%w: candidate %q has negative lexical rank", ErrInvalidCandidate, c.ID)
		}
		if math.IsNaN(c.LexicalScore) || math.IsInf(c.LexicalScore, 0) {
			return 0, fmt.Errorf("%w: candidate %q lexical score is not finite", ErrNonFiniteValue, c.ID)
		}
		if c.LexicalScore < 0 {
			return 0, fmt.Errorf("%w: candidate %q lexical score is negative", ErrInvalidCandidate, c.ID)
		}
		if _, dup := seen[c.ID]; dup {
			return 0, fmt.Errorf("%w: %q", ErrDuplicateID, c.ID)
		}
		seen[c.ID] = struct{}{}
		if len(c.Embedding) > cfg.Base.MaxDimension {
			return 0, fmt.Errorf("%w: candidate %q embedding length exceeds %d", ErrInvalidCandidate, c.ID, cfg.Base.MaxDimension)
		}
		if _, err := scaledMaxAbs(c.Embedding); err != nil {
			return 0, err
		}
		if c.LexicalScore > maxLex {
			maxLex = c.LexicalScore
		}
	}
	return maxLex, nil
}

func sortHybrid(items []HybridRankedTool, topK int) []HybridRankedTool {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Score != items[j].Score {
			return items[i].Score > items[j].Score
		}
		ri, rj := items[i].LexicalRank, items[j].LexicalRank
		if ri == 0 {
			ri = math.MaxInt
		}
		if rj == 0 {
			rj = math.MaxInt
		}
		if ri != rj {
			return ri < rj
		}
		return items[i].ID < items[j].ID
	})
	if topK < len(items) {
		items = items[:topK]
	}
	for i := range items {
		items[i].Rank = i + 1
	}
	return items
}

func lexicalFallback(candidates []HybridCandidate, maxLex float64, topK int, reason string, coverage int) HybridResult {
	items := make([]HybridRankedTool, len(candidates))
	for i, c := range candidates {
		lexNorm := 0.0
		if maxLex > 0 {
			lexNorm = c.LexicalScore / maxLex
		}
		items[i] = HybridRankedTool{
			ID:          c.ID,
			Score:       lexNorm,
			LexicalNorm: lexNorm,
			LexicalRank: c.LexicalRank,
		}
	}
	return HybridResult{
		Tools:             sortHybrid(items, topK),
		UsedMode:          ModeLexicalFallback,
		FallbackReason:    reason,
		EmbeddingCoverage: coverage,
	}
}

// HybridRank deterministically ranks candidates by blending cosine similarity
// (mapped from [-1,1] to [0,1]) with normalized lexical word scores, and cleanly
// falls back to lexical ranking whenever embeddings are absent, mismatched, or
// disabled by EmbeddingWeight == 0. NaN/Inf and invalid IDs still fail closed.
func HybridRank(cfg HybridConfig, query []float64, candidates []HybridCandidate, topK int) (HybridResult, error) {
	maxLex, err := validateHybridInputs(cfg, query, candidates, topK)
	if err != nil {
		return HybridResult{}, err
	}

	coverage := 0
	if len(query) > 0 {
		for _, c := range candidates {
			if len(c.Embedding) == len(query) {
				coverage++
			}
		}
	}

	if cfg.EmbeddingWeight == 0 {
		return lexicalFallback(candidates, maxLex, topK, "weight_zero", coverage), nil
	}
	if len(query) == 0 {
		return lexicalFallback(candidates, maxLex, topK, "no_query_embedding", 0), nil
	}
	if maxQ, _ := scaledMaxAbs(query); cfg.Base.RequireNonZeroNorm && maxQ == 0 {
		return lexicalFallback(candidates, maxLex, topK, "zero_norm", coverage), nil
	}

	items := make([]HybridRankedTool, 0, len(candidates))
	for _, c := range candidates {
		if len(c.Embedding) == 0 {
			return lexicalFallback(candidates, maxLex, topK, "missing_candidate_embedding", coverage), nil
		}
		if len(c.Embedding) != len(query) {
			return lexicalFallback(candidates, maxLex, topK, "dim_mismatch", coverage), nil
		}
		cos, err := Cosine(query, c.Embedding, cfg.Base.MaxDimension, cfg.Base.RequireNonZeroNorm)
		if err != nil {
			if errors.Is(err, ErrInvalidCandidate) {
				return lexicalFallback(candidates, maxLex, topK, "zero_norm", coverage), nil
			}
			return HybridResult{}, err
		}
		if cos < cfg.Base.MinSimilarity {
			continue
		}
		embNorm := (cos + 1.0) / 2.0
		lexNorm := 0.0
		if maxLex > 0 {
			lexNorm = c.LexicalScore / maxLex
		}
		combined := cfg.EmbeddingWeight*embNorm + (1.0-cfg.EmbeddingWeight)*lexNorm
		items = append(items, HybridRankedTool{
			ID:             c.ID,
			Score:          combined,
			EmbeddingScore: cos,
			LexicalNorm:    lexNorm,
			LexicalRank:    c.LexicalRank,
		})
	}

	mode := ModeHybrid
	if cfg.EmbeddingWeight == 1.0 {
		mode = ModeEmbedding
	}
	return HybridResult{
		Tools:             sortHybrid(items, topK),
		UsedMode:          mode,
		EmbeddingCoverage: coverage,
	}, nil
}
