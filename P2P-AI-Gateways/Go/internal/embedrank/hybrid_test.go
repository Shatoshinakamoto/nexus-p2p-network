package embedrank

import (
	"errors"
	"math"
	"testing"
)

func TestHybridRankBlendsCosineAndLexical(t *testing.T) {
	cfg := DefaultHybridConfig()
	cfg.EmbeddingWeight = 0.7
	query := []float64{1, 0}
	cands := []HybridCandidate{
		{ID: "read_file", Embedding: []float64{0.9, 0.1}, LexicalScore: 2, LexicalRank: 2},
		{ID: "search_text", Embedding: []float64{1, 0}, LexicalScore: 4, LexicalRank: 1},
		{ID: "write_file", Embedding: []float64{-1, 0}, LexicalScore: 1, LexicalRank: 3},
	}

	res, err := HybridRank(cfg, query, cands, 2)
	if err != nil {
		t.Fatalf("HybridRank failed: %v", err)
	}
	if res.UsedMode != ModeHybrid || res.FallbackReason != "" || res.EmbeddingCoverage != 3 {
		t.Fatalf("unexpected mode/meta: %+v", res)
	}
	if len(res.Tools) != 2 || res.Tools[0].ID != "search_text" || res.Tools[1].ID != "read_file" {
		t.Fatalf("unexpected ranking: %+v", res.Tools)
	}
	if res.Tools[0].Rank != 1 || res.Tools[1].Rank != 2 || math.Abs(res.Tools[0].Score-1.0) > 1e-12 {
		t.Fatalf("unexpected scores/ranks: %+v", res.Tools)
	}

	// EmbeddingWeight == 1 reports pure embedding mode.
	cfg.EmbeddingWeight = 1.0
	resEmb, err := HybridRank(cfg, query, cands, 1)
	if err != nil {
		t.Fatalf("pure embedding mode failed: %v", err)
	}
	if resEmb.UsedMode != ModeEmbedding || resEmb.Tools[0].ID != "search_text" {
		t.Fatalf("unexpected pure embedding result: %+v", resEmb)
	}
}

func TestHybridRankFallsBackToLexicalSafely(t *testing.T) {
	cfg := DefaultHybridConfig()
	baseCands := []HybridCandidate{
		{ID: "list_files", Embedding: []float64{1, 0}, LexicalScore: 1, LexicalRank: 3},
		{ID: "search_text", Embedding: []float64{0, 1}, LexicalScore: 4, LexicalRank: 1},
		{ID: "read_file", Embedding: []float64{0, 1}, LexicalScore: 4, LexicalRank: 2},
	}

	// No query embedding -> deterministic lexical order with LexicalRank tie-break.
	res, err := HybridRank(cfg, nil, baseCands, 2)
	if err != nil {
		t.Fatalf("no-query fallback failed: %v", err)
	}
	if res.UsedMode != ModeLexicalFallback || res.FallbackReason != "no_query_embedding" || res.EmbeddingCoverage != 0 {
		t.Fatalf("unexpected fallback metadata: %+v", res)
	}
	if len(res.Tools) != 2 || res.Tools[0].ID != "search_text" || res.Tools[1].ID != "read_file" {
		t.Fatalf("unexpected fallback order: %+v", res.Tools)
	}

	// Missing candidate embedding -> fallback.
	missing := append([]HybridCandidate(nil), baseCands...)
	missing[0].Embedding = nil
	res, err = HybridRank(cfg, []float64{1, 0}, missing, 3)
	if err != nil {
		t.Fatalf("missing-candidate fallback failed: %v", err)
	}
	if res.UsedMode != ModeLexicalFallback || res.FallbackReason != "missing_candidate_embedding" || res.EmbeddingCoverage != 2 {
		t.Fatalf("unexpected missing fallback metadata: %+v", res)
	}

	// Dimension mismatch -> fallback.
	mismatch := append([]HybridCandidate(nil), baseCands...)
	mismatch[1].Embedding = []float64{1, 0, 0}
	res, err = HybridRank(cfg, []float64{1, 0}, mismatch, 3)
	if err != nil {
		t.Fatalf("dim-mismatch fallback failed: %v", err)
	}
	if res.UsedMode != ModeLexicalFallback || res.FallbackReason != "dim_mismatch" || res.EmbeddingCoverage != 2 {
		t.Fatalf("unexpected dim-mismatch fallback metadata: %+v", res)
	}

	// Zero-norm vector when RequireNonZeroNorm is set -> fallback.
	cfgNZ := DefaultHybridConfig()
	cfgNZ.Base.RequireNonZeroNorm = true
	res, err = HybridRank(cfgNZ, []float64{0, 0}, baseCands, 2)
	if err != nil {
		t.Fatalf("zero-norm fallback failed: %v", err)
	}
	if res.UsedMode != ModeLexicalFallback || res.FallbackReason != "zero_norm" {
		t.Fatalf("unexpected zero-norm fallback metadata: %+v", res)
	}

	// Weight zero -> lexical fallback even with full embeddings.
	cfgZero := DefaultHybridConfig()
	cfgZero.EmbeddingWeight = 0
	res, err = HybridRank(cfgZero, []float64{1, 0}, baseCands, 2)
	if err != nil {
		t.Fatalf("weight-zero fallback failed: %v", err)
	}
	if res.UsedMode != ModeLexicalFallback || res.FallbackReason != "weight_zero" {
		t.Fatalf("unexpected weight-zero metadata: %+v", res)
	}
}

func TestHybridRankRejectsPoisonedInputs(t *testing.T) {
	cfg := DefaultHybridConfig()
	// NaN in query still fails closed even if candidates have no embeddings.
	if _, err := HybridRank(cfg, []float64{math.NaN()}, []HybridCandidate{{ID: "a", LexicalScore: 1}}, 1); !errors.Is(err, ErrNonFiniteValue) {
		t.Fatalf("expected ErrNonFiniteValue for NaN query, got %v", err)
	}
	// Inf lexical score fails closed.
	if _, err := HybridRank(cfg, nil, []HybridCandidate{{ID: "a", LexicalScore: math.Inf(1)}}, 1); !errors.Is(err, ErrNonFiniteValue) {
		t.Fatalf("expected ErrNonFiniteValue for Inf lexical score, got %v", err)
	}
	// Out-of-range weight fails closed.
	cfgBad := DefaultHybridConfig()
	cfgBad.EmbeddingWeight = 1.5
	if _, err := HybridRank(cfgBad, nil, []HybridCandidate{{ID: "a", LexicalScore: 1}}, 1); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for bad weight, got %v", err)
	}
	// Duplicate ID fails closed.
	if _, err := HybridRank(cfg, nil, []HybridCandidate{{ID: "a", LexicalScore: 1}, {ID: "a", LexicalScore: 2}}, 2); !errors.Is(err, ErrDuplicateID) {
		t.Fatalf("expected ErrDuplicateID, got %v", err)
	}
}
