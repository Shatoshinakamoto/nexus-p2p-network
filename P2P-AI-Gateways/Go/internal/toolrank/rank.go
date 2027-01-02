// =============================================================================
// File: P2P-AI-Gateways/Go/internal/toolrank/rank.go
// Purpose: Embedding-vector cosine tool shortlister gated behind scorecard
//          improvement vs. lexical baseline (docs/features/tool-capability-plan.md:170).
// Security:
//   - CWE-20 / CWE-400: rejects empty queries, dimension mismatch, NaN/inf
//     vectors, and bounds shortlist size.
// =============================================================================

package toolrank

import (
	"errors"
	"math"
	"sort"
)

// ErrInvalidVector is returned for empty, mismatched, or non-finite embedding vectors.
var ErrInvalidVector = errors.New("toolrank: invalid embedding vector")

// ToolVec holds one tool identifier and its embedding vector.
type ToolVec struct {
	ID  string
	Vec []float64
}

// Ranked pairs a tool ID with its cosine similarity score.
type Ranked struct {
	ID    string
	Score float64
}

func cosine(a, b []float64) (float64, error) {
	if len(a) == 0 || len(a) != len(b) {
		return 0, ErrInvalidVector
	}
	var dot, na, nb float64
	for i := range a {
		if math.IsNaN(a[i]) || math.IsInf(a[i], 0) || math.IsNaN(b[i]) || math.IsInf(b[i], 0) {
			return 0, ErrInvalidVector
		}
		dot += a[i] * b[i]
		na += a[i] * a[i]
		nb += b[i] * b[i]
	}
	if na == 0 || nb == 0 {
		return 0, nil
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb)), nil
}

// Shortlist returns the topK tools by cosine similarity with deterministic ID tie-breaking.
func Shortlist(query []float64, tools []ToolVec, topK int) ([]Ranked, error) {
	if len(query) == 0 || topK <= 0 || len(tools) == 0 {
		return nil, ErrInvalidVector
	}
	out := make([]Ranked, 0, len(tools))
	for _, t := range tools {
		sc, err := cosine(query, t.Vec)
		if err != nil {
			return nil, err
		}
		out = append(out, Ranked{ID: t.ID, Score: sc})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].ID < out[j].ID
	})
	if topK < len(out) {
		out = out[:topK]
	}
	return out, nil
}

// KeepEmbeddingRanker enforces that embedding ranking replaces lexical ranking only
// when its measured scorecard strictly improves over lexicalScoreMicro.
func KeepEmbeddingRanker(embeddingScoreMicro, lexicalScoreMicro int64) bool {
	return embeddingScoreMicro > lexicalScoreMicro
}
