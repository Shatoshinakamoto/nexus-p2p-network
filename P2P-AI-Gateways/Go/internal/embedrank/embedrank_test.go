package embedrank

import (
	"errors"
	"math"
	"testing"
)

func TestRankDeterministicTieBreaksAndOrder(t *testing.T) {
	cfg := DefaultConfig()
	query := []float64{1, 0, 0}
	candsA := []Candidate{
		{ID: "tool-zeta", Embedding: []float64{1, 1, 0}, LexicalRank: 1},
		{ID: "tool-alpha", Embedding: []float64{1, 1, 0}, LexicalRank: 3},
		{ID: "tool-best", Embedding: []float64{1, 0, 0}, LexicalRank: 2},
		{ID: "tool-orth", Embedding: []float64{0, 1, 0}, LexicalRank: 4},
	}
	candsB := []Candidate{candsA[3], candsA[1], candsA[2], candsA[0]}

	gotA, err := Rank(cfg, query, candsA, 3)
	if err != nil {
		t.Fatalf("Rank(A) failed: %v", err)
	}
	gotB, err := Rank(cfg, query, candsB, 3)
	if err != nil {
		t.Fatalf("Rank(B) failed: %v", err)
	}
	if len(gotA) != 3 || len(gotB) != 3 {
		t.Fatalf("expected 3 results, got %d and %d", len(gotA), len(gotB))
	}
	wantIDs := []string{"tool-best", "tool-alpha", "tool-zeta"}
	for i, id := range wantIDs {
		if gotA[i].ID != id || gotB[i].ID != id {
			t.Fatalf("rank %d mismatch: gotA=%q gotB=%q want=%q", i, gotA[i].ID, gotB[i].ID, id)
		}
		if gotA[i].Rank != i+1 {
			t.Fatalf("rank field mismatch: got %d want %d", gotA[i].Rank, i+1)
		}
	}
}

func TestCosineAndRankGuards(t *testing.T) {
	cfg := DefaultConfig()
	// Extreme finite float64 values must not overflow norm calculation.
	sc, err := Cosine([]float64{1e200, 1e200}, []float64{1e200, 1e200}, 16, true)
	if err != nil {
		t.Fatalf("scaled Cosine failed: %v", err)
	}
	if math.Abs(sc-1.0) > 1e-12 {
		t.Fatalf("expected cosine ~1.0, got %g", sc)
	}

	cases := []struct {
		name string
		fn   func() error
		want error
	}{
		{
			name: "nan_in_query",
			fn: func() error {
				_, err := Rank(cfg, []float64{math.NaN(), 1}, []Candidate{{ID: "a", Embedding: []float64{1, 1}}}, 1)
				return err
			},
			want: ErrNonFiniteValue,
		},
		{
			name: "inf_in_candidate",
			fn: func() error {
				_, err := Rank(cfg, []float64{1, 1}, []Candidate{{ID: "a", Embedding: []float64{math.Inf(1), 1}}}, 1)
				return err
			},
			want: ErrNonFiniteValue,
		},
		{
			name: "dim_mismatch",
			fn: func() error {
				_, err := Rank(cfg, []float64{1, 0, 0}, []Candidate{{ID: "a", Embedding: []float64{1, 0}}}, 1)
				return err
			},
			want: ErrDimMismatch,
		},
		{
			name: "duplicate_id",
			fn: func() error {
				_, err := Rank(cfg, []float64{1, 0}, []Candidate{
					{ID: "dup", Embedding: []float64{1, 0}},
					{ID: "dup", Embedding: []float64{0, 1}},
				}, 2)
				return err
			},
			want: ErrDuplicateID,
		},
		{
			name: "zero_norm_rejected",
			fn: func() error {
				strict := cfg
				strict.RequireNonZeroNorm = true
				_, err := Rank(strict, []float64{1, 0}, []Candidate{{ID: "z", Embedding: []float64{0, 0}}}, 1)
				return err
			},
			want: ErrInvalidCandidate,
		},
		{
			name: "top_k_bound",
			fn: func() error {
				_, err := Rank(cfg, []float64{1, 0}, []Candidate{{ID: "a", Embedding: []float64{1, 0}}}, cfg.MaxTopK+1)
				return err
			},
			want: ErrInvalidQuery,
		},
		{
			name: "control_char_id",
			fn: func() error {
				_, err := Rank(cfg, []float64{1, 0}, []Candidate{{ID: "bad\nid", Embedding: []float64{1, 0}}}, 1)
				return err
			},
			want: ErrInvalidCandidate,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.fn()
			if !errors.Is(err, tc.want) {
				t.Fatalf("got err=%v want %v", err, tc.want)
			}
		})
	}
}

func TestRankMinSimilarityFilter(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MinSimilarity = 0.5
	got, err := Rank(cfg, []float64{1, 0}, []Candidate{
		{ID: "keep", Embedding: []float64{1, 0}},
		{ID: "drop-orth", Embedding: []float64{0, 1}},
		{ID: "drop-opp", Embedding: []float64{-1, 0}},
	}, 5)
	if err != nil {
		t.Fatalf("Rank failed: %v", err)
	}
	if len(got) != 1 || got[0].ID != "keep" {
		t.Fatalf("expected only keep, got %+v", got)
	}
}

func TestEvaluatePromotionGate(t *testing.T) {
	base := Scorecard{Ranker: RankerLexical, HitRate: 0.70, MRR: 0.55, ErrorRate: 0.02, Samples: 100}

	// Strictly better promotes.
	dec, err := EvaluatePromotion(base, Scorecard{
		Ranker: RankerEmbedding, ModelID: "nomic-embed-text", HitRate: 0.76, MRR: 0.61, ErrorRate: 0.02, Samples: 100,
	}, 50)
	if err != nil || !dec.Promote || dec.SelectedRanker != RankerEmbedding || dec.Reason != "promoted_score_improved" {
		t.Fatalf("expected promotion, got dec=%+v err=%v", dec, err)
	}

	// Equal tie refuses replacement.
	dec, err = EvaluatePromotion(base, Scorecard{
		Ranker: RankerEmbedding, ModelID: "nomic-embed-text", HitRate: 0.70, MRR: 0.55, ErrorRate: 0.02, Samples: 100,
	}, 50)
	if err != nil || dec.Promote || dec.Reason != "kept_lexical_tie" {
		t.Fatalf("expected tie refusal, got dec=%+v err=%v", dec, err)
	}

	// Error regression refuses replacement even with higher HitRate.
	dec, err = EvaluatePromotion(base, Scorecard{
		Ranker: RankerEmbedding, ModelID: "nomic-embed-text", HitRate: 0.85, MRR: 0.70, ErrorRate: 0.05, Samples: 100,
	}, 50)
	if err != nil || dec.Promote || dec.Reason != "kept_lexical_error_regression" {
		t.Fatalf("expected error regression refusal, got dec=%+v err=%v", dec, err)
	}

	// Missing model refuses replacement.
	dec, err = EvaluatePromotion(base, Scorecard{
		Ranker: RankerEmbedding, ModelID: "", HitRate: 0.85, MRR: 0.70, ErrorRate: 0.01, Samples: 100,
	}, 50)
	if err != nil || dec.Promote || dec.Reason != "kept_lexical_model_missing" {
		t.Fatalf("expected missing model refusal, got dec=%+v err=%v", dec, err)
	}

	// Insufficient samples refuses replacement.
	dec, err = EvaluatePromotion(base, Scorecard{
		Ranker: RankerEmbedding, ModelID: "nomic-embed-text", HitRate: 0.90, MRR: 0.80, ErrorRate: 0.00, Samples: 10,
	}, 50)
	if err != nil || dec.Promote || dec.Reason != "kept_lexical_insufficient_samples" {
		t.Fatalf("expected insufficient samples refusal, got dec=%+v err=%v", dec, err)
	}

	// NaN scorecard metric errors out.
	_, err = EvaluatePromotion(base, Scorecard{
		Ranker: RankerEmbedding, ModelID: "nomic-embed-text", HitRate: math.NaN(), MRR: 0.60, ErrorRate: 0.01, Samples: 100,
	}, 50)
	if !errors.Is(err, ErrNonFiniteValue) {
		t.Fatalf("expected ErrNonFiniteValue, got %v", err)
	}
}
