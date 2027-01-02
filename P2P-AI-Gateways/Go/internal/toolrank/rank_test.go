package toolrank

import (
	"errors"
	"math"
	"testing"
)

func TestShortlistAndScorecardGate(t *testing.T) {
	got, err := Shortlist([]float64{1, 0}, []ToolVec{
		{ID: "git", Vec: []float64{0, 1}},
		{ID: "sql", Vec: []float64{0.9, 0.1}},
		{ID: "fs", Vec: []float64{1, 0}},
	}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "fs" || got[1].ID != "sql" {
		t.Fatalf("unexpected shortlist: %+v", got)
	}
	if _, err := Shortlist([]float64{math.NaN(), 0}, []ToolVec{{ID: "a", Vec: []float64{1, 0}}}, 1); !errors.Is(err, ErrInvalidVector) {
		t.Fatalf("expected ErrInvalidVector for NaN, got %v", err)
	}
	if KeepEmbeddingRanker(700_000, 700_000) || !KeepEmbeddingRanker(701_000, 700_000) {
		t.Fatal("embedding ranker must strictly beat lexical baseline")
	}
}
