package sharddrift

import (
	"errors"
	"math"
	"testing"
)

func TestShouldSampleDeterministicAndValidated(t *testing.T) {
	if _, err := ShouldSample("req-1", 1.5); !errors.Is(err, ErrInvalidRate) {
		t.Fatalf("expected ErrInvalidRate, got %v", err)
	}
	if _, err := ShouldSample("req-1", math.NaN()); !errors.Is(err, ErrInvalidRate) {
		t.Fatalf("expected ErrInvalidRate on NaN, got %v", err)
	}
	a, err := ShouldSample("req-abc", 0.5)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := ShouldSample("req-abc", 0.5)
	if a != b {
		t.Fatal("ShouldSample must be deterministic")
	}
	off, _ := ShouldSample("req-abc", 0.0)
	on, _ := ShouldSample("req-abc", 1.0)
	if off || !on {
		t.Fatalf("expected 0->false and 1->true, got %v %v", off, on)
	}
}

func TestCompareStageOutputsFailClosed(t *testing.T) {
	rep, err := CompareStageOutputs("sha-1", "sha-1", []float64{1, 2, 3}, []float64{1, 2, 3.001}, 0.999, 0.01)
	if err != nil || !rep.Passed || !rep.TokenMatch {
		t.Fatalf("expected pass, got rep=%+v err=%v", rep, err)
	}
	badTok, err := CompareStageOutputs("sha-1", "sha-2", []float64{1, 2}, []float64{1, 2}, 0.99, 0.01)
	if err != nil || badTok.Passed || badTok.Reason != "token_digest_mismatch" {
		t.Fatalf("expected token mismatch, got %+v err=%v", badTok, err)
	}
	badCos, err := CompareStageOutputs("sha-1", "sha-1", []float64{1, 0}, []float64{0, 1}, 0.99, 2.0)
	if err != nil || badCos.Passed || badCos.Reason != "cosine_drift_exceeded" {
		t.Fatalf("expected cosine drift fail, got %+v err=%v", badCos, err)
	}
	badDelta, err := CompareStageOutputs("sha-1", "sha-1", []float64{1, 2}, []float64{1.5, 3.0}, 0.9, 0.1)
	if err != nil || badDelta.Passed || badDelta.Reason != "abs_delta_exceeded" {
		t.Fatalf("expected abs delta fail, got %+v err=%v", badDelta, err)
	}
	if _, err := CompareStageOutputs("sha-1", "sha-1", []float64{math.NaN()}, []float64{1}, 0.9, 0.1); !errors.Is(err, ErrInvalidVector) {
		t.Fatalf("expected ErrInvalidVector on NaN, got %v", err)
	}
	if _, err := CompareStageOutputs("sha-1", "sha-1", []float64{1}, []float64{1, 2}, 0.9, 0.1); !errors.Is(err, ErrInvalidVector) {
		t.Fatalf("expected ErrInvalidVector on length mismatch, got %v", err)
	}
}
