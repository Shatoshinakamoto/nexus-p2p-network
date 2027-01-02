package quantmatrix

import (
	"errors"
	"testing"
)

func TestExpandValidAndBounded(t *testing.T) {
	cfgs, err := Expand(Axes{
		Quantizations:    []string{"Q4_K_M", "Q8_0"},
		ActivationDtypes: []string{"fp16", "bf16"},
		Compressions:     []string{"none", "zstd"},
		BatchSizes:       []int{1, 4},
		KVStrategies:     []string{"paged"},
	})
	if err != nil || len(cfgs) != 16 {
		t.Fatalf("expected 16 configs, got %d err=%v", len(cfgs), err)
	}

	if _, err := Expand(Axes{
		Quantizations:    []string{"q1", "q2", "q3", "q4"},
		ActivationDtypes: []string{"f1", "f2", "f3", "f4"},
		Compressions:     []string{"c1", "c2", "c3", "c4"},
		BatchSizes:       []int{1, 2, 4, 8, 16},
		KVStrategies:     []string{"paged"},
	}); !errors.Is(err, ErrInvalidMatrix) {
		t.Fatalf("expected ErrInvalidMatrix above cap, got %v", err)
	}
}
