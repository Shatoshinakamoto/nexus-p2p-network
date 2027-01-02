package pipelinestage

import (
	"errors"
	"testing"
)

func TestValidateThreeStageGate(t *testing.T) {
	stages := []Stage{
		{Index: 0, PeerID: "p-a", StartLayer: 0, EndLayer: 10, UsedMB: 4000, BudgetMB: 6000, Healthy: true},
		{Index: 2, PeerID: "p-c", StartLayer: 20, EndLayer: 32, UsedMB: 5000, BudgetMB: 6000, Healthy: true},
		{Index: 1, PeerID: "p-b", StartLayer: 10, EndLayer: 20, UsedMB: 4500, BudgetMB: 6000, Healthy: true},
	}
	rep, err := Validate(32, stages, 12_500)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.TensorParallelismAllowed || rep.StageCount != 3 {
		t.Fatalf("expected TP allowed for 3 healthy measured stages, got %+v", rep)
	}

	// Unmeasured baseline keeps TP refused.
	rep2, err := Validate(32, stages, 0)
	if err != nil || rep2.TensorParallelismAllowed {
		t.Fatalf("expected TP refused without baseline, got %+v err=%v", rep2, err)
	}

	// Only 2 stages keeps TP refused.
	two := []Stage{
		{PeerID: "p-a", StartLayer: 0, EndLayer: 16, UsedMB: 4000, BudgetMB: 6000, Healthy: true},
		{PeerID: "p-b", StartLayer: 16, EndLayer: 32, UsedMB: 4000, BudgetMB: 6000, Healthy: true},
	}
	rep3, err := Validate(32, two, 10_000)
	if err != nil || rep3.TensorParallelismAllowed {
		t.Fatalf("expected TP refused with <3 stages, got %+v err=%v", rep3, err)
	}
}

func TestValidateRejectsGapsDuplicatesAndBudgetOverflow(t *testing.T) {
	gap := []Stage{
		{PeerID: "p-a", StartLayer: 0, EndLayer: 10, UsedMB: 1000, BudgetMB: 2000, Healthy: true},
		{PeerID: "p-b", StartLayer: 12, EndLayer: 20, UsedMB: 1000, BudgetMB: 2000, Healthy: true},
	}
	if _, err := Validate(20, gap, 1000); !errors.Is(err, ErrInvalidTopology) {
		t.Fatalf("expected gap error, got %v", err)
	}
	dup := []Stage{
		{PeerID: "p-a", StartLayer: 0, EndLayer: 10, UsedMB: 1000, BudgetMB: 2000, Healthy: true},
		{PeerID: "p-a", StartLayer: 10, EndLayer: 20, UsedMB: 1000, BudgetMB: 2000, Healthy: true},
	}
	if _, err := Validate(20, dup, 1000); !errors.Is(err, ErrInvalidTopology) {
		t.Fatalf("expected duplicate peer error, got %v", err)
	}
	oom := []Stage{
		{PeerID: "p-a", StartLayer: 0, EndLayer: 20, UsedMB: 2500, BudgetMB: 2000, Healthy: true},
	}
	if _, err := Validate(20, oom, 1000); !errors.Is(err, ErrInvalidTopology) {
		t.Fatalf("expected budget error, got %v", err)
	}
}
