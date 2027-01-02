package stridekv

import "testing"

func TestPlanBatchStepAndStall(t *testing.T) {
	d0, err := PlanBatchStep(ScheduleRequest{BatchSize: 32, DecodeStep: 0, Stride: 2, PerRequestMissRateBP: 550, Enabled: true})
	if err != nil || !d0.RefreshBatch || d0.PeriodicRefreshRateBP != 5000 {
		t.Fatalf("step 0 should refresh, got %+v err=%v", d0, err)
	}
	if d0.EstimatedAdaptiveStall < 8000 {
		t.Fatalf("expected >=80%% adaptive batch stall at B=32 p=5.5%%, got %d bps", d0.EstimatedAdaptiveStall)
	}
	d1, err := PlanBatchStep(ScheduleRequest{BatchSize: 32, DecodeStep: 1, Stride: 2, PerRequestMissRateBP: 550, Enabled: true})
	if err != nil || d1.RefreshBatch {
		t.Fatalf("step 1 should skip refresh, got %+v err=%v", d1, err)
	}
	off, err := PlanBatchStep(ScheduleRequest{BatchSize: 4, DecodeStep: 1, Enabled: false})
	if err != nil || !off.RefreshBatch || off.Mode != "disabled_default_always_refresh" {
		t.Fatalf("disabled mode must default to always refresh, got %+v err=%v", off, err)
	}
	if _, err := PlanBatchStep(ScheduleRequest{BatchSize: 0}); err == nil {
		t.Fatal("expected invalid batch size error")
	}
}
