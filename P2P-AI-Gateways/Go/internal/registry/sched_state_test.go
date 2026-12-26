package registry

import (
	"math"
	"testing"
)

func TestSchedulerConfigKVExtraGB(t *testing.T) {
	cfg := SchedulerConfig{KVRatio: 0.025, DefaultCtx: 4096}
	if got := cfg.KVExtraGB(8, 2048); got != 0 {
		t.Fatalf("expected 0 under DefaultCtx, got %v", got)
	}
	if got := cfg.KVExtraGB(0, 8192); got != 0 {
		t.Fatalf("expected 0 for zero model GB, got %v", got)
	}
	if got := cfg.KVExtraGB(10, 8096); math.Abs(got-1.0) > 1e-9 {
		t.Fatalf("expected 1.0 GB, got %v", got)
	}
	off := SchedulerConfig{KVRatio: 0, DefaultCtx: 4096}
	if got := off.KVExtraGB(10, 16384); got != 0 {
		t.Fatalf("expected 0 when KVRatio=0, got %v", got)
	}
}
