package hwtier

import (
	"math"
	"testing"
)

func TestEvaluatePeerSpillMatchesNXR21(t *testing.T) {
	cases := []struct {
		mode MoeSpillMode
		want float64
	}{
		{"", 0.0},
		{SpillNone, 0.0},
		{SpillCPUInPlace, 0.2},
		{SpillNVMeDirect, 0.5},
		{SpillOSPagedSpill, 2.0},
	}
	for _, tc := range cases {
		res, err := EvaluatePeerSpill(PeerSpillTelemetry{
			HasMinFreeOsRam: true,
			MinFreeOsRamMiB: 2048,
			MoeSpillMode:    tc.mode,
			InFlight:        1,
			EwmaMS:          500,
		})
		if err != nil {
			t.Fatalf("mode %q error: %v", tc.mode, err)
		}
		if !res.Eligible || math.Abs(res.SpillPenalty-tc.want) > 1e-9 || math.Abs(res.EffectiveLoad-(1.5+tc.want)) > 1e-9 {
			t.Fatalf("mode %q unexpected result: %+v", tc.mode, res)
		}
	}

	low, err := EvaluatePeerSpill(PeerSpillTelemetry{
		HasMinFreeOsRam: true,
		MinFreeOsRamMiB: 512,
		MoeSpillMode:    SpillNone,
	})
	if err != nil || low.Eligible {
		t.Fatalf("expected low RAM peer to be ineligible, got %+v err=%v", low, err)
	}
	if _, err := EvaluatePeerSpill(PeerSpillTelemetry{MoeSpillMode: "bogus"}); err == nil {
		t.Fatal("expected error for unknown spill mode")
	}
}

func TestRecommendOllamaWindowsMmap(t *testing.T) {
	win, err := RecommendOllamaWindowsMmap("windows", "NVIDIA RTX 3050", 25.0, 4.0)
	if err != nil || !win.SuggestUseMmap || !win.BypassCache {
		t.Fatalf("expected Windows+NVIDIA hint, got %+v err=%v", win, err)
	}
	lin, err := RecommendOllamaWindowsMmap("linux", "NVIDIA RTX 4070", 25.0, 8.0)
	if err != nil || lin.SuggestUseMmap || !lin.BypassCache {
		t.Fatalf("unexpected Linux hint: %+v err=%v", lin, err)
	}
	if _, err := RecommendOllamaWindowsMmap("windows", "nvidia", 0, 4); err == nil {
		t.Fatal("expected error on zero model size")
	}
}
