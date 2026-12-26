package sched

import (
	"math"
	"testing"
)

func TestOrchHelpers(t *testing.T) {
	if OrchClassOf(600) != "big" || OrchClassOf(30) != "medium" || OrchClassOf(7) != "small" {
		t.Fatalf("unexpected OrchClassOf results")
	}
	if OrchEngineOf(map[string]any{"model_engine": "nexus-runtime"}) != "nexus" ||
		OrchEngineOf(map[string]any{"model_engine": "nexus-proxy"}) != "nexus" ||
		OrchEngineOf(map[string]any{"model_engine": "ollama"}) != "ollama" ||
		OrchEngineOf(nil) != "ollama" {
		t.Fatalf("unexpected OrchEngineOf results")
	}
	if got := OrchNameParams("Qwen3:235B"); got != 235 {
		t.Fatalf("OrchNameParams = %g, want 235", got)
	}
	if got := OrchNameParams("embed-only"); got != 0 {
		t.Fatalf("OrchNameParams(none) = %g, want 0", got)
	}

	rs := ReportedSizes([]any{
		map[string]any{"name": "ok", "params_b": 14.0},
		map[string]any{"name": "nan", "params_b": math.NaN()},
		map[string]any{"name": "neg", "params_b": -1.0},
		map[string]any{"name": "huge", "params_b": 100000.0},
		map[string]any{"name": "", "params_b": 7.0},
	})
	if len(rs) != 1 || rs["ok"] != 14 {
		t.Fatalf("unexpected ReportedSizes: %#v", rs)
	}

	if OrchSwarmKey("big_nexus") != "swarm_big" || OrchSwarmKey("big_ollama") != "" {
		t.Fatalf("unexpected OrchSwarmKey")
	}
	if SumOf([]float64{1.5, 2.5, 4}) != 8 {
		t.Fatalf("unexpected SumOf")
	}

	if got := OrchParamsB(map[string]any{"model_info": map[string]any{"general.parameter_count": 7e10}}); got != 70 {
		t.Fatalf("OrchParamsB(general) = %g, want 70", got)
	}
	if got := OrchParamsB(map[string]any{"details": map[string]any{"parameter_size": "567M"}}); math.Abs(got-0.567) > 1e-9 {
		t.Fatalf("OrchParamsB(567M) = %g", got)
	}
	if got := OrchParamsB(map[string]any{"details": map[string]any{"parameter_size": "1.2T"}}); got != 1200 {
		t.Fatalf("OrchParamsB(1.2T) = %g", got)
	}
	if OrchParamsB(nil) != 0 || OrchParamsB(map[string]any{"details": map[string]any{"parameter_size": "badB"}}) != 0 {
		t.Fatalf("expected 0 for invalid metadata")
	}
}
