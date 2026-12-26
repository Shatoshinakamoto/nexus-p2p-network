package api

import "testing"

func TestBenchHelpers(t *testing.T) {
	if !IsBenchRoute("/v1/bench") || !IsBenchRoute("/v1/bench/jobs") || IsBenchRoute("/v1/benchmark") {
		t.Fatalf("unexpected IsBenchRoute")
	}
	id1 := BenchJobID("k1", "m1", "s1", "quick", "r1")
	id2 := BenchJobID("k1", "m1", "s1", "quick", "r1")
	id3 := BenchJobID("k1", "m1", "s1", "full", "r1")
	if id1 != id2 || id1 == id3 || len(id1) != 35 || id1[:3] != "bj_" {
		t.Fatalf("unexpected BenchJobID: %q %q %q", id1, id2, id3)
	}
	if v, ok := BenchWhole(map[string]any{}, "x", 0, 10); !ok || v != 0 {
		t.Fatalf("missing lo=0 got (%d,%v)", v, ok)
	}
	if _, ok := BenchWhole(map[string]any{}, "x", 1, 10); ok {
		t.Fatalf("missing lo=1 should fail")
	}
	if v, ok := BenchWhole(map[string]any{"x": 5.0}, "x", 1, 10); !ok || v != 5 {
		t.Fatalf("valid whole got (%d,%v)", v, ok)
	}
	if _, ok := BenchWhole(map[string]any{"x": 5.5}, "x", 1, 10); ok {
		t.Fatalf("fractional value should fail")
	}
	if _, ok := BenchWhole(map[string]any{"x": 11.0}, "x", 1, 10); ok {
		t.Fatalf("out-of-range value should fail")
	}
}
