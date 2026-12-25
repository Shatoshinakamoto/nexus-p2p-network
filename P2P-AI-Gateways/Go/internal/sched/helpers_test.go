package sched

import (
	"math"
	"testing"
)

func TestHelpers(t *testing.T) {
	if !ExplainModelRe.MatchString("qwen2.5:0.5b-q4_k_m") || ExplainModelRe.MatchString("bad model") {
		t.Fatal("ExplainModelRe mismatch")
	}
	if Round2(1.236) != 1.24 || Round3(1.2346) != 1.235 {
		t.Fatal("Round2/Round3 mismatch")
	}
	if got := EffectiveStart(10, 0, 2, 5, 10); got != 10 {
		t.Fatalf("at==0 should return s, got %v", got)
	}
	if got := EffectiveStart(10, 100, 2, 110, 10); math.Abs(got-6) > 1e-9 {
		t.Fatalf("after one half-life expected 6, got %v", got)
	}
}
