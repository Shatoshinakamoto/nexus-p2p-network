package sched

// ladder_index_test.go -- ADR-051 R-3: tests that live with the moved code. They check the numeric-safety and shape
// guarantees directly on the leaf package (CWE-369, CWE-682); the end-to-end route tests stay in package gateway.

import (
	"math"
	"testing"
)

func TestIndexRungStartsCheap(t *testing.T) {
	p := DefaultLadderPriors(4)
	if got := IndexRung(p, []int{0, 0, 0, 0}); got != 0 {
		t.Fatalf("fresh task should start on the cheapest rung, got %d", got)
	}
}

func TestDefaultLadderPriorsEndpoints(t *testing.T) {
	if p := DefaultLadderPriors(4); math.Abs(p.Cost[3]-64) > 1e-9 || p.Hard[2] != 0.5 {
		t.Fatalf("4-rung table not reproduced: %+v", p)
	}
}

func TestIndexHostileCounts(t *testing.T) {
	p := DefaultLadderPriors(3)
	for _, f := range [][]int{{1 << 30, 1 << 30, 1 << 30}, {-5, -1, 0}, {0}, nil, {0, 0, 0, 9, 9}} {
		q := PosteriorEasy(p, f)
		if math.IsNaN(q) || q < 0 || q > 1 {
			t.Fatalf("posterior %v for %v", q, f)
		}
		if r := IndexRung(p, f); r < 0 || r > 2 {
			t.Fatalf("rung %d for %v", r, f)
		}
	}
}
