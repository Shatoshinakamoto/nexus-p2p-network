package paritycheck

import (
	"errors"
	"testing"
)

func testProv(ver string) Provenance {
	return Provenance{ModelVersion: ver, RuntimeVersion: "rt-1.0", CompilerVersion: "go1.27.5"}
}

func TestCompareExactAndWithinTolerance(t *testing.T) {
	base := Run{Provenance: testProv("m-v1"), Tokens: []int64{10, 20, 30, 40}, LogitsMic: []int64{900_000, 850_000, 800_000, 750_000}}
	dist := Run{Provenance: testProv("m-v1"), Tokens: []int64{10, 20, 30, 40}, LogitsMic: []int64{895_000, 855_000, 798_000, 752_000}}
	rep, err := Compare(base, dist, Tolerance{MaxMismatchRateMicro: 0, MaxLogitDeltaMicro: 10_000, RequireExactLength: true})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Passed || !rep.VersionsMatch || rep.MaxLogitDeltaMicro != 5_000 || rep.FirstDivergenceIdx != -1 {
		t.Fatalf("unexpected report: %+v", rep)
	}
}

func TestCompareRejectsDivergenceAndInvalidInputs(t *testing.T) {
	base := Run{Provenance: testProv("m-v1"), Tokens: []int64{1, 2, 3, 4}, LogitsMic: []int64{100, 100, 100, 100}}
	dist := Run{Provenance: testProv("m-v2"), Tokens: []int64{1, 9, 3, 4}, LogitsMic: []int64{100, 500, 100, 100}}
	rep, err := Compare(base, dist, Tolerance{MaxMismatchRateMicro: 0, MaxLogitDeltaMicro: 50, RequireExactLength: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Passed || rep.FirstDivergenceIdx != 1 || rep.MismatchRateMicro != 250_000 || rep.VersionsMatch {
		t.Fatalf("unexpected divergence report: %+v", rep)
	}

	if _, err := Compare(Run{Tokens: []int64{1}}, dist, Tolerance{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for missing provenance, got %v", err)
	}
	if _, err := Compare(base, Run{Provenance: testProv("m-v1")}, Tolerance{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for empty tokens, got %v", err)
	}
}
