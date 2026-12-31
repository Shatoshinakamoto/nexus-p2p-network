package toolchains

import (
	"errors"
	"testing"
)

func TestCatalogPolicyAndDualCompilerReleaseGate(t *testing.T) {
	items := Catalog()
	if len(items) != 9 {
		t.Fatalf("expected 9 toolchains, got %d", len(items))
	}
	for _, tc := range items {
		if tc.DefaultEnabled || tc.SilentDownloadAllowed {
			t.Errorf("toolchain %s violates CCR-2 deny-by-default", tc.ID)
		}
	}

	if v, err := CheckReleaseCompiler("ftlc-dev-check"); !errors.Is(err, ErrReleaseCompilerBlocked) || v.RecommendedFallback != "clang-gcc-msvc" {
		t.Fatalf("expected ftlc blocked with clang-gcc-msvc fallback, got v=%+v err=%v", v, err)
	}
	if v, err := CheckReleaseCompiler("nexus-polycc"); !errors.Is(err, ErrReleaseCompilerBlocked) || v.RecommendedFallback != "clang-gcc-msvc" {
		t.Fatalf("expected nexus-polycc blocked with clang-gcc-msvc fallback, got v=%+v err=%v", v, err)
	}
	if v, err := CheckReleaseCompiler("bloodv2-bv2ir"); !errors.Is(err, ErrReleaseCompilerBlocked) || v.RecommendedFallback != "rust-cargo" {
		t.Fatalf("expected bloodv2-bv2ir blocked, got v=%+v err=%v", v, err)
	}
	if v, err := CheckReleaseCompiler("blood-check-exp"); !errors.Is(err, ErrReleaseCompilerBlocked) || v.RecommendedFallback != "rust-cargo" {
		t.Fatalf("expected blood blocked with rust-cargo fallback, got v=%+v err=%v", v, err)
	}
	if v, err := CheckReleaseCompiler("rust-cargo"); err != nil || !v.ReleaseCompilerAllowed {
		t.Fatalf("expected rust-cargo allowed, got v=%+v err=%v", v, err)
	}
	if _, err := CheckReleaseCompiler("mystery-cc"); !errors.Is(err, ErrUnknownToolchain) {
		t.Fatalf("expected ErrUnknownToolchain, got %v", err)
	}
}
