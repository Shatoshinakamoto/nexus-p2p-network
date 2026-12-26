package attach

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestDevicesOfCapsAndBounds(t *testing.T) {
	devs := make([]any, 20)
	for i := range devs {
		devs[i] = map[string]any{"vram_total_bytes": float64(24) * (1 << 30)}
	}
	got := DevicesOf(map[string]any{"devices": devs}, 12)
	if len(got) != 16 {
		t.Fatalf("len = %d, want 16", len(got))
	}
	for _, g := range got {
		if g != 12 {
			t.Fatalf("capped value = %v, want 12", g)
		}
	}
	if got := DevicesOf(map[string]any{"devices": []any{map[string]any{"vram_total_bytes": -5.0}, map[string]any{"vram_total_bytes": math.NaN()}}}, 0); len(got) != 0 {
		t.Fatalf("expected empty for invalid sizes, got %v", got)
	}
}

func TestSafeModelName(t *testing.T) {
	if got := SafeModelName("qwen2.5:7b-q4\nFORGED\t\x1b[31m"); got != "qwen2.5:7b-q4FORGED31m" {
		t.Fatalf("got %q", got)
	}
	if len(SafeModelName(strings.Repeat("a", 200))) != 100 {
		t.Fatal("expected cap at 100 bytes")
	}
}

func TestHoldFor(t *testing.T) {
	if d := HoldFor(5000.0, 9*time.Second); d != 3*time.Second {
		t.Fatalf("got %v, want 3s", d)
	}
	if d := HoldFor(1.5, 30*time.Second); d != 0 {
		t.Fatalf("fractional wait_ms must be 0, got %v", d)
	}
	if d := HoldFor(25000.0, 60*time.Second); d != MaxHoldMs*time.Millisecond {
		t.Fatalf("got %v, want %dms", d, MaxHoldMs)
	}
}

func TestNodePromptTokensAndNexusTokensOf(t *testing.T) {
	if n, ok := NodePromptTokens(float64(42)); !ok || n != 42 {
		t.Fatalf("float64: %d %v", n, ok)
	}
	if _, ok := NodePromptTokens(0); ok {
		t.Fatal("zero should fail")
	}
	if _, ok := NodePromptTokens(1e10); ok {
		t.Fatal("overflow should fail")
	}
	if tok := NexusTokensOf(map[string]any{"original": 100.0, "packed": 60.0, "saved": 40.0}); tok == nil || tok["saved"] != 40.0 {
		t.Fatalf("valid ledger failed: %v", tok)
	}
	if tok := NexusTokensOf(map[string]any{"original": 10.0, "packed": 5.0, "saved": 11.0}); tok != nil {
		t.Fatalf("saved > original must return nil, got %v", tok)
	}
}
