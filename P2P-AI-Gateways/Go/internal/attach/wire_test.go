package attach

import (
	"bytes"
	"math"
	"strings"
	"testing"
)

func TestFramingAndDomainSeparation(t *testing.T) {
	a := AuthBytes([]byte("c"), []byte("s"), "gw1")
	if !bytes.HasPrefix(a, AuthTag) || !bytes.HasSuffix(a, []byte("gw1")) {
		t.Fatalf("unexpected AuthBytes: %q", a)
	}
	e1 := EnvelopeBytes("gw1", 10, 70, []byte{1, 2}, []byte("payload"))
	e2 := TaggedEnvelopeBytes([]byte("OTHER-TAG"), "gw1", 10, 70, []byte{1, 2}, []byte("payload"))
	if bytes.Equal(e1, e2) {
		t.Fatal("different domain tags must yield different transcripts")
	}
}

func TestNamingAndNumericClamps(t *testing.T) {
	if got := RegistryName("my/node!", "abcdef123456"); got != "my_node_-abcdef" {
		t.Fatalf("RegistryName=%q", got)
	}
	if got := RegistryName("", "0123456789"); got != "node-012345" {
		t.Fatalf("RegistryName empty=%q", got)
	}
	if len(RegistryName(strings.Repeat("x", 80), "0123456789")) != 64 {
		t.Fatal("RegistryName must cap at 64")
	}
	if n, ok := NodeTiming(float64(42)); !ok || n != 42 {
		t.Fatalf("NodeTiming valid failed: %d %v", n, ok)
	}
	for _, bad := range []any{float64(-1), float64(1.5), math.NaN(), float64(MaxNodeTimingNs) + 1, "42"} {
		if _, ok := NodeTiming(bad); ok {
			t.Fatalf("NodeTiming accepted bad value: %v", bad)
		}
	}
	jobs, rpm := JobLimitsOf(map[string]any{"max_concurrent_jobs": float64(4), "rate_limit_per_min": float64(120)})
	if jobs != 4 || rpm != 120 {
		t.Fatalf("JobLimitsOf=(%d,%g)", jobs, rpm)
	}
	if WholeUpTo(float64(0), 10) != 0 || WholeUpTo(float64(5), 10) != 5 || ClampNum(float64(99), 10) != 10 || ClampNum(math.NaN(), 10) != 0 {
		t.Fatal("WholeUpTo/ClampNum mismatch")
	}
}

func TestResultVerification(t *testing.T) {
	h := strings.Repeat("a", 64)
	if !ResultHashMatches(map[string]any{}, h) ||
		!ResultHashMatches(map[string]any{"result_sha256": strings.ToUpper(h)}, h) ||
		ResultHashMatches(map[string]any{"result_sha256": strings.Repeat("b", 64)}, h) {
		t.Fatal("ResultHashMatches mismatch")
	}
	if !TokenEventsMatch(map[string]any{}, 5) ||
		!TokenEventsMatch(map[string]any{"token_events": float64(5)}, 5) ||
		TokenEventsMatch(map[string]any{"token_events": float64(4)}, 5) ||
		TokenEventsMatch(map[string]any{"token_events": float64(4.5)}, 4) {
		t.Fatal("TokenEventsMatch mismatch")
	}
}
