// payload.go: pure helper functions for attached-node capabilities, heartbeat holds, log safety,
// and completed-event token accounting (PRC-F-28b, extracted from internal/gateway/node_attach.go).
//
// Security controls:
//   - CWE-20 / CWE-770: strict bounds and integer checks on all untrusted node-reported values.
//   - CWE-117: SafeModelName strips control and non-tag characters before logging.
//
// Dependencies: Go standard library only.
package attach

import (
	"math"
	"strings"
	"time"
)

// MaxHoldMs caps how long the gateway holds an attached node heartbeat.
const MaxHoldMs = 10000

// DevicesOf returns the per-GPU memory sizes (GB) in a capabilities message, each capped at
// capGB when capGB > 0 (the operator-approved maximum, CWE-345), at most 16 devices (CWE-770).
func DevicesOf(caps map[string]any, capGB float64) []float64 {
	devs, _ := caps["devices"].([]any)
	out := []float64{}
	for _, d := range devs {
		if len(out) >= 16 {
			break
		}
		dm, _ := d.(map[string]any)
		gb := math.Round(clampNum(dm["vram_total_bytes"], 1<<50)/(1<<30)*100) / 100
		if capGB > 0 && gb > capGB {
			gb = capGB
		}
		if gb > 0 {
			out = append(out, gb)
		}
	}
	return out
}

// SafeModelName strips anything but tag characters before a node-reported name is logged (CWE-117).
func SafeModelName(s string) string {
	b := []byte{}
	for i := 0; i < len(s) && len(b) < 100; i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._:/@+-", c) >= 0 {
			b = append(b, c)
		}
	}
	return string(b)
}

// HoldFor returns how long to hold a heartbeat: the node's wait_ms, bounded by MaxHoldMs and a
// third of offline. Non-positive or non-integer values return 0 (CWE-20).
func HoldFor(v any, offline time.Duration) time.Duration {
	ms, ok := v.(float64)
	if !ok || ms < 1 || ms != math.Trunc(ms) {
		return 0
	}
	d := time.Duration(min(ms, MaxHoldMs)) * time.Millisecond
	return min(d, offline/3)
}

// NodePromptTokens reads a positive whole prompt_eval_count reported by a node's completed
// event (ADR-038 E2). Untrusted node input is range-checked to [1, 1e9] (CWE-20).
func NodePromptTokens(v any) (int, bool) {
	switch x := v.(type) {
	case float64:
		if x >= 1 && x <= 1e9 && x == math.Trunc(x) {
			return int(x), true
		}
	case int64:
		if x >= 1 && x <= 1e9 {
			return int(x), true
		}
	case int:
		if x >= 1 && x <= 1e9 {
			return x, true
		}
	}
	return 0, false
}

// NexusTokensOf validates a node-reported token ledger: three whole numbers in [0, 1e9] with
// saved <= original. Anything else returns nil (CWE-20).
func NexusTokensOf(v any) map[string]any {
	m, _ := v.(map[string]any)
	whole := func(k string) (float64, bool) {
		f, ok := m[k].(float64)
		return f, ok && f >= 0 && f <= 1e9 && f == math.Trunc(f)
	}
	o, ok1 := whole("original")
	p, ok2 := whole("packed")
	s, ok3 := whole("saved")
	if !ok1 || !ok2 || !ok3 || s > o {
		return nil
	}
	return map[string]any{"original": o, "packed": p, "saved": s}
}

func clampNum(v any, max float64) float64 {
	f, ok := v.(float64)
	if !ok || math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 {
		return 0
	}
	if f > max {
		return max
	}
	return f
}
