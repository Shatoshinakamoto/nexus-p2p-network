// autopilot_helpers.go -- pure Autopilot mission math, sizing, and log-tail helpers
// (moved from package gateway missions_autopilot.go by ADR-051 R-3, PRC-F-28d, 2026-12-25;
// no behaviour change).
//
// Security controls:
//   - CWE-20: strict bounds on escalation levels, model-size overrides, and numeric conversions.
//   - CWE-770 / UTF-8 safety: TailUTF8 trims on a valid rune start boundary.
//
// Dependencies: Go standard library only.
package agent

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// MaxEscalations caps fail-safe retry doublings (3 -> 6 -> 12 -> 24 attempts).
const MaxEscalations = 3

var modelSizeRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9.])(\d{1,3}(?:\.\d)?)b(?:[^a-z]|$)`)

// EscalationFactor is 2^level, the multiplier of every per-mission allowance at an escalation level (0..MaxEscalations).
func EscalationFactor(level int) int {
	if level < 0 {
		level = 0
	}
	if level > MaxEscalations {
		level = MaxEscalations
	}
	return 1 << level
}

// ParseModelSizes reads "name=billions,name=billions" (the operator override); bad entries are skipped.
func ParseModelSizes(v string) map[string]float64 {
	out := map[string]float64{}
	for _, part := range strings.Split(v, ",") {
		name, num, ok := strings.Cut(strings.TrimSpace(part), "=")
		var f float64
		if _, err := fmt.Sscanf(strings.TrimSpace(num), "%g", &f); ok && err == nil && f > 0 && f <= 10000 && strings.TrimSpace(name) != "" {
			out[strings.TrimSpace(name)] = f
		}
	}
	return out
}

// StallLimit is how many verifications with the same failures end a mission at a level: one to see the failure
// plus base*2^level attempts that changed nothing (4, 7, 13, 25 when base is 3).
func StallLimit(base, level int) int { return 1 + base*EscalationFactor(level) }

// ToInt reads an int, int64, or float64 as int; other types return -1.
func ToInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	}
	return -1
}

// TailUTF8 keeps at most the last n bytes of s, starting at a valid UTF-8 rune boundary.
func TailUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[len(s)-n:]
	for len(s) > 0 && !utf8.RuneStart(s[0]) { // do not start in the middle of a character
		s = s[1:]
	}
	return "[...]" + s
}
