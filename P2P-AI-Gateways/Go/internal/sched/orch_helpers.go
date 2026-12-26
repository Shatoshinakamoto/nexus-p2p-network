// orch_helpers.go -- pure Dev-Orchestrator slot-board classification and parameter-parsing helpers
// (moved from package gateway orchestrator_slots.go by ADR-051 R-3, PRC-F-28a, 2026-12-25;
// no behaviour change).
//
// Security controls:
//   - CWE-20 / CWE-345: untrusted node-reported model sizes are strictly range-checked and NaN-rejected;
//     these helpers only classify claims before measurement verifies them.
//
// Dependencies: Go standard library only.
package sched

import (
	"math"
	"regexp"
	"strconv"
	"strings"
)

// OrchParamRe matches the parameter count token in a lower-cased model name (e.g. "235b", "1.5b").
var OrchParamRe = regexp.MustCompile(`(\d+(?:\.\d+)?)b`)

// OrchClassOf is the class of a model of b billion parameters (choice O2).
func OrchClassOf(b float64) string {
	switch {
	case b >= 600:
		return "big"
	case b >= 30:
		return "medium"
	}
	return "small"
}

// OrchEngineOf maps the node's model_engine claim to its pool engine: nexus-proxy and nexus-runtime are Nexus,
// anything else (ollama, or an older node that sends none) is Ollama.
func OrchEngineOf(caps map[string]any) string {
	switch v, _ := caps["model_engine"].(string); v {
	case "nexus-proxy", "nexus-runtime":
		return "nexus"
	}
	return "ollama"
}

// OrchNameParams reads the size a model name claims ("qwen3:235b" -> 235, "x:1.5b" -> 1.5); 0 when it has none.
func OrchNameParams(model string) float64 {
	if m := OrchParamRe.FindStringSubmatch(strings.ToLower(model)); m != nil {
		if f, err := strconv.ParseFloat(m[1], 64); err == nil && f > 0 && f < 1e6 {
			return f
		}
	}
	return 0
}

// ReportedSizes reads the `params_b` a node reports for each loaded model, by model name.
// Bounded to 64 entries and finite values in (0, 100000) (CWE-20, CWE-770).
func ReportedSizes(v any) map[string]float64 {
	out := map[string]float64{}
	l, _ := v.([]any)
	for _, x := range l {
		e, _ := x.(map[string]any)
		name, _ := e["name"].(string)
		b, ok := e["params_b"].(float64)
		if name != "" && ok && b > 0 && b < 100000 && !math.IsNaN(b) && len(out) < 64 {
			out[name] = b
		}
	}
	return out
}

// OrchSwarmKey is the swarm-half counter of a Nexus pool ("big_nexus" -> "swarm_big"), "" for other pools.
func OrchSwarmKey(pool string) string {
	size, ok := strings.CutSuffix(pool, "_nexus")
	if !ok {
		return ""
	}
	return "swarm_" + size
}

// SumOf adds up xs.
func SumOf(xs []float64) float64 {
	s := 0.0
	for _, x := range xs {
		s += x
	}
	return s
}

// OrchParamsB reads the parameter count (billions) from a sanitized model_info record: general.parameter_count when
// present, else details.parameter_size ("70.6B", "567M", "1.2T"). 0 when neither gives one.
func OrchParamsB(meta map[string]any) float64 {
	if meta == nil {
		return 0
	}
	if info, ok := meta["model_info"].(map[string]any); ok {
		if f, ok := info["general.parameter_count"].(float64); ok && f > 0 {
			return f / 1e9
		}
	}
	d, _ := meta["details"].(map[string]any)
	s, _ := d["parameter_size"].(string)
	if s == "" {
		return 0
	}
	mult := 1e-9
	switch s[len(s)-1] {
	case 'K':
		mult, s = 1e-6, s[:len(s)-1]
	case 'M':
		mult, s = 1e-3, s[:len(s)-1]
	case 'B':
		mult, s = 1, s[:len(s)-1]
	case 'T':
		mult, s = 1e3, s[:len(s)-1]
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || f <= 0 {
		return 0
	}
	return f * mult
}
