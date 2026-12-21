// api_dialects_cache_test.go — tests for NR-9 real prompt cache-hit telemetry on the OpenAI Responses dialect.
//
// Trust boundary: a node's completed event is untrusted input. These tests prove the gateway reports the node's
// real prompt_cache_hit_tokens as usage.input_tokens_details.cached_tokens (replacing a hard-coded 0), clamps it to
// the prompt-token count, and reports 0 when the node sends no such field — honest, never fabricated (CWE-20).
package gateway

import "testing"

// TestResponsesCachedTokensEndToEnd drives a real /v1/responses request through the mock node and checks the
// cached_tokens the client sees.
func TestResponsesCachedTokensEndToEnd(t *testing.T) {
	e := setup(t, nil)
	m := e.addNode("n1", 24, nil)
	user := e.userKey(-1)

	// The mock's final answer reports prompt_eval_count=10; inject a real prefix-cache hit of 7 of those 10.
	m.mu.Lock()
	m.timings = Map{"prompt_cache_hit_tokens": float64(7)}
	m.mu.Unlock()
	r := e.call("POST", "/v1/responses", user, Map{"model": "m", "input": "hello"})
	eq(t, r.status, 200, r.text)
	u := r.json["usage"].(Map)
	eq(t, u["input_tokens"], float64(10), "input tokens")
	det := u["input_tokens_details"].(Map)
	eq(t, det["cached_tokens"], float64(7), "real cached_tokens from the node, not a hard-coded 0")

	// A node-reported count larger than the prompt is clamped to the prompt-token count (CWE-20): never report
	// more cached tokens than there were prompt tokens.
	m.mu.Lock()
	m.timings = Map{"prompt_cache_hit_tokens": float64(999)}
	m.mu.Unlock()
	r = e.call("POST", "/v1/responses", user, Map{"model": "m", "input": "hello"})
	eq(t, r.status, 200, r.text)
	det = r.json["usage"].(Map)["input_tokens_details"].(Map)
	eq(t, det["cached_tokens"], float64(10), "cached_tokens clamped to input_tokens")

	// No field from the node (e.g. upstream Ollama): honest 0, not a fabricated number.
	m.mu.Lock()
	m.timings = nil
	m.mu.Unlock()
	r = e.call("POST", "/v1/responses", user, Map{"model": "m", "input": "hello"})
	eq(t, r.status, 200, r.text)
	det = r.json["usage"].(Map)["input_tokens_details"].(Map)
	eq(t, det["cached_tokens"], float64(0), "absent field reports 0")
}

// TestCachedPromptTokensClamp checks the untrusted-count reader directly, including non-number and negative inputs
// the end-to-end path cannot easily produce.
func TestCachedPromptTokensClamp(t *testing.T) {
	cases := []struct {
		name   string
		final  Map
		prompt int
		want   int
	}{
		{"present under cap", Map{"prompt_cache_hit_tokens": float64(7)}, 10, 7},
		{"present at cap", Map{"prompt_cache_hit_tokens": float64(10)}, 10, 10},
		{"over cap clamps", Map{"prompt_cache_hit_tokens": float64(999)}, 10, 10},
		{"absent is zero", Map{}, 10, 0},
		{"negative clamps to zero", Map{"prompt_cache_hit_tokens": float64(-5)}, 10, 0},
		{"non-number is zero", Map{"prompt_cache_hit_tokens": "lots"}, 10, 0},
		{"zero prompt caps to zero", Map{"prompt_cache_hit_tokens": float64(7)}, 0, 0},
	}
	for _, c := range cases {
		if got := cachedPromptTokens(c.final, c.prompt); got != c.want {
			t.Errorf("%s: cachedPromptTokens = %d, want %d", c.name, got, c.want)
		}
	}
}
