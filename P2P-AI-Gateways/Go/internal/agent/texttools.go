// agent_runs_texttools.go -- (moved from package gateway by ADR-051 R-3 step 6, 2026-12-12; no behaviour change) reads tool calls that a model wrote as text instead of native tool_calls.
//
// Purpose: some small models served by Ollama (seen with qwen2.5-coder:7b in the Autopilot PC run) answer a request
// that offers tools with the call written as JSON in the message text, for example
//
//	```json {"name": "read_file", "arguments": {"path": "calc.py"}} ```  or  <tool_call>{...}</tool_call>
//
// The agent loop then saw no tool call and ended the run after one step. TextToolCalls turns such text into the
// same shape as native tool_calls, so the run goes on.
//
// Trust boundary: the text is model output, exactly as trusted as native tool_calls (not at all). Every call found
// here goes through the same checks as a native one: the name must be one of the run's allowed tools, the arguments
// are validated against the tool's schema (parseToolRequest), writes and exec wait for approval, budgets apply.
// SECURITY: bounded work (CWE-400): at most textToolMaxScan candidate objects of a capped text; at most
// MaxCallsPerStep calls returned; unknown names are ignored rather than echoed (CWE-20).
package agent

import (
	"encoding/json"
	"strings"
)

const (
	textToolMaxScan  = 32       // '{' positions tried
	textToolMaxBytes = 64 << 10 // text examined
)

// TextToolCalls returns the tool calls written as JSON in text, in the native tool_calls shape, for names in allowed.
func TextToolCalls(text string, allowed map[string]WorkspaceTool) []any {
	if len(allowed) == 0 || !strings.Contains(text, "{") {
		return nil
	}
	if len(text) > textToolMaxBytes {
		text = text[:textToolMaxBytes]
	}
	var out []any
	tried := 0
	for i := 0; i < len(text) && tried < textToolMaxScan && len(out) < MaxCallsPerStep; i++ {
		if text[i] != '{' {
			continue
		}
		tried++
		dec := json.NewDecoder(strings.NewReader(text[i:]))
		var obj map[string]any
		if dec.Decode(&obj) != nil {
			continue
		}
		name, _ := obj["name"].(string)
		if fn, ok := obj["function"].(map[string]any); ok && name == "" { // {"function": {"name":..., "arguments":...}}
			name, _ = fn["name"].(string)
			obj = fn
		}
		if _, ok := allowed[name]; !ok {
			continue
		}
		args := obj["arguments"]
		if args == nil {
			args = obj["parameters"]
		}
		if s, ok := args.(string); ok { // arguments as a JSON string
			var m map[string]any
			if len(s) <= MaxToolArgBytes && json.Unmarshal([]byte(s), &m) == nil {
				args = m
			}
		}
		m, ok := args.(map[string]any)
		if !ok {
			if args != nil {
				continue
			}
			m = map[string]any{}
		}
		out = append(out, Map{"function": Map{"name": name, "arguments": Map(m)}})
		i += int(dec.InputOffset()) - 1 // skip past this object
	}
	return out
}
