package agent

// examples_helpers.go -- tool definition example rendering and small-model temperature defaults
// (moved from package gateway agent_examples.go by ADR-051 R-3, PRC-F-28d, 2026-12-25; no behaviour change).
//
// Security: examples are maintainer-written fixed text; explicit caller temperature always wins (CWE-200).
// Dependencies: standard library only.

import "encoding/json"

// AgentExampleNote introduces an example argument object in a tool description.
const AgentExampleNote = " Example arguments (use your own values): "

// ToolDefs builds OpenAI-style tool definitions, optionally appending maintainer examples for small models.
func ToolDefs(tools []WorkspaceTool, examples bool) []map[string]any {
	out := make([]map[string]any, 0, len(tools))
	for _, t := range tools {
		desc := t.Desc
		if examples {
			if args, has := ToolExamples[t.Name]; has {
				if b, err := json.Marshal(args); err == nil {
					desc += AgentExampleNote + string(b)
				}
			}
		}
		out = append(out, map[string]any{
			"type": "function",
			"function": map[string]any{
				"name":        t.Name,
				"description": desc,
				"parameters":  t.Params,
			},
		})
	}
	return out
}

// SmallModelOptions returns opts with temperature 0 set when the caller did not specify one.
func SmallModelOptions(opts map[string]any) map[string]any {
	if _, set := opts["temperature"]; set {
		return opts
	}
	out := make(map[string]any, len(opts)+1)
	for k, v := range opts {
		out[k] = v
	}
	out["temperature"] = float64(0)
	return out
}
