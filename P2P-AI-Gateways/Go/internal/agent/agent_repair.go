// agent_repair.go -- (moved from package gateway by ADR-051 R-3 step 6, 2026-12-12; no behaviour change) the schema-constrained repair step of agent runs.
//
// Purpose (docs/features/tool-capability-plan.md, section 3, item 2, "constrain late, not early"): research on
// small models finds that forcing a JSON schema from the first token costs accuracy and hurts the decision NOT to
// call a tool, while a grammar is very good at one thing: giving back well-formed output. So a run stays
// unconstrained until a model has picked a tool and got its arguments wrong. Only then the NEXT model call is
// constrained to {"name": <that tool>, "arguments": <that tool's schema>} through Ollama's `format`, at
// temperature 0. Ollama answers with the JSON as message content, which the run already reads as a call
// (agent_runs_texttools.go).
//
// Inputs: the tool the model called (one of the run's tools) and the gateway's own schema of it (trusted).
// Output: a JSON Schema sent to the node with one model call (NODE-SPEC section 4, `format`).
//
// SECURITY:
//   - The constrained answer is model output like any other: it goes through the same policy, argument, path,
//     role, approval and budget checks as every call (NIST AC-3, CWE-20). A grammar is not a validator.
//   - The schema is built only from the gateway's tool table, never from model or user text, and is reduced to
//     structural keywords (type, properties, required, enum, items, additionalProperties): no descriptions, no
//     length or range bounds. That keeps the grammar a node has to compile small and predictable; nodes bound it
//     again (CWE-400, CWE-770).
//   - At most AgentMaxRepairs constrained calls per run, each replacing a normal step, so the run's step, token and
//     time limits are unchanged (OWASP LLM10).
//   - A node that does not know `format` ignores it; the step is then an ordinary retry with the refusal's hint.
//
// Dependencies: standard library only.
package agent

import "encoding/json"

// AgentMaxRepairs is the most schema-constrained model calls in one run.
const AgentMaxRepairs = 2

// slimSchema copies a JSON Schema keeping only its structural keywords.
func slimSchema(s Map) Map {
	out := Map{}
	for _, k := range []string{"type", "required", "enum", "additionalProperties"} {
		if v, has := s[k]; has {
			out[k] = v
		}
	}
	if props, isObj := s["properties"].(Map); isObj {
		p := make(Map, len(props))
		for name, v := range props {
			if sub, isMap := v.(Map); isMap {
				p[name] = slimSchema(sub)
			}
		}
		out["properties"] = p
	}
	if items, isObj := s["items"].(Map); isObj {
		out["items"] = slimSchema(items)
	}
	return out
}

// RepairFormat is the JSON Schema for one constrained call of tool t: an object naming exactly that tool, with
// arguments shaped by the tool's own schema.
func RepairFormat(t WorkspaceTool) Map {
	args := slimSchema(t.Params)
	if args["type"] == nil {
		args["type"] = "object"
	}
	return Map{"type": "object", "additionalProperties": false, "required": []string{"name", "arguments"},
		"properties": Map{"name": Map{"type": "string", "enum": []string{t.Name}}, "arguments": args}}
}

// IsArgRefusal reports whether a tool message is the gateway's own invalid_arguments refusal.
//
// SECURITY: it decodes the message's top level, which the gateway wrote (agentToolErrorHint); text inside a tool's
// result is a nested, escaped string there and cannot imitate it.
func IsArgRefusal(content string) bool {
	var m struct {
		IsError bool `json:"is_error"`
		Error   struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	return json.Unmarshal([]byte(content), &m) == nil && m.IsError && m.Error.Code == "invalid_arguments"
}
