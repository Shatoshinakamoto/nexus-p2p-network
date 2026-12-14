// agent_examples.go -- one valid example call per tool, and the settings for small models in agent runs.
//
// Purpose (docs/features/tool-capability-plan.md, section 3, items 5 and 6): a small model copies a pattern more
// reliably than it reads a JSON schema. Each tool with required arguments has one example here. It is shown
//   - in the description of the tools offered to a small model (agentToolDefsFor), and
//   - in an invalid_arguments refusal (hint.example), so the next try has a pattern to follow.
//
// Item 6: a small model that the caller gave no temperature runs tool steps at temperature 0 (Ollama's own advice
// for tool calling), see agentSmallModelOptions.
//
// Trust: everything here is written by the gateway's maintainers (trusted, fixed text). Nothing from a model, a
// file or a user enters an example. SECURITY: the examples use made-up relative paths and harmless values only: no
// secrets, hosts or absolute paths (CWE-200), and TestAgentToolExamples proves each one passes the same argument
// checks as a real call (schema and path rules), so an example can never teach a refused call (CWE-20).
//
// Dependencies: standard library only.
package gateway

import (
	"encoding/json"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/agent"
)

// agentToolExamples maps a tool name to one valid arguments object. Every tool with a required argument has one,
// except context_chunk, whose id only comes from a context_search answer (TestAgentToolExamples).
// agentExampleNote introduces an example in a tool description.
const agentExampleNote = " Example arguments (use your own values): "

// agentToolExamples is the example table (data lives in internal/agent).
var agentToolExamples = agent.ToolExamples

// agentToolExample forwards to agent.ToolExample (the data moved to internal/agent, ADR-051 R-3 step 6).
func agentToolExample(name string) Map { return agent.ToolExample(name) }

// agentToolDefsFor is agentToolDefs with each tool's example added to its description when examples is true
// (small models). The schema itself is not changed.
func agentToolDefsFor(tools []workspaceTool, examples bool) []Map {
	if !examples {
		return agentToolDefs(tools)
	}
	out := make([]Map, 0, len(tools))
	for _, t := range tools {
		desc := t.Desc
		if args, has := agentToolExamples[t.Name]; has {
			if b, err := json.Marshal(args); err == nil {
				desc += agentExampleNote + string(b)
			}
		}
		out = append(out, Map{"type": "function", "function": Map{"name": t.Name, "description": desc, "parameters": t.Params}})
	}
	return out
}

// isSmallModel reports whether the gateway knows the model to be below agentSmallModelB billion parameters.
// An unknown size is not small, so nothing changes for a model the gateway cannot size.
func (g *Gateway) isSmallModel(model string) bool {
	sz := g.modelSizeB(model)
	return sz > 0 && sz < agentSmallModelB
}

// agentSmallModelOptions returns the run's sampling options for a small model: the caller's own, plus
// temperature 0 when the caller set none. A tool call is a formatting task, and at a higher temperature a small
// model drifts from the schema more often. The caller's explicit choice always wins.
func agentSmallModelOptions(opts Map) Map {
	if _, set := opts["temperature"]; set {
		return opts
	}
	out := make(Map, len(opts)+1)
	for k, v := range opts {
		out[k] = v
	}
	out["temperature"] = float64(0)
	return out
}
