package gateway

// agent_examples.go -- forwarding wrappers over internal/agent/{examples,examples_helpers}.go
// (ADR-051 R-3, PRC-F-28d, 2026-12-25; no behaviour change).

import "github.com/p2p-network-gpu/p2p-ai-gateway/internal/agent"

const agentExampleNote = agent.AgentExampleNote

var agentToolExamples = agent.ToolExamples

func agentToolExample(name string) Map { return agent.ToolExample(name) }

func agentToolDefsFor(tools []workspaceTool, examples bool) []Map {
	if !examples {
		return agentToolDefs(tools)
	}
	return agent.ToolDefs(tools, true)
}

func (g *Gateway) isSmallModel(model string) bool {
	sz := g.modelSizeB(model)
	return sz > 0 && sz < agentSmallModelB
}

func agentSmallModelOptions(opts Map) Map { return agent.SmallModelOptions(opts) }
