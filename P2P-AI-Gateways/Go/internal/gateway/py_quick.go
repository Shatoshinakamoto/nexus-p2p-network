package gateway

// py_quick.go -- forwarding wrappers over internal/agent/py_quick.go (ADR-051 R-3, PRC-F-28d, 2026-12-25).

import "github.com/p2p-network-gpu/p2p-ai-gateway/internal/agent"

const (
	pyMsgBackslash = agent.PyMsgBackslash
	pyMsgIndent    = agent.PyMsgIndent
	pyMsgBlock     = agent.PyMsgBlock
	pyMsgUnindent  = agent.PyMsgUnindent
	pyMaxNesting   = agent.PyMaxNesting
)

func pyQuickCheck(src string) (int, string) { return agent.PyQuickCheck(src) }
func pySkipString(src string, i, level int) (int, int, bool) {
	return agent.PySkipString(src, i, level)
}
