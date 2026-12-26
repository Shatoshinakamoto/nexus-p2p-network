package gateway

// missions_approve_guard.go -- forwarding wrappers to internal/agent/approve_guard.go (ADR-051 R-3, PRC-F-28d,
// 2026-12-25; no behaviour change).

import "github.com/p2p-network-gpu/p2p-ai-gateway/internal/agent"

var guardSecretRes = agent.GuardSecretRes

func guardProtectedPath(path string) string {
	return agent.GuardProtectedPath(path)
}

func autoApproveGuard(tool string, args Map) string {
	return agent.AutoApproveGuard(tool, args, validToolPath)
}
