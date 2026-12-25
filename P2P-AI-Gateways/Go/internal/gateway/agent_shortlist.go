package gateway

// agent_shortlist.go -- forwarding wrapper over internal/agent/shortlist.go (ADR-051 R-3, PRC-F-28d, 2026-12-25).
// The shortlist algorithm, bounds, and security comments live in internal/agent/shortlist.go.

import "github.com/p2p-network-gpu/p2p-ai-gateway/internal/agent"

const (
	agentSmallModelB    = agent.AgentSmallModelB
	agentShortlistWords = agent.AgentShortlistWords
	agentShortlistNote  = agent.AgentShortlistNote
)

func toolWordScore(t workspaceTool, want []string) (int, []string) {
	return agent.ToolWordScore(t, want)
}

type toolShortlist struct {
	inner *agent.ToolShortlist
}

// newToolShortlist returns a shortlist for the run, or nil when all tools are advertised: the feature is off, the
// model is not small (or its size is unknown), or the run has no more tools than the limit.
func (g *Gateway) newToolShortlist(model string, in *agentInput) *toolShortlist {
	limit := g.Cfg.AgentToolShortlist
	if sz := g.modelSizeB(model); limit <= 0 || len(in.tools) <= limit || sz <= 0 || sz >= agentSmallModelB {
		return nil
	}
	var userTexts []string
	for _, m := range in.messages {
		if role, _ := m["role"].(string); role == "user" {
			userTexts = append(userTexts, contentOf(m))
		}
	}
	return &toolShortlist{inner: agent.NewToolShortlist(in.tools, limit, userTexts, in.finishGuard)}
}

func (s *toolShortlist) addWords(text string) { s.inner.AddWords(text) }

func (s *toolShortlist) noteCall(c agentCall) {
	if s == nil {
		return
	}
	s.inner.NoteCall(c.name, c.args)
}

func (s *toolShortlist) pick() []workspaceTool { return s.inner.Pick() }

func (s *toolShortlist) pinned(name string) bool { return s != nil && s.inner.Pinned(name) }

func (s *toolShortlist) wordCount() int { return s.inner.WordCount() }

func (s *toolShortlist) changed(picked []workspaceTool) bool { return s.inner.Changed(picked) }
