package gateway

// agent_write_guard.go -- forwarding wrappers over internal/agent/write_guard.go (ADR-051 R-3, PRC-F-28d, 2026-12-25).
// agentWriteAfter remains here because it calls g.editLint.

import (
	"encoding/json"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/agent"
)

type srcFamily = agent.SrcFamily
type litEdit = agent.LitEdit

const (
	famNone   = agent.FamNone
	famPython = agent.FamPython
	famGo     = agent.FamGo
	famJSON   = agent.FamJSON
	famC      = agent.FamC
	famShell  = agent.FamShell
)

func writeFamily(p string) srcFamily { return agent.WriteFamily(p) }
func writeGuardExempt(p string) bool { return agent.WriteGuardExempt(p) }
func literalEscapes(fam srcFamily, s string, oneLine bool) ([]litEdit, int, int, bool) {
	return agent.LiteralEscapes(fam, s, oneLine)
}
func goParses(src string) (bool, string)          { return agent.GoParses(src) }
func writeTextFix(p, text string) (string, int)   { return agent.WriteTextFix(p, text) }
func writeSyntaxProblem(p, text string) string    { return agent.WriteSyntaxProblem(p, text) }
func agentWriteGuard(args Map) (Map, int, string) { return agent.AgentWriteGuard(args) }

// agentWriteAfter adds the guard's findings to the result of a write_file call that succeeded: what the fix
// changed, JSON that is not valid, and the lint gate's diagnostics. It returns res itself when there is nothing
// to add; otherwise a copy (the node's answer is not modified in place).
func (g *Gateway) agentWriteAfter(c *toolCall, res Map, breaks int) Map {
	p, _ := c.args["path"].(string)
	text, isText := c.args["text"].(string)
	st, _ := res["structured"].(Map)
	if p == "" || !isText || st == nil {
		return res
	}
	add := Map{}
	if breaks > 0 {
		add["text_fixed"] = itoa(breaks) + " line breaks arrived as the two characters backslash and n and were written as real line breaks. " +
			"Inside the JSON of a tool call a line break is written \\n, with ONE backslash."
	}
	if writeFamily(p) == famJSON && !writeGuardExempt(p) && !json.Valid([]byte(text)) {
		add["syntax_error"] = "The file was written, but it is not valid JSON. Write it again with the fix, unless it is meant to hold comments."
	}
	if d := g.editLint(c, "write_file", []string{p}); d != nil {
		add["diagnostics"] = d
	}
	if len(add) == 0 {
		return res
	}
	out, st2 := make(Map, len(res)), make(Map, len(st)+len(add))
	for k, v := range res {
		out[k] = v
	}
	for k, v := range st {
		st2[k] = v
	}
	for k, v := range add {
		st2[k] = v
	}
	out["structured"] = st2
	return out
}
