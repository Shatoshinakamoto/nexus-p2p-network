// agent_guardrail.go — opt-in run-level agent guardrail for gateway agent runs (GATEWAY_AGENT_GUARDRAIL=on).
//
// Purpose: apply the defensive agent-safety profile built in nexus-engine (crates/nexus-proxy/src/mcp_nx/guardrail.rs,
// docs/features/agent-guardrail.md there) to P2P-AI agent runs, on top of the controls the runs already have (tool
// allow-lists, approvals, max_steps, max_tool_calls). It adds what they lacked: a per-run turn, token and side-effect
// budget, an operator approval threshold by action level, an optional host scope for internet tools with a per-host
// rate bucket, and a SHA-256 hash-chained audit trail written as "tool.guard" events. The decision logic is the
// shared package internal/guardrail (a byte-compatible port of the Rust code: same verdict codes, same hashes).
//
// Trust boundaries: the model proposes calls (untrusted, OWASP LLM01/LLM06); the operator owns the profile
// (environment, read once at start); the run owner decides approvals. Nothing here trusts the model's own claims:
// a tool's level comes from the gateway's tool registry, never from the call.
//
// Security controls:
//   - deny-by-default host scope for internet tools when GATEWAY_AGENT_GUARDRAIL_HOSTS is set (NIST AC-3, CWE-918);
//   - turn / token / side-effect budgets per run (CWE-400, CWE-770, OWASP LLM10);
//   - approval threshold: a call at or above GATEWAY_AGENT_GUARDRAIL_APPROVAL_AT waits for the run owner through the
//     existing approval gate (NIST AC-3, OWASP LLM06); a call that has no gate is refused (fail closed);
//   - tamper-evident audit trail: every decision is recorded with SHA-256 of the canonical action and a chained hash
//     (NIST AU-2, AU-3, AU-10); raw arguments are never logged, only their hash (CWE-532);
//   - settings validated at start; an unknown word or a number out of range stops the gateway (CWE-20).
//
// Dependencies: standard library and internal/guardrail only.
package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/guardrail"
)

// Limits of the guardrail settings (checked at start).
const (
	agentGuardMaxTurns       = 100_000
	agentGuardMaxTokens      = 1_000_000_000
	agentGuardMaxSideEffects = 100_000
	agentGuardMaxHosts       = 256
)

// agentGuardSummary is what the run record keeps (the run view shows it as "guardrail"): counts and the head of
// the audit chain, never arguments.
type agentGuardSummary struct {
	Turns       uint64 `json:"turns"`
	Tokens      uint64 `json:"tokens"`
	SideEffects uint64 `json:"side_effects"`
	Entries     int    `json:"entries"`
	Refused     int    `json:"refused"`
	HeadChain   string `json:"head_chain_sha256"`
}

func (s *agentGuardSummary) view() Map {
	return Map{"turns": s.Turns, "tokens": s.Tokens, "side_effects": s.SideEffects, "entries": s.Entries,
		"refused": s.Refused, "head_chain_sha256": s.HeadChain}
}

// agentGuardOn reports whether GATEWAY_AGENT_GUARDRAIL=on.
func (f FabricConfig) agentGuardOn() bool { return f.AgentGuardrail == "on" }

// validateAgentGuardrail checks the GATEWAY_AGENT_GUARDRAIL* settings. The zero value is valid and means off.
func (f FabricConfig) validateAgentGuardrail() error {
	switch f.AgentGuardrail {
	case "", "off":
		return nil // the other settings are not used, so they are not checked
	case "on":
	default:
		// SECURITY: fail closed at start on an unknown word (CWE-20).
		return errors.New("GATEWAY_AGENT_GUARDRAIL must be off or on")
	}
	_, err := f.agentGuardProfile()
	return err
}

// agentGuardProfile builds the operator's profile from the settings: defaults are the Rust LockedDown values
// (100 turns, 1,000,000 tokens, 20 side effects, approval at destructive, burst 8 then 1 per second per host).
func (f FabricConfig) agentGuardProfile() (guardrail.Profile, error) {
	p := guardrail.LockedDown()
	if f.AgentGuardrailMaxTurns != 0 {
		if f.AgentGuardrailMaxTurns < 1 || f.AgentGuardrailMaxTurns > agentGuardMaxTurns {
			return p, fmt.Errorf("GATEWAY_AGENT_GUARDRAIL_MAX_TURNS must be 1..%d", agentGuardMaxTurns)
		}
		p.Budget.MaxTurns = uint64(f.AgentGuardrailMaxTurns)
	}
	if f.AgentGuardrailMaxTokens != 0 {
		if f.AgentGuardrailMaxTokens < 1 || f.AgentGuardrailMaxTokens > agentGuardMaxTokens {
			return p, fmt.Errorf("GATEWAY_AGENT_GUARDRAIL_MAX_TOKENS must be 1..%d", agentGuardMaxTokens)
		}
		p.Budget.MaxTokens = uint64(f.AgentGuardrailMaxTokens)
	}
	if f.AgentGuardrailMaxSideEffects != 0 {
		// -1 means zero side effects (a read-only run); 0 keeps the default.
		n := f.AgentGuardrailMaxSideEffects
		if n == -1 {
			n = 0
		} else if n < 1 || n > agentGuardMaxSideEffects {
			return p, fmt.Errorf("GATEWAY_AGENT_GUARDRAIL_MAX_SIDE_EFFECTS must be -1 (none) or 1..%d", agentGuardMaxSideEffects)
		}
		p.Budget.MaxSideEffects = uint64(n)
	}
	if f.AgentGuardrailApprovalAt != "" {
		l, err := guardrail.ParseLevel(f.AgentGuardrailApprovalAt)
		if err != nil {
			return p, errors.New("GATEWAY_AGENT_GUARDRAIL_APPROVAL_AT must be readonly, write or destructive")
		}
		p.ApprovalAt = l
	}
	if f.AgentGuardrailHosts != "" {
		hosts := strings.Split(f.AgentGuardrailHosts, ",")
		if len(hosts) > agentGuardMaxHosts {
			return p, fmt.Errorf("GATEWAY_AGENT_GUARDRAIL_HOSTS holds at most %d names", agentGuardMaxHosts)
		}
		for _, h := range hosts {
			if err := p.Scope.AllowHost(strings.TrimSpace(h)); err != nil {
				return p, errors.New("GATEWAY_AGENT_GUARDRAIL_HOSTS: each entry must be a host name or *.suffix (no IP addresses)")
			}
		}
	}
	return p, nil
}

// agentToolLevel is the gateway's own level of a tool (operator-owned registry facts, never the model's claim).
// Code chosen by the caller is destructive; anything that changes files, runs a fixed program, writes to a remote
// service or starts a helper is a write; the rest is read-only.
func agentToolLevel(t workspaceTool) guardrail.Level {
	switch {
	case (t.Exec && !t.ExecFixed) || t.Kind == toolKindSandbox || (t.Kind == toolKindPeer && t.PeerLevel == "destructive"):
		return guardrail.Destructive
	case t.Write || t.Exec || toolNeedsApproval(t) || (t.Kind == toolKindConnector && !t.ConnRead) ||
		(t.Kind == toolKindPeer && t.PeerLevel != "readonly"):
		return guardrail.Write
	default:
		return guardrail.Readonly
	}
}

// agentGuardAction maps one call to a guardrail action. With a host scope set, an internet tool becomes a net
// action on the host it would reach (the same address the net policy checks later); otherwise a tool action.
func (g *Gateway) agentGuardAction(t workspaceTool, c agentCall) guardrail.Action {
	argsJSON, _ := json.Marshal(c.args) // map keys marshal sorted; nil args marshal as "null"
	a := guardrail.Action{Kind: guardrail.KindTool, Tool: c.name, ToolLevel: agentToolLevel(t),
		EstTokens: guardrail.EstimateTokens(string(argsJSON))}
	if t.Net && g.Cfg.Fabric.AgentGuardrailHosts != "" && c.args != nil {
		if addr, host, e := g.netToolAddress(t, c.args); e == nil && host != "" {
			port := uint16(443)
			if u, err := url.Parse(addr); err == nil {
				if u.Scheme == "http" {
					port = 80
				}
				if p, err := strconv.ParseUint(u.Port(), 10, 16); err == nil {
					port = uint16(p)
				}
			}
			return guardrail.Action{Kind: guardrail.KindNet, Host: host, Port: port}
		}
		// SECURITY: an address the net policy cannot read is checked as a tool call here and refused there.
	}
	return a
}

// guardApprovalKey marks a context whose call must wait for the run owner because the guardrail asked for it.
type guardApprovalKey struct{}

// guardWantsApproval reports whether the guardrail asked for an approval of this call (read by the approval
// gates in agentToolCall and agentConnectorCall).
func guardWantsApproval(ctx context.Context) bool {
	v, _ := ctx.Value(guardApprovalKey{}).(bool)
	return v
}

// guardCheck runs the run's guardrail on one call, records the decision in the run's event log and summary, and
// returns the call's context (marked when the call needs approval) or a refusal text for the model.
//
// SECURITY: the guardrail of a run lives in the gateway's live-run table and is created at the run's first call
// from the operator's profile; a run cannot see or change it. A full audit trail stops the run's calls (fail
// closed, NIST AU-5).
func (g *Gateway) guardCheck(ctx context.Context, run *agentRun, step, n int, t workspaceTool, c agentCall) (context.Context, string, bool) {
	if !g.Cfg.Fabric.agentGuardOn() {
		return ctx, "", true
	}
	action := g.agentGuardAction(t, c)
	v, e, err := g.agents.guardCheck(run.ID, g.agentGuardProfileOrLocked(), action, uint64(g.agents.now().UnixMilli()))
	ev := Map{"step": step, "call": n, "tool": c.name}
	if err != nil {
		g.agents.emit(run.ID, "tool.proposed", "", ev, nil)
		g.agents.emit(run.ID, "tool.failed", "", Map{"step": step, "call": n, "tool": c.name, "code": "guard_unavailable"}, nil)
		return ctx, agentToolError(c.name, "guard_unavailable", "this run's guardrail cannot record more decisions"), false
	}
	payload := Map{"step": step, "call": n, "tool": c.name, "seq": e.Seq, "verdict": e.Verdict,
		"action_sha256": e.ActionSHA256, "chain_sha256": e.ChainSHA256}
	if v.Level != "" {
		payload["level"] = v.Level
	}
	turns, tokens, side := g.agents.guardSpent(run.ID)
	g.agents.emit(run.ID, "tool.guard", "", payload, func(r *agentRun) {
		// SECURITY: agentStore.get hands out copies of the run that share this pointer and are read without the lock,
		// so the summary is replaced, never changed in place (data race, CWE-362).
		sum := agentGuardSummary{}
		if r.Guard != nil {
			sum = *r.Guard
		}
		sum.Turns, sum.Tokens, sum.SideEffects = turns, tokens, side
		sum.Entries, sum.HeadChain = int(e.Seq)+1, e.ChainSHA256
		if !v.Allowed() && v.Code != "needs_approval" {
			sum.Refused++
		}
		r.Guard = &sum
	})
	switch {
	case v.Allowed():
		return ctx, "", true
	case v.Code == "needs_approval":
		// The call goes on to the existing approval gate, which re-checks the role and waits for an approve of this
		// exact call. A tool kind that has no gate (helpers) is refused rather than run unasked (fail closed).
		if t.Kind == toolKindSpawn {
			return ctx, g.guardRefuse(run, step, n, c, "guard_approval_required"), false
		}
		return context.WithValue(ctx, guardApprovalKey{}, true), "", true
	default:
		return ctx, g.guardRefuse(run, step, n, c, "guard_"+v.Code), false
	}
}

// guardRefuse records a refused call and returns the fixed, untrusted-marked error the model sees (no internals).
func (g *Gateway) guardRefuse(run *agentRun, step, n int, c agentCall, code string) string {
	g.agents.emit(run.ID, "tool.proposed", "", Map{"step": step, "call": n, "tool": c.name}, nil)
	g.agents.emit(run.ID, "tool.failed", "", Map{"step": step, "call": n, "tool": c.name, "code": code}, nil)
	msg := map[string]string{
		"guard_out_of_scope":       "this address is outside the hosts this gateway's operator allows for agent runs",
		"guard_turn_budget":        "this run used all the tool turns the operator allows; answer with what you have",
		"guard_token_budget":       "this run used all the tool tokens the operator allows; answer with what you have",
		"guard_side_effect_budget": "this run made all the changes the operator allows; answer with what you have",
		"guard_target_rate":        "too many requests to this host in a short time; try again later or use what you have",
		"guard_bad_tool_id":        "this tool name is not accepted",
		"guard_approval_required":  "this call needs the run owner's approval and cannot wait for one",
		"guard_argv_not_allowed":   "this command is not allowed",
	}[code]
	if msg == "" {
		msg = "the operator's guardrail refused this call"
	}
	return agentToolError(c.name, code, msg)
}

// agentGuardProfileOrLocked returns the operator's profile; validate refused a bad one at start, so the fallback
// (the locked-down profile) is only reached by a Config built in code without validation.
func (g *Gateway) agentGuardProfileOrLocked() guardrail.Profile {
	p, err := g.Cfg.Fabric.agentGuardProfile()
	if err != nil {
		return guardrail.LockedDown()
	}
	return p
}

// guardCheck decides one action with the run's guardrail, creating it at the first call. A run that is no longer
// live gets a refusal (it cannot act anyway).
func (s *agentStore) guardCheck(id string, p guardrail.Profile, a guardrail.Action, nowMs uint64) (guardrail.Verdict, guardrail.AuditEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.live[id]
	if l == nil {
		return guardrail.Verdict{}, guardrail.AuditEntry{}, errors.New("run not live")
	}
	if l.guard == nil {
		l.guard = guardrail.NewRun(p)
	}
	return l.guard.Check(a, nowMs)
}

// guardSpent reports what the run's guardrail has counted so far (zeros without one).
func (s *agentStore) guardSpent(id string) (turns, tokens, sideEffects uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.live[id]; l != nil && l.guard != nil {
		return l.guard.Spent()
	}
	return 0, 0, 0
}
