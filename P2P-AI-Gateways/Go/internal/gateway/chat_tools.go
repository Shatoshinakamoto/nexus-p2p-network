package gateway

// chat_tools.go -- inline tool use in chat completions (ADR-019, slice T3).
//
// POST /v1/chat/completions and /api/chat accept an extra field
//
//	"p2p": {"project_id": "...", "tools": ["context_search", "read_file"], "max_steps": 6, "context": {"pool": "auto"}}
//
// The gateway then runs a bounded agent run (the same loop, budgets, routing, trust level and
// tool checks as POST /v1/agents/runs; startRunFromBody) and answers with the final answer as a
// normal, non-streamed completion. Ollama-compatible clients and the web app get tools without
// learning the agent API; the run's id is returned in "p2p.run_id" so its events can be read.
//
// SECURITY controls:
//   - read tools only: a tool whose call can wait for an approval (a write tool, a tool that runs
//     caller-chosen code, an internet tool) is a 400 here, because a chat request has no approval
//     path (CWE-862);
//   - the project role and every tool check are those of the agent run (NIST AC-3); the caller's
//     own tool definitions are refused, so a client cannot add tools (CWE-20);
//   - at most chatToolMaxSteps model calls and a 120 s deadline (CWE-400); when the client
//     disconnects the run is cancelled, so no work continues for nobody;
//   - the answer holds the model's text only; tool results stay in the run's events (untrusted
//     data, never echoed to the client here), and a failed run answers with a fixed code.

import (
	"net/http"
	"time"
)

const (
	chatToolMaxSteps = 8
	chatToolTimeoutS = 120
)

// chatWithTools serves a chat request that carries a "p2p" field. p is the request path.
func (g *Gateway) chatWithTools(w http.ResponseWriter, r *http.Request, k *APIKey, p string, b Map, p2pPol parsedLicencePolicy) *apiErr {
	bad := func(msg string) *apiErr { return newErr(400, msg, "invalid_request") }
	if g.agents == nil || g.projects == nil {
		return newErr(503, "tool use needs agent runs, which are not enabled on this gateway", "service_unavailable")
	}
	if p == "/api/generate" {
		return bad("p2p tools work with chat requests, not /api/generate")
	}
	opt, isMap := b["p2p"].(Map)
	if !isMap {
		return bad("p2p must be an object")
	}
	for key := range opt {
		switch key {
		case "project_id", "tools", "max_steps", "max_tool_calls", "context", "model_engine", "tools_run_on":
		default:
			return bad("unknown p2p field " + safeField(key))
		}
	}
	if s, _ := b["stream"].(bool); s {
		return bad("stream is not supported together with p2p tools")
	}
	if _, present := b["tools"]; present {
		return bad("tools are named in p2p.tools; tool definitions in the request are not accepted")
	}
	tools, _, e := g.parseRunTools(opt["tools"])
	if e != nil {
		return e
	}
	if len(tools) == 0 {
		return bad("p2p.tools must name at least one tool")
	}
	for _, t := range tools {
		// SECURITY: no tool whose call can wait for an approval: write tools, tools that run caller-chosen code,
		// and internet tools (a request to a website the operator did not list waits for the run's owner). A
		// chat request has nobody to ask (CWE-862).
		if t.Write || t.Net || toolNeedsApproval(t) {
			return bad("only read tools are available in chat completions; use /v1/agents/runs for " + safeField(t.Name))
		}
	}
	steps, ok := wholeIn(opt, "max_steps", 1, chatToolMaxSteps, chatToolMaxSteps)
	if !ok {
		return bad("p2p.max_steps must be a whole number from 1 to 8")
	}
	run := Map{"project_id": opt["project_id"], "model": b["model"], "messages": b["messages"], "tools": opt["tools"],
		"max_steps": float64(steps), "timeout_s": float64(chatToolTimeoutS)}
	if v, present := opt["context"]; present {
		run["context"] = v
	}
	if v, present := opt["max_tool_calls"]; present {
		run["max_tool_calls"] = v // validated by startRunFromBody
	}
	if v, present := opt["tools_run_on"]; present {
		run["tools_run_on"] = v // where tools may run; validated by startRunFromBody (tool_route.go)
	}
	if v, present := opt["model_engine"]; present {
		run["model_engine"] = v // validated by startRunFromBody (ADR-038 E2)
	}
	if mergedPol, le := resolveRequestLicence(r, k, b, p2pPol); le != nil {
		return le
	} else if mergedPol.EmptyAcceptedConflict {
		// SECURITY: the rules exclude every licence. A request field cannot say that (an empty list there means "no
		// list"), so the chat is refused here instead of starting without the rule (CWE-863).
		return newErr(403, "the licence rules of this request exclude every model", "licence_conflict")
	} else if m := policyToMap(mergedPol); len(m) > 0 {
		run["licence"] = m
	}
	if v, present := b["temperature"]; present {
		run["temperature"] = v
	}
	if v, present := b["max_tokens"]; present {
		run["max_tokens"] = v
	}
	started, e := g.startRunFromBody(r, k, run)
	if e != nil {
		return e
	}
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		cur, err := g.agents.get(k, started.ID)
		if err != nil {
			return newErr(500, "the run was lost", "server_error")
		}
		if cur.terminal() {
			return g.chatToolAnswer(w, p, cur)
		}
		select {
		case <-r.Context().Done():
			// SECURITY: nobody is waiting any more; stop the run (CWE-400).
			g.agents.cancel(started.ID, errAgentCancelled)
			return nil
		case <-tick.C:
		}
	}
}

// chatToolAnswer writes the finished run as a completion in the shape of the endpoint.
func (g *Gateway) chatToolAnswer(w http.ResponseWriter, p string, run *agentRun) *apiErr {
	if run.State != agentCompleted {
		// The code is one of the run's fixed reason codes, never an error text.
		return newErr(502, "the tool run did not finish: "+run.State+" ("+run.Error+")", "tool_run_failed")
	}
	extra := Map{"run_id": run.ID, "steps": run.Steps, "tool_calls": run.ToolCalls}
	if run.ModelEngine != "" {
		extra["model_engine"] = run.ModelEngine
	}
	if run.ServedEngine != "" {
		extra["served_model_engine"] = run.ServedEngine
	}
	if p == "/api/chat" {
		return ok(w, Map{"model": run.Model, "created_at": time.Now().UTC().Format(time.RFC3339Nano),
			"message": Map{"role": "assistant", "content": run.Result}, "done": true, "done_reason": "stop",
			"prompt_eval_count": run.PromptTokens, "eval_count": run.CompletionTokens, "p2p": extra})
	}
	return ok(w, Map{"id": "chatcmpl-" + run.ID, "object": "chat.completion", "created": time.Now().Unix(), "model": run.Model,
		"choices": []Map{{"index": 0, "message": Map{"role": "assistant", "content": run.Result}, "finish_reason": "stop"}},
		"usage": Map{"prompt_tokens": run.PromptTokens, "completion_tokens": run.CompletionTokens,
			"total_tokens": run.PromptTokens + run.CompletionTokens}, "p2p": extra})
}
