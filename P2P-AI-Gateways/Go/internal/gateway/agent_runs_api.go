// agent_runs_api.go serves the agent run routes (slices E1, E2 and E3; spec docs/GO_FILE_AGENT_HERMES_API.md
// section 9; guide docs/features/agent-runs.md):
//
//	POST /v1/agents/runs               start a run                       202 (project viewer; editor for write tools)
//	GET  /v1/agents/runs               the key's runs, newest first      (?limit=1..200)
//	GET  /v1/agents/runs/{id}          state, counters, final answer
//	GET  /v1/agents/runs/{id}/events   the event log as SSE, with Last-Event-ID or ?after= replay
//	POST /v1/agents/runs/{id}/cancel   stop the run (and the node job it waits on)
//	GET  /v1/agents/runs/{id}/tools    the run's tool policy and every call's outcome
//	GET  /v1/agents/runs/{id}/approvals the write call waiting for a decision (the run's key only)
//	POST /v1/agents/runs/{id}/approvals approve or reject it (agent_runs_approvals.go)
//	GET  /v1/agents/runs/{id}/artifacts the files the run kept (the run's key only; agent_runs_artifacts.go)
//
// Inputs / trust boundaries: every route needs an API key; a run is visible to the key that
// started it and to admin keys only. Request bodies are untrusted client input.
//
// SECURITY controls:
//   - Deny by default: off unless GATEWAY_AGENT_RUNS is set; tools additionally need
//     GATEWAY_WORKSPACE_TOOLS; write tools need the editor role and every write call an
//     approval (slice E2); other tool kinds cannot be named (CISA Secure by Design, NIST
//     CM-7, AC-6).
//   - Object-level access: another key's run answers the same 404 as an unknown id
//     (CWE-639, OWASP API1); the project role is checked at creation and at every step.
//   - Input validation: allow-listed fields, types and ranges; roles system/user/assistant
//     with string content only; bounded message count and size; model names as for chat
//     (CWE-20, CWE-400, OWASP API4, API8).
//   - Rate limits: starting and cancelling count like other writes (enforce); event streams
//     are capped per key and per gateway, keep-alive every 15 s and closed after 30 min.
//   - Errors are fixed codes (CWE-209); logs carry key, run, project and counts, never the
//     prompt or the answer (NIST AU-3, CWE-532).
//
// Dependencies: Go standard library only.
package gateway

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"time"
)

// Stream timing. Variables so tests can shorten them.
var (
	agentKeepalive = 15 * time.Second
	agentStreamMax = 30 * time.Minute
)

const (
	// agentMaxInputMessages and agentMaxInputBytes bound the conversation a run starts with.
	agentMaxInputMessages = 256
	agentMaxInputBytes    = 256 << 10
	// agentMaxRunTools bounds the tool names of one run.
	agentMaxRunTools = 16
)

// agentRunPathRe is /v1/agents/runs/{id}[/events|/cancel|/tools|/approvals|/artifacts]; the id is checked by the store.
var agentRunPathRe = regexp.MustCompile(`^/v1/agents/runs/([^/]{1,64})(/events|/cancel|/tools|/approvals|/artifacts)?$`)

// handleAgentRuns routes /v1/agents/runs and its sub-paths.
func (g *Gateway) handleAgentRuns(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if g.agents == nil || g.projects == nil {
		return newErr(503, "agent runs are not enabled on this gateway", "service_unavailable")
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	p, m := r.URL.Path, r.Method
	if p == "/v1/agents/bundles" {
		if m != http.MethodGet {
			return newErr(405, "method not allowed", "method_not_allowed")
		}
		return g.listToolBundles(w, k)
	}
	if p == "/v1/agents/runs" {
		switch m {
		case http.MethodPost:
			if e := g.enforce(k); e != nil {
				return e
			}
			return g.createAgentRun(w, r, k)
		case http.MethodGet:
			return g.listAgentRuns(w, r, k)
		}
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	sm := agentRunPathRe.FindStringSubmatch(p)
	if sm == nil {
		return newErr(404, "not found", "not_found")
	}
	run, err := g.agents.get(k, sm[1])
	if err != nil {
		return newErr(404, "no such agent run", "not_found")
	}
	switch sub := sm[2]; {
	case sub == "" && m == http.MethodGet:
		return ok(w, run.view(true))
	case sub == "/events" && m == http.MethodGet:
		return g.streamAgentEvents(w, r, k, run)
	case sub == "/tools" && m == http.MethodGet:
		return g.agentRunTools(w, run)
	case sub == "/approvals" && m == http.MethodGet:
		return g.agentRunApprovals(w, r, k, run)
	case sub == "/artifacts" && m == http.MethodGet:
		return g.agentRunArtifacts(w, k, run)
	case sub == "/approvals" && m == http.MethodPost:
		if e := g.enforce(k); e != nil {
			return e
		}
		return g.agentRunApprovals(w, r, k, run)
	case sub == "/cancel" && m == http.MethodPost:
		if e := g.enforce(k); e != nil {
			return e
		}
		// ?tree=1 (ADR-060 BW2): also the run's children, the run's own key only (CWE-639).
		stopped := 0
		if r.URL.Query().Get("tree") == "1" {
			if k.ID != run.KeyID {
				return newErr(403, "only the key that started the run can stop its tree", "forbidden")
			}
			for _, c := range g.childrenOf(k, run.ID) {
				if g.agents.cancel(c.ID, errAgentCancelled) {
					stopped++
				}
			}
		}
		if !g.agents.cancel(run.ID, errAgentCancelled) && stopped == 0 {
			return newErr(409, "the run has already finished", "run_finished")
		}
		log.Printf("agent runs: key %s cancelled %s (and %d child run(s))", k.ID, run.ID, stopped)
		// The executor ends the run as soon as its current model or tool call returns; wait a
		// moment so the answer usually shows the final state.
		wait := time.After(time.Second)
	waiting:
		for {
			_, terminal, changed := g.agents.watch(run.ID)
			if terminal {
				break
			}
			select {
			case <-changed:
			case <-wait:
				break waiting
			}
		}
		cur, err := g.agents.get(k, run.ID)
		if err != nil {
			return newErr(404, "no such agent run", "not_found")
		}
		send(w, 202, cur.view(true), nil)
		return nil
	}
	return newErr(405, "method not allowed", "method_not_allowed")
}

// createAgentRun serves POST /v1/agents/runs.
//
// Body: {project_id, model, messages, tools?, bundle?, os?, max_steps?, timeout_s?, approval_timeout_s?,
// keep_artifacts?, temperature?, max_tokens?}.
//
// os ("linux", "windows" or "macos") names the operating system the run's work needs; the run starts only when the
// project's copy is on that system (runOSFromBody). There is no macOS environment, so "macos" runs on a Linux copy as a
// labelled baseline: the model is told, and the run's view says what it was tested on (runOSBaseline).
//
// SECURITY: allow-list of fields and value ranges (CWE-20); project access checked before
// anything is stored (CWE-639); write tools need the editor role (AC-3, AC-6).
func (g *Gateway) createAgentRun(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	body, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	run, e := g.startRunFromBody(r, k, body)
	if e != nil {
		return e
	}
	cur, err := g.agents.get(k, run.ID)
	if err != nil {
		cur = run
	}
	send(w, 202, cur.view(true), nil)
	return nil
}

// startRunFromBody validates a run request body and starts the run. It is shared by
// POST /v1/agents/runs and the inline tool use of chat completions (chat_tools.go), so both
// apply exactly the same checks.
func (g *Gateway) startRunFromBody(r *http.Request, k *APIKey, body Map) (*agentRun, *apiErr) {
	var e *apiErr
	bad := func(msg string) *apiErr { return newErr(400, msg, "invalid_request") }
	for key := range body {
		switch key {
		case "project_id", "model", "messages", "tools", "bundle", "max_steps", "max_tool_calls", "timeout_s", "approval_timeout_s", "keep_artifacts",
			"temperature", "max_tokens", "context", "os", "model_engine", "licence",
			"connectors", "connector_trust", "connector_approvals", "max_connector_calls", "parent_run", "tool_shares":
		default:
			return nil, bad("unknown field " + safeField(key))
		}
	}
	pid, _ := body["project_id"].(string)
	if pid == "" {
		return nil, bad("project_id is required")
	}
	pr, role, err := g.projects.Get(k.ID, pid)
	if err != nil {
		return nil, projectErr(err)
	}
	model, _ := body["model"].(string)
	if !modelNameRe.MatchString(model) {
		return nil, bad("model must be a model name")
	}
	if !k.MayUse(model) {
		return nil, errModelNotFound() // SECURITY: same answer as an unknown model (CWE-639)
	}
	// SECURITY: the run's prompt, the files it reads and the arguments it writes are the
	// caller's data, so the whole run keeps the level this request needs: the key's min_trust,
	// raised by X-P2P-Trust (an unknown or repeated header is a 400; trust.go, NIST AC-4).
	trust, e := g.requiredTrust(r, k)
	if e != nil {
		return nil, e
	}
	msgs, msg := agentMessages(body["messages"])
	if msg != "" {
		return nil, bad(msg)
	}
	// bundle: a named tool set (tool_bundles.go), expanded to the tools this key may use in this
	// project; the tools of "tools" are added to it. SECURITY: every tool still passes the checks
	// below and parseRunTools, so a bundle never widens access (NIST AC-3, AC-6).
	// spawn_agent (run_tree.go, ADR-060 B4 option B) is not a workspace tool: it is taken out here and added after the
	// checks below, only when the operator turned it on.
	runTools, spawn := takeSpawn(body["tools"])
	if spawn && !g.Cfg.SpawnAgent {
		return nil, newErr(403, "helper agents are off on this gateway (GATEWAY_SPAWN_AGENT)", "spawn_off")
	}
	parent, e := g.parentRunFromBody(k, body)
	if e != nil {
		return nil, e
	}
	toolList, bundle, bundleNote := runTools, (*agentRunBundle)(nil), ""
	// onWindows: the project's copy is on a Windows runner (POST .../workspace/sync with
	// {"os": "windows"}), so only the sandbox tools that run the caller's argv can work there
	// (windowsSandboxTool). Checked again at every call (sandboxPeerLocked).
	onWindows := g.attach != nil && g.attach.copyOnWindows(pr.ID)
	runOS, e := runOSFromBody(body, onWindows)
	if e != nil {
		return nil, e
	}
	if v, present := body["bundle"]; present {
		name, _ := v.(string)
		b, known := bundleByName(name)
		if !known {
			return nil, newErr(400, "unknown bundle "+safeField(name), "unknown_bundle")
		}
		usable, skipped := g.bundleTools(b, k, role, onWindows)
		if len(usable) == 0 {
			return nil, newErr(403, "none of the tools of this bundle can be used by this key in this project", "bundle_unavailable")
		}
		if toolList, e = runToolsWithBundle(usable, runTools); e != nil {
			return nil, e
		}
		bundle, bundleNote = &agentRunBundle{Name: b.Name, Version: b.Version, Skipped: skippedTools(skipped)}, b.Note
	}
	tools, names, e := g.parseRunTools(toolList)
	if e != nil {
		return nil, e
	}
	// Tool-capability item 12 (tool_score_gate.go): a model under GATEWAY_TOOL_SCORE_MIN gets no write or exec tools.
	// SECURITY: least functionality for models that fail the tool scorecard (NIST AC-6; OWASP LLM06).
	if e := g.Cfg.ToolScore.check(model, tools); e != nil {
		return nil, e
	}
	// connectors (ADR-058 CN2, connector_tools.go): the remote tools of the named connectors, listed with this
	// key's own sign-in. They are added after the checks of parseRunTools and have their own policy.
	taken := map[string]bool{}
	for _, n := range names {
		taken[n] = true
	}
	conns, e := g.parseRunConnectors(r.Context(), k, body, taken)
	if e != nil {
		return nil, e
	}
	if conns != nil {
		for _, t := range conns.tools {
			taken[t.Name] = true
		}
	}
	// N6 tool shares (tool_share.go): tools a project member lends from their own computer; checked against the
	// run's project and the caller's access here and again at every call.
	pid0, _ := body["project_id"].(string)
	peers, e := g.parseRunShares(k, body, pid0, taken)
	if e != nil {
		return nil, e
	}
	if spawn {
		if len(tools) == 0 {
			return nil, newErr(400, "spawn_agent needs other tools for the helper in tools", "invalid_request")
		}
		tools, names = append(tools, spawnTool), append(names, spawnToolName)
	}
	if conns != nil {
		if len(tools) == 0 {
			if e := g.toolsEnabled(); e != nil {
				return nil, e
			}
		}
		tools = append(tools, conns.tools...)
	}
	if peers != nil {
		if len(tools) == 0 {
			if e := g.toolsEnabled(); e != nil {
				return nil, e
			}
		}
		tools = append(tools, peers.tools...)
	}
	// context: {"pool": "auto"} adds the pool's best hits for the last user message before step 1
	// (context_pool_auto.go). Only that one value exists; anything else is a 400 (CWE-20).
	poolAuto := false
	if v, present := body["context"]; present {
		cm, isMap := v.(Map)
		if !isMap || len(cm) != 1 || cm["pool"] != "auto" {
			return nil, bad(`context must be {"pool": "auto"}`)
		}
		if g.pool == nil {
			return nil, errPoolOff()
		}
		poolAuto = true
	}
	writes, writesFiles, asks := false, false, false
	for _, t := range tools {
		// writes: some call waits for an approval (write tools and tools that run caller-chosen code).
		writes = writes || toolNeedsApproval(t)
		// asks: some call can wait for an approval; internet tools ask for a host the operator did not list.
		asks = asks || toolNeedsApproval(t) || t.Net || t.Kind == toolKindConnector || t.Kind == toolKindPeer
		writesFiles = writesFiles || t.Name == "write_file"
		// SECURITY: internet tools only where the operator's GATEWAY_NET_TOOLS covers this key (NIST AC-3,
		// CM-7). Checked again at every call. They read the internet, not the project, so no editor role.
		if t.Net && !g.netAllowed(k) {
			return nil, errNetNotAllowed()
		}
		// SECURITY: sandbox tools run code on a node: the operator's GATEWAY_EXEC must allow this
		// key and the project role must be editor, exactly as for the project tool route
		// (NIST AC-3, AC-6; OWASP LLM06). Checked again before and after every approval.
		if t.Kind == toolKindSandbox || t.Exec {
			if !g.execAllowed(k) {
				return nil, newErr(403, "this gateway does not run code for this key (GATEWAY_EXEC)", "exec_not_allowed")
			}
			if onWindows && t.Kind == toolKindSandbox && !windowsSandboxTool(t.Name) {
				return nil, newErr(409, safeField(t.Name)+" runs Linux commands and the project's copy is on a Windows runner; use run_command or the process tools", "tool_unavailable")
			}
			if !onWindows && windowsOnlyTool(t.Name) {
				return nil, newErr(409, safeField(t.Name)+` runs Windows commands and the project's copy is not on a Windows runner; copy the project with {"os": "windows"}`, "tool_unavailable")
			}
			if !roleAtLeast(role, roleEditor) {
				return nil, projectErr(errForbiddenRole)
			}
		}
	}
	// Runs that write files keep them as artifacts unless the request turns it off (slice E3).
	keep := writesFiles
	if v, present := body["keep_artifacts"]; present {
		b, isBool := v.(bool)
		switch {
		case !isBool:
			return nil, bad("keep_artifacts must be true or false")
		case b && !writesFiles:
			return nil, bad("keep_artifacts needs write_file in tools")
		}
		keep = b
	}
	// SECURITY: write tools only for keys that may change the project (AC-3); checked again
	// before and after every approval.
	if writes && !roleAtLeast(role, roleEditor) {
		return nil, projectErr(errForbiddenRole)
	}
	steps, okSteps := wholeIn(body, "max_steps", 1, agentMaxSteps, agentDefaultSteps)
	budget, okBudget := wholeIn(body, "max_tool_calls", 1, agentMaxCallsPerRun, 0)
	timeout, okTimeout := wholeIn(body, "timeout_s", int(agentMinTimeout.Seconds()), int(agentMaxTimeout.Seconds()), int(agentDefaultTimeout.Seconds()))
	maxTok, okTok := wholeIn(body, "max_tokens", 1, max(1, g.Cfg.MaxOutputTokens), 0)
	minA, maxA := int(agentMinApprovalTimeout.Seconds()), int(agentMaxApprovalTimeout.Seconds())
	approval, okApproval := wholeIn(body, "approval_timeout_s", minA, maxA, int(agentDefaultApprovalTimeout.Seconds()))
	// SECURITY: the optional "licence" block is the caller's request-level constraint on model
	// routing (page 12 / ADR-047). It is parsed and range-checked here, once, and stored on the
	// run record: each step then intersects it with the project's flow constraint and enforces
	// the result in plan() (licence_flow_bridge.go, stepLicence). The parser is allow-listed and
	// bounded exactly like the chat path's (parseLicenceConstraint, server.go: unknown keys,
	// flags, ids, uses or oversized lists are a 400 -- CWE-20, CWE-400, CWE-863), so the
	// stored value is canonical and the constraint cannot be widened after start. An absent or
	// empty object is a no-op and is not stored.
	mergedPol, le := resolveRequestLicence(r, k, body, parsedLicencePolicy{})
	if le != nil {
		return nil, le
	}
	var runLicence any
	if m := policyToMap(mergedPol); len(m) > 0 {
		runLicence = m
	} else if mergedPol.Active {
		// Conflict / strict empty intersection still needs a non-empty fail-closed block.
		runLicence = Map{"unknown": "stop", "accepted": []any{}}
		if mergedPol.ForbidNonCommercial {
			runLicence.(Map)["required"] = []any{"commercial-allowed"}
		}
	}
	switch {
	case !okApproval:
		return nil, bad(fmt.Sprintf("approval_timeout_s must be a whole number from %d to %d", minA, maxA))
	case !asks && body["approval_timeout_s"] != nil:
		return nil, bad("approval_timeout_s needs a tool that can wait for an approval in tools (a write tool, run_command or web_fetch)")
	case !okBudget:
		return nil, bad(fmt.Sprintf("max_tool_calls must be a whole number from 1 to %d", agentMaxCallsPerRun))
	case !okSteps:
		return nil, bad(fmt.Sprintf("max_steps must be a whole number from 1 to %d", agentMaxSteps))
	case !okTimeout:
		return nil, bad(fmt.Sprintf("timeout_s must be a whole number from %d to %d", int(agentMinTimeout.Seconds()), int(agentMaxTimeout.Seconds())))
	case !okTok:
		return nil, bad(fmt.Sprintf("max_tokens must be a whole number from 1 to %d", max(1, g.Cfg.MaxOutputTokens)))
	}
	opts := Map{}
	if v, present := body["temperature"]; present {
		f, isNum := v.(float64)
		if !isNum || math.IsNaN(f) || f < 0 || f > 2 {
			return nil, bad("temperature must be a number from 0 to 2")
		}
		opts["temperature"] = f
	}
	if maxTok > 0 {
		opts["num_predict"] = float64(maxTok)
	}
	if EstimateTokens(msgText(msgs)) > g.Cfg.ContextBudgetTokens {
		return nil, bad("the messages are longer than the gateway's context budget")
	}
	modelEngine := ""
	if v, present := body["model_engine"]; present {
		s, isStr := v.(string)
		if !isStr {
			return nil, bad(`model_engine must be "any", "nexus-proxy" or "ollama"`)
		}
		switch s {
		case "any":
			modelEngine = ""
		case "nexus-proxy", "ollama":
			modelEngine = s
		default:
			return nil, bad(`model_engine must be "any", "nexus-proxy" or "ollama"`)
		}
	}
	run := &agentRun{ID: "run_" + randHex(16), KeyID: k.ID, ProjectID: pr.ID, Model: model, Tools: names,
		State: agentQueued, MaxSteps: steps, MaxToolCalls: budget, TimeoutS: timeout, Trust: trust.String(),
		ModelEngine: modelEngine, CreatedAt: time.Now().Unix()}
	if asks {
		run.ApprovalTimeoutS = approval
	}
	run.KeepArtifacts = keep
	run.Bundle = bundle
	run.OS = runOS
	run.Licence = runLicence
	run.Parent = parent
	if peers != nil {
		run.ToolShares, run.PeerTools = peers.ids, peers.view
	}
	if conns != nil {
		run.Connectors, run.ConnectorTools = conns.ids, conns.view
		run.ConnectorTrust, run.ConnectorApprovals, run.MaxConnectorCalls = conns.trust, conns.approvals, conns.maxCalls
	}
	// NR-5 (run_route.go): engine policy and ladder routing for the run's model calls; GATEWAY_ENGINE_ROUTING=auto only.
	if e := g.rememberRunRoute(run.ID, r); e != nil {
		return nil, e
	}
	g.rememberRunProject(run.ID, run.ProjectID) // NR-6 part 2 (tools_pairing.go); auto clusters only
	if err := g.startAgentRun(run, &agentInput{messages: msgs, options: opts, tools: tools, poolAuto: poolAuto, bundleNote: bundleNote}); err != nil {
		switch {
		case errors.Is(err, errAgentKeyLimit):
			e := newErr(429, "this key already has the most active agent runs allowed", "agent_run_limit")
			e.retry = 5
			return nil, e
		case errors.Is(err, errAgentLimit), errors.Is(err, errAgentClosed):
			e := newErr(503, "the gateway is running the most agent runs it allows; retry shortly", "busy")
			e.retry = 5
			return nil, e
		}
		log.Printf("agent runs: storing a new run failed")
		return nil, newErr(500, "the run could not be stored", "server_error")
	}
	log.Printf("agent runs: key %s started %s on project %s with %d tool(s), %d step(s)", k.ID, run.ID, pr.ID, len(names), steps)
	return run, nil
}

// wholeIn reads an optional whole-number field in [lo, hi]; def when absent.
func wholeIn(body Map, key string, lo, hi, def int) (int, bool) {
	v, present := body[key]
	if !present {
		return def, true
	}
	f, isNum := v.(float64)
	if !isNum || f != math.Trunc(f) || f < float64(lo) || f > float64(hi) {
		return 0, false
	}
	return int(f), true
}

// agentMessages checks a run's starting conversation and returns a copy of it.
//
// SECURITY: only the roles system, user and assistant with string content and no other
// fields (tool messages and tool calls are made by the gateway, never by the client), at
// least one user message, bounded count and size (CWE-20, CWE-400).
func agentMessages(v any) ([]Map, string) {
	l, isList := v.([]any)
	if !isList || len(l) == 0 || len(l) > agentMaxInputMessages {
		return nil, fmt.Sprintf("messages must be a list of 1 to %d messages", agentMaxInputMessages)
	}
	if b, err := json.Marshal(l); err != nil || len(b) > agentMaxInputBytes {
		return nil, fmt.Sprintf("messages must be at most %d bytes", agentMaxInputBytes)
	}
	out := make([]Map, 0, len(l))
	user := false
	for _, x := range l {
		m, isObj := x.(Map)
		if !isObj {
			return nil, "each message must be an object"
		}
		for key := range m {
			if key != "role" && key != "content" {
				return nil, "messages may only have role and content"
			}
		}
		role, _ := m["role"].(string)
		content, isStr := m["content"].(string)
		if (role != "system" && role != "user" && role != "assistant") || !isStr {
			return nil, "each message needs a role (system, user or assistant) and string content"
		}
		user = user || role == "user"
		out = append(out, Map{"role": role, "content": content})
	}
	if !user {
		return nil, "messages need at least one user message"
	}
	return out, ""
}

// parseRunTools checks the tools field: unique names from the gateway's tool table, tools of
// a kind a model may call (modelToolKinds: the node's workspace toolkit and the gateway's own
// toolkits), and workspace tools enabled when any is named.
func (g *Gateway) parseRunTools(v any) ([]workspaceTool, []string, *apiErr) {
	if v == nil {
		return nil, []string{}, nil
	}
	l, isList := v.([]any)
	if !isList || len(l) > agentMaxRunTools {
		return nil, nil, newErr(400, fmt.Sprintf("tools must be a list of at most %d tool names", agentMaxRunTools), "invalid_request")
	}
	tools, names, seen := []workspaceTool{}, []string{}, map[string]bool{}
	for _, x := range l {
		name, _ := x.(string)
		t, known := workspaceTools[name]
		if !toolNameRe.MatchString(name) || !known {
			return nil, nil, newErr(400, "unknown tool "+safeField(name), "unknown_tool")
		}
		if !g.toolOffered(t) {
			return nil, nil, newErr(400, "unknown tool "+safeField(name), "unknown_tool") // switched off here
		}
		if !runToolKindOK(t.Kind) {
			// SECURITY: a tool kind without a run policy stays refused (NIST AC-6, OWASP LLM06);
			// runToolKinds (tool_registry.go, ADR-019) names the kinds that have one.
			return nil, nil, newErr(400, "this kind of tool cannot be used in agent runs", "tool_not_allowed")
		}
		if seen[name] {
			return nil, nil, newErr(400, "tool "+name+" is named twice", "invalid_request")
		}
		seen[name] = true
		tools, names = append(tools, t), append(names, name)
	}
	if len(tools) > 0 {
		if e := g.toolsEnabled(); e != nil {
			return nil, nil, e
		}
	}
	return tools, names, nil
}

// listAgentRuns serves GET /v1/agents/runs: the key's own runs (admins too see only theirs
// here), newest first, without the answers.
func (g *Gateway) listAgentRuns(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	limit := 50
	if q := r.URL.Query().Get("limit"); q != "" {
		n, err := strconv.Atoi(q)
		if err != nil || n < 1 || n > agentMaxStoredPerKey {
			return newErr(400, fmt.Sprintf("limit must be a whole number from 1 to %d", agentMaxStoredPerKey), "invalid_request")
		}
		limit = n
	}
	runs := g.agents.list(k, limit)
	// ?parent=<run or mission id>: only the key's runs under that parent (run trees, ADR-060 BW2).
	if q := r.URL.Query().Get("parent"); q != "" {
		if !agentRunIDRe.MatchString(q) && !missionIDRe.MatchString(q) {
			return newErr(400, "parent must be a run or mission id", "invalid_request")
		}
		kept := runs[:0]
		for _, run := range g.agents.list(k, agentMaxStoredPerKey) {
			if run.Parent != nil && run.Parent.ID == q && len(kept) < limit {
				kept = append(kept, run)
			}
		}
		runs = kept
	}
	data := make([]Map, 0, len(runs))
	for _, run := range runs {
		data = append(data, run.view(false))
	}
	return ok(w, Map{"object": "list", "data": data})
}

// readAgentEvents reads up to n whole lines of a run's event log.
//
// SECURITY: lines are read with a fixed buffer, so a damaged log cannot make the gateway
// buffer without bound (CWE-400).
func readAgentEvents(br *bufio.Reader, n int, fn func(line []byte, seq int, typ string) error) (int, error) {
	read := 0
	for read < n {
		line, err := br.ReadSlice('\n')
		if err != nil {
			return read, err
		}
		read++
		var ev struct {
			Sequence int    `json:"sequence"`
			Type     string `json:"type"`
		}
		if json.Unmarshal(line, &ev) != nil || !agentEventTypes[ev.Type] {
			continue
		}
		if err := fn(bytes.TrimRight(line, "\n"), ev.Sequence, ev.Type); err != nil {
			return read, err
		}
	}
	return read, nil
}

// streamAgentEvents serves GET /v1/agents/runs/{id}/events: the events after Last-Event-ID
// (or ?after=), then new ones as they happen, until the run ends.
func (g *Gateway) streamAgentEvents(w http.ResponseWriter, r *http.Request, k *APIKey, run *agentRun) *apiErr {
	after, src := 0, r.Header.Get("Last-Event-ID")
	if src == "" {
		src = r.URL.Query().Get("after")
	}
	if src != "" {
		n, err := strconv.Atoi(src)
		if err != nil || n < 0 || n > agentMaxEvents {
			return newErr(400, fmt.Sprintf("Last-Event-ID and after must be a whole number from 0 to %d", agentMaxEvents), "invalid_request")
		}
		after = n
	}
	release, err := g.agents.openStream(k)
	if err != nil {
		e := newErr(429, "too many open event streams", "too_many_streams")
		e.retry = 5
		return e
	}
	defer release()
	f, err := os.Open(g.agents.eventsPath(run.ID))
	if err != nil {
		return newErr(404, "no such agent run", "not_found") // swept between the lookup and now
	}
	defer f.Close()
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Accel-Buffering", "no") // proxies must not hold the stream back
	w.WriteHeader(200)
	rc := http.NewResponseController(w)
	_ = rc.Flush()
	br := bufio.NewReaderSize(f, agentMaxEventBytes+64)
	keep := time.NewTicker(agentKeepalive)
	defer keep.Stop()
	end := time.NewTimer(agentStreamMax)
	defer end.Stop()
	read := 0
	for {
		count, terminal, changed := g.agents.watch(run.ID)
		n, err := readAgentEvents(br, count-read, func(line []byte, seq int, typ string) error {
			if seq <= after {
				return nil
			}
			// The line is this gateway's own JSON: one line, no raw newline (json.Marshal).
			_, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", seq, typ, line)
			return err
		})
		read += n
		if err != nil || rc.Flush() != nil || terminal {
			return nil
		}
		select {
		case <-changed:
		case <-keep.C:
			if _, err := fmt.Fprint(w, ": keep-alive\n\n"); err != nil || rc.Flush() != nil {
				return nil
			}
		case <-r.Context().Done():
			return nil
		case <-end.C:
			return nil
		case <-g.stop:
			return nil
		}
	}
}

// agentRunTools serves GET /v1/agents/runs/{id}/tools: the run's tool policy and each
// proposed call with its last state, from the event log.
func (g *Gateway) agentRunTools(w http.ResponseWriter, run *agentRun) *apiErr {
	policy := make([]Map, 0, len(run.Tools))
	for _, name := range run.Tools {
		access := "read"
		if workspaceTools[name].Write {
			access = "write"
		}
		approval := "auto"
		if access == "write" {
			approval = "required"
		}
		policy = append(policy, Map{"name": name, "access": access, "approval": approval})
	}
	for _, ct := range run.ConnectorTools {
		// Connector tools: access "connector" (ADR-058 CN2); writes always ask, reads by connector_approvals.
		approval := "required"
		if ct.Access == "read" && run.ConnectorApprovals != connectorApprovalsEvery {
			approval = "first_read"
		}
		policy = append(policy, Map{"name": ct.Name, "access": "connector", "connector": ct.Connector, "tool": ct.Tool,
			"connector_access": ct.Access, "approval": approval})
	}
	for _, pt := range run.PeerTools {
		// Shared tools (N6): readonly ones run after the sharer's own rules; write/destructive also wait here.
		approval := "sharer"
		if pt.Level != "readonly" {
			approval = "required"
		}
		policy = append(policy, Map{"name": pt.Name, "access": "peer", "share": pt.Share, "display_name": pt.DisplayName,
			"peer_level": pt.Level, "approval": approval})
	}
	calls := []Map{}
	byKey := map[string]Map{}
	f, err := os.Open(g.agents.eventsPath(run.ID))
	if err != nil {
		return newErr(404, "no such agent run", "not_found")
	}
	defer f.Close()
	count, _, _ := g.agents.watch(run.ID)
	_, _ = readAgentEvents(bufio.NewReaderSize(f, agentMaxEventBytes+64), count, func(line []byte, _ int, typ string) error {
		if len(typ) < 5 || typ[:5] != "tool." {
			return nil
		}
		var ev agentEvent
		if json.Unmarshal(line, &ev) != nil {
			return nil
		}
		step, n := asInt(ev.Payload["step"]), asInt(ev.Payload["call"])
		id := fmt.Sprintf("%d.%d", step, n)
		c := byKey[id]
		if c == nil {
			c = Map{"step": step, "call": n, "tool": ev.Payload["tool"]}
			if a, has := ev.Payload["access"]; has {
				c["access"] = a
			}
			byKey[id] = c
			calls = append(calls, c)
		}
		c["state"] = typ[5:]
		for _, key := range []string{"code", "is_error", "bytes", "too_large", "approval_id", "approval", "artifact_id", "artifact_skipped"} {
			if v, has := ev.Payload[key]; has {
				c[key] = v
			}
		}
		return nil
	})
	return ok(w, Map{"object": "agent.run.tools", "run_id": run.ID, "policy": policy, "calls": calls})
}

// runOSLinux and runOSMacOS are the other values of an agent run's "os" field (syncOSWindows is the first).
const (
	runOSLinux = "linux"
	// runOSMacOS asks for macOS. No macOS environment exists on the network (a macOS VM is licensed only on Apple
	// hardware, docs/features/volunteer-all-in-one.md), so such a run works on a Linux copy as a labelled baseline.
	runOSMacOS = "macos"
)

// runOSFromBody reads an agent run's optional "os" field: "linux", "windows" or "macos", the operating system the
// run's prompt is about. onWindows says whether the project's copy is on a Windows runner (nodeAttach.copyOnWindows).
// It returns the value ("" when absent), 400 for any other value, and 409 copy_os_mismatch when the copy is not on
// that system, with the request that moves it. A run that names "windows" needs a ready Windows copy; "linux" needs
// the copy to be anywhere but on a Windows runner; "macos" is a Linux baseline, so it needs the same copy as "linux".
//
// Security: allow-list of three exact values (CWE-20). The check uses the copy the gateway placed on a probe-confirmed runner
// (node_workspace.go), not a node's own claim (CWE-345). It is made when the run starts; every tool call is still
// checked against the copy's system (sandboxPeerLocked), so a copy that moves during the run never gets a tool that
// its system cannot run (NIST AC-3, CM-7).
func runOSFromBody(body Map, onWindows bool) (string, *apiErr) {
	v, present := body["os"]
	if !present {
		return "", nil
	}
	s, _ := v.(string)
	switch {
	case s != runOSLinux && s != syncOSWindows && s != runOSMacOS:
		return "", newErr(400, `os must be "linux", "windows" or "macos"`, "invalid_request")
	case s == syncOSWindows && !onWindows:
		return "", newErr(409, `this run asks for Windows and the project's copy is not on a Windows runner; copy it with POST /v1/projects/{id}/workspace/sync and {"os": "windows"}, then start the run`, "copy_os_mismatch")
	case s == runOSLinux && onWindows:
		return "", newErr(409, "this run asks for Linux and the project's copy is on a Windows runner; copy it again with POST /v1/projects/{id}/workspace/sync and no os, then start the run", "copy_os_mismatch")
	case s == runOSMacOS && onWindows:
		// SECURITY: a macOS run is a Linux baseline, so it never gets a Windows copy's tools (NIST CM-7).
		return "", newErr(409, "this run asks for macOS, which runs on Linux as a labelled baseline, and the project's copy is on a Windows runner; copy it again with POST /v1/projects/{id}/workspace/sync and no os, then start the run", "copy_os_mismatch")
	}
	return s, nil
}

// runOSBaseline is what a run's view says about the system a run was tested on when that is not the system it asked
// for: today only "macos", which runs on Linux. nil for every other run, which runs on the system it names. Fixed
// values only: the view never names a node or a peer (CWE-200).
func runOSBaseline(os string) Map {
	if os != runOSMacOS {
		return nil
	}
	return Map{"tested_on": runOSLinux, "requested": runOSMacOS, "requested_os_tested": false,
		"reason": "no_macos_environment"}
}
