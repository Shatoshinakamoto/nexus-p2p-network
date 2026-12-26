package gateway

// foreman.go — NR-10 part 1 (brainstorm/07 TN-1): a tools node may run an agent loop itself ("foreman") and make
// its model calls THROUGH the gateway under a scoped run grant. Opt-in: GATEWAY_FOREMAN=on (default off).
// Plan: docs/restructure/NEXUS-NODES-RESTRUCTURE.md (NR-10). The node-side loop is part 2.
//
// Flow:
//
//	user --POST /v1/foreman/grants {model, max_calls, max_tokens, width, ttl_s}--> gateway
//	gateway: picks an approved, online tools-role node at the user's trust level, keeps the grant, and queues a
//	         signed "run_grant" command for it (the node verifies it like every command)
//	tools node --POST /v1/node/model_call {grant_id, messages, tools?, options?} (its own node session)--> gateway
//	gateway: checks the grant, then routes the call like an agent step (scheduler, trust, licence, quotas, NR-5/6
//	         run routes keyed by the grant id) and answers {message, usage, job_id}
//	user --GET / DELETE /v1/foreman/grants/{id}--> usage, or revoke at once
//
// The gateway stays the only router (TN-1): the tools node never learns model nodes' addresses, and model nodes
// keep their one signed link to the gateway (ADR-001).
//
// Trust boundaries and controls:
//   - The tools node is untrusted for everything it sends: the grant id must match a grant issued to THIS node's
//     session peer (CWE-639, NIST AC-3); the model is fixed by the grant, not by the node (CWE-639); messages, tools
//     and options go through the same validators as /api/chat (parseOllama: CWE-20); file ids, workspace and session
//     ids are refused, so a grant cannot read the owner's uploads (CWE-200, CWE-862).
//   - Scope and budgets (NIST AC-6, CWE-770): calls, tokens, concurrent calls (width) and expiry are enforced on
//     every call; the grant's trust floor is never below the owner key's level (NIST AC-4); the owner's own rate
//     limit and monthly quota apply (enforce); a deleted owner key ends the grant (fail closed, CWE-636).
//   - Bounded state: at most foremanMaxGrants live grants, at most foremanMaxPerKey per owner, pruned at expiry.
//   - Logs carry grant ids and counts only, never prompts or answers (CWE-532).
// Dependencies: standard library only.

import (
	"context"
	"log"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	foremanMaxGrants  = 256
	foremanMaxPerKey  = 8
	foremanMaxCalls   = 2000
	foremanMaxTokens  = 20_000_000
	foremanMaxWidth   = 8
	foremanMinTTL     = 60 * time.Second
	foremanMaxTTL     = 6 * time.Hour
	foremanGrantField = "run_grant"
	foremanFeature    = "foreman_v1" // node capabilities feature: the operator opted in (node foreman.go)
	foremanMaxGoal    = 16 << 10
	foremanMaxSummary = 8 << 10
)

var foremanGrantRe = regexp.MustCompile(`^fg_[0-9a-f]{24}$`)

// foremanGrant is one scoped run grant.
type foremanGrant struct {
	ID, OwnerKey, PeerID, NodeName, Model string
	Need                                  Trust
	MaxCalls, MaxTokens, Width            int
	Created, Expires                      time.Time
	Calls, Tokens, InFlight               int
	Revoked                               bool
	// Part 2: the goal (kept only to send it; never shown again or logged), the project copy and the node's report.
	Goal, ProjectID, WorkspaceID string
	Report                       Map // nil until the node reports; untrusted text (the model's summary)
	// BoardTask is the board task the grant claimed (NR-11 step 3, foreman_boards.go); nil for most grants.
	BoardTask *boardTaskRef
	// Grant-scoped test runs (foreman_tests.go): MaxTestRuns is 0 unless the owner asked; TestRuns counts the
	// started runs and TestInFlight keeps them one at a time.
	MaxTestRuns, TestRuns int
	TestInFlight          bool
}

func (fg *foremanGrant) view(now time.Time) Map {
	state := "active"
	switch {
	case fg.Report != nil:
		state = "finished"
	case fg.Revoked:
		state = "revoked"
	case !now.Before(fg.Expires):
		state = "expired"
	}
	v := Map{"object": "foreman.grant", "id": fg.ID, "model": fg.Model, "node": fg.NodeName, "trust": fg.Need.String(),
		"max_calls": fg.MaxCalls, "max_tokens": fg.MaxTokens, "width": fg.Width, "calls": fg.Calls, "tokens": fg.Tokens,
		"in_flight": fg.InFlight, "created_at": fg.Created.Unix(), "expires_at": fg.Expires.Unix(), "state": state,
		"project_id": fg.ProjectID, "report": fg.Report,
		"max_test_runs": fg.MaxTestRuns, "test_runs": fg.TestRuns}
	if fg.BoardTask != nil {
		v["board_task"] = fg.BoardTask
	}
	return v
}

// foremanBook holds the live grants.
type foremanBook struct {
	mu     sync.Mutex
	grants map[string]*foremanGrant
}

var foremen = &foremanBook{grants: map[string]*foremanGrant{}}

func (b *foremanBook) pruneLocked(now time.Time) {
	for id, fg := range b.grants {
		if (fg.Revoked || !now.Before(fg.Expires)) && fg.InFlight == 0 && now.Sub(fg.Expires) > time.Hour {
			delete(b.grants, id)
		}
	}
}

// foremanOn reports whether GATEWAY_FOREMAN=on and nodes can attach.
func (g *Gateway) foremanOn() bool { return g.Cfg.Fabric.Foreman == "on" && g.attach != nil }

// handleForeman serves /v1/foreman/grants[/{id}] for user and admin keys.
func (g *Gateway) handleForeman(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if !g.foremanOn() {
		return newErr(404, "foreman grants are off on this gateway", "not_found")
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	if k.Role != "user" && k.Role != "admin" {
		return newErr(403, "a user key is required", "forbidden")
	}
	p := r.URL.Path
	if p == "/v1/foreman/grants" {
		if r.Method != http.MethodPost {
			return newErr(405, "method not allowed", "method_not_allowed")
		}
		if e := g.enforce(k); e != nil {
			return e
		}
		return g.createForemanGrant(w, r, k)
	}
	id := strings.TrimPrefix(p, "/v1/foreman/grants/")
	if !foremanGrantRe.MatchString(id) {
		return newErr(404, "not found", "not_found")
	}
	now := time.Now()
	foremen.mu.Lock()
	fg := foremen.grants[id]
	// SECURITY: owner-only (admins see all); someone else's grant id looks like a missing one (CWE-639).
	if fg == nil || (fg.OwnerKey != k.ID && k.Role != "admin") {
		foremen.mu.Unlock()
		return newErr(404, "not found", "not_found")
	}
	switch r.Method {
	case http.MethodGet:
		v := fg.view(now)
		foremen.mu.Unlock()
		return ok(w, v)
	case http.MethodDelete:
		release := !fg.Revoked && fg.Report == nil
		fg.Revoked = true
		v := fg.view(now)
		peer := fg.PeerID
		foremen.mu.Unlock()
		if release {
			g.foremanBoardResult(fg, "revoked") // NR-11 step 3: a revoked grant frees its board task
		}
		forgetRunRoute(id) // routing state keyed by the grant id (shard home, affinity) ends with it
		g.attach.mu.Lock()
		if pp := g.attach.peers[peer]; pp != nil {
			// Best effort: the node stops its loop; the gateway refuses the grant's calls either way.
			_, _, _ = g.attach.enqueueLocked(pp, "run_grant_revoke", Map{"grant_id": id}, false)
		}
		g.attach.mu.Unlock()
		return ok(w, v)
	}
	foremen.mu.Unlock()
	return newErr(405, "method not allowed", "method_not_allowed")
}

// createForemanGrant validates the request, picks a tools node and issues the grant.
func (g *Gateway) createForemanGrant(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	b, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	for key := range b {
		switch key {
		case "model", "max_calls", "max_tokens", "width", "ttl_s", "trust", "goal", "project_id", "board_task", "coord_ticket", "max_test_runs":
		default:
			return newErr(400, "unknown field", "invalid_request") // SECURITY: strict allow-list (CWE-20)
		}
	}
	model, _ := b["model"].(string)
	if model == "" || len(model) > 200 || !k.MayUse(model) {
		return errModelNotFound()
	}
	whole := func(name string, def, lo, hi int) (int, bool) {
		v, has := b[name]
		if !has {
			return def, true
		}
		f, okF := v.(float64)
		return int(f), okF && f == float64(int(f)) && int(f) >= lo && int(f) <= hi
	}
	calls, ok1 := whole("max_calls", 100, 1, foremanMaxCalls)
	tokens, ok2 := whole("max_tokens", 1_000_000, 1000, foremanMaxTokens)
	width, ok3 := whole("width", 1, 1, foremanMaxWidth)
	ttl, ok4 := whole("ttl_s", 1800, int(foremanMinTTL/time.Second), int(foremanMaxTTL/time.Second))
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return newErr(400, "max_calls 1..2000, max_tokens 1000..20000000, width 1..8 and ttl_s 60..21600 must be whole numbers", "invalid_request")
	}
	// SECURITY: the grant's floor is the stricter of the request and the key's own level, never lower (NIST AC-4).
	need := g.Keys.TrustOf(k)
	if t, has := b["trust"]; has {
		ts, _ := t.(string)
		lvl, known := ParseTrust(ts)
		if !known {
			return newErr(400, "trust must be private, trusted or public", "invalid_request")
		}
		need = stricterTrust(lvl, need)
	}
	// Part 2: the task the node's loop works on, and optionally the project whose ready copy it works in.
	goal, _ := b["goal"].(string)
	if strings.TrimSpace(goal) == "" || len(goal) > foremanMaxGoal {
		return newErr(400, "goal is required (at most 16384 bytes)", "invalid_request")
	}
	bt, e := g.foremanBoardTask(b, k) // NR-11 step 3: optional board task (foreman_boards.go)
	if e != nil {
		return e
	}
	// CWF-11: optional coord_ticket; the grant needs that HELD turn and never outlives its lease (coord_queues.go).
	ticket, leaseEnd, e := g.coordTicketForGrant(b, k)
	if e != nil {
		return e
	}
	testRuns, e := foremanTestRunsFromBody(b) // grant-scoped test runs (foreman_tests.go); default 0
	if e != nil {
		return e
	}
	copyPeer, wsID, pid := "", "", ""
	if v, has := b["project_id"]; has {
		pid, _ = v.(string)
		pr, role, err := g.projects.Get(k.ID, pid)
		if err != nil {
			return projectErr(err) // SECURITY: someone else's project looks missing (CWE-639)
		}
		if role == roleViewer {
			return newErr(403, "a viewer may not start work that changes the project", "forbidden") // NIST AC-3
		}
		pid = pr.ID
		a := g.attach
		a.wsync.mu.Lock()
		a.wsync.initLocked()
		if st := a.wsync.projects[a.wsync.resolveLocked(pr.ID, "")]; st != nil && st.State == "ready" {
			copyPeer, wsID = st.PeerID, st.WorkspaceID
		}
		a.wsync.mu.Unlock()
		if copyPeer == "" {
			return newErr(409, "the project has no ready copy on a node; copy it first (POST /v1/projects/{id}/workspace/sync)", "no_copy")
		}
	}
	if testRuns > 0 {
		// SECURITY: test runs execute the project's code: GATEWAY_EXEC, workspace tools and the editor role are
		// required up front (and checked again on every run) (NIST AC-3, AC-6, CM-7).
		if _, e := g.foremanTestRunsAllowed(k, pid); e != nil {
			return e
		}
	}
	now := time.Now()
	foremen.mu.Lock()
	foremen.pruneLocked(now)
	mine := 0
	for _, fg := range foremen.grants {
		if fg.OwnerKey == k.ID && !fg.Revoked && now.Before(fg.Expires) {
			mine++
		}
	}
	if len(foremen.grants) >= foremanMaxGrants || mine >= foremanMaxPerKey {
		foremen.mu.Unlock()
		e := newErr(429, "too many foreman grants; revoke one or wait for one to expire", "rate_limit_exceeded")
		e.retry = 60
		return e
	}
	foremen.mu.Unlock()
	a := g.attach
	a.mu.Lock()
	var best *attachedPeer
	offline := a.offlineAfter()
	for _, p := range a.peers {
		// SECURITY: an approved, online tools-role node at or above the grant's level only (NIST AC-3, AC-4).
		// SECURITY: only a node whose operator opted in (foreman_v1) and, for a project, the node holding its copy.
		if p.role != roleTools || p.node == nil || !a.approved(p.peerID) || a.now().Sub(p.lastSeen) > offline ||
			!p.node.Trust().Meets(need) || !nodeFeature(p.caps["features"], foremanFeature) ||
			(copyPeer != "" && p.peerID != copyPeer) {
			continue
		}
		if best == nil || p.active < best.active || (p.active == best.active && p.peerID < best.peerID) {
			best = p
		}
	}
	if best == nil {
		a.mu.Unlock()
		return newErr(503, "no approved tools node at the required trust level is online", "no_capacity")
	}
	fg := &foremanGrant{ID: "fg_" + randHex(12), OwnerKey: k.ID, PeerID: best.peerID, NodeName: best.node.Name, Model: model,
		Need: need, MaxCalls: calls, MaxTokens: tokens, Width: width, Created: now, Expires: now.Add(time.Duration(ttl) * time.Second),
		Goal: goal, ProjectID: pid, WorkspaceID: wsID, BoardTask: bt, MaxTestRuns: testRuns}
	if ticket != "" && leaseEnd.Before(fg.Expires) {
		fg.Expires = leaseEnd // SECURITY: no run past the turn it was given (NIST AC-3)
	}
	body := Map{"grant_id": fg.ID, "model": model, "max_calls": calls, "max_tokens": tokens, "width": width,
		"expires_at": fg.Expires.Unix(), "goal": goal}
	if wsID != "" {
		body["workspace_id"] = wsID
	}
	if testRuns > 0 {
		body["max_test_runs"] = testRuns // the node offers run_tests to its model only then (node foreman.go)
	}
	toolsNode := best.node
	a.mu.Unlock()
	// The grant is known and its board task is claimed before the node hears of it: a fast node's report must find both, and
	// a task that somebody else took in the meantime is never started (CWE-367, NIST AC-4).
	foremen.mu.Lock()
	foremen.grants[fg.ID] = fg
	v := fg.view(now)
	foremen.mu.Unlock()
	drop := func() {
		foremen.mu.Lock()
		delete(foremen.grants, fg.ID)
		foremen.mu.Unlock()
	}
	if !g.foremanBoardClaim(fg) { // NR-11 step 3 (foreman_boards.go)
		drop()
		return newErr(409, "the task is already claimed", "task_claimed")
	}
	a.mu.Lock()
	queued := false
	if a.peers[best.peerID] == best { // the node may have left while the locks were free
		_, _, queued = a.enqueueLocked(best, foremanGrantField, body, false)
	}
	a.mu.Unlock()
	if !queued {
		g.foremanBoardUnclaim(fg)
		drop()
		e := newErr(503, "the tools node left or its command queue is full; retry shortly", "busy")
		e.retry = 5
		return e
	}
	g.seedForemanHome(fg.ID, toolsNode) // NR-10 follow-up: start in the model shard paired with the tools node (foreman_pairing.go)
	g.coordLinkGrant(ticket, fg.ID)     // CWF-11: releasing or losing the ticket revokes this grant
	send(w, http.StatusCreated, v, nil)
	return nil
}

// nodeModelCall is POST /v1/node/model_call on the node listener: a tools node's model call under its grant.
func (a *nodeAttach) nodeModelCall(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	p, e := a.session(r, ip)
	if e != nil {
		return e
	}
	g := a.g
	if !g.foremanOn() {
		return newErr(404, "not found", "not_found")
	}
	b, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	gid, _ := b["grant_id"].(string)
	delete(b, "grant_id")
	for key := range b {
		switch key {
		case "messages", "tools", "options":
		default:
			return newErr(400, "unknown field", "invalid_request") // SECURITY: strict allow-list (CWE-20)
		}
	}
	now := time.Now()
	foremen.mu.Lock()
	fg := foremen.grants[gid]
	if !foremanGrantRe.MatchString(gid) || fg == nil || fg.PeerID != p.peerID {
		// SECURITY: a grant is usable only by the node it was issued to (CWE-639); others look missing.
		foremen.mu.Unlock()
		return newErr(404, "grant not found", "not_found")
	}
	model := fg.Model
	foremen.mu.Unlock()
	// Validate before anything is counted, so a malformed body never spends the budget.
	// SECURITY: the model is the grant's, never the node's choice; the validators are the chat API's (CWE-20).
	b["model"] = model
	c, e := parseOllama(b, false)
	if e != nil {
		return e
	}
	if len(c.Attachments) > 0 || c.WorkspaceID != "" || c.SessionID != "" {
		// SECURITY: a grant cannot read the owner's files, workspaces or sessions (CWE-200, CWE-862).
		return newErr(400, "file ids, workspace_id and session_id are not allowed in foreman calls", "invalid_request")
	}
	foremen.mu.Lock()
	switch {
	case fg.Revoked || fg.Report != nil || !now.Before(fg.Expires):
		foremen.mu.Unlock()
		return newErr(410, "the grant has ended", "grant_ended")
	case fg.Calls >= fg.MaxCalls || fg.Tokens >= fg.MaxTokens:
		foremen.mu.Unlock()
		return newErr(429, "the grant's budget is spent", "budget_exhausted")
	case fg.InFlight >= fg.Width:
		foremen.mu.Unlock()
		e := newErr(429, "the grant's width is in use; retry when a call ends", "concurrency_limit")
		e.retry = 2
		return e
	}
	fg.Calls++
	fg.InFlight++
	owner, need, id := fg.OwnerKey, fg.Need, fg.ID
	foremen.mu.Unlock()
	// release ends the call; a call that never reached a node (refund true) gives its call back.
	release := func(tokens int, refund bool) {
		foremen.mu.Lock()
		fg.InFlight--
		fg.Tokens += tokens
		if refund {
			fg.Calls--
		}
		foremen.mu.Unlock()
	}
	key := g.Keys.lookup(owner)
	if key == nil {
		release(0, true)
		return newErr(410, "the grant's owner key no longer exists", "grant_ended") // fail closed (CWE-636)
	}
	if e := g.enforce(key); e != nil {
		release(0, true)
		return e
	}
	// SECURITY: the licence rule of the grant's project holds for the foreman's own model calls as it does for the
	// steps of a run (CWE-863); a project that is gone, or a flow that cannot be read, stops the call (NIST SC-24).
	var lic parsedLicencePolicy
	if fg.ProjectID != "" {
		pr, _, err := g.projects.Get(owner, fg.ProjectID)
		if err != nil {
			release(0, true)
			return projectErr(err)
		}
		if lic, e = g.projectLicencePolicy(pr); e != nil {
			release(0, true)
			return e
		}
	}
	ctx, cancel := context.WithDeadline(r.Context(), now.Add(foremanMaxTTL))
	defer cancel()
	res, jobID, _, pt, ct, e := g.completeOnceEngine(withRunID(ctx, id), key, stricterTrust(need, g.Keys.TrustOf(key)), model, "",
		c.Messages, c.Tools, c.Options, nil, true, lic)
	release(pt+ct, e != nil && jobID == "")
	if e != nil {
		return e
	}
	return ok(w, Map{"object": "foreman.model_call", "grant_id": id, "job_id": jobID, "message": res["message"],
		"done_reason": res["done_reason"], "usage": Map{"prompt_tokens": pt, "completion_tokens": ct}})
}

// foremanReport is POST /v1/node/foreman_report: the node's end-of-loop report. It ends the grant.
//
// SECURITY: only the grant's own node, once (CWE-639); fixed status words, bounded numbers and summary (CWE-20,
// CWE-770); the summary is model text and is returned marked untrusted, never logged (CWE-532, OWASP LLM01).
func (a *nodeAttach) foremanReport(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	p, e := a.session(r, ip)
	if e != nil {
		return e
	}
	if !a.g.foremanOn() {
		return newErr(404, "not found", "not_found")
	}
	b, e := a.g.readBody(w, r)
	if e != nil {
		return e
	}
	gid, _ := b["grant_id"].(string)
	status, _ := b["status"].(string)
	steps, okS := b["steps"].(float64)
	summary, okT := b["summary"].(string)
	if len(b) != 4 || !okS || steps < 0 || steps > 100000 || steps != float64(int(steps)) || !okT || len(summary) > foremanMaxSummary {
		return newErr(400, "invalid report", "invalid_request")
	}
	switch status {
	case "done", "failed", "stopped", "budget":
	default:
		return newErr(400, "invalid report", "invalid_request")
	}
	foremen.mu.Lock()
	defer foremen.mu.Unlock()
	fg := foremen.grants[gid]
	if !foremanGrantRe.MatchString(gid) || fg == nil || fg.PeerID != p.peerID {
		return newErr(404, "grant not found", "not_found")
	}
	if fg.Report != nil {
		return newErr(409, "the grant was already reported", "conflict")
	}
	fg.Report = Map{"status": status, "steps": int(steps), "summary": summary, "untrusted": true, "at": time.Now().Unix()}
	fg.Goal = "" // data minimisation: the goal is not needed once the loop ended (NIST SI-12)
	// NR-11 step 3: status word only, never the summary (foreman_boards.go)
	a.g.foremanBoardResult(fg, status)
	forgetRunRoute(gid) // routing state keyed by the grant id ends with the loop (CWE-770)
	log.Printf("foreman: grant %s reported %s after %d steps", gid, status, int(steps))
	return ok(w, Map{"ok": true})
}
