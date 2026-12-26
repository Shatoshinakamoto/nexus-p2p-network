// agent_runs_approvals.go adds approvals to agent runs (MASTER-TODO section 4, slice E2; spec
// docs/GO_FILE_AGENT_HERMES_API.md section 9; guide docs/features/agent-runs.md#approvals).
//
// A run may name the write tools of the workspace toolkit (write_file, make_directory,
// move_path, delete_path). Every write call the model proposes waits for a decision of the
// run's owner key:
//
//	GET  /v1/agents/runs/{id}/approvals   the pending call: tool, arguments, arguments_sha256
//	POST /v1/agents/runs/{id}/approvals   {approval_id, decision: approve|reject, arguments_sha256}
//
// An approved call runs on the project's node copy like POST …/workspace/tools/{tool}; a
// rejected or expired one is told to the model as an error, and the run goes on. Read tools
// stay automatic.
//
// Inputs / trust boundaries: the proposed call comes from the model (untrusted); the decision
// comes from the run's owner key over the API (authenticated, rate limited).
//
// SECURITY controls:
//   - Human approval for side effects: no write runs without an explicit approve of the run's
//     owner key for that exact call (spec section 9 tool policy, NIST AC-3, AC-6, OWASP LLM06).
//   - What you see is what you approve: the approve must carry the SHA-256 of the arguments
//     the GET showed; a mismatch is refused, so a stale or swapped view cannot approve another
//     call (CWE-345, CWE-367).
//   - Least privilege: only the run's own key sees or decides its approvals, not admins and
//     not other project members (CWE-639); write tools need the editor role at creation, before
//     asking, and again after the approval (NIST AC-3 on every access, CWE-613).
//   - One decision: an approval is decided once, under the store lock, and expires; a late or
//     repeated decision gets 409 (CWE-362).
//   - Privacy: the arguments (which may hold file text) stay in memory only and are shown only
//     to the owner key; events and logs carry the tool name, step, call and decision only
//     (NIST AU-3, CWE-532). Decisions are logged as security events (NIST AU-2).
//
// Dependencies: Go standard library only.
package gateway

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/agent"
)

// Approval timing. Variables so tests can shorten them.
var (
	// agentDefaultApprovalTimeout, agentMinApprovalTimeout, agentMaxApprovalTimeout: how long
	// a write call waits for a decision (approval_timeout_s); the run's deadline still applies.
	agentDefaultApprovalTimeout = 10 * time.Minute
	agentMinApprovalTimeout     = 10 * time.Second
	agentMaxApprovalTimeout     = time.Hour
)

// defaultApprovalS is how long a write call of a run with this time limit waits when the caller named no
// approval_timeout_s: at most half of the run's time. With equal limits (both were 10 minutes) an unanswered question
// always ended the whole run, and the model never got the documented approval_timeout refusal to go on with.
func defaultApprovalS(runTimeoutS int) int {
	return max(int(agentMinApprovalTimeout.Seconds()), min(int(agentDefaultApprovalTimeout.Seconds()), runTimeoutS/2))
}

// Decisions of an approval. Pending approvals have none yet (internal/agent/approval_types.go).
const (
	approvalApproved  = agent.ApprovalApproved
	approvalRejected  = agent.ApprovalRejected
	approvalExpired   = agent.ApprovalExpired
	approvalCancelled = agent.ApprovalCancelled
)

var (
	agentApprovalIDRe     = agent.ApprovalIDRe
	agentDigestRe         = agent.DigestRe
	errApprovalNotPending = agent.ErrApprovalNotPending
	errApprovalMismatch   = agent.ErrApprovalMismatch
)

// agentApproval is a write call waiting for a decision. It lives in memory only (agentLive).
type agentApproval struct {
	ID         string
	Step, Call int
	Tool       string
	Args       Map
	ArgsSHA    string
	Created    time.Time
	Expires    time.Time
	// Connector, ConnectorName, RemoteTool and ConnAccess are set for a connector call (ADR-058 CN2): the
	// approval card names the service, its own tool name and read or write; access is then "connector".
	Connector, ConnectorName, RemoteTool, ConnAccess string
	// decision is set once, under the store lock; decided receives it (buffered, never blocks).
	decision string
	decided  chan string
}

type agentPending = agent.PendingApproval

func argsDigest(args Map) string { return agent.ArgsDigest(args) }

// requestApproval records a new pending approval on an active run and emits
// tool.approval_required. It reports false when the run is no longer active.
func (s *agentStore) requestApproval(id string, a *agentApproval, payload Map) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, l := s.runs[id], s.live[id]
	if r == nil || l == nil {
		return false
	}
	l.approval = a
	r.Pending = &agentPending{ID: a.ID, Step: a.Step, Call: a.Call, Tool: a.Tool,
		CreatedAt: a.Created.Unix(), ExpiresAt: a.Expires.Unix()}
	s.appendLocked(r, l.events, "tool.approval_required", "", payload)
	if err := s.saveLocked(r); err != nil {
		log.Printf("agent runs: saving %s failed", id)
	}
	s.notifyLocked()
	return true
}

// closeApproval ends a run's pending approval with the decision it already has or, when it
// has none, with fallback (expired or cancelled), and returns that decision.
//
// SECURITY: the decision is taken under the store lock, so a decision that raced the timer
// either won (and is used) or lost (and the client got 409); never both (CWE-362).
func (s *agentStore) closeApproval(id string, a *agentApproval, fallback string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.decision == "" {
		a.decision = fallback
	}
	if l := s.live[id]; l != nil && l.approval == a {
		l.approval = nil
	}
	if r := s.runs[id]; r != nil && r.Pending != nil && r.Pending.ID == a.ID {
		r.Pending = nil
		if err := s.saveLocked(r); err != nil {
			log.Printf("agent runs: saving %s failed", id)
		}
	}
	s.notifyLocked()
	return a.decision
}

// pendingApproval returns a copy of the run's pending approval, or nil.
func (s *agentStore) pendingApproval(id string) *agentApproval {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.live[id]
	if l == nil || l.approval == nil || l.approval.decision != "" {
		return nil
	}
	c := *l.approval
	c.decided = nil
	return &c
}

// netHostState reports whether host is approved for web_fetch in run id, and how many hosts the
// run has approved so far.
func (s *agentStore) netHostState(id, host string) (approved bool, count int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.runs[id]
	if r == nil {
		return false, 0
	}
	for _, h := range r.NetHosts {
		if h == host {
			return true, len(r.NetHosts)
		}
	}
	return false, len(r.NetHosts)
}

// approveNetHost records that the run's owner approved host for the rest of the run. The list is
// replaced, not appended in place, so a view built earlier never sees it change.
func (s *agentStore) approveNetHost(id, host string) {
	s.emit(id, "", "", nil, func(r *agentRun) {
		for _, h := range r.NetHosts {
			if h == host {
				return
			}
		}
		if len(r.NetHosts) < netMaxHostsPerRun {
			r.NetHosts = append(append([]string{}, r.NetHosts...), host)
		}
	})
}

// holdsWebContent reports whether a page's text reached the conversation of run id.
func (s *agentStore) holdsWebContent(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.runs[id]
	return r != nil && r.WebContent
}

// decide records the owner's decision on a pending approval.
//
// SECURITY: only a pending, unexpired approval with this id; an approve must name the
// digest of the arguments that were shown (CWE-345); one decision only (CWE-362).
func (s *agentStore) decide(id, approvalID, decision, digest string) (*agentApproval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.live[id]
	if l == nil || l.approval == nil || l.approval.ID != approvalID || l.approval.decision != "" ||
		!s.now().Before(l.approval.Expires) {
		return nil, errApprovalNotPending
	}
	a := l.approval
	if decision == approvalApproved && digest != a.ArgsSHA {
		return nil, errApprovalMismatch
	}
	a.decision = decision
	a.decided <- decision // buffered (1) and sent once: never blocks
	c := *a
	c.decided = nil
	return &c, nil
}

// approvalView is the API form of a pending approval for the run's owner.
//
// SECURITY: a connector call shows access "connector" (never "read" or "write"), so a client that approves some
// access classes by itself (the chat's Auto mode approves "write") can never approve a call that acts with the
// person's own account at another service (ADR-058 s2.5, OWASP LLM06).
func approvalView(runID string, a *agentApproval) Map {
	m := Map{"object": "agent.run.approval", "id": a.ID, "run_id": runID, "step": a.Step, "call": a.Call,
		"tool": a.Tool, "access": toolAccessClass(workspaceTools[a.Tool]), "arguments": a.Args, "arguments_sha256": a.ArgsSHA,
		"created_at": a.Created.Unix(), "expires_at": a.Expires.Unix(), "state": "pending"}
	if a.Connector != "" {
		m["access"], m["connector"], m["connector_name"] = "connector", a.Connector, a.ConnectorName
		m["remote_tool"], m["connector_access"] = a.RemoteTool, a.ConnAccess
	}
	return m
}

// awaitApproval asks the run's owner to decide a write call and waits for the decision, the
// approval's expiry or the end of the run. It returns the decision ("" when the run ended).
func (g *Gateway) awaitApproval(ctx context.Context, run *agentRun, step, n int, t workspaceTool, args Map) string {
	now := g.agents.now()
	wait := time.Duration(run.ApprovalTimeoutS) * time.Second
	if wait <= 0 {
		wait = agentDefaultApprovalTimeout
	}
	a := &agentApproval{ID: "apr_" + randHex(16), Step: step, Call: n, Tool: t.Name, Args: args, ArgsSHA: argsDigest(args),
		Created: now, Expires: now.Add(wait), decided: make(chan string, 1)}
	payload := Map{"step": step, "call": n, "tool": t.Name, "approval_id": a.ID, "expires_at": a.Expires.Unix()}
	if t.Kind == toolKindConnector {
		a.Connector, a.RemoteTool = t.Conn, t.ConnTool
		a.ConnAccess = map[bool]string{true: "read", false: "write"}[t.ConnRead]
		if g.conns != nil && g.conns.catalog[t.Conn] != nil {
			a.ConnectorName = g.conns.catalog[t.Conn].Name
		}
		payload["access"], payload["connector"] = "connector", t.Conn
	}
	if !g.agents.requestApproval(run.ID, a, payload) {
		return ""
	}
	// ADR-060 BW1: an open approval window of this key in this project may decide the call at once, by its own
	// allow-list (approval_window.go); otherwise, and for everything the window holds, the person decides.
	g.windowTry(run, a, t)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-a.decided:
	case <-timer.C:
	case <-ctx.Done():
		g.agents.closeApproval(run.ID, a, approvalCancelled)
		return ""
	}
	d := g.agents.closeApproval(run.ID, a, approvalExpired)
	if d == approvalExpired {
		log.Printf("agent runs: call %d (%s) of %s expired without a decision", n, t.Name, run.ID)
	}
	return d
}

// agentRunApprovals serves GET and POST /v1/agents/runs/{id}/approvals.
//
// SECURITY: the run's own key only (admins may cancel a run, not decide its writes); body
// fields allow-listed; POST counts against the key's rate limit (handleAgentRuns).
func (g *Gateway) agentRunApprovals(w http.ResponseWriter, r *http.Request, k *APIKey, run *agentRun) *apiErr {
	if k.ID != run.KeyID {
		return newErr(403, "only the key that started the run can see and decide its approvals", "forbidden")
	}
	if r.Method == http.MethodGet {
		data := []Map{}
		if a := g.agents.pendingApproval(run.ID); a != nil {
			data = append(data, approvalView(run.ID, a))
		}
		return ok(w, Map{"object": "list", "data": data})
	}
	body, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	bad := func(msg string) *apiErr { return newErr(400, msg, "invalid_request") }
	for key := range body {
		switch key {
		case "approval_id", "decision", "arguments_sha256":
		default:
			return bad("unknown field " + safeField(key))
		}
	}
	id, _ := body["approval_id"].(string)
	if !agentApprovalIDRe.MatchString(id) {
		return bad("approval_id must be an approval id")
	}
	digest, _ := body["arguments_sha256"].(string)
	var decision string
	switch body["decision"] {
	case "approve":
		decision = approvalApproved
		if !agentDigestRe.MatchString(digest) {
			return bad("arguments_sha256 (64 lowercase hex digits, from the GET) is required to approve")
		}
	case "reject":
		decision = approvalRejected
	default:
		return bad(`decision must be "approve" or "reject"`)
	}
	a, err := g.agents.decide(run.ID, id, decision, digest)
	switch {
	case errors.Is(err, errApprovalMismatch):
		return newErr(409, "the arguments differ from the ones this approval was shown with; read the approval again", "arguments_mismatch")
	case err != nil:
		return newErr(409, "no such pending approval (decided, expired, or the run has finished)", "approval_not_pending")
	}
	// SECURITY: an audit record of every decision, without the arguments (NIST AU-2, AU-3).
	log.Printf("agent runs: key %s %s call %d (%s) of %s", k.ID, decision, a.Call, a.Tool, run.ID)
	view := approvalView(run.ID, a)
	view["state"] = decision
	delete(view, "arguments")
	return ok(w, view)
}
