package gateway

// approval_window.go -- the time-boxed approval window for agent runs (ADR-060 phase BW1, design
// docs/features/chat-bypass-subagents-design.md, guide docs/features/approval-window-run-trees.md).
//
// Routes (under /v1/projects/{id}, after authentication in handleProjects):
//
//	GET    /approval-window            this key's window in the project and the gateway's limits    (member)
//	POST   /approval-window            {minutes, mode?}: open or replace this key's window          (owner or editor; owner only
//	                                   when the project's approval_window_owner_only is set)
//	DELETE /approval-window            close this key's window now                                  (member)
//	PUT    /approval-window/settings   {owner_only: bool}: the per-project setting (B3 option B)   (owner)
//
// While a window is open, when an agent run of THIS key in THIS project reaches an approval, the gateway approves it
// itself if the call is (B1):
//   - a workspace write that the Autopilot guard lets through (missions_approve_guard.go), in every mode;
//   - mode "writes_checks" (default): also run_command whose argv equals one of the project's check commands (the
//     project flow file's stage "run" lists, ADR-035, or .p2p/checks.json);
//   - mode "any_command" (operator switch GATEWAY_APPROVAL_WINDOW_ANY_COMMAND): also any sandbox command tool.
//
// Inputs / trust boundaries: the window request comes from an authenticated key (role checked); the calls it approves
// come from a model (untrusted); the check list is project content (bounded, argv only) that only the owner may change.
//
// SECURITY controls:
//   - Off by default (GATEWAY_APPROVAL_WINDOW, NIST CM-7); at most 60 minutes, 2 or 4 hours only behind
//     GATEWAY_APPROVAL_WINDOW_LONG (B2); one window per key and project; windows live in memory only, so a restart
//     closes every window (fail closed, NIST AC-12).
//   - Never approved by a window, whatever the mode: internet tools, connector calls, compose tests, calls of a run that
//     holds web or connector content, restoring or dropping project versions, calls with an unknown access class, and
//     anything the Autopilot guard holds (OWASP LLM01, LLM06; CWE-732, CWE-798).
//   - The role is checked when the window opens AND at every approval: a key that lost its role, was deleted, or a
//     project that switched to owner-only closes the window (NIST AC-3, AC-6, CWE-613, CWE-639).
//   - Commands: only argument lists, compared element by element with the check list; no shell strings (CWE-78, CWE-88).
//   - The check list is the owner's (flow_guard.go), and a window keeps to the list it was opened with: when the list
//     changes meanwhile, check commands go to a person until a new window is opened (CWE-367, NIST CM-5).
//   - Every approval by the window writes an audit line (key, run, step, tool, digest; never arguments) and a run event,
//     and the window counts them (NIST AU-2, AU-3, AU-12; CWE-532).
//
// Dependencies: Go standard library and internal/flow (the project's flow file) only.

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"sync"
	"time"
)

// Window modes (B1).
const (
	windowWritesChecks = "writes_checks" // default: writes plus the project's check commands
	windowWritesOnly   = "writes_only"
	windowAnyCommand   = "any_command" // needs GATEWAY_APPROVAL_WINDOW_ANY_COMMAND
)

// windowChecksPath is the project's list of check commands; only the owner may change it (isFlowControlPath, lower case).
const windowChecksPath = ".p2p/checks.json"

// Limits. Variables so tests can shorten them.
var (
	windowMaxOpen   = 10000    // windows across the gateway (CWE-770)
	windowMaxChecks = 32       // check commands read per project
	windowChecksMax = 16 << 10 // bytes of .p2p/checks.json
	windowNow       = time.Now
)

// windowTools that a window never approves even though they are workspace writes: they replace or drop the project's
// saved versions, which a person should see first.
var windowNeverTools = map[string]bool{"workspace_restore": true, "workspace_snapshot_drop": true}

// ApprovalWindowSettings is the project owner's setting (B3 option B), kept on the Project record.
type ApprovalWindowSettings struct {
	OwnerOnly bool   `json:"owner_only,omitempty"`
	UpdatedAt int64  `json:"updated_at,omitempty"`
	UpdatedBy string `json:"updated_by,omitempty"`
}

// approvalWindow is one key's open window in one project.
type approvalWindow struct {
	KeyID, ProjectID string
	Mode             string
	Minutes          int
	Opened, Ends     time.Time
	Approved         int
	Checks           [sha256.Size]byte // checksDigest of the check commands when the window was opened
}

// windowStore holds the open windows in memory (never on disk: a restart closes them).
type windowStore struct {
	mu   sync.Mutex
	open map[string]*approvalWindow // windowKey(key, project)
}

func newWindowStore() *windowStore { return &windowStore{open: map[string]*approvalWindow{}} }

func windowKey(keyID, projectID string) string { return keyID + "\x00" + projectID }

// get returns a copy of the open window, or nil; an expired window is removed.
func (s *windowStore) get(keyID, projectID string) *approvalWindow {
	s.mu.Lock()
	defer s.mu.Unlock()
	w := s.open[windowKey(keyID, projectID)]
	if w == nil {
		return nil
	}
	if !windowNow().Before(w.Ends) {
		delete(s.open, windowKey(keyID, projectID))
		return nil
	}
	c := *w
	return &c
}

func (s *windowStore) close(keyID, projectID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := windowKey(keyID, projectID)
	_, had := s.open[k]
	delete(s.open, k)
	return had
}

// count adds one approved call to the window and reports whether it was still open.
func (s *windowStore) count(keyID, projectID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	w := s.open[windowKey(keyID, projectID)]
	if w == nil || !windowNow().Before(w.Ends) {
		return false
	}
	w.Approved++
	return true
}

// put opens or replaces a window. It fails when the gateway already holds windowMaxOpen windows.
func (s *windowStore) put(w *approvalWindow) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := windowKey(w.KeyID, w.ProjectID)
	if _, had := s.open[k]; !had && len(s.open) >= windowMaxOpen {
		now := windowNow()
		for x, o := range s.open {
			if !now.Before(o.Ends) {
				delete(s.open, x)
			}
		}
		if len(s.open) >= windowMaxOpen {
			return errors.New("too many open windows")
		}
	}
	s.open[k] = w
	return nil
}

// validWindowConfig checks the GATEWAY_APPROVAL_WINDOW* and GATEWAY_SPAWN_AGENT settings (Config.Validate).
func validWindowConfig(c *Config) error {
	if (c.ApprovalWindowAnyCommand || c.ApprovalWindowLong) && !c.ApprovalWindow {
		return errors.New("GATEWAY_APPROVAL_WINDOW_ANY_COMMAND and GATEWAY_APPROVAL_WINDOW_LONG need GATEWAY_APPROVAL_WINDOW")
	}
	if c.ApprovalWindow && !c.AgentRuns {
		return errors.New("GATEWAY_APPROVAL_WINDOW needs GATEWAY_AGENT_RUNS")
	}
	if c.SpawnAgent && !c.AgentRuns {
		return errors.New("GATEWAY_SPAWN_AGENT needs GATEWAY_AGENT_RUNS")
	}
	return nil
}

// windowMinutes are the lengths a window may have on this gateway (B2).
func (g *Gateway) windowMinutes() []int {
	if g.Cfg.ApprovalWindowLong {
		return []int{15, 30, 60, 120, 240}
	}
	return []int{15, 30, 60}
}

// windowModes are the modes a window may have on this gateway (B1).
func (g *Gateway) windowModes() []string {
	if g.Cfg.ApprovalWindowAnyCommand {
		return []string{windowWritesChecks, windowWritesOnly, windowAnyCommand}
	}
	return []string{windowWritesChecks, windowWritesOnly}
}

// windowMayOpen reports whether a key with role may open a window in pr (B3).
func windowMayOpen(pr *Project, role string) bool {
	if pr.ApprovalWindow != nil && pr.ApprovalWindow.OwnerOnly {
		return role == roleOwner
	}
	return roleAtLeast(role, roleEditor)
}

// windowView is the API form of a key's window in a project.
func (g *Gateway) windowView(pr *Project, w *approvalWindow) Map {
	v := Map{"object": "approval_window", "project_id": pr.ID, "open": w != nil,
		"owner_only": pr.ApprovalWindow != nil && pr.ApprovalWindow.OwnerOnly,
		"gateway":    Map{"enabled": g.Cfg.ApprovalWindow, "minutes": g.windowMinutes(), "modes": g.windowModes()}}
	if w != nil {
		v["mode"], v["minutes"], v["opened_at"], v["ends_at"], v["approved_calls"] = w.Mode, w.Minutes, w.Opened.Unix(), w.Ends.Unix(), w.Approved
	}
	return v
}

// handleApprovalWindow serves the routes of this file. sub is "" or "/settings".
func (g *Gateway) handleApprovalWindow(w http.ResponseWriter, r *http.Request, k *APIKey, ip, id, sub string) *apiErr {
	if !g.Cfg.ApprovalWindow || g.windows == nil {
		return newErr(409, "the approval window is off on this gateway (GATEWAY_APPROVAL_WINDOW)", "window_off")
	}
	pr, role, err := g.projects.Get(k.ID, id)
	if err != nil {
		return projectErr(err)
	}
	if sub == "/settings" {
		if r.Method != http.MethodPut {
			return newErr(405, "method not allowed", "method_not_allowed")
		}
		return g.putWindowSettings(w, r, k, ip, id)
	}
	switch r.Method {
	case http.MethodGet:
		return ok(w, g.windowView(pr, g.windows.get(k.ID, pr.ID)))
	case http.MethodDelete:
		if g.windows.close(k.ID, pr.ID) {
			// SECURITY: an audit line for closing too (NIST AU-2).
			log.Printf("approval window: key %s closed its window in project %s", k.ID, pr.ID)
		}
		return ok(w, g.windowView(pr, nil))
	case http.MethodPost:
	default:
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	// SECURITY: owner or editors by default; the owner alone when the project says so (B3; NIST AC-3, AC-6).
	if !windowMayOpen(pr, role) {
		if pr.ApprovalWindow != nil && pr.ApprovalWindow.OwnerOnly {
			return newErr(403, "only the project's owner can open an approval window in this project", "forbidden_role")
		}
		return newErr(403, "only the project's owner or editors can open an approval window", "forbidden_role")
	}
	body, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	bad := func(msg string) *apiErr { return newErr(400, msg, "invalid_request") }
	for key := range body {
		if key != "minutes" && key != "mode" {
			return bad("unknown field " + safeField(key))
		}
	}
	f, isNum := body["minutes"].(float64)
	minutes := int(f)
	allowed := false
	for _, m := range g.windowMinutes() {
		allowed = allowed || (isNum && float64(m) == f)
	}
	if !allowed {
		if isNum && (f == 120 || f == 240) {
			return newErr(400, "windows longer than an hour are off on this gateway (GATEWAY_APPROVAL_WINDOW_LONG)", "window_too_long")
		}
		return bad("minutes must be 15, 30 or 60")
	}
	mode := windowWritesChecks
	if v, present := body["mode"]; present {
		s, _ := v.(string)
		if !containsStr([]string{windowWritesChecks, windowWritesOnly, windowAnyCommand}, s) {
			return bad(`mode must be "writes_checks", "writes_only" or "any_command"`)
		}
		if s == windowAnyCommand && !g.Cfg.ApprovalWindowAnyCommand {
			return newErr(403, "windows that approve any command are off on this gateway (GATEWAY_APPROVAL_WINDOW_ANY_COMMAND)", "mode_not_allowed")
		}
		mode = s
	}
	now := windowNow()
	win := &approvalWindow{KeyID: k.ID, ProjectID: pr.ID, Mode: mode, Minutes: minutes, Opened: now, Ends: now.Add(time.Duration(minutes) * time.Minute),
		Checks: checksDigest(g.projectChecks(pr))}
	if err := g.windows.put(win); err != nil {
		return newErr(503, "the gateway holds too many open windows; try again later", "busy")
	}
	// SECURITY: an audit record of the opening (NIST AU-2, AU-12).
	log.Printf("approval window: key %s opened a %d-minute %s window in project %s", k.ID, minutes, mode, pr.ID)
	g.auditAdd(auditEvent{At: now.Unix(), Kind: "change", Method: "POST", Path: "/v1/projects/" + pr.ID + "/approval-window", KeyID: k.ID, IP: ip, Status: 200})
	// Calls that already wait in this key's runs of the project are decided now, by the same rules.
	g.windowSweep(k, pr.ID)
	return ok(w, g.windowView(pr, g.windows.get(k.ID, pr.ID)))
}

// putWindowSettings stores the per-project owner-only setting (B3 option B). Owner only.
func (g *Gateway) putWindowSettings(w http.ResponseWriter, r *http.Request, k *APIKey, ip, id string) *apiErr {
	body, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	on, isBool := body["owner_only"].(bool)
	if !isBool || len(body) != 1 {
		return newErr(400, `the body must be {"owner_only": true} or {"owner_only": false}`, "invalid_request")
	}
	updated, err := g.projects.Update(k.ID, id, roleOwner, func(p *Project) error {
		p.ApprovalWindow = &ApprovalWindowSettings{OwnerOnly: on, UpdatedAt: time.Now().Unix(), UpdatedBy: k.ID}
		return nil
	})
	if err != nil {
		return projectErr(err)
	}
	log.Printf("approval window: key %s set owner_only=%t on project %s", k.ID, on, id)
	g.auditAdd(auditEvent{At: time.Now().Unix(), Kind: "change", Method: "PUT", Path: "/v1/projects/" + id + "/approval-window/settings", KeyID: k.ID, IP: ip, Status: 200})
	return ok(w, g.windowView(updated, g.windows.get(k.ID, id)))
}

// windowSweep decides the calls that already wait in key's active runs of project pid.
func (g *Gateway) windowSweep(k *APIKey, pid string) {
	for _, run := range g.agents.list(k, agentMaxStoredPerKey) {
		if run.ProjectID != pid || run.terminal() {
			continue
		}
		if a := g.agents.pendingApproval(run.ID); a != nil {
			g.windowTry(run, a, workspaceTools[a.Tool])
		}
	}
}

// windowHold returns why the window may not approve this call ("" = it may). run is the run's record, a the waiting
// call, t its tool, win the window (its mode and the check list it was opened with), pr the project.
//
// SECURITY: an allow-list by access class; everything unknown is held (fail closed, OWASP LLM06).
func (g *Gateway) windowHold(run *agentRun, a *agentApproval, t workspaceTool, win *approvalWindow, pr *Project) string {
	switch {
	case a.Connector != "" || t.Kind == toolKindConnector:
		return "connector" // acts with the person's own account at another service (ADR-058)
	case t.Name == "" || t.Name != a.Tool:
		return "unknown_tool"
	case t.Net:
		return "net"
	case t.Kind == toolKindCompose:
		return "compose"
	case windowNeverTools[t.Name]:
		return "versions"
	case g.agents.holdsWebContent(run.ID):
		return "web_content" // a page may carry instructions (OWASP LLM01)
	}
	if r := g.agents.peek(run.ID); r == nil || r.ConnectorData {
		return "connector_data"
	}
	// SECURITY: protected paths and credential-looking content always go to a person (missions_approve_guard.go).
	if held := autoApproveGuard(a.Tool, a.Args); held != "" {
		return "guard"
	}
	switch toolAccessClass(t) {
	case "write":
		return ""
	case "exec":
		if win.Mode == windowAnyCommand && t.Kind == toolKindSandbox {
			return ""
		}
		if win.Mode == windowWritesChecks && t.Name == "run_command" {
			if checks := g.projectChecks(pr); isProjectCheck(checks, a.Args) {
				// SECURITY: whoever opened the window agreed to the commands of that moment. A list that changed since
				// then needs a person, also when the owner changed it (CWE-367).
				if checksDigest(checks) != win.Checks {
					return "checks_changed"
				}
				return ""
			}
		}
		return "command"
	}
	return "class"
}

// windowTry approves a waiting call when the key's window in the run's project allows it. It reports whether it did.
// awaitApproval calls it right after the call starts waiting; windowSweep for calls that waited before.
func (g *Gateway) windowTry(run *agentRun, a *agentApproval, t workspaceTool) bool {
	if g.windows == nil || !g.Cfg.ApprovalWindow {
		return false
	}
	win := g.windows.get(run.KeyID, run.ProjectID)
	if win == nil {
		return false
	}
	// SECURITY: the key and its role are checked again at every approval; a key that lost them closes the window
	// (NIST AC-3 on every access, CWE-613).
	key := g.Keys.lookup(run.KeyID)
	if key == nil {
		g.windows.close(run.KeyID, run.ProjectID)
		return false
	}
	pr, role, err := g.projects.Get(key.ID, run.ProjectID)
	if err != nil || !windowMayOpen(pr, role) {
		g.windows.close(run.KeyID, run.ProjectID)
		log.Printf("approval window: closed for key %s in project %s (role or access changed)", run.KeyID, run.ProjectID)
		return false
	}
	if held := g.windowHold(run, a, t, win, pr); held != "" {
		g.agents.emit(run.ID, "tool.window_held", "", Map{"step": a.Step, "call": a.Call, "tool": a.Tool, "reason": held}, nil)
		return false
	}
	if !g.windows.count(run.KeyID, run.ProjectID) {
		return false // ended in between
	}
	if _, err := g.agents.decide(run.ID, a.ID, approvalApproved, a.ArgsSHA); err != nil {
		return false
	}
	// SECURITY: an audit line per call the window approved, with the digest and never the arguments (NIST AU-3).
	log.Printf("approval window: approved call %d (%s) of %s for key %s, arguments_sha256 %s", a.Call, a.Tool, run.ID, run.KeyID, a.ArgsSHA)
	g.agents.emit(run.ID, "tool.window_approved", "", Map{"step": a.Step, "call": a.Call, "tool": a.Tool, "approval_id": a.ID,
		"arguments_sha256": a.ArgsSHA, "mode": win.Mode, "ends_at": win.Ends.Unix()}, nil)
	return true
}

// checksDigest is the SHA-256 of a check list. JSON keeps the borders between arguments and between commands.
func checksDigest(checks [][]string) [sha256.Size]byte {
	raw, _ := json.Marshal(checks) // lists of strings always have a JSON form
	return sha256.Sum256(raw)
}

// isProjectCheck reports whether a run_command call's argv equals one of the project's check commands.
//
// SECURITY: argument lists compared element by element, never a shell string (CWE-78, CWE-88); a list that cannot be
// read counts as empty (fail closed).
func isProjectCheck(checks [][]string, args Map) bool {
	raw, _ := args["argv"].([]any)
	if len(raw) == 0 {
		return false
	}
	argv := make([]string, len(raw))
	for i, v := range raw {
		s, isStr := v.(string)
		if !isStr {
			return false
		}
		argv[i] = s
	}
	for _, c := range checks {
		if equalStrings(c, argv) {
			return true
		}
	}
	return false
}

// projectChecks lists the project's check commands: every "run" list of the flow file's stages, then
// .p2p/checks.json ({"checks": [["make", "test"], ...]}), at most windowMaxChecks in all.
func (g *Gateway) projectChecks(pr *Project) [][]string {
	out := [][]string{}
	add := func(argv []string) {
		if len(out) < windowMaxChecks && len(argv) > 0 {
			out = append(out, argv)
		}
	}
	if f, err := g.loadProjectFlow(pr, ""); err == nil && f.parsed != nil {
		for _, st := range f.parsed.Flow.Stages {
			for _, argv := range st.Run {
				add(argv)
			}
		}
	}
	if data, err := g.readProjectText(pr, windowChecksPath, windowChecksMax); err == nil {
		var file struct {
			Checks [][]string `json:"checks"`
		}
		if json.Unmarshal(data, &file) == nil {
			for _, argv := range file.Checks {
				if validCheckArgv(argv) {
					add(argv)
				}
			}
		}
	}
	return out
}

// validCheckArgv: 1-64 non-empty arguments without control characters, at most 4096 bytes in all (the flow file's
// own rule for "run" lists, internal/flow parseRun).
func validCheckArgv(argv []string) bool {
	if len(argv) == 0 || len(argv) > 64 {
		return false
	}
	total := 0
	for _, s := range argv {
		if s == "" {
			return false
		}
		for _, r := range s {
			if r < 0x20 && r != '\t' || r == 0x7f {
				return false
			}
		}
		total += len(s)
	}
	return total <= 4096
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
