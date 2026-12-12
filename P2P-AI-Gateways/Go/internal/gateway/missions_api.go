// missions_api.go - HTTP routes of the experimental missions (slice X3 of ADR-022).
//
// Routes (all need a valid API key; none exists unless the route is reached, and every write
// answers 503 "not enabled" unless GATEWAY_AUTO_IMPROVE is on):
//
//	GET  /v1/experimental                        what this gateway offers, global caps, the key's use today
//	GET  /v1/projects/{id}/experimental          the project's toggles (any member)
//	PUT  /v1/projects/{id}/experimental          the owner switches Auto Improve and the resource scope
//	POST /v1/missions                            start a mission (editor or owner; feature and toggle on)
//	GET  /v1/missions                            the key's missions (admin: all)
//	GET  /v1/missions/stats                      counters for the dashboards
//	GET  /v1/missions/{id}                       one mission
//	GET  /v1/missions/{id}/events?after=N        status log
//	GET  /v1/missions/{id}/dossier               Autopilot completion record (404 until the checks have passed)
//	POST /v1/missions/{id}/pause|resume|stop     the delegate key, the project owner or an admin
//	GET  /v1/projects/{id}/proposals             Auto Improve results (any member)
//	POST /v1/projects/{id}/proposals/{pid}/accept|dismiss|snooze   editor or owner
//	POST /v1/admin/experimental/disable|enable   admin kill switch
//
// Security: deny by default (CWE-1188); object-level access answers 404 for a mission or
// project the caller may not see (CWE-639, OWASP API1); allow-listed body fields and ranges
// (CWE-20); writes count against the key's rate limit (OWASP API4); errors are fixed codes
// (CWE-209).
//
// Dependencies: Go standard library only.
package gateway

import (
	"log"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

var (
	missionIDRe   = regexp.MustCompile(`^msn_[0-9a-f]{16}$`)
	missionPathRe = regexp.MustCompile(`^/v1/missions/(msn_[0-9a-f]{16})(/events|/pause|/resume|/stop|/dossier)?$`)
	projExpRe     = regexp.MustCompile(`^/v1/projects/([0-9a-f]{32})/(experimental|proposals)(/prp_[0-9a-f]{16}/(accept|dismiss|snooze))?$`)
)

// isMissionRoute reports whether the path belongs to this file.
func isMissionRoute(p string) bool {
	return p == "/v1/experimental" || p == "/v1/missions" || strings.HasPrefix(p, "/v1/missions/") ||
		p == "/v1/admin/experimental/disable" || p == "/v1/admin/experimental/enable" || projExpRe.MatchString(p)
}

func errMissionsOff() *apiErr {
	return newErr(503, "experimental missions are not enabled on this gateway", "service_unavailable")
}

func (g *Gateway) handleMissions(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	p, m := r.URL.Path, r.Method
	adminRoute := strings.HasPrefix(p, "/v1/admin/")
	k, e := g.auth(ip, r, adminRoute)
	if e != nil {
		return e
	}
	if m != http.MethodGet {
		if e := g.enforce(k); e != nil {
			return e
		}
	}
	switch {
	case p == "/v1/experimental" && m == http.MethodGet:
		return g.expOverview(w, k)
	case adminRoute && m == http.MethodPost:
		return g.expKill(w, k, strings.HasSuffix(p, "/disable"))
	case p == "/v1/missions" && m == http.MethodPost:
		return g.missionCreate(w, r, k)
	case p == "/v1/missions" && m == http.MethodGet:
		return g.missionList(w, k)
	case p == "/v1/missions/stats" && m == http.MethodGet:
		return g.missionStats(w, k)
	}
	if sm := missionPathRe.FindStringSubmatch(p); sm != nil {
		return g.missionOne(w, r, k, sm[1], sm[2])
	}
	if sm := projExpRe.FindStringSubmatch(p); sm != nil {
		return g.projectExperimental(w, r, k, sm[1], sm[2], sm[3], sm[4])
	}
	if adminRoute || p == "/v1/experimental" || strings.HasPrefix(p, "/v1/missions") {
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	return newErr(404, "not found", "not_found")
}

// view is the JSON form of a mission.
func (m *mission) view() Map {
	return Map{"object": "mission", "id": m.ID, "kind": m.Kind, "project_id": m.ProjectID, "key_id": m.KeyID, "model": m.Model,
		"goal": m.Goal, "resource_scope": m.Scope, "state": m.State, "reason": m.Reason, "cycle": m.Cycle, "max_cycles": m.MaxCycles,
		"max_hours": m.MaxHours, "max_minutes": m.MaxMinutes, "interval_s": m.IntervalS, "tokens": m.Tokens, "failures": m.Failures, "proposals_created": m.Proposed,
		"created_at": m.CreatedAt, "started_at": m.StartedAt, "updated_at": m.UpdatedAt, "next_at": m.NextAt,
		"run_id": m.RunID, "waiting_approval": m.Waiting, "tool_calls": m.ToolCalls, "verifications": m.Verifies, "escalations": m.Escalations, "cycle_limit": cycleLimit(m), "has_dossier": m.Dossier != nil,
		"checks_passed": passedCount(m.Checks), "tests_failed": failedTests(m.Checks), "checks_total": len(m.Checks), "assist_model": m.AssistModel, "auto_approve": m.AutoApprove, "auto_approved": m.AutoApproved, "auto_held": m.AutoHeld, "environment": m.Environment, "other_environments": m.OtherEnvs, "assist_calls": m.AssistCalls, "tasks_done": taskCount(m.Tasks, "done") + m.TasksArchived, "tasks_total": len(m.Tasks) + m.TasksArchived, "tasks_retried": m.TasksRetried, "strategy": m.Strategy}
}

// detail is view plus what an Autopilot mission shows on its own page: the acceptance checks, the
// task board and the last check results (bounded: tasks 64, checks 8 x 32 KiB of evidence).
func (m *mission) detail() Map {
	v := m.view()
	if m.Kind == missionAutopilot {
		v["acceptance"] = m.Acceptance
		v["tasks"] = m.Tasks
		v["checks"] = m.Checks
		v["runs"] = m.Runs
	}
	return v
}

// canSee reports whether k may read and control m: the delegate, the project's owner, or an admin.
// SECURITY: object-level check on every access (CWE-639).
func (g *Gateway) canSee(k *APIKey, m *mission) bool {
	if k.Role == "admin" || k.ID == m.KeyID {
		return true
	}
	if g.projects == nil {
		return false
	}
	_, role, err := g.projects.Get(k.ID, m.ProjectID)
	return err == nil && role == roleOwner
}

func (g *Gateway) expOverview(w http.ResponseWriter, k *APIKey) *apiErr {
	out := Map{"object": "experimental", "auto_improve": Map{"available": g.missions != nil}, "autopilot": Map{"available": g.missions != nil && g.Cfg.Autopilot}}
	if g.missions != nil {
		s := g.missions
		s.mu.Lock()
		out["disabled"] = s.f.Disabled
		out["tokens_today"] = s.dayTokensLocked(k.ID)
		s.mu.Unlock()
		out["caps"] = Map{"max_active": g.Cfg.MissionMaxActive, "max_per_key": g.Cfg.MissionMaxPerKey, "max_cycles": g.Cfg.MissionMaxCycles,
			"max_hours": g.Cfg.MissionMaxHours, "min_cycle_s": g.Cfg.MissionMinCycleS, "tokens_per_day": g.Cfg.MissionTokensPerDay}
	}
	return ok(w, out)
}

func (g *Gateway) expKill(w http.ResponseWriter, k *APIKey, disable bool) *apiErr {
	if g.missions == nil {
		return errMissionsOff()
	}
	s := g.missions
	s.mu.Lock()
	s.f.Disabled = disable
	n := 0
	if disable {
		for _, m := range s.f.Missions {
			if m.State == missionRunning || m.State == missionPaused {
				s.endLocked(m, missionStopped, "admin_kill")
				n++
			}
		}
	}
	s.saveLocked()
	s.mu.Unlock()
	log.Printf("missions: admin %s set disabled=%v (%d mission(s) stopped)", k.ID, disable, n)
	return ok(w, Map{"object": "experimental", "disabled": disable, "stopped": n})
}

// ---- project toggles and proposals

func (g *Gateway) projectExperimental(w http.ResponseWriter, r *http.Request, k *APIKey, pid, what, action, verb string) *apiErr {
	if g.missions == nil || g.projects == nil {
		return errMissionsOff()
	}
	_, role, err := g.projects.Get(k.ID, pid)
	if err != nil {
		return projectErr(err) // 404 for a stranger (CWE-639)
	}
	s := g.missions
	switch {
	case what == "experimental" && r.Method == http.MethodGet:
		s.mu.Lock()
		fl := s.f.Flags[pid]
		s.mu.Unlock()
		return ok(w, flagsView(pid, fl))
	case what == "experimental" && r.Method == http.MethodPut:
		if role != roleOwner {
			return projectErr(errForbiddenRole)
		}
		body, e := g.readBodyLimit(w, r, 4096)
		if e != nil {
			return e
		}
		// The change is merged into what is stored, so switching one feature never switches the other.
		s.mu.Lock()
		fl := &projectFlags{Scope: scopeOwn}
		if old := s.f.Flags[pid]; old != nil {
			*fl = *old
		}
		s.mu.Unlock()
		fl.By, fl.At = k.ID, time.Now().Unix()
		for key, v := range body {
			switch key {
			case "auto_improve":
				b, isBool := v.(bool)
				if !isBool {
					return newErr(400, "auto_improve must be true or false", "invalid_request")
				}
				fl.AutoImprove = b
			case "share_experience":
				// ADR-023 S3b: false keeps this project's runs out of the experience store (and so out of sharing).
				b, isBool := v.(bool)
				if !isBool {
					return newErr(400, "share_experience must be true or false", "invalid_request")
				}
				fl.NoExperience = !b
			case "resource_scope":
				sc, _ := v.(string)
				if sc != scopeOwn && sc != scopePublic {
					return newErr(400, "resource_scope must be own or public", "invalid_request")
				}
				fl.Scope = sc
			case "autopilot":
				b, isBool := v.(bool)
				if !isBool {
					return newErr(400, "autopilot must be true or false", "invalid_request")
				}
				if b && !g.Cfg.Autopilot {
					// SECURITY: nothing to switch on while the operator has not enabled the feature.
					return newErr(400, "autopilot is not enabled on this gateway", "not_available")
				}
				fl.Autopilot = b
			default:
				return newErr(400, "unknown field "+safeField(key), "invalid_request")
			}
		}
		s.mu.Lock()
		s.f.Flags[pid] = fl
		for _, m := range s.f.Missions { // switching a feature off stops what runs under it at once
			on := fl.AutoImprove
			if m.Kind == missionAutopilot {
				on = fl.Autopilot
			}
			if m.ProjectID == pid && !on && (m.State == missionRunning || m.State == missionPaused) {
				s.endLocked(m, missionStopped, "project_toggle_off")
			}
		}
		s.saveLocked()
		s.mu.Unlock()
		log.Printf("missions: key %s set experimental flags of project %s (auto_improve=%v autopilot=%v scope=%s)", k.ID, pid, fl.AutoImprove, fl.Autopilot, fl.Scope)
		return ok(w, flagsView(pid, fl))
	case what == "proposals" && action == "" && r.Method == http.MethodGet:
		s.mu.Lock()
		list := make([]Map, 0, len(s.f.Props[pid]))
		for _, p := range s.f.Props[pid] {
			list = append(list, p.view())
		}
		s.mu.Unlock()
		sort.SliceStable(list, func(i, j int) bool { return list[i]["created_at"].(int64) > list[j]["created_at"].(int64) })
		return ok(w, Map{"object": "list", "project_id": pid, "data": list})
	case what == "proposals" && action != "" && r.Method == http.MethodPost:
		if !roleAtLeast(role, roleEditor) {
			return projectErr(errForbiddenRole)
		}
		id := strings.Split(strings.TrimPrefix(action, "/"), "/")[0]
		var days int
		if verb == "snooze" {
			body, e := g.readBodyLimit(w, r, 1024)
			if e != nil {
				return e
			}
			d, isNum := body["days"].(float64)
			if !isNum || d < 1 || d > 90 || d != float64(int(d)) {
				return newErr(400, "days must be a whole number from 1 to 90", "invalid_request")
			}
			days = int(d)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, p := range s.f.Props[pid] {
			if p.ID != id {
				continue
			}
			now := time.Now().Unix()
			p.By, p.DecidedAt, p.Until = k.ID, now, 0
			switch verb {
			case "accept":
				p.State = propAccepted
			case "dismiss":
				p.State = propDismissed
			case "snooze":
				p.State, p.Until = propSnoozed, now+int64(days)*86400
			}
			s.saveLocked()
			return ok(w, p.view())
		}
		return newErr(404, "no such proposal", "not_found")
	}
	return newErr(405, "method not allowed", "method_not_allowed")
}

func flagsView(pid string, fl *projectFlags) Map {
	if fl == nil {
		fl = &projectFlags{Scope: scopeOwn}
	}
	return Map{"object": "project.experimental", "project_id": pid, "auto_improve": fl.AutoImprove, "autopilot": fl.Autopilot, "resource_scope": fl.Scope,
		"share_experience": !fl.NoExperience, "set_at": fl.At}
}

func (p *proposal) view() Map {
	st := p.State
	if st == propSnoozed && p.Until <= time.Now().Unix() {
		st = propNew // a snooze that ran out shows as new again
	}
	return Map{"object": "proposal", "id": p.ID, "mission_id": p.MissionID, "title": p.Title, "kind": p.Kind, "rationale": p.Rationale,
		"effort": p.Effort, "steps": append([]string{}, p.Steps...), "sources": append([]string{}, p.Sources...), "state": st,
		"created_at": p.CreatedAt, "decided_at": p.DecidedAt, "snoozed_until": p.Until, "cycle": p.Cycle}
}

// ---- missions

func goalOK(s string) bool {
	if len(s) < 3 || len(s) > missionGoalMax {
		return false
	}
	for _, r := range s {
		if r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
			return false
		}
	}
	return true
}

func (g *Gateway) missionCreate(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	if g.missions == nil || g.projects == nil {
		return errMissionsOff()
	}
	s := g.missions
	body, e := g.readBodyLimit(w, r, 16<<10)
	if e != nil {
		return e
	}
	bad := func(msg string) *apiErr { return newErr(400, msg, "invalid_request") }
	for key := range body {
		switch key {
		case "project_id", "kind", "goal", "model", "interval_s", "max_cycles", "max_hours", "max_minutes", "acceptance", "assist_model", "auto_approve":
		default:
			return bad("unknown field " + safeField(key))
		}
	}
	kind, _ := body["kind"].(string)
	if kind != missionImprove && kind != missionAutopilot {
		return bad(`kind must be "improve" or "autopilot"`)
	}
	if kind == missionAutopilot && !g.Cfg.Autopilot {
		return newErr(400, "autopilot is not enabled on this gateway", "not_available")
	}
	if kind == missionImprove && (!g.Cfg.AutoImprove || body["acceptance"] != nil) {
		return bad("acceptance belongs to autopilot missions only, and auto improve must be enabled")
	}
	pid, _ := body["project_id"].(string)
	_, role, err := g.projects.Get(k.ID, pid)
	if err != nil {
		return projectErr(err)
	}
	if !roleAtLeast(role, roleEditor) {
		return projectErr(errForbiddenRole)
	}
	var accept []acceptCheck
	if kind == missionAutopilot {
		// SECURITY: Autopilot runs code, so the key needs what POST /v1/runs needs: the editor
		// role (checked above), the operator's GATEWAY_EXEC for this key, workspace tools on.
		if !g.execAllowed(k) {
			return newErr(403, "this gateway does not run code for this key (GATEWAY_EXEC)", "exec_not_allowed")
		}
		if e := g.toolsEnabled(); e != nil {
			return e
		}
		var ae *apiErr
		if accept, ae = parseAcceptance(body["acceptance"]); ae != nil {
			return ae
		}
	}
	goal, _ := body["goal"].(string)
	if !goalOK(goal) {
		return bad("goal must be 3 to 1000 characters of text")
	}
	model, _ := body["model"].(string)
	if !modelNameRe.MatchString(model) {
		return bad("model must be a model name")
	}
	if !k.MayUse(model) {
		return errModelNotFound()
	}
	// EXPERIMENTAL assist model (Autopilot only): must be on the operator's allow-list and usable by the key.
	assist, _ := body["assist_model"].(string)
	if assist != "" {
		if kind != missionAutopilot || !modelNameRe.MatchString(assist) || !g.assistAllowed(assist) {
			return newErr(400, "assist_model must be one of the gateway's GATEWAY_AUTOPILOT_ASSIST_MODELS", "assist_model_not_allowed")
		}
		if !k.MayUse(assist) {
			return errModelNotFound()
		}
	}
	// PRC-B-60: no assist_model named and the operator turned on score selection: the stored scorecard score picks it.
	if assist == "" && kind == missionAutopilot && g.Cfg.AutopilotAssistByScore {
		assist = pickAssistByScore(g.Cfg.AutopilotAssistModels, g.Cfg.ToolScore.Scores, k.MayUse, model)
	}
	// EXPERIMENTAL Auto-approve (Autopilot only): the operator must allow it.
	autoApprove, _ := body["auto_approve"].(bool)
	if autoApprove && (kind != missionAutopilot || !g.Cfg.AutopilotAutoApprove) {
		return newErr(400, "auto_approve needs Autopilot and GATEWAY_AUTOPILOT_AUTO_APPROVE on this gateway", "auto_approve_not_allowed")
	}
	// Values can only lower the gateway's caps (CWE-770).
	interval, ok1 := wholeIn(body, "interval_s", g.Cfg.MissionMinCycleS, 86400, g.Cfg.MissionMinCycleS*4)
	defCycles := g.Cfg.MissionMaxCycles
	if kind == missionAutopilot {
		defCycles = min(defCycles, 20)
	}
	cycles, ok2 := wholeIn(body, "max_cycles", 1, g.Cfg.MissionMaxCycles, defCycles)
	hours, ok3 := wholeIn(body, "max_hours", 1, g.Cfg.MissionMaxHours, g.Cfg.MissionMaxHours)
	// SECURITY: max_minutes may only shorten the hour limit (1 to max_hours*60); 0 means "use max_hours" (CWE-770).
	minutes, ok4 := wholeIn(body, "max_minutes", 1, hours*60, 0)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return bad("interval_s, max_cycles, max_hours and max_minutes must be whole numbers within the gateway's caps (max_minutes at most max_hours*60)")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fl := s.f.Flags[pid]
	switch {
	case s.f.Disabled:
		return newErr(403, "experimental missions are switched off by an administrator", "experimental_disabled")
	case kind == missionImprove && (fl == nil || !fl.AutoImprove):
		return newErr(403, "the project owner has not switched Auto Improve on for this project", "project_toggle_off")
	case kind == missionAutopilot && (fl == nil || !fl.Autopilot):
		return newErr(403, "the project owner has not switched Autopilot on for this project", "project_toggle_off")
	}
	active, perKey := 0, 0
	for _, m := range s.f.Missions {
		if m.State == missionRunning {
			active++
			if m.KeyID == k.ID {
				perKey++
			}
		}
		if m.ProjectID == pid && m.Kind == kind && (m.State == missionRunning || m.State == missionPaused) {
			return newErr(409, "this project already has a mission of this kind; stop it first", "mission_exists")
		}
	}
	if active >= g.Cfg.MissionMaxActive || perKey >= g.Cfg.MissionMaxPerKey {
		e := newErr(429, "the most missions allowed are already running", "mission_limit")
		e.retry = 60
		return e
	}
	now := time.Now().Unix()
	m := &mission{ID: "msn_" + randHex(8), Kind: kind, Acceptance: accept, ProjectID: pid, KeyID: k.ID, Model: model, AssistModel: assist, AutoApprove: autoApprove, Goal: goal, Scope: fl.Scope,
		State: missionRunning, MaxCycles: cycles, MaxHours: hours, MaxMinutes: minutes, IntervalS: interval, CreatedAt: now, StartedAt: now, UpdatedAt: now, NextAt: now}
	s.eventLocked(m, "state", "running: started")
	s.f.Missions = append(s.f.Missions, m)
	s.byID[m.ID] = m
	s.trimLocked()
	s.saveLocked()
	log.Printf("missions: key %s started %s (%s) on project %s", k.ID, m.ID, m.Kind, pid)
	send(w, 202, m.view(), nil)
	return nil
}

// trimLocked drops the oldest finished missions beyond the stored maximum.
func (s *missionStore) trimLocked() {
	for len(s.f.Missions) > missionMaxStored {
		dropped := false
		for i, m := range s.f.Missions {
			if m.State == missionStopped || m.State == missionCompleted {
				delete(s.byID, m.ID)
				s.f.Missions = append(s.f.Missions[:i], s.f.Missions[i+1:]...)
				dropped = true
				break
			}
		}
		if !dropped {
			return
		}
	}
}

func (g *Gateway) missionList(w http.ResponseWriter, k *APIKey) *apiErr {
	if g.missions == nil {
		return errMissionsOff()
	}
	s := g.missions
	s.mu.Lock()
	list := []Map{}
	for i := len(s.f.Missions) - 1; i >= 0; i-- {
		if m := s.f.Missions[i]; k.Role == "admin" || m.KeyID == k.ID {
			list = append(list, m.view())
		}
	}
	s.mu.Unlock()
	return ok(w, Map{"object": "list", "data": list})
}

func (g *Gateway) missionOne(w http.ResponseWriter, r *http.Request, k *APIKey, id, sub string) *apiErr {
	if g.missions == nil {
		return errMissionsOff()
	}
	s := g.missions
	s.mu.Lock()
	m := s.byID[id]
	s.mu.Unlock()
	if m == nil || !g.canSee(k, m) {
		return newErr(404, "no such mission", "not_found")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case sub == "" && r.Method == http.MethodGet:
		return ok(w, m.detail())
	case sub == "/dossier" && r.Method == http.MethodGet:
		if m.Dossier == nil {
			return newErr(404, "no completion dossier yet", "not_found")
		}
		return ok(w, Map{"object": "mission.dossier", "mission_id": m.ID, "goal": m.Goal, "dossier": m.Dossier})
	case sub == "/events" && r.Method == http.MethodGet:
		after, _ := strconv.Atoi(r.URL.Query().Get("after"))
		ev := []missionEvent{}
		for _, e := range m.Events {
			if e.Seq > after {
				ev = append(ev, e)
			}
		}
		return ok(w, Map{"object": "list", "mission_id": m.ID, "last_seq": m.Seq, "data": ev,
			"head_sha256": m.EventHead, "chain_ok": verifyEvents(m)})
	case r.Method != http.MethodPost || sub == "" || sub == "/events" || sub == "/dossier":
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	finished := m.State == missionStopped || m.State == missionCompleted
	switch sub {
	case "/pause":
		if m.State != missionRunning {
			return newErr(409, "the mission is not running", "invalid_state")
		}
		s.endLocked(m, missionPaused, "paused_by_user")
	case "/resume":
		if m.State != missionPaused || s.f.Disabled {
			return newErr(409, "the mission cannot be resumed", "invalid_state")
		}
		m.State, m.Reason, m.Failures, m.NextAt = missionRunning, "", 0, time.Now().Unix()
		s.eventLocked(m, "state", "running: resumed")
	case "/stop":
		if finished {
			return newErr(409, "the mission has already ended", "invalid_state")
		}
		s.endLocked(m, missionStopped, "stopped_by_user")
	}
	s.saveLocked()
	log.Printf("missions: key %s %s %s", k.ID, strings.TrimPrefix(sub, "/"), m.ID)
	return ok(w, m.view())
}

func (g *Gateway) missionStats(w http.ResponseWriter, k *APIKey) *apiErr {
	if g.missions == nil {
		return errMissionsOff()
	}
	s := g.missions
	s.mu.Lock()
	defer s.mu.Unlock()
	states, cycles, tokens, proposed := map[string]int{}, 0, int64(0), 0
	mine := map[string]bool{}
	for _, m := range s.f.Missions {
		if k.Role == "admin" || m.KeyID == k.ID {
			states[m.State]++
			cycles += m.Cycle
			tokens += m.Tokens
			proposed += m.Proposed
			mine[m.ProjectID] = true
		}
	}
	props := map[string]int{}
	for pid, list := range s.f.Props {
		if !mine[pid] {
			continue
		}
		for _, p := range list {
			props[p.view()["state"].(string)]++
		}
	}
	return ok(w, Map{"object": "missions.stats", "missions": states, "cycles": cycles, "tokens": tokens, "proposals_created": proposed,
		"proposals": props, "tokens_today": s.dayTokensLocked(k.ID), "tokens_per_day_cap": g.Cfg.MissionTokensPerDay, "disabled": s.f.Disabled})
}

func passedCount(rs []checkResult) int {
	n := 0
	for _, r := range rs {
		if r.Passed {
			n++
		}
	}
	return n
}

func taskCount(ts []missionTask, state string) int {
	n := 0
	for _, t := range ts {
		if t.State == state {
			n++
		}
	}
	return n
}

// failedTests sums the failing tests the last verification read from "tests" checks (0 when none was parsed).
func failedTests(rs []checkResult) int {
	n := 0
	for _, r := range rs {
		if r.Tests != nil {
			n += r.Tests.Failed
		}
	}
	return n
}
