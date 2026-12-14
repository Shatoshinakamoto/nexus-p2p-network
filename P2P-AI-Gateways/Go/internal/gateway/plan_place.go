package gateway

// plan_place.go -- PRC-A-22 / PRC-B-22: stage placement at the request's trust level, and re-placement of a plan
// whose lease expired (the plan journal wired into the scheduler loop).
//
// Purpose: plan_sign.go signs plans and journals them; nxm_plans.go picks stages from attached nodes. This file adds
//   - Registry.TrustOfPeer: the node level of an attached peer, so stages are chosen only from approved peers at or
//     above the level the request needs (never lower);
//   - PlanJournal.Expired: auto-placed plans whose lease ran out and that no later plan superseded;
//   - Gateway.replaceExpiredPlans: for each, choose stages again from the peers that are attached, approved and at
//     the plan's level now, sign a new plan that records "supersedes", and journal it. maintainLoop calls it.
//
// Inputs / trust boundaries: the journal is written only by this gateway (a corrupt line stops the start); node
// claims (slices) are parsed by nxm_plans.go with allow-lists. No new network input.
//
// Security controls: CWE-284 / NIST AC-4 (no lower-level fallback: a peer below the level is never chosen, and
// when none is left the plan stays unplaced and is retried), NIST AC-3 (approval re-checked at placement), CWE-400
// (at most planReplacePerTick per tick, only leases that expired within planMaxTTL), CWE-294 (a re-placed plan is a
// fresh plan: new id, session, nonce; the old one is never extended).
// Dependencies: standard library only.

import (
	"strconv"
	"strings"
)

const (
	planReplacePerTick = 8 // CWE-400: bound the work and signatures of one maintenance tick
)

// TrustOfPeer returns the node level of the attached node of peerID, and whether such a node is registered.
func (r *Registry) TrustOfPeer(peerID string) (Trust, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range r.Nodes {
		if n.Attached && n.attachPeer == peerID {
			return n.Trust(), true
		}
	}
	return TrustPublic, false
}

// Expired returns the auto-placed plans whose lease ended in (now-window, now] and that no later journal line
// supersedes, oldest first, at most limit. Hand-written plans (Trust == "") are never returned: the gateway does
// not know what the admin meant by them.
func (j *PlanJournal) Expired(now, window int64, limit int) []planJournalLine {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	done := map[uint64]bool{}
	for _, l := range j.lines {
		if l.Supersedes != 0 {
			done[l.Supersedes] = true
		}
	}
	var out []planJournalLine
	for _, l := range j.lines {
		if len(out) >= limit {
			break
		}
		if l.Auto && l.Trust != "" && !done[l.PlanID] && l.ExpiresAt <= now && l.ExpiresAt > now-window && len(l.Stages) > 0 {
			out = append(out, l)
		}
	}
	return out
}

// replaceExpiredPlans re-places every expired auto plan and returns the new plan ids (decimal). A plan that cannot be
// placed now (a node left, no peer at its level) stays pending and is tried on the next tick until its window ends.
func (g *Gateway) replaceExpiredPlans(now int64) []string {
	if g.plans == nil || g.plans.journal == nil || g.attach == nil {
		return nil
	}
	var placed []string
	for _, old := range g.plans.journal.Expired(now, planMaxTTL, planReplacePerTick) {
		need, ok := ParseTrust(old.Trust)
		if !ok { // SECURITY: a bad stored level is not guessed at (CWE-20); fail closed
			continue
		}
		lc := old.Stages[len(old.Stages)-1].LayerEnd
		cands := g.nxmCandidates(old.ModelDig, need)
		stages := pickNxmStages(cands, lc, len(old.Stages)+planMaxStages)
		if len(stages) < planMinStages {
			continue
		}
		body := Map{"model": Map{"name": old.ModelName, "digest": old.ModelDig, "layer_count": lc}, "stages": stagesBody(stages),
			"ttl_s": clampTTL(old.ExpiresAt - old.IssuedAt)}
		out, e := g.adminSignPlanMeta(body, "scheduler", "plan-replace", planMeta{Trust: old.Trust, Auto: true, Supersedes: old.PlanID})
		if e != nil {
			continue
		}
		peers := make([]string, len(stages))
		for i, s := range stages {
			peers[i] = s.PeerID
		}
		pv, _ := out["plan"].(Map)
		id, _ := pv["plan_id"].(string)
		// NIST AU-2: the re-placement is logged (ids passed allow-lists, CWE-117).
		g.log.Info("plan lease expired; re-placed", "old_plan_id", strconv.FormatUint(old.PlanID, 10), "new_plan_id", id,
			"trust", old.Trust, "peers", strings.Join(peers, ","))
		placed = append(placed, id)
	}
	return placed
}

// clampTTL keeps a re-placed plan's lifetime inside the signer's bounds.
func clampTTL(s int64) int64 { return min(max(s, planMinTTL), planMaxTTL) }
