package gateway

// nexus_moe_slices.go -- ADR-038 E10 / PRC-F-20: deterministic MoE (Mixture-of-Experts) expert
// slice validator and balanced placement planner for NEXUS swarm runs.
//
// Purpose: extends NEXUS swarm planning beyond layer-only pipelines so sparse MoE models can map
// disjoint or replicated expert indices across eligible peers meeting the request's trust class.
// Output plans carry a deterministic SHA-256 plan_id suitable for binding into v2 swarm grants.
//
// Inputs / trust boundaries: node-reported MoE expert adverts are untrusted until validated for
// bounds, unique expert ids, finite VRAM counts, and allowed trust levels.
//
// Security controls:
//   - CWE-20 / CWE-400: caps experts (1024), active top_k (64), stages/nodes (16), replication (2).
//   - NIST AC-4: strictly excludes nodes below the request's required trust level.
//   - Fail closed: returns an error if any expert 0..total_experts-1 lacks eligible coverage.
//
// Dependencies: standard library only.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
)

const (
	moeMaxExperts     = 1024
	moeMaxTopK        = 64
	moeMaxNodes       = 16
	moeMaxReplication = 2
	moeMaxBodyBytes   = 64 << 10
)

// MoEExpertAdvert describes which experts of a MoE model a node currently holds.
type MoEExpertAdvert struct {
	NodeID      string `json:"node_id"`
	Model       string `json:"model"`
	Trust       Trust  `json:"trust"`
	TotalExpert int    `json:"total_experts"`
	ExpertIDs   []int  `json:"expert_ids"`
	FreeVRAMMB  int64  `json:"free_vram_mb"`
}

// MoEPlanRequest specifies coverage, trust floor, and replication for one MoE swarm plan.
type MoEPlanRequest struct {
	Model        string `json:"model"`
	TotalExperts int    `json:"total_experts"`
	TopK         int    `json:"top_k"`
	MinTrust     Trust  `json:"min_trust"`
	Replication  int    `json:"replication"`
}

// MoENodeAssignment lists the expert indices assigned to one selected node.
type MoENodeAssignment struct {
	NodeID    string `json:"node_id"`
	ExpertIDs []int  `json:"expert_ids"`
}

// MoEPlan is a validated, deterministic MoE expert placement plan.
type MoEPlan struct {
	PlanID      string              `json:"plan_id"`
	Model       string              `json:"model"`
	TotalExpert int                 `json:"total_experts"`
	TopK        int                 `json:"top_k"`
	Replication int                 `json:"replication"`
	Assignments []MoENodeAssignment `json:"assignments"`
}

// ValidateMoEExpertAdvert strictly checks one untrusted node advert.
func ValidateMoEExpertAdvert(a MoEExpertAdvert) error {
	if a.NodeID == "" || len(a.NodeID) > 128 || !swarmGwIDRe.MatchString(a.NodeID) {
		return errors.New("invalid node_id")
	}
	if a.Model == "" || len(a.Model) > 192 {
		return errors.New("invalid model")
	}
	if a.TotalExpert < 2 || a.TotalExpert > moeMaxExperts {
		return fmt.Errorf("total_experts must be in 2..%d", moeMaxExperts)
	}
	if len(a.ExpertIDs) == 0 || len(a.ExpertIDs) > a.TotalExpert {
		return errors.New("expert_ids must be non-empty and <= total_experts")
	}
	if a.FreeVRAMMB < 0 {
		return errors.New("free_vram_mb must be non-negative")
	}
	seen := make(map[int]bool, len(a.ExpertIDs))
	for _, id := range a.ExpertIDs {
		if id < 0 || id >= a.TotalExpert {
			return fmt.Errorf("expert id %d out of range", id)
		}
		if seen[id] {
			return fmt.Errorf("duplicate expert id %d", id)
		}
		seen[id] = true
	}
	return nil
}

// PlanMoEExpertSlices deterministically assigns every expert 0..req.TotalExperts-1 across up to
// moeMaxNodes eligible nodes meeting req.MinTrust with the requested replication factor (1 or 2).
func PlanMoEExpertSlices(req MoEPlanRequest, adverts []MoEExpertAdvert) (MoEPlan, error) {
	if req.Model == "" || len(req.Model) > 192 {
		return MoEPlan{}, errors.New("invalid model")
	}
	if req.TotalExperts < 2 || req.TotalExperts > moeMaxExperts {
		return MoEPlan{}, fmt.Errorf("total_experts must be in 2..%d", moeMaxExperts)
	}
	if req.TopK < 1 || req.TopK > moeMaxTopK || req.TopK > req.TotalExperts {
		return MoEPlan{}, errors.New("top_k out of bounds")
	}
	rep := req.Replication
	if rep == 0 {
		rep = 1
	}
	if rep < 1 || rep > moeMaxReplication {
		return MoEPlan{}, fmt.Errorf("replication must be in 1..%d", moeMaxReplication)
	}

	type cand struct {
		nodeID string
		vram   int64
		has    map[int]bool
	}
	cands := make([]cand, 0, len(adverts))
	seenNode := map[string]bool{}
	for _, a := range adverts {
		if err := ValidateMoEExpertAdvert(a); err != nil {
			continue
		}
		if a.Model != req.Model || a.TotalExpert != req.TotalExperts || a.Trust < req.MinTrust {
			continue
		}
		if seenNode[a.NodeID] {
			continue
		}
		seenNode[a.NodeID] = true
		m := make(map[int]bool, len(a.ExpertIDs))
		for _, id := range a.ExpertIDs {
			m[id] = true
		}
		cands = append(cands, cand{nodeID: a.NodeID, vram: a.FreeVRAMMB, has: m})
	}
	// Deterministic ordering: highest free VRAM first, tie-break by NodeID.
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].vram != cands[j].vram {
			return cands[i].vram > cands[j].vram
		}
		return cands[i].nodeID < cands[j].nodeID
	})

	assigned := make(map[string][]int)
	load := make(map[string]int)
	usedNodes := 0
	for expert := 0; expert < req.TotalExperts; expert++ {
		picked := make([]string, 0, rep)
		for r := 0; r < rep; r++ {
			bestIdx := -1
			for i, c := range cands {
				if !c.has[expert] {
					continue
				}
				alreadyPicked := false
				for _, p := range picked {
					if p == c.nodeID {
						alreadyPicked = true
						break
					}
				}
				if alreadyPicked {
					continue
				}
				if _, exists := assigned[c.nodeID]; !exists && usedNodes >= moeMaxNodes {
					continue
				}
				if bestIdx == -1 ||
					load[c.nodeID] < load[cands[bestIdx].nodeID] ||
					(load[c.nodeID] == load[cands[bestIdx].nodeID] && c.vram > cands[bestIdx].vram) ||
					(load[c.nodeID] == load[cands[bestIdx].nodeID] && c.vram == cands[bestIdx].vram && c.nodeID < cands[bestIdx].nodeID) {
					bestIdx = i
				}
			}
			if bestIdx == -1 {
				return MoEPlan{}, fmt.Errorf("insufficient eligible coverage for expert %d (replica %d/%d)", expert, r+1, rep)
			}
			nid := cands[bestIdx].nodeID
			if _, exists := assigned[nid]; !exists {
				usedNodes++
			}
			assigned[nid] = append(assigned[nid], expert)
			load[nid]++
			picked = append(picked, nid)
		}
	}

	keys := make([]string, 0, len(assigned))
	for k := range assigned {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	assignments := make([]MoENodeAssignment, 0, len(keys))
	for _, k := range keys {
		ids := assigned[k]
		sort.Ints(ids)
		assignments = append(assignments, MoENodeAssignment{NodeID: k, ExpertIDs: ids})
	}
	plan := MoEPlan{
		Model:       req.Model,
		TotalExpert: req.TotalExperts,
		TopK:        req.TopK,
		Replication: rep,
		Assignments: assignments,
	}
	raw, _ := json.Marshal(plan)
	sum := sha256.Sum256(raw)
	plan.PlanID = "moe-" + hex.EncodeToString(sum[:16])
	return plan, nil
}

// nexusSwarmMoEPlan handles POST /v1/nexus/swarm/moe-plan (gated by GATEWAY_NEXUS_SWARM=on).
// Plans balanced MoE expert coverage over caller-supplied adverts without weakening the key's
// model allow-list or required trust level (NIST AC-4, CWE-639, CWE-400).
func (g *Gateway) nexusSwarmMoEPlan(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if !g.swarmOn() {
		return newErr(404, "not found", "not_found")
	}
	key, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	if e := g.enforce(key); e != nil {
		return e
	}
	need, e := g.requiredTrust(r, key)
	if e != nil {
		return e
	}
	body, e := g.readBodyLimit(w, r, moeMaxBodyBytes)
	if e != nil {
		return e
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return newErr(400, "invalid request body", "invalid_request")
	}
	var payload struct {
		Request MoEPlanRequest    `json:"request"`
		Adverts []MoEExpertAdvert `json:"adverts"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return newErr(400, "invalid MoE plan payload", "invalid_request")
	}
	if !key.MayUse(payload.Request.Model) {
		return errModelNotFound()
	}
	if payload.Request.MinTrust < need {
		payload.Request.MinTrust = need
	}
	// SECURITY: the trust of a node is what this gateway gave it, never what the caller writes about it: an unknown node
	// counts as public (CWE-807, CWE-863, NIST AC-3). Before 2026-12-26 the caller's value was used.
	g.Reg.View(func(v RegView) {
		for i := range payload.Adverts {
			payload.Adverts[i].Trust = TrustPublic
			if n := v.Node(payload.Adverts[i].NodeID); n != nil {
				payload.Adverts[i].Trust = n.Trust()
			}
		}
	})
	plan, err := PlanMoEExpertSlices(payload.Request, payload.Adverts)
	if err != nil {
		return newErr(422, err.Error(), "no_capacity")
	}
	return ok(w, Map{"object": "nexus.swarm.moe_plan", "plan": plan})
}
