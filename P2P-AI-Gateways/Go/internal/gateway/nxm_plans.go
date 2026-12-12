package gateway

// nxm_plans.go — NR-21: gateway plans that dispatch NEXUS model slices (GATEWAY_NXM_PLANS=on, default off).
//
// Purpose: a large .nxm / .nexus model can run split by layers across several machines (nexus-engine p2pg_stage
// worker, or the C++ stage worker), but each worker serves only a P2PGPU-PLAN-V1 plan that a gateway it trusts has
// signed (plan_sign.go). Until now an admin had to write the stages by hand. Nodes now advertise the slices their
// stage worker serves (capability `nxm_slices`, node nxm_slices.go), and
//
//	POST /v1/admin/plans/auto {model_sha256, name?, ttl_s?, max_stages?}
//
// picks the fewest stages that tile [0, layer_count) from the attached, routed, not drained or quarantined nodes
// that advertise that model digest, then signs the plan through the same signer as POST /v1/admin/plans. The
// answer is the signed plan (plan_b64) plus the head stage; the desktop or an operator hands it to the head worker.
//
// Inputs / trust boundaries: the request comes from an admin key; the slices come from node capability claims
// (untrusted). A claim only decides which peers are NAMED in the plan: every worker still checks the signature, its
// own peer id and the model file's SHA-256 against the plan before loading anything (ADR-005), so a node that lies
// about a slice makes its own stage fail, never another node's.
//
// Security controls:
//   - opt-in (NIST CM-7); admin key only and 404 when off or when plan signing is not configured (NIST AC-3, AC-6);
//   - claims parsed with allow-lists and caps: 64-hex digest, layer counts <= 4096, 16 slices per node, stage peer
//     ids in the worker id syntax (CWE-20, CWE-400); conflicting layer counts for one digest are refused (409);
//   - only routed nodes (approved where approval is on) and none an operator drained or quarantined (NIST AC-3);
//   - deterministic choice (greedy interval cover, ties by peer id) so the same fleet gives the same plan;
//   - the signed plan reuses plan_sign.go's validation, CSPRNG ids/nonce, self-verify and journal (CWE-347,
//     CWE-294), and the audit log records the admin key, plan id, digest and peers (NIST AU-2, AU-12).
//
// Dependencies: Go standard library only.

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
)

const (
	nxmMaxSlicesPerNode = 16
	nxmPlansRoute       = "/v1/admin/plans/auto"
)

// nxmSlice is one advertised slice of one attached node.
type nxmSlice struct {
	peerID      string // attach peer id (40 hex)
	stagePeer   string // id named in the plan (stage worker --peer-id)
	layerCount  uint32
	begin, end  uint32
	deviceIndex uint32
	format      string
}

// nxmPlansOn reports whether the auto plan route is enabled.
func (f FabricConfig) nxmPlansOn() bool { return f.NxmPlans == "on" }

// parseNxmSlices reads a node's nxm_slices claim for digest. Malformed entries are skipped (a claim never fails the
// whole request); at most nxmMaxSlicesPerNode entries are read (CWE-400).
func parseNxmSlices(caps Map, peerID, digest string) []nxmSlice {
	l, _ := caps["nxm_slices"].([]any)
	var out []nxmSlice
	for i, x := range l {
		if i >= nxmMaxSlicesPerNode {
			break
		}
		m, _ := x.(Map)
		if m == nil || m["model_sha256"] != digest {
			continue
		}
		num := func(k string, max float64) (uint32, bool) {
			f, ok := m[k].(float64)
			if !ok || f < 0 || f > max || f != float64(uint32(f)) {
				return 0, false
			}
			return uint32(f), true
		}
		lc, ok1 := num("layer_count", planMaxLayers)
		b, ok2 := num("layer_begin", planMaxLayers)
		e, ok3 := num("layer_end", planMaxLayers)
		dev, ok4 := num("device_index", planMaxDevice)
		if _, has := m["device_index"]; !has {
			dev, ok4 = 0, true
		}
		format, _ := m["format"].(string)
		// SECURITY: allow-listed shape before use (CWE-20).
		if !ok1 || !ok2 || !ok3 || !ok4 || lc == 0 || b >= e || e > lc || (format != "nxm" && format != "nexus" && format != "gguf") {
			continue
		}
		sp := peerID
		if v, has := m["stage_peer_id"]; has {
			s, _ := v.(string)
			if !planIDRe.MatchString(s) {
				continue
			}
			sp = s
		}
		out = append(out, nxmSlice{peerID: peerID, stagePeer: sp, layerCount: lc, begin: b, end: e, deviceIndex: dev, format: format})
	}
	return out
}

// nxmCandidates collects the usable slices of digest from attached nodes.
func (g *Gateway) nxmCandidates(digest string, need Trust) []nxmSlice {
	type peerCaps struct {
		id, name string
		caps     Map
	}
	var peers []peerCaps
	g.attach.mu.Lock()
	for _, p := range g.attach.peers {
		// SECURITY: routed nodes only (approved where approval is on, terms current) (NIST AC-3).
		if p.node == nil || p.caps == nil {
			continue
		}
		peers = append(peers, peerCaps{id: p.peerID, name: registryName(p.nodeName, p.peerID), caps: p.caps})
	}
	g.attach.mu.Unlock()
	var out []nxmSlice
	for _, p := range peers {
		// SECURITY: the operator's drain/quarantine applies to plans too.
		if st := g.Reg.AdminStateOf(p.name); st == StateDraining || st == StateQuarantined {
			continue
		}
		// SECURITY (PRC-A-22/PRC-B-22): only peers whose node level meets the request's level, and that are
		// still approved (NIST AC-4, AC-3, CWE-284). An unknown node or an unapproved one gets no stage.
		if t, found := g.Reg.TrustOfPeer(p.id); !found || !t.Meets(need) || !g.attach.approved(p.id) {
			continue
		}
		out = append(out, parseNxmSlices(p.caps, p.id, digest)...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].stagePeer < out[j].stagePeer })
	return out
}

// pickNxmStages tiles [0, layerCount) with the fewest slices (greedy interval cover: at each layer take the slice
// that reaches furthest), each stage peer at most once. Returns nil when the slices leave a gap.
func pickNxmStages(cands []nxmSlice, layerCount uint32, maxStages int) []PlanStage {
	used := map[string]bool{}
	var stages []PlanStage
	pos := uint32(0)
	for pos < layerCount {
		best := -1
		for i, c := range cands {
			if used[c.stagePeer] || c.begin > pos || c.end <= pos {
				continue
			}
			if best < 0 || c.end > cands[best].end {
				best = i // ties keep the lower stage peer id (cands is sorted)
			}
		}
		if best < 0 || len(stages) >= maxStages {
			return nil
		}
		c := cands[best]
		used[c.stagePeer] = true
		stages = append(stages, PlanStage{Index: uint16(len(stages)), PeerID: c.stagePeer, DeviceIndex: c.deviceIndex,
			LayerBegin: pos, LayerEnd: c.end})
		pos = c.end
	}
	return stages
}

// adminAutoPlan serves POST /v1/admin/plans/auto.
func (g *Gateway) adminAutoPlan(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if !g.Cfg.Fabric.nxmPlansOn() {
		return newErr(404, "not found", "not_found")
	}
	k, e := g.auth(ip, r, true)
	if e != nil {
		return e
	}
	if g.plans == nil || g.attach == nil {
		return newErr(404, "plan signing or node attachment is off", "not_found")
	}
	b, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	bad := func(msg string) *apiErr { return newErr(400, msg, "invalid_request") }
	for f := range b {
		switch f {
		case "model_sha256", "name", "ttl_s", "max_stages":
		default:
			return bad("unknown field " + safeField(f))
		}
	}
	digest, _ := b["model_sha256"].(string)
	if !planDigestRe.MatchString(digest) {
		return bad("model_sha256 must be 64 lower-case hex characters")
	}
	name := "nxm:" + digest[:16]
	if v, has := b["name"]; has {
		s, _ := v.(string)
		if !planModelNameRe.MatchString(s) {
			return bad("name must match [A-Za-z0-9._:/@+-]{1,256}")
		}
		name = s
	}
	maxStages := planMaxStages
	if v, has := b["max_stages"]; has {
		f, isNum := v.(float64)
		if !isNum || f != float64(int(f)) || f < planMinStages || f > planMaxStages {
			return bad("max_stages must be a whole number from " + strconv.Itoa(planMinStages) + " to " + strconv.Itoa(planMaxStages))
		}
		maxStages = int(f)
	}
	// SECURITY: the request's level is the key's min_trust raised by X-P2P-Trust; stages come only from peers at it.
	need, te := g.requiredTrust(r, k)
	if te != nil {
		return te
	}
	cands := g.nxmCandidates(digest, need)
	if len(cands) == 0 {
		return newErr(409, "no attached node advertises a slice of this model", "no_slices")
	}
	lc := cands[0].layerCount
	for _, c := range cands {
		if c.layerCount != lc {
			// SECURITY: claims disagree about the model; refuse rather than guess (fail closed).
			return newErr(409, "nodes disagree about this model's layer count", "slices_conflict")
		}
	}
	stages := pickNxmStages(cands, lc, maxStages)
	if stages == nil {
		return newErr(409, "the advertised slices do not cover every layer (or need more than max_stages)", "slices_gap")
	}
	if len(stages) < planMinStages {
		return newErr(409, "one node holds the whole model; run it there instead of a split plan", "single_node")
	}
	req := Map{"model": Map{"name": name, "digest": digest, "layer_count": lc}, "stages": stagesBody(stages)}
	if v, has := b["ttl_s"]; has {
		req["ttl_s"] = v
	}
	out, e := g.adminSignPlanMeta(req, k.ID, requestID(r.Context()), planMeta{Trust: need.String(), Auto: true})
	if e != nil {
		return e
	}
	peers := make([]string, len(stages))
	for i, s := range stages {
		peers[i] = s.PeerID
	}
	// NIST AU-2: an automatically chosen plan names its peers in the audit log (ids passed allow-lists).
	g.log.Info("nxm plan chosen", "key_id", k.ID, "model_digest", digest, "stages", len(stages), "peers", strings.Join(peers, ","))
	out["auto"] = true
	out["head_peer_id"] = stages[0].PeerID
	return ok(w, out)
}

// stagesBody turns stages into the POST /v1/admin/plans stage list.
func stagesBody(stages []PlanStage) []any {
	l := make([]any, len(stages))
	for i, s := range stages {
		l[i] = Map{"peer_id": s.PeerID, "device_index": s.DeviceIndex, "layer_begin": s.LayerBegin, "layer_end": s.LayerEnd}
	}
	return l
}
