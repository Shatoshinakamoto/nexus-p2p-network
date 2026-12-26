package gateway

// federation_hub_place.go -- project placement on the Federation Hub (platform roadmap slice 7f,
// docs/features/federation-design.md section 9.4).
//
// Purpose: the hub balances the site's projects over the pooled power of its member gateways. A
// request that carries `X-P2P-Project` (the site's 32-hex HMAC pseudonym of a project) is routed
// to that project's placed members first; every other eligible member stays as the fallback, so a
// placement never makes a request fail. This file holds:
//   - place: the pure placement function (weighted rendezvous hashing), mirrored in TypeScript by
//     the site and pinned by decentralized/protocol/vectors/placement.json;
//   - hubProjects: the bounded set of active project pseudonyms (at most 100 000, 30-day expiry,
//     the least recently seen dropped first), kept in memory only;
//   - preferPlaced: the routing preference applied to the planner's candidates;
//   - placementView: GET /v1/admin/federation/placement, counts per member and never a pseudonym.
//
// Inputs / trust boundaries: the X-P2P-Project header of an authenticated API request (validated
// by hubProjectHeader before use) and the hub's own member state. Member-reported slots are
// bounded by the capacity-record check (0-64); reliability is measured by the hub, not reported.
//
// Security controls:
//   - CWE-20: the header must be exactly 32 lowercase hex characters or the request is refused.
//   - NIST AC-4, data minimisation: pseudonyms are kept in memory only, at most 100 000 of them for
//     30 days, and no admin answer, log line or audit record ever contains one.
//   - CWE-400, CWE-770: the set is bounded with O(1) updates; the admin view caps its work at a
//     fixed number of score evaluations (sampling beyond it) and caches an expensive answer.
//   - NIST SC-5: placement reorders member candidates and never removes one, so it cannot starve
//     a project; it never moves the hub's own nodes, which keep the planner's order.
//
// Dependencies: Go standard library only (container/list, crypto/sha256, encoding/binary, math).

import (
	"container/list"
	"math"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/federation"
)

const (
	// placeTag is the domain-separation tag of the placement hash (federation-design.md 9.4).
	placeTag = federation.PlaceTag
	// placeMinRel is the reliability floor of an eligible member.
	placeMinRel = federation.PlaceMinRel
	// placeKMin and placeKMax bound the members placed for one project.
	placeKMin, placeKMax = federation.PlaceKMin, federation.PlaceKMax
	// hubMaxProjects bounds the active-project set (CWE-770).
	hubMaxProjects = federation.HubMaxProjects
	// hubProjectTTL is how long a project counts as active after its last request.
	hubProjectTTL = federation.HubProjectTTL
	// placeViewBudget caps the score evaluations of one placement view (CWE-400).
	placeViewBudget = federation.PlaceViewBudget
	// placeViewCacheWork is the work above which a view is cached for placeViewCacheFor.
	placeViewCacheWork = federation.PlaceViewCacheWork
	placeViewCacheFor  = federation.PlaceViewCacheFor
)

// hubProjectRe is a project pseudonym as the site makes it: 32 lowercase hex characters.
var hubProjectRe = federation.HubProjectRe

// placeMember is one member as placement sees it.
type placeMember = federation.PlaceMember

// placeScored is an eligible member with its power and score for one project.
type placeScored = federation.PlaceScored

var (
	placeU        = federation.PlaceU
	placeEligible = federation.PlaceEligible
	placeOrder    = federation.PlaceOrder
	placeTake     = federation.PlaceTake
	place         = federation.Place
)

// hubProjects is the bounded set of active project pseudonyms, the most recently seen first.
// The zero value is ready to use. SECURITY: memory only, bounded and expiring (NIST AC-4, CWE-770).
type hubProjects struct {
	mu    sync.Mutex
	order list.List                // of *hubProject, front = most recently seen
	idx   map[string]*list.Element // pseudonym -> element
	// The cached placement view (only an expensive one is cached).
	view   Map
	viewAt time.Time
}

type hubProject struct {
	id   string
	seen time.Time
}

// pruneLocked drops the projects not seen for hubProjectTTL (they sit at the back).
func (s *hubProjects) pruneLocked(now time.Time) {
	for e := s.order.Back(); e != nil && now.Sub(e.Value.(*hubProject).seen) > hubProjectTTL; e = s.order.Back() {
		delete(s.idx, e.Value.(*hubProject).id)
		s.order.Remove(e)
	}
}

// touch records a request of project at now and returns the number of active projects.
// SECURITY: at the bound the least recently seen project is dropped, in O(1) (CWE-770).
func (s *hubProjects) touch(project string, now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.idx == nil {
		s.idx = map[string]*list.Element{}
	}
	s.pruneLocked(now)
	if e := s.idx[project]; e != nil {
		e.Value.(*hubProject).seen = now
		s.order.MoveToFront(e)
		return s.order.Len()
	}
	if s.order.Len() >= hubMaxProjects {
		old := s.order.Back()
		delete(s.idx, old.Value.(*hubProject).id)
		s.order.Remove(old)
	}
	s.idx[project] = s.order.PushFront(&hubProject{id: project, seen: now})
	return s.order.Len()
}

// snapshot returns the active pseudonyms (for the view's counts only; never returned or logged).
func (s *hubProjects) snapshot(now time.Time) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	out := make([]string, 0, s.order.Len())
	for e := s.order.Front(); e != nil; e = e.Next() {
		out = append(out, e.Value.(*hubProject).id)
	}
	return out
}

// hubProjectHeader reads X-P2P-Project: "" when absent, the pseudonym when valid.
//
// SECURITY: exactly one value of 32 lowercase hex characters, otherwise the request is refused
// with a fixed message that does not echo the value (CWE-20, CWE-117).
func hubProjectHeader(r *http.Request) (string, *apiErr) {
	vals := r.Header.Values("X-P2P-Project")
	if len(vals) == 0 {
		return "", nil
	}
	if len(vals) != 1 || !hubProjectRe.MatchString(vals[0]) {
		return "", newErr(400, "X-P2P-Project must be one value of 32 lowercase hex characters", "invalid_request")
	}
	return vals[0], nil
}

// hubProjectClusterHeader reads X-P2P-Project-Cluster, the web admin's cluster pin of a project:
// "" when absent or empty, the cluster name when valid. (X-P2P-Cluster is the tier routing switch.)
//
// SECURITY: exactly one value, empty or a cluster name, otherwise refused without echo (CWE-20,
// CWE-117). A pin only narrows which members are placed first; it never removes a candidate.
func hubProjectClusterHeader(r *http.Request) (string, *apiErr) {
	vals := r.Header.Values("X-P2P-Project-Cluster")
	if len(vals) == 0 {
		return "", nil
	}
	if len(vals) != 1 || (vals[0] != "" && !hubClusterRe.MatchString(vals[0])) {
		return "", newErr(400, "X-P2P-Project-Cluster must be one value: empty or a cluster name", "invalid_request")
	}
	return vals[0], nil
}

// placeMembersLocked is every approved member as placement sees it, with need the trust level
// the request needs: a member counts only when the hub gave it an entry at or above that level.
// Caller holds h.mu.
func (h *fedHub) placeMembersLocked(now time.Time, need Trust) []placeMember {
	offline := time.Duration(h.g.Cfg.HeartbeatTimeoutSec * float64(time.Second))
	out := make([]placeMember, 0, len(h.members))
	for _, m := range h.members {
		pm := placeMember{ID: m.MemberID, Approved: m.Status == "approved", Cluster: m.Cluster, Gateways: 1, Rel: 0.5}
		if s := h.stats[m.MemberID]; s != nil {
			pm.Rel = s.rel.Value(now)
		}
		if l := h.links[m.MemberID]; l != nil {
			level := false
			for lvl := range l.nodes {
				level = level || lvl >= need
			}
			pm.Online = level && now.Sub(l.lastSeen) <= offline
			if l.capacity != nil {
				pm.Slots, pm.Gateways = l.capacity.maxConc, l.capacity.gateways
			}
		}
		out = append(out, pm)
	}
	return out
}

// preferPlaced records a request of project and reorders the member entries of the planner's
// candidates so the project's placed members come first, in placement order. Every other
// candidate keeps its position: the hub's own nodes are never moved and no candidate is removed,
// so a busy or failed placed member falls back to the rest (NIST SC-5).
//
// Parameters: project is a validated pseudonym, pin a validated cluster name or "", need the
// request's trust level, cands the planner's order. Returns a new slice; cands is not changed.
// A pin to a cluster with no eligible member places nobody, so the planner's order stays.
func (h *fedHub) preferPlaced(project, pin string, need Trust, cands []*Node) []*Node {
	now := h.now()
	n := h.projects.touch(project, now)
	var slots []int
	for i, c := range cands {
		if c.fedMember != "" {
			slots = append(slots, i)
		}
	}
	if len(slots) < 2 {
		return cands
	}
	h.mu.Lock()
	members := h.placeMembersLocked(now, need)
	h.mu.Unlock()
	placed := place(project, pin, members, n)
	rank := make(map[string]int, len(placed))
	for i, id := range placed {
		rank[id] = i
	}
	pos := func(nd *Node) int {
		if r, ok := rank[nd.fedMember]; ok {
			return r
		}
		return len(placed)
	}
	mem := make([]*Node, len(slots))
	for k, i := range slots {
		mem[k] = cands[i]
	}
	sort.SliceStable(mem, func(a, b int) bool { return pos(mem[a]) < pos(mem[b]) })
	out := append([]*Node(nil), cands...)
	for k, i := range slots {
		out[i] = mem[k]
	}
	return out
}

// placementView is GET /v1/admin/federation/placement: the pool's power, the share of one
// project and, per approved member, how many active projects place it.
//
// SECURITY: counts only, never a pseudonym (NIST AC-4); above placeViewBudget score evaluations
// the projects are sampled evenly and the counts scaled (`sampled` true), and an expensive answer
// is cached for placeViewCacheFor, so a polling monitor key cannot load the hub (CWE-400).
func (h *fedHub) placementView() Map {
	now := h.now()
	h.projects.mu.Lock()
	if h.projects.view != nil && now.Sub(h.projects.viewAt) < placeViewCacheFor {
		v := h.projects.view
		h.projects.mu.Unlock()
		return v
	}
	h.projects.mu.Unlock()
	projects := h.projects.snapshot(now)
	h.mu.Lock()
	members := h.placeMembersLocked(now, TrustPublic)
	kinds := map[string]string{}
	for _, m := range members {
		kinds[m.ID] = "unknown"
		if l := h.links[m.ID]; l != nil {
			kinds[m.ID] = hubKind(l.software)
			if l.capacity != nil && l.capacity.nested {
				kinds[m.ID] = l.capacity.kind
			}
		}
	}
	h.mu.Unlock()
	sort.Slice(members, func(i, j int) bool { return members[i].ID < members[j].ID })
	e := placeEligible(members, "")
	eligible := map[string]bool{}
	total, gwTotal := 0.0, 0
	for _, m := range e {
		eligible[m.ID] = true
		total += float64(m.Slots) * m.Rel
		gwTotal += m.Gateways
	}
	n := len(projects)
	// Sample evenly when the full count would pass the budget.
	sample := projects
	if len(e) > 0 && n*len(e) > placeViewBudget {
		limit := max(1, placeViewBudget/len(e))
		sample = make([]string, 0, limit)
		for i := 0; i < limit; i++ {
			sample = append(sample, projects[i*n/limit])
		}
	}
	counts := map[string]int{}
	gw := map[string]int{}
	for _, m := range e {
		gw[m.ID] = m.Gateways
	}
	placedGateways := 0
	share := 0.0
	if n > 0 {
		share = total / float64(n)
	}
	for _, p := range sample {
		if len(e) == 0 {
			break
		}
		for _, s := range placeTake(placeOrder(p, e), share) {
			counts[s.Member().ID]++
			placedGateways += gw[s.Member().ID]
		}
	}
	scale := 1.0
	if len(sample) > 0 {
		scale = float64(n) / float64(len(sample))
	}
	r4 := func(f float64) float64 { return math.Round(f*1e4) / 1e4 }
	rows := make([]Map, 0, len(members))
	for _, m := range members {
		if !m.Approved {
			continue
		}
		power := 0.0
		if eligible[m.ID] {
			power = float64(m.Slots) * m.Rel
		}
		rows = append(rows, Map{"member_id": m.ID, "cluster": m.Cluster, "kind": kinds[m.ID], "gateways": m.Gateways,
			"slots": m.Slots, "reliability": r4(m.Rel), "eligible": eligible[m.ID], "power": r4(power),
			"projects": int(math.Round(float64(counts[m.ID]) * scale))})
	}
	perProject := 0.0
	if len(sample) > 0 && len(e) > 0 {
		perProject = float64(placedGateways) / float64(len(sample))
	}
	v := Map{"projects": n, "gateways_total": gwTotal, "power_total": r4(total), "share": r4(share),
		"gateways_per_project": r4(perProject), "sampled": len(sample) < n, "members": rows}
	if n*len(e) > placeViewCacheWork {
		h.projects.mu.Lock()
		h.projects.view, h.projects.viewAt = v, now
		h.projects.mu.Unlock()
	}
	return v
}
