package gateway

// federation_hub_shard_route.go — NR-6 / NR-13 follow-up "hub-side routing on member shards"
// (docs/restructure/NEXUS-NODES-RESTRUCTURE.md NR-6): a Federation Hub orders its member gateways by the
// automatic-cluster summaries they advertise (federation_shards.go), so a request goes first to a member that has a
// shard of the request's trust class with a free place.
//
// When it applies: on a hub whose own GATEWAY_AUTO_CLUSTERS is engine or total (only then does it negotiate shards_v1,
// so only then do members send the summaries). Off otherwise: no behaviour change.
//
// Order, inside each tier and among member entries only:
//
//	0  the member reports a shard family of the request's trust class (public for public requests, private for
//	   trusted/private ones: trustClass) with at least one free place
//	1  it reports such a family, but every shard of it is full
//	2  no summary, or only families of the other class
//
// It runs before project placement (federation_hub_place.go preferPlaced), so a project's placed members still come
// first; shard order decides among the rest and among the placed members' fallbacks.
//
// Inputs: the hub's own validated member state (parseShardAdverts already refused malformed or oversized records).
// Security controls:
//   - Ordering only (NIST AC-4, SC-5): applied after the planner's trust, licence and capacity filters; it never adds
//     or removes a candidate, never moves one across tiers, never moves the hub's own nodes; a member's summary can
//     at most move it ahead of other members of the same tier (the same reach as its reported free slots today).
//   - Untrusted member numbers (CWE-20): only the already-bounded free count and the allow-listed trust class are read.
//   - No new state and no data leaves the hub (data minimisation, NIST AC-21).
// Dependencies: standard library only.

import (
	"sort"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/federation"
)

// hubShardRank returns the 0/1/2 rank above for one member's summaries and trust class class (forwarded to internal/federation).
var hubShardRank = federation.HubShardRank

// preferMemberShards reorders the member entries of cands inside each tier by hubShardRank. The hub's own nodes keep
// their positions. Returns a new slice; cands is not changed.
func (h *fedHub) preferMemberShards(need Trust, cands []*Node) []*Node {
	if h == nil || !h.g.Cfg.Fabric.autoClustersOn() {
		return cands
	}
	class := trustClass(need)
	ranks := map[string]int{}
	h.mu.Lock()
	for _, c := range cands {
		if c.fedMember == "" {
			continue
		}
		if _, done := ranks[c.fedMember]; done {
			continue
		}
		r := 2
		if l := h.links[c.fedMember]; l != nil && l.capacity != nil {
			r = hubShardRank(l.capacity.shards, class)
		}
		ranks[c.fedMember] = r
	}
	h.mu.Unlock()
	if len(ranks) < 2 {
		return cands
	}
	out := append([]*Node(nil), cands...)
	for i := 0; i < len(out); {
		j := i + 1
		for j < len(out) && out[j].Cluster == out[i].Cluster {
			j++
		}
		var slots []int
		for k := i; k < j; k++ {
			if out[k].fedMember != "" {
				slots = append(slots, k)
			}
		}
		if len(slots) > 1 {
			mem := make([]*Node, len(slots))
			for k, s := range slots {
				mem[k] = out[s]
			}
			sort.SliceStable(mem, func(a, b int) bool { return ranks[mem[a].fedMember] < ranks[mem[b].fedMember] })
			for k, s := range slots {
				out[s] = mem[k]
			}
		}
		i = j
	}
	return out
}
