package gateway

// federation_nested.go -- nested Federation Hubs (slice 7g): the part that needs the hub itself.
//
// The shared rules (limits, hub_path check, request chain, nested kinds) moved to internal/federation (ADR-051 R-3
// step 2, nested.go); federation_forward.go keeps the old names. Only nestedFacts remains here because it reads
// fedHub state. No behaviour change. Security controls: unchanged (CWE-835, CWE-400, CWE-20, NIST AC-4).
// Dependencies: standard library only.

// nestedFacts is what this hub reports upward as a member: the leaf gateways under it (itself
// plus the sum over its approved members with a routing entry, capped) and its depth (1 + the
// deepest such member, or 0 while it has none).
func (h *fedHub) nestedFacts() (gateways, depth int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	deepest, gateways := -1, 1
	for mid, l := range h.links {
		if h.members[mid].Status != "approved" || len(l.nodes) == 0 || l.capacity == nil {
			continue
		}
		gateways = min(hubMaxGateways, gateways+l.capacity.gateways)
		deepest = max(deepest, l.capacity.depth)
	}
	return gateways, deepest + 1
}
