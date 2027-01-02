// =============================================================================
// File: P2P-AI-Gateways/Go/internal/gateway/peer_advcap_routes.go
// Purpose: Gateway HTTP & routing callers for internal/peeradvcap (NXH-W9-04,
//          NXH-W9-10 P2P half):
//            - POST /v1/p2p/peers/capabilities
//            - POST /v1/p2p/peers/capabilities/select
//            - POST /v1/p2p/models/umfs-looped-check
//
// Security controls:
//   - CWE-862: all endpoints require valid authenticated key (g.auth).
//   - CWE-20 / CWE-400: 64 KiB body cap, bounded advert registry
//     (peeradvcap.MaxCandidateAdverts), closed KV-quant & workload allow-lists.
//   - CWE-94: UMFS looped receipt check hard-refuses custom Python plugins.
//   - Fail-closed routing: exact-quote workloads reject non-QAT Q4_0 and lossy
//     KV helpers; Dory 2.0 loop-k pools stay strictly homogeneous.
// =============================================================================

package gateway

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/peeradvcap"
)

type peerAdvCapStore struct {
	mu      sync.RWMutex
	adverts map[string]peeradvcap.PeerCapabilityAdvert
}

var globalPeerAdvCaps = &peerAdvCapStore{
	adverts: make(map[string]peeradvcap.PeerCapabilityAdvert),
}

func (s *peerAdvCapStore) snapshot() []peeradvcap.PeerCapabilityAdvert {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]peeradvcap.PeerCapabilityAdvert, 0, len(s.adverts))
	for _, a := range s.adverts {
		out = append(out, a)
	}
	return out
}

func (g *Gateway) peerAdvCapRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	switch r.URL.Path {
	case "/v1/p2p/peers/capabilities",
		"/v1/p2p/peers/capabilities/select",
		"/v1/p2p/models/umfs-looped-check":
	default:
		return false, nil
	}

	// Keep existing GET /v1/peers/capabilities separate; POST /v1/p2p/peers/capabilities stores adverts.
	if _, e := g.auth(ip, r, false); e != nil {
		return true, e
	}
	if r.Method != http.MethodPost {
		return true, newErr(405, "method not allowed", "method_not_allowed")
	}

	body, e := g.readBodyLimit(w, r, 64<<10)
	if e != nil {
		return true, e
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return true, newErr(400, "invalid json body", "bad_request")
	}

	switch r.URL.Path {
	case "/v1/p2p/peers/capabilities":
		var adv peeradvcap.PeerCapabilityAdvert
		if err := json.Unmarshal(raw, &adv); err != nil {
			return true, newErr(400, "invalid peer capability advert", "bad_request")
		}
		if err := peeradvcap.ValidatePeerAdvert(adv); err != nil {
			return true, newErr(400, err.Error(), "bad_request")
		}
		globalPeerAdvCaps.mu.Lock()
		if _, exists := globalPeerAdvCaps.adverts[adv.PeerID]; !exists && len(globalPeerAdvCaps.adverts) >= peeradvcap.MaxCandidateAdverts {
			globalPeerAdvCaps.mu.Unlock()
			return true, newErr(507, "peer capability advert store full", "store_full")
		}
		globalPeerAdvCaps.adverts[adv.PeerID] = adv
		count := len(globalPeerAdvCaps.adverts)
		globalPeerAdvCaps.mu.Unlock()
		return true, ok(w, Map{"ok": true, "peer_id": adv.PeerID, "stored_count": count})

	case "/v1/p2p/peers/capabilities/select":
		var req struct {
			Adverts     []peeradvcap.PeerCapabilityAdvert `json:"adverts,omitempty"`
			Requirement peeradvcap.WorkloadRequirement    `json:"requirement"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return true, newErr(400, "invalid peer selection request", "bad_request")
		}
		candidates := req.Adverts
		if len(candidates) == 0 {
			candidates = globalPeerAdvCaps.snapshot()
		}
		selected, err := peeradvcap.SelectPeersForWorkload(candidates, req.Requirement)
		if err != nil {
			return true, newErr(400, err.Error(), "bad_request")
		}
		return true, ok(w, Map{"ok": true, "selected": selected, "count": len(selected)})

	default: // /v1/p2p/models/umfs-looped-check
		var receipt peeradvcap.UmfsLoopedModelReceipt
		if err := json.Unmarshal(raw, &receipt); err != nil {
			return true, newErr(400, "invalid umfs looped receipt", "bad_request")
		}
		report, err := peeradvcap.ValidateUmfsLoopedReceipt(receipt)
		if err != nil {
			return true, newErr(400, err.Error(), "bad_request")
		}
		return true, ok(w, Map{"ok": true, "allowed": report.Allowed, "warnings": report.Warnings})
	}
}

// filterNodesByAdvCap applies peeradvcap workload filtering when optional
// X-Nexus-Workload or X-Nexus-Loop-K headers are supplied on a request.
func (g *Gateway) filterNodesByAdvCap(candidates []*Node, r *http.Request) []*Node {
	if r == nil || len(candidates) == 0 {
		return candidates
	}
	wl := strings.TrimSpace(r.Header.Get("X-Nexus-Workload"))
	loopRaw := strings.TrimSpace(r.Header.Get("X-Nexus-Loop-K"))
	if wl == "" && loopRaw == "" {
		return candidates
	}
	if wl == "" {
		wl = peeradvcap.WorkloadGeneral
	}
	loopK := 0
	if loopRaw != "" {
		if parsed, err := strconv.Atoi(loopRaw); err == nil && parsed > 0 {
			loopK = parsed
		}
	}
	globalPeerAdvCaps.mu.RLock()
	adverts := make([]peeradvcap.PeerCapabilityAdvert, 0, len(candidates))
	for _, n := range candidates {
		if adv, ok := globalPeerAdvCaps.adverts[n.Name]; ok {
			adverts = append(adverts, adv)
		}
	}
	globalPeerAdvCaps.mu.RUnlock()
	if len(adverts) == 0 {
		return candidates
	}
	selected, err := peeradvcap.SelectPeersForWorkload(adverts, peeradvcap.WorkloadRequirement{
		Workload:       wl,
		RequestedLoopK: loopK,
	})
	if err != nil {
		return nil
	}
	allow := make(map[string]bool, len(selected))
	for _, a := range selected {
		allow[a.PeerID] = true
	}
	out := make([]*Node, 0, len(selected))
	for _, n := range candidates {
		if allow[n.Name] {
			out = append(out, n)
		}
	}
	return out
}
