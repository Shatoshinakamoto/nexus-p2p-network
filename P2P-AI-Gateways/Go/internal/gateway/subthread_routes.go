// =============================================================================
// File: P2P-AI-Gateways/Go/internal/gateway/subthread_routes.go
// Purpose: Opt-in tenant-isolated HTTP routes for P2P-ORCH-01..07 (U17):
//            - POST /v1/p2p/orchestrator/board/messages
//            - GET  /v1/p2p/orchestrator/board/messages?parent_thread_id=...
//            - POST /v1/p2p/orchestrator/board/reconcile
//            - POST /v1/p2p/orchestrator/deltas/verify
//
// Security controls:
//   - Opt-in / deny-by-default: returns 404 orchestrator_board_off unless
//     GATEWAY_ORCHESTRATOR_BOARD=1|true|on (checked AFTER g.auth so unauth
//     callers never probe feature state, CWE-200 / CWE-862).
//   - Tenant isolation (CWE-639): one SubthreadBoard per authenticated key ID
//     (tenant A cannot read, post to, or reconcile tenant B's board).
//   - CWE-20 / CWE-345 / CWE-400: 64 KiB strict JSON body cap, bounded tenant
//     count (64), bounded messages per parent thread (256), bounded reconciliation
//     results (128), bounded deltas (64, <= 64 KiB payload each), and Ed25519
//     verification via VerifyOrchestratorDelta / AggregateValidDeltas.
// =============================================================================

package gateway

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync"
)

const (
	orchBoardEnvFlag       = "GATEWAY_ORCHESTRATOR_BOARD"
	orchMaxBodyBytes       = 64 << 10
	orchMaxTenants         = 64
	orchMaxMsgsPerParent   = 256
	orchMaxReconcileItems  = 128
	orchMaxDeltas          = 64
	orchMaxDeltaPayloadLen = 64 << 10
)

type orchBoardRegistry struct {
	mu     sync.Mutex
	boards map[string]*SubthreadBoard
}

var globalOrchBoards = &orchBoardRegistry{
	boards: make(map[string]*SubthreadBoard),
}

func orchBoardEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(orchBoardEnvFlag))) {
	case "1", "true", "on":
		return true
	default:
		return false
	}
}

func (r *orchBoardRegistry) forTenant(tenantID string) (*SubthreadBoard, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if b, ok := r.boards[tenantID]; ok {
		return b, true
	}
	if len(r.boards) >= orchMaxTenants {
		return nil, false
	}
	b := NewSubthreadBoard()
	r.boards[tenantID] = b
	return b, true
}

func (g *Gateway) subthreadOrchRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	switch r.URL.Path {
	case "/v1/p2p/orchestrator/board/messages",
		"/v1/p2p/orchestrator/board/reconcile",
		"/v1/p2p/orchestrator/deltas/verify":
	default:
		return false, nil
	}

	k, e := g.auth(ip, r, false)
	if e != nil {
		return true, e
	}
	if !orchBoardEnabled() {
		return true, newErr(404, "orchestrator board is off (GATEWAY_ORCHESTRATOR_BOARD)", "orchestrator_board_off")
	}
	tenantID := k.ID
	if tenantID == "" {
		return true, newErr(401, "missing tenant key", "unauthorized")
	}

	switch r.URL.Path {
	case "/v1/p2p/orchestrator/board/messages":
		return true, g.handleOrchBoardMessages(w, r, tenantID)
	case "/v1/p2p/orchestrator/board/reconcile":
		return true, g.handleOrchBoardReconcile(w, r, tenantID)
	default:
		return true, g.handleOrchDeltasVerify(w, r)
	}
}

func (g *Gateway) handleOrchBoardMessages(w http.ResponseWriter, r *http.Request, tenantID string) *apiErr {
	board, allowed := globalOrchBoards.forTenant(tenantID)
	if !allowed {
		return newErr(429, "orchestrator board tenant limit reached", "rate_limited")
	}
	switch r.Method {
	case http.MethodPost:
		body, e := g.readBodyLimit(w, r, orchMaxBodyBytes)
		if e != nil {
			return e
		}
		raw, err := json.Marshal(body)
		if err != nil {
			return newErr(400, "invalid message json", "bad_request")
		}
		var msg SubthreadMessage
		if err := json.Unmarshal(raw, &msg); err != nil {
			return newErr(400, "invalid subthread message", "bad_request")
		}
		if len(board.MessagesForParent(msg.ParentThreadID)) >= orchMaxMsgsPerParent {
			return newErr(429, "parent thread message cap reached", "rate_limited")
		}
		if err := board.PostMessage(msg); err != nil {
			return newErr(400, err.Error(), "bad_request")
		}
		return ok(w, Map{"ok": true, "parent_thread_id": msg.ParentThreadID, "count": len(board.MessagesForParent(msg.ParentThreadID))})

	case http.MethodGet:
		parentID := strings.TrimSpace(r.URL.Query().Get("parent_thread_id"))
		if parentID == "" || len(parentID) > 128 {
			return newErr(400, "parent_thread_id query param required", "bad_request")
		}
		msgs := board.MessagesForParent(parentID)
		return ok(w, Map{"parent_thread_id": parentID, "messages": msgs})

	default:
		return newErr(405, "method not allowed", "method_not_allowed")
	}
}

type orchReconcileRequest struct {
	Results []SubthreadDispatchResult `json:"results"`
	Request *SubthreadJobRequest      `json:"request,omitempty"`
	Peers   []PeerCandidate           `json:"peers,omitempty"`
}

func (g *Gateway) handleOrchBoardReconcile(w http.ResponseWriter, r *http.Request, tenantID string) *apiErr {
	if r.Method != http.MethodPost {
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	if _, allowed := globalOrchBoards.forTenant(tenantID); !allowed {
		return newErr(429, "orchestrator board tenant limit reached", "rate_limited")
	}
	body, e := g.readBodyLimit(w, r, orchMaxBodyBytes)
	if e != nil {
		return e
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return newErr(400, "invalid reconcile json", "bad_request")
	}
	var req orchReconcileRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return newErr(400, "invalid reconcile request", "bad_request")
	}
	if len(req.Results) > orchMaxReconcileItems || len(req.Peers) > orchMaxReconcileItems {
		return newErr(400, "results or peers exceed cap", "bad_request")
	}
	var selected *PeerCandidate
	if req.Request != nil {
		pick, err := SelectSubthreadPeer(*req.Request, req.Peers)
		if err != nil {
			return newErr(400, err.Error(), "bad_request")
		}
		selected = &pick
	}
	report := ReconcileSubthreads(req.Results)
	out := Map{"ok": true, "report": report}
	if selected != nil {
		out["selected_peer"] = selected
	}
	return ok(w, out)
}

type orchDeltaEnvelope struct {
	Delta      OrchestratorDelta `json:"delta"`
	PayloadB64 string            `json:"payload_b64"`
}

type orchDeltaVerifyRequest struct {
	Deltas       []orchDeltaEnvelope `json:"deltas"`
	TrustedPeers map[string]string   `json:"trusted_peers"`
}

func (g *Gateway) handleOrchDeltasVerify(w http.ResponseWriter, r *http.Request) *apiErr {
	if r.Method != http.MethodPost {
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	body, e := g.readBodyLimit(w, r, orchMaxBodyBytes)
	if e != nil {
		return e
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return newErr(400, "invalid delta verify json", "bad_request")
	}
	var req orchDeltaVerifyRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return newErr(400, "invalid delta verify request", "bad_request")
	}
	if len(req.Deltas) == 0 || len(req.Deltas) > orchMaxDeltas {
		return newErr(400, "deltas must contain 1..64 items", "bad_request")
	}
	trusted := make(map[string]ed25519.PublicKey, len(req.TrustedPeers))
	for peerID, pubHex := range req.TrustedPeers {
		pubBytes, err := hex.DecodeString(strings.TrimSpace(pubHex))
		if err != nil || len(pubBytes) != ed25519.PublicKeySize {
			return newErr(400, "trusted_peers values must be 32-byte Ed25519 hex keys", "bad_request")
		}
		trusted[peerID] = ed25519.PublicKey(pubBytes)
	}
	deltas := make([]OrchestratorDelta, 0, len(req.Deltas))
	payloads := make(map[string][]byte, len(req.Deltas))
	for _, env := range req.Deltas {
		var payload []byte
		if strings.TrimSpace(env.PayloadB64) != "" {
			decoded, err := base64.StdEncoding.DecodeString(env.PayloadB64)
			if err != nil || len(decoded) > orchMaxDeltaPayloadLen {
				return newErr(400, "invalid or oversized payload_b64", "bad_request")
			}
			payload = decoded
		}
		deltas = append(deltas, env.Delta)
		payloads[env.Delta.DeltaID] = payload
	}
	accepted, rejected := AggregateValidDeltas(deltas, payloads, trusted)
	return ok(w, Map{
		"ok":       true,
		"accepted": accepted,
		"rejected": rejected,
	})
}
