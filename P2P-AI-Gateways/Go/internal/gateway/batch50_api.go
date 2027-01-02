// =============================================================================
// File: P2P-AI-Gateways/Go/internal/gateway/batch50_api.go
// Purpose: Authenticated HTTP routes for batch50 (NEXUS-UMFS-v1 model format
//          sidecar validator, 3-axis hardware tier/k-pool/Möbius placement, and
//          AGPL-3.0 opt-in arm's-length Heretic CLI descriptor):
//   - POST /v1/umfs/validate
//   - POST /v1/hw/evaluate-placement
//   - GET  /v1/heretic/descriptor
// Security: CWE-306 / CWE-862 (g.auth), CWE-20 / CWE-400 (64 KiB strict JSON).
// =============================================================================

package gateway

import (
	"net/http"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/heretic"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/hwtier"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/umfs"
)

func (g *Gateway) batch50Route(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	p := r.URL.Path
	switch p {
	case "/v1/umfs/validate", "/v1/hw/evaluate-placement", "/v1/heretic/descriptor":
	default:
		return false, nil
	}

	if _, e := g.auth(ip, r, false); e != nil {
		return true, e
	}

	switch p {
	case "/v1/heretic/descriptor":
		if r.Method != http.MethodGet {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		return true, ok(w, Map{"ok": true, "descriptor": heretic.DefaultDescriptor()})

	case "/v1/umfs/validate":
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var req umfs.Manifest
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		if err := umfs.Validate(req); err != nil {
			return true, newErr(422, err.Error(), "invalid_umfs_manifest")
		}
		return true, ok(w, Map{"ok": true, "schema": req.Schema, "model_id": req.ModelID})

	default: // /v1/hw/evaluate-placement
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var req hwtier.PlacementRequest
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		dec, err := hwtier.EvaluatePlacement(req)
		if err != nil {
			return true, newErr(400, err.Error(), "bad_request")
		}
		return true, ok(w, Map{"ok": true, "decision": dec})
	}
}
