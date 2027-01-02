// =============================================================================
// File: P2P-AI-Gateways/Go/internal/gateway/batch51_api.go
// Purpose: Authenticated HTTP routes for batch51:
//   - POST /v1/openlife/recompute-grant
//   - POST /v1/littlebit/estimate-budget
// Security: CWE-306 / CWE-862 (g.auth), CWE-20 / CWE-400 (64 KiB strict JSON).
// =============================================================================

package gateway

import (
	"errors"
	"net/http"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/littlebit"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/openlife"
)

func (g *Gateway) batch51Route(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	p := r.URL.Path
	switch p {
	case "/v1/openlife/recompute-grant", "/v1/littlebit/estimate-budget":
	default:
		return false, nil
	}

	if _, e := g.auth(ip, r, false); e != nil {
		return true, e
	}
	if r.Method != http.MethodPost {
		return true, newErr(405, "method not allowed", "method_not_allowed")
	}

	switch p {
	case "/v1/openlife/recompute-grant":
		var req openlife.RecomputeGrantRequest
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		eff := openlife.RecomputeEffectiveGrant(req)
		return true, ok(w, Map{"ok": true, "effective_grant": eff})

	default: // /v1/littlebit/estimate-budget
		var req littlebit.EstimateRequest
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		res, err := littlebit.EstimateBudget(req)
		if err != nil {
			if errors.Is(err, littlebit.ErrResearchOnlyBlocked) {
				return true, newErr(422, err.Error(), "research_only_blocked")
			}
			return true, newErr(400, err.Error(), "bad_request")
		}
		return true, ok(w, Map{"ok": true, "estimate": res})
	}
}
