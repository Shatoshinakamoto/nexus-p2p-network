// =============================================================================
// File: P2P-AI-Gateways/Go/internal/gateway/batch49_api.go
// Purpose: Authenticated HTTP routes for batch49 (OpenLife safety invariants,
//          StrideKV batch-sync scheduler, honest 4-bucket HorizonKV receipts,
//          and SmolSwarm async message-board protocol validator):
//   - POST /v1/openlife/evaluate
//   - POST /v1/kv/stride-plan
//   - POST /v1/kv/validate-receipt
//   - POST /v1/swarm/validate-board
// Security:
//   - CWE-306 / CWE-862: g.auth(ip, r, false) enforced before dispatch.
//   - CWE-20 / CWE-400: strict JSON body cap (64 KiB via decodeStrictJSON).
// =============================================================================

package gateway

import (
	"net/http"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/kvreceipt"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/openlife"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/smolswarm"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/stridekv"
)

type openLifeEvalReq struct {
	Config openlife.PolicyConfig    `json:"config"`
	Action openlife.AgentActionKind `json:"action"`
	Quote  *openlife.AgentHireQuote `json:"quote,omitempty"`
}

type smolSwarmValidateReq struct {
	Messages []smolswarm.Message `json:"messages"`
}

func (g *Gateway) batch49Route(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	p := r.URL.Path
	switch p {
	case "/v1/openlife/evaluate",
		"/v1/kv/stride-plan",
		"/v1/kv/validate-receipt",
		"/v1/swarm/validate-board":
	default:
		return false, nil
	}

	// SECURITY: authenticate before invoking policy/protocol evaluators (CWE-306).
	if _, e := g.auth(ip, r, false); e != nil {
		return true, e
	}
	if r.Method != http.MethodPost {
		return true, newErr(405, "method not allowed", "method_not_allowed")
	}

	switch p {
	case "/v1/openlife/evaluate":
		var req openLifeEvalReq
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		res, err := openlife.EvaluateAction(req.Config, req.Action, req.Quote, time.Now().UTC())
		if err != nil {
			return true, newErr(422, err.Error(), "invalid_openlife_policy")
		}
		return true, ok(w, Map{"ok": true, "evaluation": res})

	case "/v1/kv/stride-plan":
		var req stridekv.ScheduleRequest
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		dec, err := stridekv.PlanBatchStep(req)
		if err != nil {
			return true, newErr(400, err.Error(), "bad_request")
		}
		return true, ok(w, Map{"ok": true, "decision": dec})

	case "/v1/kv/validate-receipt":
		var req kvreceipt.Receipt
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		sum, err := kvreceipt.ValidateAndSummarize(req)
		if err != nil {
			return true, newErr(422, err.Error(), "dishonest_kv_receipt")
		}
		return true, ok(w, Map{"ok": true, "summary": sum})

	default: // /v1/swarm/validate-board
		var req smolSwarmValidateReq
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		rep, err := smolswarm.ValidateBoard(req.Messages)
		if err != nil {
			return true, newErr(422, err.Error(), "invalid_swarm_board")
		}
		return true, ok(w, Map{"ok": true, "report": rep})
	}
}
