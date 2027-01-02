// =============================================================================
// File: P2P-AI-Gateways/Go/internal/gateway/batch48_api.go
// Purpose: Authenticated HTTP routes for batch48 (Phase 1 Blood/FTLC opt-in
//          toolchains, Anti-Goodhart 3-loop promotion gate & Rattle contracts):
//   - GET  /v1/toolchains
//   - POST /v1/toolchains/check-release
//   - POST /v1/bench/anti-goodhart-gate
//   - POST /v1/rattle/validate-contract
// Security:
//   - CWE-306 / CWE-862: g.auth(ip, r, false) enforced before dispatch.
//   - CWE-20 / CWE-400: strict JSON body cap (64 KiB via decodeStrictJSON).
// =============================================================================

package gateway

import (
	"net/http"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/agent"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/rattlecheck"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/toolchains"
)

type toolchainCheckReq struct {
	ToolchainID string `json:"toolchain_id"`
}

func (g *Gateway) batch48Route(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	p := r.URL.Path
	switch p {
	case "/v1/toolchains",
		"/v1/toolchains/check-release",
		"/v1/bench/anti-goodhart-gate",
		"/v1/rattle/validate-contract":
	default:
		return false, nil
	}

	// SECURITY: authenticate before exposing toolchain metadata or gates (CWE-306).
	if _, e := g.auth(ip, r, false); e != nil {
		return true, e
	}

	switch p {
	case "/v1/toolchains":
		if r.Method != http.MethodGet {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		items := toolchains.Catalog()
		return true, ok(w, Map{"ok": true, "count": len(items), "toolchains": items})

	case "/v1/toolchains/check-release":
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var req toolchainCheckReq
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		verdict, err := toolchains.CheckReleaseCompiler(req.ToolchainID)
		if err != nil {
			return true, newErr(422, err.Error(), "release_compiler_blocked")
		}
		return true, ok(w, Map{"ok": true, "verdict": verdict})

	case "/v1/bench/anti-goodhart-gate":
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var req agent.AntiGoodhartRequest
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		dec, err := agent.EvaluateAntiGoodhartGate(req)
		if err != nil {
			return true, newErr(400, err.Error(), "bad_request")
		}
		return true, ok(w, Map{"ok": true, "decision": dec})

	default: // /v1/rattle/validate-contract
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var req rattlecheck.ContractSpec
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		if err := rattlecheck.ValidateSpec(req); err != nil {
			return true, newErr(422, err.Error(), "invalid_rattle_contract")
		}
		return true, ok(w, Map{"ok": true, "module_path": req.ModulePath, "function": req.Function})
	}
}
