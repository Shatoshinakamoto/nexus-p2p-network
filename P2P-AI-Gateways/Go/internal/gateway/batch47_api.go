// =============================================================================
// File: P2P-AI-Gateways/Go/internal/gateway/batch47_api.go
// Purpose: Authenticated HTTP routes for batch47 (Blood/Unison/GPU-TEE controls):
//   - GET  /v1/packs/llms-txt          (10 offline version-pinned cheatsheets)
//   - POST /v1/packs/validate-contract (static needs/fails/provide + Ed25519 sig)
//   - POST /v1/security/format-check   (non-executable model format allow-list)
//   - POST /v1/spec2proj/affected-tests(minimal changed-file validation targets)
//   - POST /v1/tee/validate-profile    (H100/B200 CC profile vs bounce-buffer trap)
// Security:
//   - CWE-306 / CWE-862: g.auth(ip, r, false) enforced before dispatch.
//   - CWE-20 / CWE-400: strict JSON body cap (64 KiB via decodeStrictJSON).
// =============================================================================

package gateway

import (
	"net/http"
	"strings"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/affectedtest"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/domainpacks"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/secscanpack"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/teecfg"
)

type packContractReq struct {
	Contract     domainpacks.CapabilityContract `json:"contract"`
	ManifestRaw  string                         `json:"manifest_raw"`
	PublicKeyHex string                         `json:"public_key_hex"`
	SignatureHex string                         `json:"signature_hex"`
}

type formatCheckReq struct {
	Filename string `json:"filename"`
}

type affectedTestsReq struct {
	Paths []string `json:"paths"`
}

func (g *Gateway) batch47Route(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	p := r.URL.Path
	switch p {
	case "/v1/packs/llms-txt",
		"/v1/packs/validate-contract",
		"/v1/security/format-check",
		"/v1/spec2proj/affected-tests",
		"/v1/tee/validate-profile":
	default:
		return false, nil
	}

	// SECURITY: authenticate before exposing pack docs or validators (CWE-306).
	if _, e := g.auth(ip, r, false); e != nil {
		return true, e
	}

	switch p {
	case "/v1/packs/llms-txt":
		if r.Method != http.MethodGet {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		packID := strings.TrimSpace(r.URL.Query().Get("pack_id"))
		if packID != "" {
			sheet, found := domainpacks.LookupLlmsSheet(packID)
			if !found {
				return true, newErr(404, "unknown pack_id", "not_found")
			}
			return true, ok(w, Map{"ok": true, "sheet": sheet})
		}
		sheets := domainpacks.LlmsSheets()
		return true, ok(w, Map{"ok": true, "count": len(sheets), "sheets": sheets})

	case "/v1/packs/validate-contract":
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var req packContractReq
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		if err := domainpacks.ValidateCapabilityContract(req.Contract); err != nil {
			return true, newErr(422, err.Error(), "invalid_contract")
		}
		sigChecked := false
		if req.SignatureHex != "" || req.PublicKeyHex != "" {
			if err := domainpacks.VerifyManifestSignature([]byte(req.ManifestRaw), req.PublicKeyHex, req.SignatureHex); err != nil {
				return true, newErr(422, err.Error(), "invalid_signature")
			}
			sigChecked = true
		}
		return true, ok(w, Map{"ok": true, "tool_id": req.Contract.ToolID, "signature_verified": sigChecked})

	case "/v1/security/format-check":
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var req formatCheckReq
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		ext, err := secscanpack.CheckModelFormatAllowList(req.Filename)
		if err != nil {
			return true, newErr(422, err.Error(), "unsafe_model_format")
		}
		return true, ok(w, Map{"ok": true, "allowed": true, "extension": ext})

	case "/v1/spec2proj/affected-tests":
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var req affectedTestsReq
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		plan, err := affectedtest.Plan(req.Paths)
		if err != nil {
			return true, newErr(400, err.Error(), "bad_request")
		}
		return true, ok(w, Map{"ok": true, "plan": plan})

	default: // /v1/tee/validate-profile
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var req teecfg.Profile
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		verdict, err := teecfg.ValidateProfile(req)
		if err != nil {
			return true, newErr(422, err.Error(), "invalid_tee_profile")
		}
		return true, ok(w, Map{"ok": true, "verdict": verdict})
	}
}
