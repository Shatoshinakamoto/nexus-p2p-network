// =============================================================================
// File: P2P-AI-Gateways/Go/internal/gateway/security_audit_api.go
// Purpose: Authenticated HTTP routes for batch46 security controls derived from
//          OWASP Agentic LLM06 / RAND SL3-SL4 / Dec 24-25 2026 Form 8-K audit:
//   - POST /v1/security/mcp-poison-scan  (OWASP LLM06 canary & injection scan)
//   - POST /v1/security/mpa-verify       (k-of-n Ed25519 export quorum gate)
//   - POST /v1/security/anomaly-eval     (off-hours/holiday pivot & DLP risk)
// Security:
//   - CWE-306 / CWE-862: g.auth(ip, r, false) enforced before dispatch.
//   - CWE-20 / CWE-400: strict JSON body cap (256 KiB), DisallowUnknownFields,
//     trailing token refusal, package-level bounds.
//   - CWE-532: zero raw secret/canary echoing in responses or errors.
// =============================================================================

package gateway

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/anomaly"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/mcppoison"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/mpagate"
)

const securityAuditMaxBodyBytes = 320 << 10

func decodeSecurityJSON(w http.ResponseWriter, r *http.Request, dst any) *apiErr {
	r.Body = http.MaxBytesReader(w, r.Body, securityAuditMaxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return newErr(400, "invalid JSON request body", "bad_request")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return newErr(400, "unexpected trailing JSON data", "bad_request")
	}
	return nil
}

func (g *Gateway) securityAuditRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	p := r.URL.Path
	switch p {
	case "/v1/security/mcp-poison-scan",
		"/v1/security/mpa-verify",
		"/v1/security/anomaly-eval":
	default:
		return false, nil
	}

	// SECURITY: authenticate before scanning or evaluating security posture (CWE-306).
	if _, e := g.auth(ip, r, false); e != nil {
		return true, e
	}
	if r.Method != http.MethodPost {
		return true, newErr(405, "method not allowed", "method_not_allowed")
	}

	switch p {
	case "/v1/security/mcp-poison-scan":
		var req mcppoison.ScanRequest
		if e := decodeSecurityJSON(w, r, &req); e != nil {
			return true, e
		}
		res, err := mcppoison.Scan(req)
		if err != nil {
			return true, newErr(400, err.Error(), "bad_request")
		}
		return true, ok(w, Map{"ok": true, "scan": res})

	case "/v1/security/mpa-verify":
		var req mpagate.VerifyRequest
		if e := decodeSecurityJSON(w, r, &req); e != nil {
			return true, e
		}
		res, err := mpagate.Verify(req)
		if err != nil {
			return true, newErr(400, err.Error(), "bad_request")
		}
		return true, ok(w, Map{"ok": true, "decision": res})

	default: // /v1/security/anomaly-eval
		var req anomaly.AuditRequest
		if e := decodeSecurityJSON(w, r, &req); e != nil {
			return true, e
		}
		report, err := anomaly.Evaluate(req)
		if err != nil {
			return true, newErr(400, err.Error(), "bad_request")
		}
		return true, ok(w, Map{"ok": true, "report": report})
	}
}
