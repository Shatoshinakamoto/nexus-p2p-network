package gateway

// admin_scopes.go — NR-13 / RS-2a (P2P-AI docs/brainstorm/18 section 5, the private master repository
// docs/features/admin-scopes-threat-model.md): admin keys with a narrower scope than full admin.
//
// Problem: every admin route takes the one "admin" role, so a dashboard that only reads usage, or a studio that only
// dry-runs a routing preset, needs a key that can also mint keys, approve nodes and leave the federation. RS-2a
// splits the admin plane into three scopes:
//
//	observe  role "admin_observe": GET on an allow-list of read-only admin routes (status, usage, audit, jobs, node
//	         state, fit, engine shadow, boards, routing profiles, hub read views, catalogue,
//	         config schema), plus POST /v1/admin/scheduler/explain, which only answers a question. Never keys,
//	         tokens, plans or projects.
//	propose  role "admin_propose": observe, plus the dry runs that change nothing: POST
//	         /v1/admin/routing/profiles/check and POST /v1/admin/config/validate.
//	apply    the existing role "admin": everything, unchanged.
//
// Opt-in: GATEWAY_ADMIN_SCOPES=on (default off). While off, a key with a scoped role is refused on every route
// (403), so a key created early cannot do anything until the operator switches scopes on.
//
// RS-2b (a master-signed scope grant for opted-in gateways) builds on these roles and is not part of this file.
//
// Trust boundary: the bearer key of every request on an admin path. The check runs inside Gateway.auth, before any
// handler, like the monitor and key_issuer roles, so no route can forget it.
// Security controls: deny by default with an explicit method + path allow-list (NIST AC-3, AC-6 least privilege,
// CWE-269, CWE-862); exact paths or a fixed prefix plus an allow-listed name, so "..", encoded or extra segments do
// not match (CWE-22); scoped keys never pass the full-admin check (handlers that test Role == "admin" still refuse
// them); refusals are audited by admin_observe.go like any 403 on an admin path (NIST AU-2).
// Dependencies: Go standard library only.

import (
	"net/http"
	"regexp"
	"strings"
)

const (
	roleAdminObserve = "admin_observe"
	roleAdminPropose = "admin_propose"
)

// scopedAdminRole reports whether role is one of the RS-2a scoped admin roles.
func scopedAdminRole(role string) bool { return role == roleAdminObserve || role == roleAdminPropose }

// adminScopesOn reports whether GATEWAY_ADMIN_SCOPES=on.
func (f FabricConfig) adminScopesOn() bool { return f.AdminScopes == "on" }

// observeGETPaths are the exact read-only routes an observe key may GET.
var observeGETPaths = map[string]bool{
	"/v1/status": true, "/v1/admin/usage": true, "/v1/admin/usage/history": true, "/v1/admin/usage/summary": true, "/v1/admin/audit": true,
	"/v1/admin/jobs": true, "/v1/admin/nodes/attached": true, "/v1/admin/nodes/state": true,
	"/v1/admin/fit": true, "/v1/admin/reach/stats": true, "/v1/admin/engine/shadow": true,
	"/v1/admin/fabric/boards": true, "/v1/admin/routing/profiles": true, "/v1/admin/models/catalog": true,
	"/v1/admin/config/schema": true, "/v1/admin/orchestrator/slots": true, "/v1/toolkits/stats": true,
	"/v1/admin/federation/hub": true, "/v1/admin/federation/members": true, "/v1/admin/federation/clusters": true,
	"/v1/admin/federation/placement": true,
}

// observePOSTPaths are routes that only read but take their question as a body.
var observePOSTPaths = map[string]bool{"/v1/admin/scheduler/explain": true}

// observeGETPrefixes are routes with one allow-listed name segment after the prefix (a board, a stored preset).
var observeGETPrefixes = []string{"/v1/admin/fabric/boards/", "/v1/admin/routing/profiles/"}

// scopeNameRe is the one segment allowed after an observe prefix (the board and preset name rules are narrower).
var scopeNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// proposePOSTPaths are the dry runs a propose key may POST; neither changes any state.
var proposePOSTPaths = map[string]bool{"/v1/admin/routing/profiles/check": true, "/v1/admin/config/validate": true}

// adminScopeAllows reports whether a key with role may call method + path.
func adminScopeAllows(role, method, path string) bool {
	if !scopedAdminRole(role) {
		return false
	}
	if method == http.MethodGet {
		if observeGETPaths[path] {
			return true
		}
		for _, p := range observeGETPrefixes {
			if name, ok := strings.CutPrefix(path, p); ok && scopeNameRe.MatchString(name) && name != "check" {
				return true
			}
		}
		return false
	}
	if method == http.MethodPost && observePOSTPaths[path] {
		return true
	}
	return role == roleAdminPropose && method == http.MethodPost && proposePOSTPaths[path]
}

// adminScopeCheck is the auth step for a scoped admin key: nil when allowed, otherwise a 403 that names the scope
// but never the route list (CWE-209).
func (g *Gateway) adminScopeCheck(k *APIKey, r *http.Request) *apiErr {
	if !g.Cfg.Fabric.adminScopesOn() {
		return newErr(403, "scoped admin keys are off on this gateway (GATEWAY_ADMIN_SCOPES)", "forbidden")
	}
	if !adminScopeAllows(k.Role, r.Method, r.URL.Path) {
		if k.Role == roleAdminObserve {
			return newErr(403, "an admin_observe key may only read the observe routes", "forbidden")
		}
		return newErr(403, "an admin_propose key may only read and run dry runs", "forbidden")
	}
	return nil
}
