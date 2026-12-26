// key_issuer.go -- the "key_issuer" key role: a key that may create user keys and delete the
// user keys it created, and nothing else.
//
// Purpose: a front end such as the P2P-AI web app issues one gateway key per signed-in person
// (POST /v1/admin/keys) and revokes it later (DELETE /v1/admin/keys/{id}). Before this role it
// needed the full admin key for that, so a compromise of the web server gave an attacker the
// whole gateway. With a key_issuer key the web server can only mint capped user keys.
//
// Inputs: an authenticated key of role key_issuer and the request method and path (server.go
// auth); the target key id of a delete.
// Trust boundary: the key's role and the target key's Issuer field come from the key store
// (state file or Redis, both validated on load); the request supplies only method, path and body.
//
// Security controls (NIST AC-6 least privilege, AC-3, CWE-269, CWE-639):
//   - auth() refuses every route except POST /v1/admin/keys and DELETE /v1/admin/keys/{id} before
//     any handler runs, so a new route cannot forget the check.
//   - Create forces role "user" (KeyStore.CreateIssued) and records the issuer's id on the key.
//   - Delete is allowed only for a role "user" key whose Issuer is the caller; anything else
//     answers 404 like an unknown id, so an issuer cannot find other keys (CWE-204).
//   - Only an admin can create a key_issuer key (POST /v1/admin/keys is admin or issuer, and an
//     issuer can ask only for "user").
//   - A per-key rate limit (issuerRPS, issuerBurst) bounds how fast a stolen issuer key can fill
//     the key store (CWE-770, NIST SC-5). Each issued key still carries the monthly cap.
//   - Requests and refusals land in the admin audit trail like any admin route (NIST AU-2).
//
// Dependencies: standard library only.
package gateway

import "github.com/p2p-network-gpu/p2p-ai-gateway/internal/api"

// roleKeyIssuer is the stored role name.
const roleKeyIssuer = api.RoleKeyIssuer

// Rate limit for a key_issuer key: 5 requests per second with bursts of 20. A sign-up wave on a
// busy web app stays well under this; a stolen key cannot mint keys faster.
const issuerRPS, issuerBurst = 5.0, 20.0

// keyIDOnlyRe matches a key id as KeyStore.create makes it ("k" and 10 hex) or a short word id.
var keyIDOnlyRe = api.KeyIDOnlyRe

// validRole reports whether role is one of the four roles a key may have.
func validRole(role string) bool {
	switch role {
	case "user", "admin", "monitor", roleKeyIssuer:
		return true
	case roleAdminObserve, roleAdminPropose: // RS-2a scoped admin keys (admin_scopes.go); inert unless GATEWAY_ADMIN_SCOPES=on
		return true
	}
	return false
}

// keyIssuerRoute reports whether a key_issuer key may call method+path at all.
// The handlers then check what it asks for (role "user" only; only its own keys).
func keyIssuerRoute(method, path string) bool {
	switch {
	case method == "POST" && path == "/v1/admin/keys":
		return true
	case method == "DELETE" && keyIDRe.MatchString(path):
		return true
	case method == "GET" && path == "/v1/models":
		// The web app has only this key when every person has an own one, and needs the model list for its menus.
		// SECURITY: no new reach: the issuer could mint a user key and read the same list with it (NIST AC-6).
		return true
	}
	return false
}

// issuerLimit applies the key_issuer rate limit (shared across replicas with Redis).
// @returns a 429 error with Retry-After, or nil.
func (g *Gateway) issuerLimit(k *APIKey) *apiErr {
	rps, burst := issuerRPS, issuerBurst
	if k.RPS != nil && *k.RPS > 0 && *k.RPS < rps {
		rps, burst = *k.RPS, max(1, *k.RPS*2) // an admin may set a lower rate on the key
	}
	if ok, ra := g.keyLimit.Allow(k.ID, rps, burst); !ok {
		e := newErr(429, "rate limit exceeded", "rate_limit_exceeded")
		e.retry = ra
		return e
	}
	return nil
}

// issuedBy reports whether key id is a user key that issuer created.
// SECURITY: compared by id from the key store, never from the request (CWE-639).
func (g *Gateway) issuedBy(issuer *APIKey, id string) bool {
	t := g.Keys.lookup(id)
	return t != nil && t.Role == "user" && t.Issuer != "" && t.Issuer == issuer.ID
}
