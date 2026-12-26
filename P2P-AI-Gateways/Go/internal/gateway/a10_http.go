// a10_http.go - A10.2/A10.4/A10.6/A10.7: Opt-in HTTP surface for the decentralized service
// marketplace catalog, signed provider capacity adverts/reservations, immutable relay deploy previews,
// and signed usage receipts. Off by default (GATEWAY_A10_MARKETPLACE=false); authenticates BEFORE
// revealing whether the feature is on (CWE-200, CWE-306, NIST AC-3/CM-7). The tenant of every request is derived from
// the API key that made it; a tenant_id in a body can only confirm it, never choose another (CWE-639, OWASP API1).
package gateway

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"
)

const a10MaxBodyBytes = 64 << 10

type a10ReleaseRequest struct {
	ReservationID string `json:"reservation_id"`
}

type a10RollbackRequest struct {
	TenantID     string `json:"tenant_id"`
	ProjectID    string `json:"project_id"`
	DeploymentID string `json:"deployment_id"`
}

// a10TenantOf names the tenant of an API key. The name is a hash, so it fits every id format and preview addresses,
// which strangers see, do not show the key's id (CWE-200).
func a10TenantOf(k *APIKey) string {
	sum := sha256.Sum256([]byte("NEXUS-A10-TENANT-v1\x00" + k.ID))
	return "t-" + hex.EncodeToString(sum[:16])
}

// a10CheckTenant accepts a body's tenant_id when it is empty or the caller's own.
func a10CheckTenant(stated, tenant string) *apiErr {
	if stated != "" && stated != tenant {
		return newErr(403, "tenant_id is not the tenant of this API key; leave it out", "tenant_mismatch")
	}
	return nil
}

// a10MarketplaceRoute serves the opt-in A-10 marketplace & provider-economy endpoints.
func (g *Gateway) a10MarketplaceRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	p := r.URL.Path
	switch p {
	case "/v1/p2p/marketplace/catalog",
		"/v1/p2p/capacity/offers",
		"/v1/p2p/capacity/reserve",
		"/v1/p2p/capacity/release",
		"/v1/p2p/deploy-previews",
		"/v1/p2p/deploy-previews/rollback",
		"/v1/p2p/usage-receipts":
	default:
		return false, nil
	}
	// SECURITY: authenticate before revealing feature state (CWE-200, deny by default).
	key, e := g.auth(ip, r, false)
	if e != nil {
		return true, e
	}
	if g.a10Cap == nil || g.a10Deploys == nil || g.a10Receipts == nil {
		return true, newErr(404, "A-10 marketplace is off on this gateway (GATEWAY_A10_MARKETPLACE)", "a10_marketplace_off")
	}
	now := time.Now().Unix()
	tenant := a10TenantOf(key)

	switch p {
	case "/v1/p2p/marketplace/catalog":
		if r.Method != http.MethodGet {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		return true, ok(w, map[string]any{"services": ListMarketplaceCatalog(), "tenant_id": tenant})

	case "/v1/p2p/capacity/offers":
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var ad SignedProviderCapacityAdvert
		if e := decodeStrictA10Body(g, w, r, &ad); e != nil {
			return true, e
		}
		if err := g.a10Cap.Register(ad, now); err != nil {
			return true, newErr(400, err.Error(), "bad_capacity_advert")
		}
		return true, ok(w, map[string]any{"ok": true, "provider_id": ad.Offer.ProviderID})

	case "/v1/p2p/capacity/reserve":
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var req ProviderReservationRequest
		if e := decodeStrictA10Body(g, w, r, &req); e != nil {
			return true, e
		}
		dec, expires, err := g.a10Cap.Reserve(tenant, req, now)
		if err != nil {
			return true, newErr(409, err.Error(), "capacity_refused")
		}
		return true, ok(w, map[string]any{"ok": true, "reachability": dec, "expires_at": expires})

	case "/v1/p2p/capacity/release":
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var req a10ReleaseRequest
		if e := decodeStrictA10Body(g, w, r, &req); e != nil {
			return true, e
		}
		if err := g.a10Cap.Release(tenant, req.ReservationID, now); err != nil {
			return true, newErr(404, err.Error(), "reservation_unknown")
		}
		return true, ok(w, map[string]any{"ok": true})

	case "/v1/p2p/deploy-previews":
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var spec DeployArtifactSpec
		if e := decodeStrictA10Body(g, w, r, &spec); e != nil {
			return true, e
		}
		if e := a10CheckTenant(spec.TenantID, tenant); e != nil {
			return true, e
		}
		spec.TenantID = tenant // SECURITY: from the key, not from the body (CWE-639)
		rec, err := g.a10Deploys.Publish(spec)
		if err != nil {
			return true, newErr(400, err.Error(), "deploy_preview_refused")
		}
		return true, ok(w, rec)

	case "/v1/p2p/deploy-previews/rollback":
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var req a10RollbackRequest
		if e := decodeStrictA10Body(g, w, r, &req); e != nil {
			return true, e
		}
		if e := a10CheckTenant(req.TenantID, tenant); e != nil {
			return true, e
		}
		rec, err := g.a10Deploys.Rollback(tenant, req.ProjectID, req.DeploymentID)
		if err != nil {
			return true, newErr(403, err.Error(), "rollback_refused")
		}
		return true, ok(w, rec)

	default: // /v1/p2p/usage-receipts
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var rcpt UsageReceipt
		if e := decodeStrictA10Body(g, w, r, &rcpt); e != nil {
			return true, e
		}
		// SECURITY: a signature proves only that some key signed. The key must be the one the provider advertises with now,
		// or anybody could write receipts in a provider's name and block its chain (CWE-345).
		if !g.a10Cap.SignedBy(rcpt.ProviderID, rcpt.PublicKeyHex, now) {
			return true, newErr(403, "the receipt is not signed by the key of a provider with a current capacity offer", "receipt_key_unknown")
		}
		stored, dup, err := g.a10Receipts.Record(rcpt)
		if err != nil {
			return true, newErr(409, err.Error(), "usage_receipt_refused")
		}
		return true, ok(w, map[string]any{"ok": true, "duplicate": dup, "digest_sha256": stored.DigestSHA256})
	}
}

func decodeStrictA10Body(g *Gateway, w http.ResponseWriter, r *http.Request, dst any) *apiErr {
	body, e := g.readBodyLimit(w, r, a10MaxBodyBytes)
	if e != nil {
		return e
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return newErr(400, "invalid JSON request", "bad_request")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return newErr(400, "invalid request fields", "bad_request")
	}
	return nil
}
