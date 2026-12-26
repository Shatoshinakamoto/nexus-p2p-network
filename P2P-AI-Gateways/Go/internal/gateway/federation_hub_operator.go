// federation_hub_operator.go - NR-18 follow-up (docs/features/operator-identity-and-limits.md section 4.2): open
// federation hubs can require a signed-in person behind every member gateway that joins without a token, and cap how
// many member gateways one person runs there.
//
// Purpose: GATEWAY_FEDERATION_HUB_OPEN lets any gateway join a hub at public trust, capped only by a total
// (GATEWAY_FEDERATION_HUB_OPEN_MAX). One person could fill every open place. With GATEWAY_FEDERATION_HUB_OPERATOR=on an
// open hello must carry X-P2P-Operator: a universal-account access token (ADR-030) with scope "operate" for the hub's
// audience. The hub checks the token offline against pinned account-service keys and counts members per person (the
// token's pairwise subject), at most GATEWAY_FEDERATION_HUB_OPERATOR_MAX each. Members that join with an enrollment
// token are not affected: the hub operator already vouched for them.
//
// Member side: GATEWAY_FEDERATION_OPERATOR=on (only with GATEWAY_FEDERATION_OPEN) sends that header on every hello. The
// token comes from the same operator sign-in as discovery publishing (GATEWAY_DISCOVERY_OPERATOR_ISSUER, _CLIENT and
// _REFRESH_FILE, filled by the desktop app's "Sign this gateway in"), asked for with GATEWAY_FEDERATION_OPERATOR_AUDIENCE.
// One signer serves both, so the rotating refresh token has one writer.
//
// Settings:
//
//	hub:    GATEWAY_FEDERATION_HUB_OPERATOR           off | on (needs GATEWAY_FEDERATION_HUB=on and _HUB_OPEN)
//	        GATEWAY_FEDERATION_HUB_OPERATOR_ISSUER    the account service's issuer URL (https), compared exactly
//	        GATEWAY_FEDERATION_HUB_OPERATOR_AUDIENCE  the audience members ask for (for example p2p-ai-hub)
//	        GATEWAY_FEDERATION_HUB_OPERATOR_KEYS      1-8 comma-separated base64url Ed25519 keys (x of /v1/keys)
//	        GATEWAY_FEDERATION_HUB_OPERATOR_MAX       member gateways per person, 1-100, default 3
//	member: GATEWAY_FEDERATION_OPERATOR               off | on (needs GATEWAY_FEDERATION_OPEN)
//	        GATEWAY_FEDERATION_OPERATOR_AUDIENCE      the hub's audience
//
// Inputs / trust boundaries: the X-P2P-Operator header of an unauthenticated hello (attacker-controlled until its
// signature checks), the pinned keys (operator configuration). Outputs: the member record's operator field (a pairwise
// pseudonym, never the account id or e-mail) and fixed refusal codes.
//
// Security controls:
//   - Authentication: EdDSA signature against pinned keys before any claim is read; exact issuer and audience; at most
//     10-minute lifetime; scope "operate" required (accounts.Verify; CWE-287, CWE-347, ASVS V3.5, NIST IA-2).
//   - Replay: each token id (jti) is accepted once until it expires. The seen-list is bounded and REFUSES new hellos
//     when full instead of forgetting ids (ADR-053: evict or refuse, never clear; CWE-294, CWE-770).
//   - Abuse limit: per-person member cap counted on the hub's own records, re-checked under the lock in auth
//     (CWE-770, CWE-367). A member key bound to one person cannot be taken over by another (CWE-639).
//   - Fail closed: on with no header, a bad token or a full seen-list, the open hello is refused (CWE-636).
//   - Privacy: the token is never logged or stored; only the pairwise subject is kept (CWE-532, NIST SC-28).
//   - Failed tokens count towards the per-address lockout like a bad enrollment token (CWE-307).
//
// Dependencies: Go standard library and the internal accounts package (token format and verification).
package gateway

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/accounts"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/federation"
)

const (
	// hubOperatorMaxKeys bounds the pinned account-service keys (one service, room for rotation).
	hubOperatorMaxKeys = federation.HubOperatorMaxKeys
	// hubOperatorMaxSeen bounds the replay list; tokens live at most 10 minutes, so this allows ~7 hellos a second.
	hubOperatorMaxSeen = federation.HubOperatorMaxSeen
	// hubOperatorDefaultMax is the default member gateways per person.
	hubOperatorDefaultMax = federation.HubOperatorDefaultMax
)

// hubOperatorConfigFromEnv reads the hub and member settings of this file. g is ConfigFromEnv's GATEWAY_ getter.
func hubOperatorConfigFromEnv(c *Config, g func(key, def string) string, num func(key string, def float64) float64) {
	c.FederationHubOperator = strings.ToLower(strings.TrimSpace(g("FEDERATION_HUB_OPERATOR", "off")))
	c.FederationHubOperatorIssuer = strings.TrimSpace(g("FEDERATION_HUB_OPERATOR_ISSUER", ""))
	c.FederationHubOperatorAudience = strings.TrimSpace(g("FEDERATION_HUB_OPERATOR_AUDIENCE", ""))
	c.FederationHubOperatorKeys = splitList(g("FEDERATION_HUB_OPERATOR_KEYS", ""))
	c.FederationHubOperatorMax = int(num("FEDERATION_HUB_OPERATOR_MAX", hubOperatorDefaultMax))
	c.FederationOperator = strings.ToLower(strings.TrimSpace(g("FEDERATION_OPERATOR", "off")))
	c.FederationOperatorAudience = strings.TrimSpace(g("FEDERATION_OPERATOR_AUDIENCE", ""))
}

// validHubOperatorConfig checks both sides' settings (CWE-20). Unknown modes and missing pieces stop start-up.
func validHubOperatorConfig(c *Config) error {
	switch c.FederationHubOperator {
	case "", "off":
	case "on":
		if c.FederationHub != "on" || !c.FederationHubOpen {
			return errors.New("GATEWAY_FEDERATION_HUB_OPERATOR=on needs GATEWAY_FEDERATION_HUB=on and GATEWAY_FEDERATION_HUB_OPEN=true")
		}
		if !httpsIssuer(c.FederationHubOperatorIssuer) {
			return errors.New("GATEWAY_FEDERATION_HUB_OPERATOR_ISSUER must be the account service's https issuer URL")
		}
		if !operatorAudienceRe.MatchString(c.FederationHubOperatorAudience) {
			return errors.New("GATEWAY_FEDERATION_HUB_OPERATOR_AUDIENCE must be 3-128 characters of a-z 0-9 . _ : -")
		}
		// SECURITY: the hub's audience must not be the issuer itself: the account service never issues operate tokens
		// for its own audience, and an account-API token must never open a hub (CWE-345).
		if strings.TrimRight(c.FederationHubOperatorAudience, "/") == strings.TrimRight(c.FederationHubOperatorIssuer, "/") {
			return errors.New("GATEWAY_FEDERATION_HUB_OPERATOR_AUDIENCE must differ from the issuer")
		}
		if _, err := parseHubOperatorKeys(c.FederationHubOperatorKeys); err != nil {
			return err
		}
		if c.FederationHubOperatorMax < 1 || c.FederationHubOperatorMax > 100 {
			return errors.New("GATEWAY_FEDERATION_HUB_OPERATOR_MAX must be 1-100")
		}
	default:
		return errors.New("GATEWAY_FEDERATION_HUB_OPERATOR must be off or on")
	}
	switch c.FederationOperator {
	case "", "off":
		return nil
	case "on":
	default:
		return errors.New("GATEWAY_FEDERATION_OPERATOR must be off or on")
	}
	if c.Federation != "on" || !c.FederationOpen {
		return errors.New("GATEWAY_FEDERATION_OPERATOR=on needs GATEWAY_FEDERATION=on and GATEWAY_FEDERATION_OPEN=true")
	}
	if !operatorAudienceRe.MatchString(c.FederationOperatorAudience) {
		return errors.New("GATEWAY_FEDERATION_OPERATOR_AUDIENCE must be 3-128 characters of a-z 0-9 . _ : -")
	}
	// The member uses the same sign-in as discovery publishing.
	return validOperatorAccount(c, "GATEWAY_FEDERATION_OPERATOR=on")
}

// httpsIssuer reports whether s is an https URL with a host and no user info, query or fragment (CWE-319, CWE-918).
func httpsIssuer(s string) bool { return federation.HTTPSIssuer(s) }

// parseHubOperatorKeys turns the pinned base64url keys into the kid map accounts.Verify takes.
func parseHubOperatorKeys(list []string) (map[string]ed25519.PublicKey, error) {
	if len(list) < 1 || len(list) > hubOperatorMaxKeys {
		return nil, errors.New("GATEWAY_FEDERATION_HUB_OPERATOR_KEYS must list 1-8 keys")
	}
	out := map[string]ed25519.PublicKey{}
	for _, k := range list {
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(k), "="))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, errors.New("GATEWAY_FEDERATION_HUB_OPERATOR_KEYS: each key must be 32 bytes, base64url (the x value of the issuer's /v1/keys)")
		}
		pub := ed25519.PublicKey(raw)
		out[accounts.KeyIDOf(pub)] = pub
	}
	return out, nil
}

// hubOperatorGate checks operator tokens on open hellos. nil when GATEWAY_FEDERATION_HUB_OPERATOR is off.
type hubOperatorGate struct {
	issuer, audience string
	keys             map[string]ed25519.PublicKey
	max              int
	mu               sync.Mutex
	seen             *federation.OperatorSeen
}

// newHubOperatorGate returns nil when the setting is off; the config was already validated.
func newHubOperatorGate(c *Config) (*hubOperatorGate, error) {
	if c.FederationHubOperator != "on" {
		return nil, nil
	}
	keys, err := parseHubOperatorKeys(c.FederationHubOperatorKeys)
	if err != nil {
		return nil, err
	}
	return &hubOperatorGate{issuer: c.FederationHubOperatorIssuer, audience: c.FederationHubOperatorAudience, keys: keys,
		max: c.FederationHubOperatorMax, seen: federation.NewOperatorSeen(hubOperatorMaxSeen)}, nil
}

// check verifies the X-P2P-Operator header of an open hello and spends its token id.
//
// Returns the person's pairwise subject, or a refusal: 401 operator_required (no header), 401 unauthenticated (bad
// token; counted towards the address lockout by the caller), 401 replay (already used), 503 registry_full (seen-list
// full). Errors never echo the token (CWE-209, CWE-532).
func (o *hubOperatorGate) check(r *http.Request, now time.Time) (string, *apiErr, bool) {
	tok := strings.TrimSpace(r.Header.Get("X-P2P-Operator"))
	if tok == "" {
		return "", newErr(401, "this hub needs a signed-in operator (X-P2P-Operator) for open joining", "operator_required"), false
	}
	c, err := accounts.Verify(tok, o.keys, o.issuer, o.audience, now)
	// SECURITY: scope "operate" only; a chat or account token for the same audience never opens the hub (NIST AC-6).
	if err != nil || !c.HasScope(accounts.OperateScope) || len(c.Sub) > 128 || len(c.Jti) > 128 {
		return "", newErr(401, "invalid operator token", "unauthenticated"), true
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	replay, full := o.seen.Claim(c.Jti, c.Exp, now.Unix())
	if replay {
		// SECURITY: one hello per token (CWE-294). Counted as a failure: only a copied token is ever sent twice.
		return "", newErr(401, "operator token already used", "unauthenticated"), true
	}
	if full {
		// SECURITY: refuse rather than forget unexpired ids, so a flood cannot reopen replay (ADR-053, CWE-770).
		e := newErr(503, "too many operator sign-ins right now", "registry_full")
		e.retry = 60
		return "", e, false
	}
	return c.Sub, nil, false
}

// operatorCountLocked counts members bound to sub that are not revoked. Caller holds h.mu.
func (h *fedHub) operatorCountLocked(sub string) int {
	n := 0
	for _, m := range h.members {
		if m.Operator == sub && m.Status != "revoked" {
			n++
		}
	}
	return n
}

// operatorAllowedLocked applies the per-person rules to a hello or auth for member mid by person sub. Caller holds
// h.mu. A member already bound to someone else is refused (CWE-639); a new binding needs a free place in the
// person's cap (CWE-770).
func (h *fedHub) operatorAllowedLocked(mid, sub string) *apiErr {
	rec, known := h.members[mid]
	if known && rec.Operator == sub {
		return nil
	}
	if known && rec.Operator != "" {
		return newErr(403, "this member gateway belongs to another operator", "permission_denied")
	}
	if h.operatorCountLocked(sub) >= h.op.max {
		return newErr(403, "this operator already runs the most member gateways this hub allows", "operator_limit")
	}
	return nil
}

// sharedOperatorSigner returns the one operator signer of this gateway (discovery publishing and federation hellos
// share the rotating refresh token, so they must share its writer), or nil when neither uses it.
func (g *Gateway) sharedOperatorSigner() *operatorSigner {
	g.opOnce.Do(func() {
		if g.Cfg.DiscoveryOperator != "on" && g.Cfg.FederationOperator != "on" {
			return
		}
		g.opSigner = &operatorSigner{cfg: &g.Cfg, client: &http.Client{
			Timeout: 10 * time.Second,
			// SECURITY: never follow a redirect: the refresh token goes to the issuer only (CWE-918, CWE-601).
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}}
	})
	return g.opSigner
}
