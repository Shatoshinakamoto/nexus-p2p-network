// File: accounts_accept.go — the Go gateway accepts universal account tokens (ADR-030 phase A2a,
// docs/features/gateway-universal-accounts.md).
//
// A person signs in once at an account service (cmd/p2p-accounts, the "home"). Their app asks the
// home for a 5-minute access token whose audience is this gateway's GATEWAY_ID and sends it as the
// Bearer credential. This file checks that token and turns the account into an ordinary user key
// on this gateway, so rate limits, monthly caps, usage, model scopes, trust levels and project
// ownership work exactly as for a key an operator issued.
//
// Inputs: Bearer tokens from the internet (untrusted); GATEWAY_ACCOUNTS_* settings (operator).
// Outputs: an *APIKey (role user) or a refusal.
// Trust boundary: only homes the operator pinned in GATEWAY_ACCOUNTS_HOMES are trusted, each with its
// Ed25519 public key, plus (phase A2b) the one home the federation hub announces in an Ed25519-signed
// fed_accounts command, verified with the hub key the operator pinned (federation_hub_accounts.go).
// The same command carries revocations: tokens issued at or before a revocation are refused.
// Security controls:
//   - Off by default (GATEWAY_ACCOUNTS_ACCEPT=off), deny by default (NIST CM-7, AC-3).
//   - Token checked by accounts.Verify: Ed25519 signature first, fixed header, closed claims, issuer =
//     the pinned home, audience = exactly this gateway, 5-minute lifetime (CWE-347, CWE-294, CWE-613).
//   - A unique, non-default GATEWAY_ID is required, so a token for one gateway cannot be replayed at
//     another that kept the default id.
//   - Scopes are enforced per route; routes not listed (admin, node, federation, anything new) refuse
//     account tokens, so a new route is never opened to them by accident (least privilege, NIST AC-6,
//     CWE-862). Account keys are always role "user" (CWE-269).
//   - Each account's key secret is HMAC-SHA-256(GATEWAY_ACCOUNTS_KEY, issuer, subject): it is never
//     sent anywhere, and a stolen state file still does not reveal it (only its SHA-256 is stored).
//   - Failed tokens count toward the per-IP lockout like failed keys (CWE-307).
//
// Dependencies: internal/accounts (token format and verifier, Go standard library only).
package gateway

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/accounts"
)

// acctHome is one trusted account service.
type acctHome struct {
	issuer string
	keys   map[string]ed25519.PublicKey
}

const maxAccountHomes = 8

// acctRevokeKeep is how long a revocation is remembered: longer than the longest token lifetime that
// accounts.Verify accepts (10 minutes), so every token it covers has expired before it is forgotten.
const acctRevokeKeep = 11 * time.Minute

// maxAcctRevoked bounds the remembered revocations (CWE-770).
const maxAcctRevoked = 8192

// acctLive is what the hub told this gateway (phase A2b): the announced home and the revocations.
// Guarded by mu; read on every account request.
type acctLive struct {
	mu      sync.RWMutex
	hubHome *acctHome        // the home the hub announced, or nil
	revoked map[string]int64 // "issuer\x00subject" -> revoked at (Unix seconds)
	fullLog time.Time        // last "table full" log line (at most one a minute, CWE-779)
}

// homes returns the pinned homes followed by the hub's home (unless an operator pinned that issuer:
// the operator's own setting wins).
func (g *Gateway) accountHomes() []acctHome {
	g.acct.mu.RLock()
	hh := g.acct.hubHome
	g.acct.mu.RUnlock()
	if hh == nil {
		return g.acctHomes
	}
	for _, h := range g.acctHomes {
		if h.issuer == hh.issuer {
			return g.acctHomes
		}
	}
	return append(append(make([]acctHome, 0, len(g.acctHomes)+1), g.acctHomes...), *hh)
}

// setHubAccountHome records the home the hub announced. Returns false if the announcement
// conflicts with an operator-pinned home of the same issuer but another key (kept: the pin wins).
func (g *Gateway) setHubAccountHome(h acctHome) bool {
	for _, p := range g.acctHomes {
		if p.issuer == h.issuer {
			for kid := range h.keys {
				if _, same := p.keys[kid]; !same {
					return false
				}
			}
			return true
		}
	}
	g.acct.mu.Lock()
	changed := g.acct.hubHome == nil || g.acct.hubHome.issuer != h.issuer || !sameKeys(g.acct.hubHome.keys, h.keys)
	g.acct.hubHome = &h
	g.acct.mu.Unlock()
	if changed {
		log.Printf("gateway: account service %s announced by the federation hub", h.issuer)
	}
	return true
}

func sameKeys(a, b map[string]ed25519.PublicKey) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

// revokeAccount remembers that tokens of issuer's subject sub issued at or before at are refused.
//
// SECURITY: bounded (CWE-770). Entries older than acctRevokeKeep cover only expired tokens and are
// pruned first; if the table is still full the oldest entry goes and the event is logged, which can
// only shorten a revocation that is close to expiring anyway.
func (g *Gateway) revokeAccount(issuer, sub string, at int64, now time.Time) {
	k := issuer + "\x00" + sub
	g.acct.mu.Lock()
	defer g.acct.mu.Unlock()
	if g.acct.revoked == nil {
		g.acct.revoked = map[string]int64{}
	}
	if old, ok := g.acct.revoked[k]; ok && old >= at {
		return
	}
	if len(g.acct.revoked) >= maxAcctRevoked {
		cut := now.Add(-acctRevokeKeep).Unix()
		oldK, oldAt := "", int64(1<<62)
		for x, t := range g.acct.revoked {
			if t < cut {
				delete(g.acct.revoked, x)
			} else if t < oldAt {
				oldK, oldAt = x, t
			}
		}
		if len(g.acct.revoked) >= maxAcctRevoked {
			delete(g.acct.revoked, oldK)
			if now.Sub(g.acct.fullLog) > time.Minute {
				g.acct.fullLog = now
				log.Printf("gateway: account revocation table full (%d); dropping the oldest", maxAcctRevoked)
			}
		}
	}
	g.acct.revoked[k] = at
}

// accountRevoked reports whether a token of issuer's sub issued at iat is revoked: the whole account, or (PRC-B-39)
// the one session sid it came from (pairwise session id; "" for tokens of older homes, which carry none).
func (g *Gateway) accountRevoked(issuer, sub, sid string, iat int64) bool {
	g.acct.mu.RLock()
	defer g.acct.mu.RUnlock()
	if at, ok := g.acct.revoked[issuer+"\x00"+sub]; ok && iat <= at {
		return true
	}
	if sid == "" {
		return false
	}
	at, ok := g.acct.revoked[issuer+"\x00"+sub+"\x00"+sid]
	return ok && iat <= at
}

// revokeSession remembers that tokens of one session (pairwise sid of subject sub) issued at or before at are refused
// (PRC-B-39: signing out of one app ends that app's gateway tokens at once, CWE-613). Same bounded table as accounts.
func (g *Gateway) revokeSession(issuer, sub, sid string, at int64, now time.Time) {
	g.revokeAccount(issuer, sub+"\x00"+sid, at, now)
}

// acctSidRe is a pairwise session id (accounts.Keys.PairwiseSession).
var acctSidRe = regexp.MustCompile(`^s_[a-z2-7]{26}$`)

// parseAccountHomes reads GATEWAY_ACCOUNTS_HOMES entries "issuer|key".
func parseAccountHomes(list []string) ([]acctHome, error) {
	if len(list) > maxAccountHomes {
		return nil, fmt.Errorf("GATEWAY_ACCOUNTS_HOMES: at most %d homes", maxAccountHomes)
	}
	out := []acctHome{}
	seen := map[string]bool{}
	for _, e := range list {
		iss, key, ok := strings.Cut(e, "|")
		iss = strings.TrimRight(strings.TrimSpace(iss), "/")
		if !ok || iss == "" {
			return nil, fmt.Errorf("GATEWAY_ACCOUNTS_HOMES: %q is not url|key", e)
		}
		u, err := url.Parse(iss)
		if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("GATEWAY_ACCOUNTS_HOMES: %q is not a URL", iss)
		}
		if u.Scheme != "https" {
			// SECURITY-WARNING: http is accepted only for a home on this machine (tests and
			// development, INSECURE — DEV ONLY); a remote home must use https (CWE-319).
			ip := net.ParseIP(u.Hostname())
			if u.Scheme != "http" || ip == nil || !ip.IsLoopback() {
				return nil, fmt.Errorf("GATEWAY_ACCOUNTS_HOMES: %q must be https", iss)
			}
		}
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(key), "="))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("GATEWAY_ACCOUNTS_HOMES: the key for %q must be 32 bytes, base64url (the x value of its /v1/keys)", iss)
		}
		if seen[iss] {
			return nil, fmt.Errorf("GATEWAY_ACCOUNTS_HOMES: %q is listed twice", iss)
		}
		seen[iss] = true
		pub := ed25519.PublicKey(raw)
		out = append(out, acctHome{issuer: iss, keys: map[string]ed25519.PublicKey{accounts.KeyIDOf(pub): pub}})
	}
	return out, nil
}

// validAccountsConfig checks the GATEWAY_ACCOUNTS_* settings.
func validAccountsConfig(c *Config) error {
	switch c.AccountsAccept {
	case "off":
		if c.AccountsFeedKey != "" { // PRC-B-39: a feed key with nothing to protect is a mistake, not a no-op
			return errors.New("GATEWAY_ACCOUNTS_FEED_KEY needs GATEWAY_ACCOUNTS_ACCEPT=on")
		}
		return nil
	case "on":
	default:
		return errors.New("GATEWAY_ACCOUNTS_ACCEPT must be off or on")
	}
	homes, err := parseAccountHomes(c.AccountsHomes)
	if err != nil {
		return err
	}
	// Phase A2b: a federation member learns its home from the hub, and a hub from its own
	// GATEWAY_FEDERATION_HUB_ACCOUNTS_HOME, so GATEWAY_ACCOUNTS_HOMES is optional for both.
	fromHub := c.Federation == "on" || c.FederationHubAccountsHome != ""
	switch {
	case len(homes) == 0 && !fromHub:
		return errors.New("GATEWAY_ACCOUNTS_ACCEPT=on needs at least one entry in GATEWAY_ACCOUNTS_HOMES (or a federation hub that announces one)")
	case len(c.AccountsKey) < 32:
		return errors.New("GATEWAY_ACCOUNTS_ACCEPT=on needs GATEWAY_ACCOUNTS_KEY (or _FILE) of at least 32 characters")
	// SECURITY: one secret, one purpose (NIST SP 800-57, CWE-321).
	case SafeEqual(c.AccountsKey, c.AdminKey) || (c.EnrollToken != "" && SafeEqual(c.AccountsKey, c.EnrollToken)):
		return errors.New("GATEWAY_ACCOUNTS_KEY must differ from the admin key and the enrollment token")
	// SECURITY: tokens name this gateway by id; the shipped default would be shared by many gateways.
	case c.GatewayID == "" || c.GatewayID == DefaultConfig().GatewayID:
		return errors.New("GATEWAY_ACCOUNTS_ACCEPT=on needs a unique GATEWAY_ID (not the default)")
	case !accounts.ValidAudience(c.GatewayID, ""):
		return errors.New("GATEWAY_ID must be 3-128 characters of a-z, 0-9, '.', '_', ':' and '-' to accept account tokens")
	}
	// PRC-B-39 revocation feed (accounts_feed.go).
	switch {
	case c.AccountsFeedPollSec < 5 || c.AccountsFeedPollSec > 600:
		return errors.New("GATEWAY_ACCOUNTS_FEED_POLL_SEC must be 5..600")
	case c.AccountsFeedMaxStaleSec != 0 && (c.AccountsFeedMaxStaleSec < 60 || c.AccountsFeedMaxStaleSec > 86400):
		return errors.New("GATEWAY_ACCOUNTS_FEED_MAX_STALE_SEC must be 0 or 60..86400")
	case c.AccountsFeedKey == "":
	case len(homes) == 0:
		return errors.New("GATEWAY_ACCOUNTS_FEED_KEY needs at least one home in GATEWAY_ACCOUNTS_HOMES")
	case len(c.AccountsFeedKey) < 32:
		return errors.New("GATEWAY_ACCOUNTS_FEED_KEY must be at least 32 characters")
	// SECURITY: one secret, one purpose (NIST SP 800-57, CWE-321).
	case SafeEqual(c.AccountsFeedKey, c.AdminKey) || SafeEqual(c.AccountsFeedKey, c.AccountsKey) ||
		(c.EnrollToken != "" && SafeEqual(c.AccountsFeedKey, c.EnrollToken)) ||
		(c.FederationHubAccountsKey != "" && SafeEqual(c.AccountsFeedKey, c.FederationHubAccountsKey)):
		return errors.New("GATEWAY_ACCOUNTS_FEED_KEY must differ from the admin key, the enrollment token and the other account keys")
	}
	return nil
}

// looksLikeAccountToken reports whether tok has the shape of a JWT (three base64url parts, header
// starting with '{"'). Gateway keys ("p2p-...") and the admin key never have that shape in practice;
// they are tried first anyway.
func looksLikeAccountToken(tok string) bool {
	return len(tok) <= accounts.MaxTokenBytes && strings.Count(tok, ".") == 2 && strings.HasPrefix(tok, "eyJ")
}

// signInInfo answers GET /v1/sign-in (NSR-8): which account services this gateway trusts and the name to ask a token
// for. An app needs both to start a sign-in, so its user types only the gateway's address.
//
// Anyone may ask, because an app has no credential before the sign-in. The per-IP limit has already run.
// Returns 404 while GATEWAY_ACCOUNTS_ACCEPT is off or no home is known yet.
//
// SECURITY: only public values: issuer addresses and the gateway id, never the pinned keys' settings, the account key
// or a feed key (CWE-200). The answer is a claim of this gateway, not a proof: a hostile gateway could name another
// gateway's id to receive a token meant for that one. So an app must show id and account service to the person before
// it opens the sign-in (docs/features/gateway-universal-accounts.md, CWE-441).
func (g *Gateway) signInInfo(w http.ResponseWriter) *apiErr {
	issuers := []string{}
	if g.Cfg.AccountsAccept == "on" {
		for _, h := range g.accountHomes() {
			issuers = append(issuers, h.issuer)
		}
	}
	if len(issuers) == 0 {
		return newErr(404, "this gateway does not take account sign-ins", "not_found")
	}
	return ok(w, Map{"object": "sign_in", "gateway_id": g.Cfg.GatewayID, "account_services": issuers,
		"scopes": accounts.DefaultScopes})
}

// accountRouteScope returns the scope a route needs from an account token, or "" when account tokens
// may not use it at all.
func accountRouteScope(method, p string) string {
	read := method == http.MethodGet || method == http.MethodHead
	switch {
	case p == "/v1/chat/completions", p == "/v1/completions", p == "/v1/embeddings",
		p == "/v1/messages", p == "/v1/messages/count_tokens", p == "/v1/responses", // B2 dialects (api_dialects.go)
		p == "/api/chat", p == "/api/generate", p == "/api/embed", p == "/api/embeddings", p == "/api/show":
		return "chat"
	case read && (p == "/v1/models" || strings.HasPrefix(p, "/v1/models/") || p == "/api/tags" || p == "/api/ps" ||
		p == "/api/version" || p == "/v1/usage" || p == "/v1/toolkits" || p == "/v1/toolkits/stats" ||
		p == "/v1/peers/capabilities" || p == "/v1/tiers" || p == "/v1/combos" || jobIDRe.MatchString(p)):
		return "chat"
	case p == "/v1/agents/runs" || strings.HasPrefix(p, "/v1/agents/runs/") || p == "/v1/agents/bundles" || p == "/v1/runs":
		return "missions"
	// PRC-B-31 (contributor_accounts.go): binding node keys needs the MFA-only scope "contribute"; never the admin routes.
	case strings.HasPrefix(p, "/v1/contributor/") && isContributorRoute(p):
		return "contribute"
	case p == "/v1/projects" || strings.HasPrefix(p, "/v1/projects/") || strings.HasPrefix(p, "/v1/sessions/") ||
		p == "/v1/files" || strings.HasPrefix(p, "/v1/files/") || p == "/v1/uploads" || strings.HasPrefix(p, "/v1/uploads/") ||
		p == "/v1/artifacts" || strings.HasPrefix(p, "/v1/artifacts/") || jobFilesPathRe.MatchString(p) ||
		p == "/v1/exports" || p == "/v1/buckets" || strings.HasPrefix(p, "/v1/buckets/") || p == "/v1/workspaces" || strings.HasPrefix(p, "/v1/workspaces/"):
		if read {
			return "projects:read"
		}
		return "projects:write"
	}
	return ""
}

// accountAuth checks an account token for request r. handled is false when the token is not an
// account token (or accounts are off), so the caller answers as for a wrong key.
func (g *Gateway) accountAuth(tok string, r *http.Request) (key *APIKey, e *apiErr, handled bool) {
	if g.Cfg.AccountsAccept != "on" || !looksLikeAccountToken(tok) {
		return nil, nil, false
	}
	homes := g.accountHomes()
	if len(homes) == 0 {
		return nil, nil, false // a member whose hub has not announced a home yet
	}
	now := time.Now()
	var claims *accounts.Claims
	var home string
	for _, h := range homes {
		if c, err := accounts.Verify(tok, h.keys, h.issuer, g.Cfg.GatewayID, now); err == nil {
			claims, home = c, h.issuer
			break
		}
	}
	if claims == nil {
		return nil, newErr(401, "invalid or expired account token", "unauthenticated"), true
	}
	// SECURITY (PRC-B-39): with the revocation feed on, a home whose feed is stale cannot vouch for its tokens: we
	// might have missed a revocation, so deny until it answers again (fail closed, CWE-636).
	if g.acctFeedStale(home, now) {
		ae := newErr(503, "account sign-ins from this account service are paused: its revocation list is out of date", "accounts_unavailable")
		ae.retry = 30
		return nil, ae, true
	}
	// SECURITY: a revoked account (disabled, deleted, password changed) is refused at once, not when
	// its token expires (phase A2b, NIST AC-2(3), CWE-613). Answered like any bad token.
	if g.accountRevoked(home, claims.Sub, claims.Sid, claims.Iat) {
		return nil, newErr(401, "invalid or expired account token", "unauthenticated"), true
	}
	need := accountRouteScope(r.Method, r.URL.Path)
	if need == "" {
		return nil, newErr(403, "this route needs an API key, not an account sign-in", "forbidden"), true
	}
	if !claims.HasScope(need) {
		return nil, newErr(403, "the sign-in was not granted "+need, "insufficient_scope"), true
	}
	m := hmac.New(sha256.New, []byte(g.Cfg.AccountsKey))
	m.Write([]byte(home))
	m.Write([]byte{0})
	m.Write([]byte(claims.Sub))
	secret := "p2pacct-" + hex.EncodeToString(m.Sum(nil))
	k, err := g.Keys.EnsureFromSecret("acct "+claims.Sub, secret)
	if err != nil {
		log.Printf("gateway: account key unavailable (%v)", err)
		// SECURITY: cannot map the account to its key, so deny (fail closed, CWE-636).
		ae := newErr(503, "account keys unavailable", "accounts_unavailable")
		ae.retry = 5
		return nil, ae, true
	}
	// Recorded for handlers that need to know the request came from an account sign-in with this scope.
	infoOf(r.Context()).update(func(x *reqInfo) { x.acctScope = need })
	return k, nil, true
}

// validHubAccountsConfig checks GATEWAY_FEDERATION_HUB_ACCOUNTS_HOME and _KEY (phase A2b).
//
// SECURITY: both or neither; only on a hub; the home must be https (loopback http for development);
// the key is 32+ characters and differs from every other secret (NIST SP 800-57, CWE-321).
func validHubAccountsConfig(c *Config) error {
	if c.FederationHubAccountsHome == "" && c.FederationHubAccountsKey == "" {
		return nil
	}
	switch {
	case c.FederationHub != "on":
		return errors.New("GATEWAY_FEDERATION_HUB_ACCOUNTS_HOME is for a federation hub (GATEWAY_FEDERATION_HUB=on)")
	case c.FederationHubAccountsHome == "" || c.FederationHubAccountsKey == "":
		return errors.New("GATEWAY_FEDERATION_HUB_ACCOUNTS_HOME and GATEWAY_FEDERATION_HUB_ACCOUNTS_KEY go together")
	case len(c.FederationHubAccountsKey) < 32:
		return errors.New("GATEWAY_FEDERATION_HUB_ACCOUNTS_KEY must be at least 32 characters")
	case SafeEqual(c.FederationHubAccountsKey, c.AdminKey) || (c.EnrollToken != "" && SafeEqual(c.FederationHubAccountsKey, c.EnrollToken)) ||
		(c.AccountsKey != "" && SafeEqual(c.FederationHubAccountsKey, c.AccountsKey)):
		return errors.New("GATEWAY_FEDERATION_HUB_ACCOUNTS_KEY must differ from the admin key, the enrollment token and GATEWAY_ACCOUNTS_KEY")
	}
	if _, err := parseAccountHomes([]string{c.FederationHubAccountsHome}); err != nil {
		return errors.New(strings.Replace(err.Error(), "GATEWAY_ACCOUNTS_HOMES", "GATEWAY_FEDERATION_HUB_ACCOUNTS_HOME", 1))
	}
	return nil
}
