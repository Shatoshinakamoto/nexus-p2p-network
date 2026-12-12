// File: hub.go — the account service's hub API (ADR-030 phase A2b,
// docs/features/gateway-universal-accounts.md section 9).
//
// The federation hub that runs beside this service calls two routes with a shared hub key:
//
//	PUT /v1/hub/audiences       {"audiences": ["gw-a", "gw-b", ...]}   the gateways the hub lists
//	GET /v1/hub/revocations?since=<unix>                               revoked accounts, per gateway
//
// With ACCOUNTS_AUDIENCES=hub the service issues gateway tokens only for the audiences the hub last
// listed. Revocations are returned as (audience, pairwise subject, time) triples, so each gateway
// only ever learns its own subject for an account (CWE-359), never the account id.
//
// Inputs: requests from the hub (authenticated by the hub key); trusted only after the key check.
// Outputs: JSON.
// Security controls:
//   - The hub key is a 32+ character secret from a 0600 file (ACCOUNTS_HUB_KEY_FILE) that must
//     differ from the admin key (NIST SP 800-57 key separation, CWE-321); compared as SHA-256
//     digests in constant time (CWE-208); failures count against the per-IP limiter (CWE-307).
//   - The hub key can only list audiences and read revocations: it cannot create, read or change
//     accounts (least privilege, NIST AC-6).
//   - Bounded input and output: at most 256 audiences, 4096 revocation triples per answer
//     (CWE-400, CWE-770); audiences are checked with ValidAudience (CWE-20).
//   - Fail closed: with ACCOUNTS_AUDIENCES=hub and no list pushed yet (for example right after a
//     restart), no gateway token is issued until the hub pushes one (CWE-636).
//
// Dependencies: Go standard library only.
package accounts

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"sort"
	"strconv"
	"sync"
)

const (
	// MaxHubAudiences bounds the audience list the hub may push (the hub has at most 256 members).
	MaxHubAudiences = 256
	// MaxHubRevocations bounds one revocations answer; the hub pages with "since".
	MaxHubRevocations = 4096
)

// HubRevocation is one revoked account as one gateway sees it.
type HubRevocation struct {
	Aud string `json:"aud"`
	Sub string `json:"sub"`
	// Sid, when set, is the pairwise session id: only that session's tokens are revoked (PRC-B-39).
	Sid string `json:"sid,omitempty"`
	At  int64  `json:"at"`
}

// hubAudiences is the list the hub last pushed. Guarded by its own lock.
type hubAudiences struct {
	mu   sync.RWMutex
	set  map[string]bool
	list []string
	have bool // a list was pushed since start
}

// SetHubAudiences replaces the audience list (PUT /v1/hub/audiences).
//
// Parameters: list holds gateway ids; each must pass ValidAudience and must not be this service's
// own issuer. Returns a 400 error for a bad list.
func (s *Service) SetHubAudiences(list []string) *Error {
	if len(list) > MaxHubAudiences {
		return errf(400, "invalid_request", "at most 256 audiences")
	}
	set := make(map[string]bool, len(list))
	for _, a := range list {
		// SECURITY: allow-list format check (CWE-20); the issuer is not a gateway.
		if a == s.Cfg.Issuer || !ValidAudience(a, "") {
			return errf(400, "invalid_request", "each audience must be a gateway id")
		}
		set[a] = true
	}
	out := make([]string, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	sort.Strings(out)
	s.hubAud.mu.Lock()
	changed := !s.hubAud.have || len(out) != len(s.hubAud.list)
	if !changed {
		for i := range out {
			changed = changed || out[i] != s.hubAud.list[i]
		}
	}
	s.hubAud.set, s.hubAud.list, s.hubAud.have = set, out, true
	s.hubAud.mu.Unlock()
	if changed {
		s.audit("hub_audiences", "count", len(out))
	}
	return nil
}

// hubAudienceAllowed reports whether a gateway token may be issued for aud. It is always true
// unless ACCOUNTS_AUDIENCES=hub.
func (s *Service) hubAudienceAllowed(aud string) bool {
	if !s.Cfg.AudiencesHub {
		return true
	}
	s.hubAud.mu.RLock()
	defer s.hubAud.mu.RUnlock()
	// SECURITY: nothing pushed yet means nothing allowed (fail closed, CWE-636).
	return s.hubAud.have && s.hubAud.set[aud]
}

// HubRevocations returns the revocations at or after since, one triple per listed audience, and
// whether the answer was cut at MaxHubRevocations (the hub then asks again from the last At).
func (s *Service) HubRevocations(since int64) ([]HubRevocation, bool) {
	revs := s.Store.Revocations(since)
	s.hubAud.mu.RLock()
	auds := append([]string(nil), s.hubAud.list...)
	s.hubAud.mu.RUnlock()
	out := []HubRevocation{}
	for _, r := range revs {
		for _, a := range auds {
			if len(out) >= MaxHubRevocations {
				return out, true
			}
			// SECURITY: the pairwise subject, never the account id (CWE-359).
			hr := HubRevocation{Aud: a, Sub: s.Keys.PairwiseSubject(r.AccountID, a), At: r.At}
			if r.SessionID != "" {
				hr.Sid = s.Keys.PairwiseSession(r.SessionID, a)
			}
			out = append(out, hr)
		}
	}
	return out, false
}

// EnableHub turns on the hub API with the hub key read by LoadHubKey. Call it before serving.
func (h *Server) EnableHub(hubKey string) {
	h.hubSum = sha256.Sum256([]byte(hubKey))
	h.hubOn = true
	h.mux.HandleFunc("PUT /v1/hub/audiences", h.withHub(h.hubSetAudiences))
	h.mux.HandleFunc("GET /v1/hub/revocations", h.withHub(h.hubRevocations))
}

// LoadHubKey reads ACCOUNTS_HUB_KEY_FILE with the same rules as the admin key (0600, 32+
// characters) and checks that it differs from the admin key.
func LoadHubKey(path, adminKey string) (string, error) {
	k, err := LoadAdminKey(path)
	if err != nil {
		return "", err
	}
	// SECURITY: one secret, one purpose (NIST SP 800-57, CWE-321).
	if subtle.ConstantTimeCompare([]byte(k), []byte(adminKey)) == 1 {
		return "", errf(500, "config", "the hub key must differ from the admin key")
	}
	return k, nil
}

func (h *Server) withHub(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := h.clientIP(r)
		if h.limits.blocked(ip) {
			writeErr(w, &Error{Status: 429, Code: "slow_down", Msg: "too many requests; try again later", RetryAfter: 60})
			return
		}
		sum := sha256.Sum256([]byte(bearer(r)))
		// SECURITY: constant-time digest comparison (CWE-208); failures are rate limited (CWE-307).
		if !h.hubOn || subtle.ConstantTimeCompare(sum[:], h.hubSum[:]) != 1 {
			h.limits.take(ip)
			h.S.audit("hub_refused", "ip", ip, "route", r.Method+" "+r.URL.Path)
			writeErr(w, errf(401, "unauthorized", "hub key required"))
			return
		}
		next(w, r, ip)
	}
}

func (h *Server) hubSetAudiences(w http.ResponseWriter, r *http.Request, ip string) {
	var in struct {
		Audiences []string `json:"audiences"`
	}
	if e := readJSON(r, &in); e != nil {
		writeErr(w, e)
		return
	}
	if e := h.S.SetHubAudiences(in.Audiences); e != nil {
		writeErr(w, e)
		return
	}
	writeJSON(w, 200, map[string]any{"audiences": len(in.Audiences)})
}

func (h *Server) hubRevocations(w http.ResponseWriter, r *http.Request, ip string) {
	since, err := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	if err != nil || since < 0 {
		writeErr(w, errf(400, "invalid_request", "since must be a Unix time"))
		return
	}
	now := h.S.Now().Unix()
	out, more := h.S.HubRevocations(since)
	writeJSON(w, 200, map[string]any{"now": now, "revocations": out, "more": more})
}
