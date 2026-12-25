package gateway

// master_grants.go — NR-13 / RS-2b (P2P-AI docs/brainstorm/18 section 5; P2P-AI-Private
// docs/features/admin-scopes-threat-model.md, residual risk "the opted-in set must come from the gateway owners'
// signed opt-in"): the master may read (observe) or dry-run (propose) on an opted-in gateway's admin API, never
// change it.
//
// Opt-in is the gateway owner's, on the gateway: GATEWAY_MASTER_GRANTS=on plus GATEWAY_MASTER_GRANT_KEYS (one or
// two 64-hex Ed25519 public keys, pinned; a separate key from the hub command keys, NIST SP 800-57 key separation)
// and GATEWAY_ADMIN_SCOPES=on (the scoped roles of admin_scopes.go do the route checks). Off by default.
//
// Grant (a bearer-less capability bound to a session key):
//
//	X-P2P-Master-Grant:   base64url(payload) "." hex(signature)
//	payload (JSON, closed shape): {"v":1,"id":"g-<16 hex>","gateway":"<GATEWAY_ID>","scope":"observe"|"propose",
//	                               "session_key":"<64 hex>","not_before":<unix s>,"expires":<unix s>}
//	signature: Ed25519 by a pinned master grant key over "P2P-AI-MASTER-GRANT-V1\n" + payload bytes
//
// Every request also proves possession of the grant's session key, so a copied grant header alone is useless:
//
//	X-P2P-Master-Request: <unix s> "." <nonce, 32 hex> "." hex(signature)
//	signature: Ed25519 by session_key over "P2P-AI-MASTER-REQ-V1\n" + METHOD + "\n" + PATH + "\n" + unix + "\n" +
//	           nonce + "\n" + hex(SHA-256(body)) + "\n" + grant id
//
// Checks, all fail closed with 401/403 and fixed messages: switch on; header shapes; signature by a pinned key; grant
// names THIS gateway (GATEWAY_ID); scope observe or propose only (apply can never be granted, NIST AC-6); lifetime at
// most 30 days and inside [not_before, expires]; not revoked here; request time within 60 s; nonce unused (replay,
// CWE-294); request signature over method, path, body hash and grant id. Then the request continues as a key with
// role admin_observe / admin_propose, so admin_scopes.go's allow-list decides the route.
//
// Local revocation: GATEWAY_MASTER_GRANTS_REVOKED (comma-separated grant ids) and the admin routes
//
//	GET  /v1/admin/master/grants          grants seen (id, scope, expires, uses, last_used) and revoked ids
//	POST /v1/admin/master/grants/revoke   {"id":"g-..."} (full admin key only; in memory, add to the env to keep)
//
// Security controls: domain-separated Ed25519 signatures (CWE-347, NIST IA-3, SC-13); replay window and nonce cache
// bounded to 4096 entries (CWE-294, CWE-770); bodies read at most 16 KiB for the hash and restored (CWE-400); grant
// ids, gateway ids and keys allow-listed (CWE-20); nothing from the headers is echoed (CWE-209) or logged beyond the
// grant id (CWE-117); grant use shows in the access log as key id "master-grant:<id>" (NIST AU-2).
// Dependencies: Go standard library (crypto/ed25519, crypto/sha256).

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/master"
)

const (
	masterGrantHeader   = "X-P2P-Master-Grant"
	masterRequestHeader = "X-P2P-Master-Request"
	masterGrantDomain   = "P2P-AI-MASTER-GRANT-V1\n"
	masterRequestDomain = "P2P-AI-MASTER-REQ-V1\n"
	masterGrantMaxLife  = 30 * 24 * 3600
	masterReqWindow     = 60
	masterNonceMax      = 4096
	masterBodyMax       = 16 << 10
	masterGrantsRoute   = "/v1/admin/master/grants"
)

var (
	masterGrantIDRe = regexp.MustCompile(`^g-[0-9a-f]{16}$`)
	masterNonceRe   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hex64Re         = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// masterGrant is the closed payload shape.
type masterGrant struct {
	V          int    `json:"v"`
	ID         string `json:"id"`
	Gateway    string `json:"gateway"`
	Scope      string `json:"scope"`
	SessionKey string `json:"session_key"`
	NotBefore  int64  `json:"not_before"`
	Expires    int64  `json:"expires"`
}

// grantUse is what the gateway remembers about a grant it accepted.
type grantUse struct {
	Scope    string `json:"scope"`
	Expires  int64  `json:"expires"`
	Uses     int64  `json:"uses"`
	LastUsed int64  `json:"last_used"`
}

// masterGrantState holds revocations, the nonce cache and use counters (guarded by mu).
type masterGrantState struct {
	mu      sync.Mutex
	keys    []ed25519.PublicKey
	revoked map[string]bool
	nonces  map[string]nonceRec // nonce -> when and by which request; pruned past the window
	seen    map[string]*grantUse
}

// nonceRec remembers a used nonce. req lets the same request pass the second auth call a route makes
// (adminGuard, then the handler's own check) without counting as a replay.
type nonceRec struct {
	t   int64
	req *http.Request
}

// masterGrantsOn reports whether GATEWAY_MASTER_GRANTS=on.
func (f FabricConfig) masterGrantsOn() bool { return f.MasterGrants == "on" }

func parseMasterGrantKeys(raw string) ([]ed25519.PublicKey, error) {
	return master.ParseGrantKeys(raw)
}

// validateMasterGrants is called from FabricConfig.validate.
func (f FabricConfig) validateMasterGrants() error {
	switch f.MasterGrants {
	case "", "off":
		return nil
	case "on":
	default:
		return errors.New("GATEWAY_MASTER_GRANTS must be off or on")
	}
	if !f.adminScopesOn() {
		return errors.New("GATEWAY_MASTER_GRANTS=on needs GATEWAY_ADMIN_SCOPES=on")
	}
	if _, err := parseMasterGrantKeys(f.MasterGrantKeys); err != nil {
		return err
	}
	for _, id := range strings.Split(f.MasterGrantsRevoked, ",") {
		if id = strings.TrimSpace(id); id != "" && !masterGrantIDRe.MatchString(id) {
			return errors.New("GATEWAY_MASTER_GRANTS_REVOKED must list grant ids like g-0123456789abcdef")
		}
	}
	return nil
}

// masterGrants returns the state, built once from the configuration; nil when off.
func (g *Gateway) masterGrants() *masterGrantState {
	if !g.Cfg.Fabric.masterGrantsOn() {
		return nil
	}
	g.grantsOnce.Do(func() {
		keys, _ := parseMasterGrantKeys(g.Cfg.Fabric.MasterGrantKeys) // validated at start
		st := &masterGrantState{keys: keys, revoked: map[string]bool{}, nonces: map[string]nonceRec{}, seen: map[string]*grantUse{}}
		for _, id := range strings.Split(g.Cfg.Fabric.MasterGrantsRevoked, ",") {
			if id = strings.TrimSpace(id); masterGrantIDRe.MatchString(id) {
				st.revoked[id] = true
			}
		}
		g.grants = st
	})
	return g.grants
}

// errGrant is the one refusal for a bad grant or request proof: fixed text, nothing echoed (CWE-209).
func errGrant() *apiErr { return newErr(401, "master grant refused", "unauthenticated") }

// masterGrantAuth checks the two headers. handled is false when the request carries no grant header (normal key
// auth goes on). On success it returns a scoped key for admin_scopes.go to check the route with.
func (g *Gateway) masterGrantAuth(r *http.Request, now time.Time) (k *APIKey, e *apiErr, handled bool) {
	gh := r.Header.Get(masterGrantHeader)
	if gh == "" {
		return nil, nil, false
	}
	st := g.masterGrants()
	if st == nil {
		return nil, newErr(403, "this gateway does not accept master grants", "forbidden"), true
	}
	grant, ok := st.verifyGrant(gh)
	if !ok || grant.Gateway != g.Cfg.GatewayID {
		return nil, errGrant(), true
	}
	unix := now.Unix()
	if unix < grant.NotBefore || unix >= grant.Expires {
		return nil, newErr(401, "master grant is not valid at this time", "unauthenticated"), true
	}
	body, okBody := readAndRestoreBody(r)
	if !okBody {
		return nil, newErr(413, "request too large for a master grant", "too_large"), true
	}
	if !st.verifyRequest(r, grant, r.Header.Get(masterRequestHeader), r.Method, r.URL.Path, body, unix) {
		return nil, errGrant(), true
	}
	role := roleAdminObserve
	if grant.Scope == "propose" {
		role = roleAdminPropose
	}
	return &APIKey{ID: "master-grant:" + grant.ID, Name: "master grant", Role: role}, nil, true
}

// verifyGrant decodes and checks the grant header (signature, shape, scope, lifetime, revocation).
func (st *masterGrantState) verifyGrant(h string) (masterGrant, bool) {
	var gr masterGrant
	p, s, ok := strings.Cut(h, ".")
	if !ok || len(h) > 2048 {
		return gr, false
	}
	payload, err1 := base64.RawURLEncoding.DecodeString(p)
	sig, err2 := hex.DecodeString(s)
	if err1 != nil || err2 != nil || len(sig) != ed25519.SignatureSize {
		return gr, false
	}
	msg := append([]byte(masterGrantDomain), payload...)
	verified := false
	for _, k := range st.keys {
		if ed25519.Verify(k, msg, sig) { // SECURITY: pinned master grant keys only (CWE-347)
			verified = true
			break
		}
	}
	if !verified {
		return gr, false
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields() // SECURITY: closed shape (CWE-20)
	if dec.Decode(&gr) != nil || dec.More() {
		return gr, false
	}
	// SECURITY: apply can never be granted to the master; observe and propose only (NIST AC-6).
	if gr.V != 1 || !masterGrantIDRe.MatchString(gr.ID) || (gr.Scope != "observe" && gr.Scope != "propose") ||
		!hex64Re.MatchString(gr.SessionKey) || gr.Gateway == "" || gr.Expires <= gr.NotBefore ||
		gr.Expires-gr.NotBefore > masterGrantMaxLife {
		return gr, false
	}
	st.mu.Lock()
	revoked := st.revoked[gr.ID]
	st.mu.Unlock()
	return gr, !revoked
}

// verifyRequest checks the per-request proof and the nonce, and records the use.
func (st *masterGrantState) verifyRequest(req *http.Request, gr masterGrant, h, method, path string, body []byte, now int64) bool {
	parts := strings.Split(h, ".")
	if len(parts) != 3 || !masterNonceRe.MatchString(parts[1]) {
		return false
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	sig, err2 := hex.DecodeString(parts[2])
	if err != nil || err2 != nil || len(sig) != ed25519.SignatureSize || ts < now-masterReqWindow || ts > now+masterReqWindow {
		return false
	}
	pub, _ := hex.DecodeString(gr.SessionKey)
	sum := sha256.Sum256(body)
	msg := masterRequestDomain + method + "\n" + path + "\n" + parts[0] + "\n" + parts[1] + "\n" + hex.EncodeToString(sum[:]) + "\n" + gr.ID
	if !ed25519.Verify(ed25519.PublicKey(pub), []byte(msg), sig) {
		return false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if prev, used := st.nonces[parts[1]]; used {
		return prev.req == req // the same request checked twice is fine; any other use is a replay (CWE-294)
	}
	for n, rec := range st.nonces { // prune past the window, so the map stays small
		if rec.t < now-masterReqWindow {
			delete(st.nonces, n)
		}
	}
	if len(st.nonces) >= masterNonceMax {
		return false // SECURITY: nonce flood refused (CWE-770)
	}
	st.nonces[parts[1]] = nonceRec{t: ts, req: req}
	u := st.seen[gr.ID]
	if u == nil {
		if len(st.seen) >= 256 {
			return false // CWE-770: bounded record of grants
		}
		u = &grantUse{Scope: gr.Scope, Expires: gr.Expires}
		st.seen[gr.ID] = u
	}
	u.Uses++
	u.LastUsed = now
	return true
}

// readAndRestoreBody reads at most masterBodyMax bytes for the request hash and puts them back for the handler.
func readAndRestoreBody(r *http.Request) ([]byte, bool) {
	if r.Body == nil {
		return nil, true
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, masterBodyMax+1))
	if err != nil || len(b) > masterBodyMax {
		return nil, false
	}
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(b))
	return b, true
}

// handleMasterGrants serves the local view and revocation. adminGuard checked the key; revocation also needs a
// full admin key, so the master's own observe grant cannot see-and-undo revocations by writing.
func (g *Gateway) handleMasterGrants(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	st := g.masterGrants()
	if st == nil {
		return newErr(404, "master grants are off on this gateway", "not_found")
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == masterGrantsRoute:
		st.mu.Lock()
		out := []Map{}
		for id, u := range st.seen {
			out = append(out, Map{"id": id, "scope": u.Scope, "expires": u.Expires, "uses": u.Uses, "last_used": u.LastUsed,
				"revoked": st.revoked[id]})
		}
		rev := make([]string, 0, len(st.revoked))
		for id := range st.revoked {
			rev = append(rev, id)
		}
		st.mu.Unlock()
		sort.Slice(out, func(i, j int) bool { return out[i]["id"].(string) < out[j]["id"].(string) })
		sort.Strings(rev)
		send(w, 200, Map{"grants": out, "revoked": rev}, nil)
		return nil
	case r.Method == http.MethodPost && r.URL.Path == masterGrantsRoute+"/revoke":
		if k == nil || k.Role != "admin" {
			return newErr(403, "admin key required", "forbidden")
		}
		b, e := g.readBodyLimit(w, r, 1024)
		if e != nil {
			return e
		}
		id, _ := b["id"].(string)
		if len(b) != 1 || !masterGrantIDRe.MatchString(id) {
			return newErr(400, "body must be {\"id\":\"g-<16 hex>\"}", "invalid_request")
		}
		st.mu.Lock()
		if len(st.revoked) >= 1024 && !st.revoked[id] {
			st.mu.Unlock()
			return newErr(409, "too many revoked grants; restart with GATEWAY_MASTER_GRANTS_REVOKED", "too_many")
		}
		st.revoked[id] = true
		st.mu.Unlock()
		send(w, 200, Map{"revoked": id}, nil)
		return nil
	}
	return newErr(405, "method not allowed", "method_not_allowed")
}
