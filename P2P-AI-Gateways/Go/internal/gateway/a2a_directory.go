package gateway

// a2a_directory.go — plan A2A-4a (docs/features/a2a-protocol-support.md, owner decision "Full core opt in",
// 2026-12-21): a federation card directory, so a person who already pinned a hub's A2A card key can find the A2A
// agents of the hub's trusted member gateways without collecting every key by hand.
//
//	member --POST /v1/member/a2a {op:"publish", card_url, key, card}-->  hub   (once per join, over the member link)
//	client --GET  /a2a/directory (Bearer)-->                             hub   signed list of member agents
//
// The directory is a JSON object {"version":1, "issuer", "issuedAt", "expiresAt", "agents":[{id, name, cardUrl,
// key}], "signatures":[JWS]} signed exactly like the Agent Card (JWS EdDSA over the RFC 8785 form without
// "signatures") with the hub's own A2A card key. A client that pinned that key verifies the directory, checks
// expiresAt, and then still verifies each member's card with the listed key before it adds the agent.
//
// Opt-in on both sides: GATEWAY_A2A_DIRECTORY=on (default off) together with GATEWAY_A2A. The hub announces the
// feature a2a_dir_v1 only when it is on; a member publishes only when it is on there too.
//
// Trust boundaries and controls (CWE / NIST / OWASP):
//   - Hub side, publish: only a live federation session of a member that an admin approved at trust "trusted"
//     (NIST AC-3, AC-6; D6: strangers' gateways are never listed). Strict allow-listed body, 32 KiB cap (CWE-20,
//     CWE-770). The member's card must verify with the key it sends (CWE-345, CWE-347), its address must be https
//     and end in /.well-known/agent-card.json, and the card's JSON-RPC interface must be on the same host
//     (CWE-918, CWE-319). Card names must be printable, at most 80 characters (CWE-74, CWE-150). One entry per
//     member, at most a2aDirMax entries in all (CWE-770).
//   - Hub side, directory: needs the same API key or account token as the A2A operations (CWE-306, NIST IA-2);
//     lists only members still approved and trusted at the moment of the request, so a revoked member disappears
//     at once (NIST AC-2). Signed with the hub's A2A key (key separation as in a2a.go, NIST SP 800-57) and valid
//     for one hour, so a stale copy cannot be replayed for long (CWE-294, CWE-613).
//   - Member side: publishes only its own card, public key and URL from configuration; no secret leaves the
//     member (CWE-522). Failure to publish is logged with a fixed word and never stops the member link.
//   - The hub vouches only that an approved member sent this card and key; it does not vouch for the member's
//     behaviour. Clients show the directory as a suggestion and the person decides (OWASP LLM01-style confusion).
//
// Dependencies: Go standard library only.

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// a2aDirectoryPath is where a hub serves the signed directory (beside the JSON-RPC binding).
	a2aDirectoryPath = "/a2a/directory"
	// fedA2ADirFeature is the hello feature a hub announces when it keeps a directory.
	fedA2ADirFeature = "a2a_dir_v1"
	a2aDirMaxBody    = 32 << 10
	a2aDirMaxAnswer  = 8 << 10
	a2aDirTTL        = time.Hour
	a2aDirMax        = 512
)

// a2aDirEntry is one member's published card, as the hub keeps it (in memory; members publish again on every join).
type a2aDirEntry struct {
	name    string
	cardURL string
	keyHex  string
	at      int64
}

// a2aDirectoryOn reports whether this gateway takes part in the A2A directory (hub or member).
func (g *Gateway) a2aDirectoryOn() bool { return g.Cfg.A2ADirectory && g.a2a != nil }

// validA2ADirectoryConfig is the start-up check (config.go chain): the directory needs the A2A facade (its key).
func validA2ADirectoryConfig(c *Config) error {
	if c.A2ADirectory && !c.A2A {
		return errA2ADirNeedsA2A
	}
	return nil
}

var errA2ADirNeedsA2A = errors.New("GATEWAY_A2A_DIRECTORY needs GATEWAY_A2A")

// hubA2ADirFeatures adds a2a_dir_v1 to the hello features when this hub keeps a directory.
func (h *fedHub) hubA2ADirFeatures(features []string) []string {
	if h.g.a2aDirectoryOn() {
		return append(features, fedA2ADirFeature)
	}
	return features
}

// checkA2ACardURL checks a published card address: https, a host, no user info, query or fragment, and the
// well-known card path. It returns the host (with port, lower case).
func checkA2ACardURL(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if raw == "" || len(raw) > 2048 || err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || !strings.HasSuffix(u.Path, a2aCardPath) {
		return "", false
	}
	return strings.ToLower(u.Host), true
}

// a2aCardRPCHost returns the host of the card's A2A 1.0 JSON-RPC interface, or "".
func a2aCardRPCHost(card Map) string {
	ifs, _ := card["supportedInterfaces"].([]any)
	for _, i := range ifs {
		m, _ := i.(map[string]any)
		if m["protocolBinding"] != "JSONRPC" || m["protocolVersion"] != a2aVersion {
			continue
		}
		s, _ := m["url"].(string)
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "https" || u.User != nil {
			return ""
		}
		return strings.ToLower(u.Host)
	}
	return ""
}

// a2aMember serves POST /v1/member/a2a: a trusted member publishes or withdraws its card.
func (h *fedHub) a2aMember(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	l, e := h.session(r, ip)
	if e != nil {
		return e
	}
	if !h.g.a2aDirectoryOn() {
		return newErr(403, "this hub keeps no A2A directory", "a2a_dir_off")
	}
	h.mu.Lock()
	mem, known := h.members[l.memberID]
	h.mu.Unlock()
	// SECURITY: only approved, trusted members are listed (NIST AC-3; owner decision D6).
	if !known || mem.Status != "approved" || mem.Trust != "trusted" {
		return newErr(403, "only approved members at trust trusted are listed", "not_trusted")
	}
	body, e := h.g.readBodyLimit(w, r, a2aDirMaxBody)
	if e != nil {
		return e
	}
	for key := range body {
		switch key {
		case "op", "card_url", "key", "card":
		default:
			return newErr(400, "unknown field", "invalid_request") // SECURITY: strict allow-list (CWE-20)
		}
	}
	switch op, _ := body["op"].(string); op {
	case "withdraw":
		h.mu.Lock()
		delete(h.a2aDir, l.memberID)
		h.mu.Unlock()
		h.audit("a2a_dir_withdraw", l.memberID, nil)
		send(w, 200, Map{"ok": true}, nil)
		return nil
	case "publish":
	default:
		return newErr(400, "op must be publish or withdraw", "invalid_request")
	}
	cardURL, _ := body["card_url"].(string)
	keyHex, _ := body["key"].(string)
	card, _ := body["card"].(map[string]any)
	host, ok := checkA2ACardURL(cardURL)
	if !ok {
		return newErr(400, "card_url must be an https Agent Card address", "invalid_request")
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) != ed25519.PublicKeySize || len(keyHex) != 64 || card == nil {
		return newErr(400, "key must be 64 hex digits and card an object", "invalid_request")
	}
	raw, err := json.Marshal(card)
	// SECURITY: the card must carry a signature that verifies with the key published beside it (CWE-347).
	if err != nil || verifyA2ACard(raw, ed25519.PublicKey(key)) != nil {
		return newErr(400, "the card is not signed with that key", "bad_signature")
	}
	// SECURITY: the card's JSON-RPC address is on the card's own host (CWE-918).
	if a2aCardRPCHost(card) != host {
		return newErr(400, "the card's JSON-RPC address is not on the card's host", "invalid_request")
	}
	name, _ := card["name"].(string)
	if name == "" || utf8.RuneCountInString(name) > 80 || !printableText(name) {
		return newErr(400, "the card name must be 1-80 printable characters", "invalid_request")
	}
	h.mu.Lock()
	if h.a2aDir == nil {
		h.a2aDir = map[string]a2aDirEntry{}
	}
	if _, had := h.a2aDir[l.memberID]; !had && len(h.a2aDir) >= a2aDirMax {
		h.mu.Unlock()
		return newErr(429, "the A2A directory is full", "full") // CWE-770
	}
	h.a2aDir[l.memberID] = a2aDirEntry{name: name, cardURL: cardURL, keyHex: strings.ToLower(keyHex), at: h.now().Unix()}
	h.mu.Unlock()
	h.audit("a2a_dir_publish", l.memberID, nil)
	send(w, 200, Map{"ok": true}, nil)
	return nil
}

// a2aDirectoryDoc builds and signs the directory as it stands now: only members approved at trust "trusted".
func (g *Gateway) a2aDirectoryDoc(now time.Time) (Map, error) {
	h := g.hub
	agents := []any{}
	h.mu.Lock()
	ids := make([]string, 0, len(h.a2aDir))
	for id := range h.a2aDir {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		mem, ok := h.members[id]
		// SECURITY: a member revoked or moved to "public" disappears at once (NIST AC-2).
		if !ok || mem.Status != "approved" || mem.Trust != "trusted" {
			continue
		}
		e := h.a2aDir[id]
		agents = append(agents, Map{"id": id, "name": e.name, "cardUrl": e.cardURL, "key": e.keyHex, "publishedAt": e.at})
	}
	h.mu.Unlock()
	doc := Map{
		"version":   1,
		"issuer":    g.a2a.base + a2aCardPath,
		"issuedAt":  now.Unix(),
		"expiresAt": now.Add(a2aDirTTL).Unix(),
		"agents":    agents,
	}
	sig, err := signA2ACard(doc, g.a2a.priv, g.a2a.kid, g.a2a.base+a2aJWKSPath)
	if err != nil {
		return nil, err
	}
	doc["signatures"] = []any{sig}
	return doc, nil
}

// a2aDirectory serves GET /a2a/directory on a hub that keeps one; 404 everywhere else (CWE-200).
func (g *Gateway) a2aDirectory(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if g.hub == nil || !g.a2aDirectoryOn() {
		return newErr(404, "not found", "not_found")
	}
	if r.Method != http.MethodGet {
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	// SECURITY: the same credential as the A2A operations (CWE-306, NIST IA-2).
	if _, e := g.auth(ip, r, false); e != nil {
		return e
	}
	doc, err := g.a2aDirectoryDoc(time.Now())
	if err != nil {
		return newErr(500, "internal error", "internal") // fixed text (CWE-209)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	send(w, 200, doc, nil)
	return nil
}

// noteA2ADirHello records whether the hub keeps a directory. Caller holds m.mu.
func (m *fedMember) noteA2ADirHello(features []string) {
	m.hubA2ADir, m.a2aPublished, m.a2aWarned = false, false, false
	for _, f := range features {
		if f == fedA2ADirFeature {
			m.hubA2ADir = true
		}
	}
}

// publishA2ACard sends this gateway's own card to the hub after a join, and again on each heartbeat until the hub
// accepts it (a member is usually approved after its first join). It never fails the link: a refusal is logged
// with a fixed word (NIST AU-3) and the member carries on.
func (m *fedMember) publishA2ACard(ctx context.Context) {
	g := m.g
	m.mu.Lock()
	tok, on, done := m.session, m.hubA2ADir, m.a2aPublished
	m.mu.Unlock()
	if !on || done || tok == "" || !g.a2aDirectoryOn() {
		return
	}
	var card Map
	if json.Unmarshal(g.a2a.card, &card) != nil {
		return
	}
	// SECURITY: only public material: the card, its URL from configuration and its public key (CWE-522).
	req := Map{"op": "publish", "card_url": g.a2a.base + a2aCardPath, "key": hex.EncodeToString(g.a2a.pub), "card": card}
	st, _, err := m.call(ctx, "/v1/member/a2a", tok, req, a2aDirMaxAnswer)
	if err != nil || st != 200 {
		m.mu.Lock()
		warn := !m.a2aWarned
		m.a2aWarned = true
		m.mu.Unlock()
		if warn { // SECURITY: fixed text, once per join (CWE-117, CWE-779 log flooding)
			log.Printf("federation member: a2a directory publish refused (retrying on heartbeats)")
		}
		return
	}
	m.mu.Lock()
	m.a2aPublished = true
	m.mu.Unlock()
	log.Printf("federation member: a2a card published to the hub directory")
}
