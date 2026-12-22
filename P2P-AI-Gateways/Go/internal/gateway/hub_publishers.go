package gateway

// hub_publishers.go -- CSH-17 verified publisher badge: a contributor who signed in with multi-factor authentication
// (account scope "contribute", contributor_accounts.go) proves that they hold a nexus-share publisher key, and the
// community hub then shows "verified": true on every listing signed by that key (community_hub.go viewLocked).
// Row CSH-17 of docs/roadmap/COMMUNITY-SHARING-HUB.md; feature page docs/features/community-hub.md section 11.
//
// Security summary: NIST IA-2(1)/SP 800-63B AAL2 MFA account; CWE-287/CWE-347 proof of key possession over a
// single-use, gateway-bound challenge (CWE-294); NIST AC-3/CWE-639 own bindings only; CWE-770 caps; CWE-636 a bad
// file stops start-up; CWE-359 the badge shows no account data.
//
// Flow (needs GATEWAY_CONTRIBUTOR_ACCOUNTS=on|require and GATEWAY_HUB=on):
//
//	contributor (account token, scope contribute)  POST /v1/contributor/challenge  -> {challenge} (shared with node binds)
//	publisher, where the key lives                  p2pshare publisher-proof --key FILE --gateway-id ID --challenge C
//	contributor                                     POST /v1/contributor/publishers {challenge, publisher_key_hex,
//	                                                signature_hex}                  -> bound
//	                                                GET  /v1/contributor/publishers  -> own bindings
//	                                                DELETE /v1/contributor/publishers/{key}
//	admin                                           GET  /v1/admin/contributors/publishers, DELETE .../{key}
//	signature over: "NEXUS-SHARE-PUBLISHER-BIND-v1" 0x00 gateway_id 0x00 challenge 0x00 publisher_key_hex
//
// What the badge means: a person with an MFA account on this gateway holds the publisher key. It does not say the
// package is good; readers still decide by key. It is local to this gateway (not federated, CSH-15 receivers show
// their own badge only for keys bound on their own gateway).
//
// Inputs / trust boundaries: the account token (accountAuth: pinned home keys, audience, scope contribute); the proof
// (untrusted until the signature checks); the bindings file (operator state, re-checked on load).
//
// Security controls:
//   - MFA account only (NIST IA-2(1), SP 800-63B AAL2): the routes sit behind the contribute scope, which the account
//     home grants only after a passkey or password + TOTP sign-in; plain keys are refused (handleContributor).
//   - Possession proof (CWE-287, CWE-347): Ed25519 over a domain-separated message naming this gateway's id, a
//     single-use 10-minute challenge issued to this account, and the key itself; the challenge is consumed before the
//     signature is checked (CWE-294, CWE-307) and a bad proof counts toward the per-IP lockout (NIST AC-7).
//   - One account per key (NIST AC-3, CWE-639): a key bound to another account answers 409; an account lists and
//     unbinds only its own keys (404 for both "not bound" and "someone else's", CWE-203).
//   - Bounded (CWE-770): at most GATEWAY_CONTRIBUTOR_MAX_NODES keys per account, 10,000 in total.
//   - Storage: GATEWAY_HUB_DIR/publishers.json, written atomically and owner-only (CWE-367, CWE-732); an invalid file
//     stops start-up (CWE-636); memory only without GATEWAY_HUB_DIR. With replicas (GATEWAY_REDIS_URL) each replica
//     keeps its own bindings (limitation, documented).
//   - Privacy (CWE-359): the badge is a boolean; the account key id is never shown to others. Audit lines carry the
//     key id and the publisher key only (NIST AU-2, CWE-117: both allow-listed hex/ids).
// Dependencies: Go standard library.

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	pubBindDomain   = "NEXUS-SHARE-PUBLISHER-BIND-v1"
	maxPubBindings  = 10000
	pubBindingsFile = "publishers.json"
)

var (
	pubSelfPathRe  = regexp.MustCompile(`^/v1/contributor/publishers/([0-9a-f]{64})$`)
	pubAdminPathRe = regexp.MustCompile(`^/v1/admin/contributors/publishers/([0-9a-f]{64})$`)
)

// pubBinding binds a publisher key to an account's gateway key id.
type pubBinding struct {
	Publisher string `json:"publisher"`
	KeyID     string `json:"key_id"`
	BoundAt   int64  `json:"bound_at"`
}

// hubPublishers holds the bindings. Lock order: communityHub.mu may be held while taking hubPublishers.mu, never the
// other way round.
type hubPublishers struct {
	mu   sync.Mutex
	file string
	by   map[string]pubBinding
}

// newHubPublishers opens the bindings; dir "" keeps them in memory. Errors stop start-up (CWE-636).
func newHubPublishers(dir string) (*hubPublishers, error) {
	p := &hubPublishers{by: map[string]pubBinding{}}
	if dir == "" {
		return p, nil
	}
	p.file = filepath.Join(dir, pubBindingsFile)
	b, err := commonsReadCapped(p.file, 4<<20)
	if os.IsNotExist(err) {
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	var list []pubBinding
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&list); err != nil || len(list) > maxPubBindings {
		return nil, fmt.Errorf("publisher bindings unreadable")
	}
	for _, x := range list {
		if !hubHex64Re.MatchString(x.Publisher) || !contributorKeyRe.MatchString(x.KeyID) || x.BoundAt <= 0 {
			return nil, fmt.Errorf("publisher bindings hold a bad entry")
		}
		p.by[x.Publisher] = x
	}
	return p, nil
}

func (p *hubPublishers) saveLocked() error {
	if p.file == "" {
		return nil
	}
	list := make([]pubBinding, 0, len(p.by))
	for _, x := range p.by {
		list = append(list, x)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Publisher < list[j].Publisher })
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return writeFileAtomic(p.file, b)
}

// verified reports whether publisher is bound to an MFA account here.
func (p *hubPublishers) verified(publisher string) bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.by[publisher]
	return ok
}

func (p *hubPublishers) mine(keyID string) []Map {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := []Map{}
	for _, x := range p.by {
		if x.KeyID == keyID {
			out = append(out, Map{"publisher": x.Publisher, "bound_at": x.BoundAt})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["publisher"].(string) < out[j]["publisher"].(string) })
	return out
}

func pubSigned(gatewayID, challenge, publisher string) []byte {
	return []byte(pubBindDomain + "\x00" + gatewayID + "\x00" + challenge + "\x00" + publisher)
}

// isPublisherRoute reports the CSH-17 routes (self and admin).
func isPublisherRoute(p string) bool {
	return p == "/v1/contributor/publishers" || pubSelfPathRe.MatchString(p) || p == "/v1/admin/contributors/publishers" ||
		pubAdminPathRe.MatchString(p)
}

// handlePublishersAdmin serves the admin routes (caller checked the admin key).
func (g *Gateway) handlePublishersAdmin(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	p := g.pubs
	if p == nil {
		return newErr(404, "publisher badges need GATEWAY_HUB=on", "not_found")
	}
	switch {
	case r.URL.Path == "/v1/admin/contributors/publishers" && r.Method == http.MethodGet:
		p.mu.Lock()
		out := make([]pubBinding, 0, len(p.by))
		for _, x := range p.by {
			out = append(out, x)
		}
		p.mu.Unlock()
		sort.Slice(out, func(i, j int) bool { return out[i].Publisher < out[j].Publisher })
		return ok(w, Map{"object": "list", "data": out})
	case pubAdminPathRe.MatchString(r.URL.Path) && r.Method == http.MethodDelete:
		key := pubAdminPathRe.FindStringSubmatch(r.URL.Path)[1]
		p.mu.Lock()
		_, had := p.by[key]
		delete(p.by, key)
		err := p.saveLocked()
		p.mu.Unlock()
		if !had {
			return newErr(404, "this publisher key is not bound", "not_found")
		}
		if err != nil {
			log.Printf("community hub: publisher bindings write failed")
		}
		log.Printf("community hub: publisher %s unbound by admin key %s", key, k.ID) // SECURITY: audit (NIST AU-2)
		return ok(w, Map{"unbound": true, "publisher": key})
	}
	return newErr(405, "method not allowed", "method_not_allowed")
}

// handlePublishersSelf serves a contributor's own routes (caller checked the contribute scope and rate).
func (g *Gateway) handlePublishersSelf(w http.ResponseWriter, r *http.Request, ip string, k *APIKey) *apiErr {
	p := g.pubs
	if p == nil {
		return newErr(404, "publisher badges need GATEWAY_HUB=on", "not_found")
	}
	switch {
	case r.URL.Path == "/v1/contributor/publishers" && r.Method == http.MethodGet:
		return ok(w, Map{"object": "list", "data": p.mine(k.ID)})
	case r.URL.Path == "/v1/contributor/publishers" && r.Method == http.MethodPost:
		return g.pubBind(w, r, ip, k)
	case pubSelfPathRe.MatchString(r.URL.Path) && r.Method == http.MethodDelete:
		key := pubSelfPathRe.FindStringSubmatch(r.URL.Path)[1]
		p.mu.Lock()
		x, had := p.by[key]
		mine := had && x.KeyID == k.ID
		var err error
		if mine {
			delete(p.by, key)
			err = p.saveLocked()
		}
		p.mu.Unlock()
		if !mine {
			// SECURITY: same answer for "not bound" and "bound to someone else" (CWE-203, CWE-639).
			return newErr(404, "this publisher key is not bound to your account", "not_found")
		}
		if err != nil {
			log.Printf("community hub: publisher bindings write failed")
		}
		log.Printf("community hub: publisher %s unbound by account key %s", key, k.ID)
		return ok(w, Map{"unbound": true, "publisher": key})
	}
	return newErr(405, "method not allowed", "method_not_allowed")
}

// pubBind handles POST /v1/contributor/publishers.
func (g *Gateway) pubBind(w http.ResponseWriter, r *http.Request, ip string, k *APIKey) *apiErr {
	b, e := g.readBodyLimit(w, r, contribBodyLimit)
	if e != nil {
		return e
	}
	ch, _ := b["challenge"].(string)
	pubHex, _ := b["publisher_key_hex"].(string)
	sigHex, _ := b["signature_hex"].(string)
	// SECURITY: exact key set and allow-listed formats before any use (CWE-20).
	if len(b) != 3 || !contribChallengeRe.MatchString(ch) || !hubHex64Re.MatchString(pubHex) || len(sigHex) != 2*ed25519.SignatureSize {
		return newErr(400, "challenge, publisher_key_hex (64 lower-case hex) and signature_hex are required", "invalid_request")
	}
	pub, _ := hex.DecodeString(pubHex)
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return newErr(400, "signature_hex must be hex", "invalid_request")
	}
	// SECURITY: consume the challenge first, whatever happens next (CWE-294, CWE-307).
	open, err := g.contrib.takeChallenge(ch, k.ID)
	if err != nil {
		return newErr(503, "contributor bindings unavailable", "unavailable")
	}
	if !open {
		return newErr(400, "the challenge is unknown, used, expired or was issued to another account", "invalid_request")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), pubSigned(g.Cfg.GatewayID, ch, pubHex), sig) {
		g.fails.Failure(ip) // SECURITY: a bad proof counts toward the per-IP lockout (CWE-307, NIST AC-7)
		return newErr(400, "the signature does not prove the publisher key for this challenge and gateway", "invalid_request")
	}
	p := g.pubs
	p.mu.Lock()
	defer p.mu.Unlock()
	if x, had := p.by[pubHex]; had {
		if x.KeyID != k.ID {
			return newErr(409, "this publisher key is bound to another account", "conflict")
		}
		return ok(w, Map{"bound": true, "publisher": pubHex, "already": true})
	}
	n := 0
	for _, x := range p.by {
		if x.KeyID == k.ID {
			n++
		}
	}
	// SECURITY: caps per account and in total (CWE-770).
	if n >= g.Cfg.ContributorMaxNodes {
		return newErr(409, fmt.Sprintf("an account may bind at most %d publisher keys here", g.Cfg.ContributorMaxNodes), "conflict")
	}
	if len(p.by) >= maxPubBindings {
		return newErr(503, "this gateway holds the most publisher bindings it can", "unavailable")
	}
	p.by[pubHex] = pubBinding{Publisher: pubHex, KeyID: k.ID, BoundAt: time.Now().Unix()}
	if err := p.saveLocked(); err != nil {
		delete(p.by, pubHex)
		return newErr(503, "the binding could not be stored", "unavailable")
	}
	log.Printf("community hub: publisher %s bound to account key %s", pubHex, k.ID) // SECURITY: audit (NIST AU-2)
	return ok(w, Map{"bound": true, "publisher": pubHex, "already": false})
}
