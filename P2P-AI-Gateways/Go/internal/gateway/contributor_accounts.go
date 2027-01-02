// contributor_accounts.go -- contributor accounts with MFA bound to node keys, and a contributor's combined score
// (PRC-B-31 and PRC-B-33 of docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-B.md; design docs/public-network.md section 5
// "Contributor accounts"; feature page docs/features/contributor-accounts.md).
//
// Purpose: on a public network the credits and the reputation of a node should belong to a person, not to whatever
// API key an admin typed. A contributor signs in with their universal account (ADR-030, accounts_accept.go) using a
// multi-factor sign-in, which is the only way the account service grants the scope "contribute"
// (internal/accounts: passkey with user verification, or password plus TOTP; NIST SP 800-63B AAL2). They then prove
// that they hold each node's Ed25519 identity key (NODE-SPEC: peer id = first 40 hex of sha256(public key)), and the
// gateway records the binding peer id -> the account's own gateway key. From then on:
//
//   - approving that node books its credits to the account's key (or must, with GATEWAY_CONTRIBUTOR_ACCOUNTS=require
//     for public-level nodes), and an admin cannot name another key for it;
//   - the account sees its nodes and its combined score; admins see every contributor's.
//
// Flow:
//
//	contributor (account token, scope contribute)  POST /v1/contributor/challenge     -> {challenge} (single use, 10 min)
//	node owner on the node machine                 p2pnode --contributor-proof KEYFILE --gateway-id ID --challenge C
//	                                               -> {peer_id, public_key_hex, signature_hex}
//	contributor                                    POST /v1/contributor/nodes {challenge, peer_id, public_key_hex,
//	                                               signature_hex}                    -> bound
//	signature over: "P2P-AI-CONTRIBUTOR-BIND-v1" 0x00 gateway_id 0x00 challenge 0x00 peer_id
//
// Inputs / trust boundaries: the account token (verified in accountAuth: pinned home keys, audience = this gateway,
// scope contribute), the node's proof (untrusted until the signature checks), the bindings file or Redis hash
// (operator-controlled state, re-checked on read).
//
// Security controls:
//   - NIST IA-2(1), SP 800-63B AAL2: binding needs a token with scope contribute, which the home grants only after a
//     multi-factor sign-in; plain API keys, and account tokens without the scope, are refused (403).
//   - CWE-287 / CWE-347: possession of the node key is proven by an Ed25519 signature over a gateway-issued,
//     single-use challenge tied to this gateway id, the account and the peer id; peer id must equal sha256(public key).
//   - CWE-294 (replay): a challenge is random (256 bits), lives 10 minutes, is used once, and only by the account that
//     asked for it; the signature names this gateway's id, so a proof for another gateway does not work here.
//   - Sybil cost (design 5): at most GATEWAY_CONTRIBUTOR_MAX_NODES nodes per account; while any bound node is
//     quarantined the account can bind no new node and cannot unbind the quarantined one (only an admin can), so a
//     bad node cannot be shed for a fresh identity.
//   - NIST AC-3 / CWE-639: a node is bound to at most one account; an account lists and unbinds only its own nodes.
//   - CWE-770 / CWE-400: at most maxContribBindings bindings, maxContribChallenges open challenges; the file is read up
//     to 4 MiB; request bodies are capped.
//   - CWE-636: an invalid bindings file stops start-up; written atomically and owner-only (CWE-367, CWE-732). Redis
//     errors deny (503) rather than allow.
//   - CWE-359: the binding stores the account's gateway key id only (never the email or the home's subject), and a
//     contributor sees only their own nodes.
//   - NIST AU-2 / CWE-117: binds and unbinds are logged with key id and peer id (both allow-listed formats).
//
// Dependencies: Go standard library (crypto/ed25519, crypto/rand, crypto/sha256) and go-redis (already used by
// shared.go) for the shared mode.
package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	// contribBindDomain separates this signature from every other one a node key makes (attach auth, receipts).
	contribBindDomain     = "P2P-AI-CONTRIBUTOR-BIND-v1"
	contribChallengeTTL   = 10 * time.Minute
	maxContribChallenges  = 4096
	maxContribBindings    = 10000
	maxContribFileBytes   = 4 << 20
	contribBodyLimit      = 4 << 10
	contribChallengePrefx = "p2pcb1_"
)

var (
	// contribChallengeRe: the prefix plus 43 base64url characters (32 random bytes).
	contribChallengeRe = regexp.MustCompile(`^p2pcb1_[A-Za-z0-9_-]{43}$`)
	contribNodePathRe  = regexp.MustCompile(`^/v1/contributor/nodes/([0-9a-f]{40})$`)
	contribAdminNodeRe = regexp.MustCompile(`^/v1/admin/contributors/nodes/([0-9a-f]{40})$`)
)

// contribBinding is one node bound to one account's gateway key.
type contribBinding struct {
	PeerID  string `json:"peer_id"`
	KeyID   string `json:"key_id"`
	BoundAt int64  `json:"bound_at"`
}

func validBinding(b contribBinding) bool {
	return peerIDRe.MatchString(b.PeerID) && contributorKeyRe.MatchString(b.KeyID) && b.BoundAt > 0
}

// contribStore holds bindings and open challenges. Local mode: memory plus an optional owner-only file. Shared mode
// (GATEWAY_REDIS_URL): a Redis hash and single-use challenge keys, so every replica sees the same bindings.
type contribStore struct {
	mu       sync.Mutex
	file     string
	bindings map[string]contribBinding // by peer id
	chals    map[string]contribChallenge
	sh       *SharedState
	now      func() time.Time
}

type contribChallenge struct {
	KeyID string `json:"key_id"`
	Exp   int64  `json:"exp"`
}

func newContribStore(file string) *contribStore {
	return &contribStore{file: file, bindings: map[string]contribBinding{}, chals: map[string]contribChallenge{}, now: time.Now}
}

func (s *SharedState) contribBindKey() string { return s.prefix + ":contrib:bind" }
func (s *SharedState) contribChalKey(ch string) string {
	return s.name("contrib:chal", ch)
}

// useShared moves the bindings to Redis. Local bindings (none when Config.Validate refused the file with Redis) are
// not copied.
func (c *contribStore) useShared(s *SharedState) {
	c.mu.Lock()
	c.sh = s
	c.mu.Unlock()
}

// contribFile is GATEWAY_CONTRIBUTOR_ACCOUNTS_FILE.
type contribFile struct {
	Version  int              `json:"version"`
	Bindings []contribBinding `json:"bindings"`
}

// load reads the bindings file. Missing = empty; anything else wrong stops start-up (CWE-636).
func (c *contribStore) load() error {
	if c.file == "" {
		return nil
	}
	f, err := os.Open(c.file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cannot open the contributor bindings file: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxContribFileBytes+1))
	if err != nil || len(b) > maxContribFileBytes {
		return errors.New("cannot read the contributor bindings file (or it is larger than 4 MiB)")
	}
	var cf contribFile
	if json.Unmarshal(b, &cf) != nil || cf.Version != 1 || len(cf.Bindings) > maxContribBindings {
		return errors.New("the contributor bindings file is not a valid version 1 file")
	}
	m := map[string]contribBinding{}
	for _, x := range cf.Bindings {
		// SECURITY: each record checked as the live path builds it; duplicates refused (CWE-20).
		if !validBinding(x) {
			return errors.New("the contributor bindings file holds an invalid binding")
		}
		if _, dup := m[x.PeerID]; dup {
			return errors.New("the contributor bindings file binds a node twice")
		}
		m[x.PeerID] = x
	}
	c.mu.Lock()
	c.bindings = m
	c.mu.Unlock()
	return nil
}

// saveLocked writes the bindings file (local mode). Caller holds c.mu.
func (c *contribStore) saveLocked() error {
	if c.file == "" || c.sh != nil {
		return nil
	}
	list := make([]contribBinding, 0, len(c.bindings))
	for _, b := range c.bindings {
		list = append(list, b)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].PeerID < list[j].PeerID })
	b, err := json.Marshal(contribFile{Version: 1, Bindings: list})
	if err != nil {
		return err
	}
	return writeFileAtomic(c.file, b) // SECURITY: atomic, owner-only (CWE-367, CWE-732)
}

// newChallenge makes a single-use challenge for account key keyID.
func (c *contribStore) newChallenge(keyID string) (string, int64, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil { // SECURITY: CSPRNG (CWE-338)
		return "", 0, err
	}
	ch := contribChallengePrefx + base64.RawURLEncoding.EncodeToString(raw)
	exp := c.now().Add(contribChallengeTTL).Unix()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sh != nil {
		ctx, cancel := c.sh.ctx()
		defer cancel()
		v, _ := json.Marshal(contribChallenge{KeyID: keyID, Exp: exp})
		if err := c.sh.c.Set(ctx, c.sh.contribChalKey(ch), v, contribChallengeTTL).Err(); err != nil {
			return "", 0, err
		}
		return ch, exp, nil
	}
	now := c.now().Unix()
	for k, v := range c.chals {
		if v.Exp <= now {
			delete(c.chals, k)
		}
	}
	// SECURITY: bounded open challenges (CWE-770); the caller answers 429.
	if len(c.chals) >= maxContribChallenges {
		return "", 0, errContribBusy
	}
	c.chals[ch] = contribChallenge{KeyID: keyID, Exp: exp}
	return ch, exp, nil
}

var errContribBusy = errors.New("too many open contributor challenges")

// takeChallenge consumes ch (single use, CWE-294) and reports whether it was open and issued to keyID.
func (c *contribStore) takeChallenge(ch, keyID string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var got contribChallenge
	if c.sh != nil {
		ctx, cancel := c.sh.ctx()
		defer cancel()
		b, err := c.sh.c.GetDel(ctx, c.sh.contribChalKey(ch)).Bytes()
		if errors.Is(err, redis.Nil) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if json.Unmarshal(b, &got) != nil {
			return false, nil
		}
	} else {
		var has bool
		if got, has = c.chals[ch]; !has {
			return false, nil
		}
		delete(c.chals, ch)
	}
	return got.KeyID == keyID && got.Exp > c.now().Unix(), nil
}

// get returns the binding of peerID.
func (c *contribStore) get(peerID string) (contribBinding, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sh == nil {
		b, ok := c.bindings[peerID]
		return b, ok, nil
	}
	ctx, cancel := c.sh.ctx()
	defer cancel()
	raw, err := c.sh.c.HGet(ctx, c.sh.contribBindKey(), peerID).Bytes()
	if errors.Is(err, redis.Nil) {
		return contribBinding{}, false, nil
	}
	if err != nil {
		return contribBinding{}, false, err
	}
	var b contribBinding
	// SECURITY: a record read back is checked again and must name the field's peer (CWE-345).
	if len(raw) > 1024 || json.Unmarshal(raw, &b) != nil || !validBinding(b) || b.PeerID != peerID {
		return contribBinding{}, false, errors.New("invalid shared binding")
	}
	return b, true, nil
}

// all returns every binding (sorted by peer id).
func (c *contribStore) all() ([]contribBinding, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := []contribBinding{}
	if c.sh == nil {
		for _, b := range c.bindings {
			out = append(out, b)
		}
	} else {
		ctx, cancel := c.sh.ctx()
		defer cancel()
		m, err := c.sh.c.HGetAll(ctx, c.sh.contribBindKey()).Result()
		if err != nil {
			return nil, err
		}
		for pid, raw := range m {
			var b contribBinding
			if len(raw) <= 1024 && json.Unmarshal([]byte(raw), &b) == nil && validBinding(b) && b.PeerID == pid {
				out = append(out, b)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PeerID < out[j].PeerID })
	return out, nil
}

// contribBindLua binds a peer when it is free (or already bound to the same key) and the key holds fewer than the
// per-account cap, atomically across replicas. KEYS[1] the hash; ARGV[1] peer id, ARGV[2] JSON, ARGV[3] key id,
// ARGV[4] per-account cap, ARGV[5] table cap. Returns 1 bound, 0 already bound to the same key, -1 bound to another
// key, -2 account full, -3 table full.
var contribBindLua = redis.NewScript(`
local cur = redis.call('HGET', KEYS[1], ARGV[1])
if cur then
  local ok, rec = pcall(cjson.decode, cur)
  if ok and rec['key_id'] == ARGV[3] then return 0 end
  return -1
end
local n = 0
local all = redis.call('HVALS', KEYS[1])
if #all >= tonumber(ARGV[5]) then return -3 end
for _, v in ipairs(all) do
  local ok, rec = pcall(cjson.decode, v)
  if ok and rec['key_id'] == ARGV[3] then n = n + 1 end
end
if n >= tonumber(ARGV[4]) then return -2 end
redis.call('HSET', KEYS[1], ARGV[1], ARGV[2])
return 1
`)

// bind stores b. Result codes as contribBindLua.
func (c *contribStore) bind(b contribBinding, perAccount int) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sh != nil {
		ctx, cancel := c.sh.ctx()
		defer cancel()
		v, _ := json.Marshal(b)
		n, err := contribBindLua.Run(ctx, c.sh.c, []string{c.sh.contribBindKey()}, b.PeerID, string(v), b.KeyID, perAccount, maxContribBindings).Int()
		return n, err
	}
	if cur, has := c.bindings[b.PeerID]; has {
		if cur.KeyID == b.KeyID {
			return 0, nil
		}
		return -1, nil
	}
	if len(c.bindings) >= maxContribBindings {
		return -3, nil
	}
	n := 0
	for _, x := range c.bindings {
		if x.KeyID == b.KeyID {
			n++
		}
	}
	if n >= perAccount {
		return -2, nil
	}
	c.bindings[b.PeerID] = b
	if err := c.saveLocked(); err != nil {
		delete(c.bindings, b.PeerID) // SECURITY: not stored = not bound (fail closed)
		return 0, err
	}
	return 1, nil
}

// unbind removes peerID's binding when it belongs to keyID ("" = any, admins). Reports whether one was removed.
func (c *contribStore) unbind(peerID, keyID string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sh != nil {
		ctx, cancel := c.sh.ctx()
		defer cancel()
		if keyID != "" {
			n, err := contribUnbindLua.Run(ctx, c.sh.c, []string{c.sh.contribBindKey()}, peerID, keyID).Int()
			return n == 1, err
		}
		n, err := c.sh.c.HDel(ctx, c.sh.contribBindKey(), peerID).Result()
		return n == 1, err
	}
	cur, has := c.bindings[peerID]
	if !has || (keyID != "" && cur.KeyID != keyID) {
		return false, nil
	}
	delete(c.bindings, peerID)
	if err := c.saveLocked(); err != nil {
		c.bindings[peerID] = cur
		return false, err
	}
	return true, nil
}

// contribUnbindLua deletes a binding only when it belongs to ARGV[2]. Returns 1 when deleted.
var contribUnbindLua = redis.NewScript(`
local cur = redis.call('HGET', KEYS[1], ARGV[1])
if not cur then return 0 end
local ok, rec = pcall(cjson.decode, cur)
if ok and rec['key_id'] == ARGV[2] then redis.call('HDEL', KEYS[1], ARGV[1]); return 1 end
return 0
`)

// ---- gateway side ----

// contribOn reports whether contributor accounts are on.
func (g *Gateway) contribOn() bool { return g.contrib != nil }

// boundContributor is the key id of the account node peerID is bound to, or "".
func (g *Gateway) boundContributor(peerID string) (string, error) {
	if g.contrib == nil || peerID == "" {
		return "", nil
	}
	b, ok, err := g.contrib.get(peerID)
	if err != nil || !ok {
		return "", err
	}
	return b.KeyID, nil
}

// contribApproval is the contributor key an approval of node pid at trust level trust gets, given the admin's choice
// (empty = none named). SECURITY (NIST AC-3): a bound node's credits go only to its account; with "require" a
// public-level node must be bound before it can be approved (design 5: public contribution needs an MFA account).
func (g *Gateway) contribApproval(pid, named string, trust Trust) (string, *apiErr) {
	if g.contrib == nil {
		return named, nil
	}
	bound, err := g.boundContributor(pid)
	if err != nil {
		log.Printf("contributor accounts: binding lookup failed (%s)", sanitizeRedisErr(err))
		return "", newErr(503, "contributor bindings unavailable", "unavailable")
	}
	switch {
	case bound != "" && named != "" && named != bound:
		return "", newErr(409, "this node is bound to a contributor account; its credits go to that account's key", "conflict")
	case bound != "":
		return bound, nil
	case g.Cfg.ContributorAccounts == "require" && trust == TrustPublic:
		return "", newErr(409, "a public node must be bound to a contributor account (MFA sign-in) before approval", "failed_precondition")
	}
	return named, nil
}

// contribCreditKey is the key node peerID's credits go to at serve time: the bound account when there is one, else
// the approval's key; with "require" an unbound public node earns nothing (deny by default).
func (g *Gateway) contribCreditKey(peerID string, appr nodeApproval, trust Trust) string {
	if g.contrib == nil {
		return appr.ContributorKey
	}
	bound, err := g.boundContributor(peerID)
	if err != nil {
		return "" // SECURITY: fail closed, no credit (CWE-636)
	}
	if bound != "" {
		return bound
	}
	if g.Cfg.ContributorAccounts == "require" && trust == TrustPublic {
		return ""
	}
	return appr.ContributorKey
}

// contribSigned is the byte string a node signs to bind itself (see the file header).
func contribSigned(gatewayID, challenge, peerID string) []byte {
	return []byte(contribBindDomain + "\x00" + gatewayID + "\x00" + challenge + "\x00" + peerID)
}

// isContributorRoute reports whether p belongs to this file.
func isContributorRoute(p string) bool {
	return p == "/v1/contributor/challenge" || p == "/v1/contributor/nodes" || contribNodePathRe.MatchString(p) ||
		p == "/v1/contributor/score" || p == "/v1/admin/contributors" || contribAdminNodeRe.MatchString(p) ||
		isPublisherRoute(p) // CSH-17 verified publisher badge (hub_publishers.go)
}

// isContributorSelfRoute reports a contributor's own route (challenge, nodes, one node, score), never an admin one.
// The node attachment listener serves only these (node_attach.go), so `p2pnode --contributor` works with the
// gateway_url a node already has.
func isContributorSelfRoute(p string) bool {
	return p == "/v1/contributor/challenge" || p == "/v1/contributor/nodes" || contribNodePathRe.MatchString(p) ||
		p == "/v1/contributor/score"
}

// handleContributor serves the contributor routes.
func (g *Gateway) handleContributor(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if g.contrib == nil {
		return newErr(404, "contributor accounts are not enabled on this gateway", "not_found")
	}
	p, m := r.URL.Path, r.Method
	if strings.HasPrefix(p, "/v1/admin/") {
		k, e := g.auth(ip, r, true)
		if e != nil {
			return e
		}
		if isPublisherRoute(p) {
			return g.handlePublishersAdmin(w, r, k) // CSH-17 (hub_publishers.go)
		}
		switch {
		case p == "/v1/admin/contributors" && m == http.MethodGet:
			return g.contribAdminList(w)
		case contribAdminNodeRe.MatchString(p) && m == http.MethodDelete:
			pid := contribAdminNodeRe.FindStringSubmatch(p)[1]
			done, err := g.contrib.unbind(pid, "")
			if err != nil {
				return newErr(503, "contributor bindings unavailable", "unavailable")
			}
			if !done {
				return newErr(404, "this node is not bound", "not_found")
			}
			log.Printf("contributor accounts: node %s unbound by admin key %s", pid, k.ID) // SECURITY: audit (NIST AU-2)
			return ok(w, Map{"unbound": true, "peer_id": pid})
		}
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	// SECURITY (NIST IA-2(1)): only an account sign-in that carries "contribute" reaches here; accountAuth checked the
	// scope (accountRouteScope). A plain API key, even an admin's, is refused: binding proves a person with MFA.
	if !infoOf(r.Context()).accountScoped() {
		return newErr(403, "contributor routes need an account sign-in with the contribute scope (passkey or authenticator code)", "forbidden")
	}
	if m != http.MethodGet {
		if e := g.enforce(k); e != nil {
			return e
		}
	}
	if isPublisherRoute(p) {
		return g.handlePublishersSelf(w, r, ip, k) // CSH-17 verified publisher badge (hub_publishers.go)
	}
	switch {
	case p == "/v1/contributor/challenge" && m == http.MethodPost:
		ch, exp, err := g.contrib.newChallenge(k.ID)
		if errors.Is(err, errContribBusy) {
			ae := newErr(429, "too many open challenges, try again later", "rate_limited")
			ae.retry = 30
			return ae
		}
		if err != nil {
			return newErr(503, "contributor bindings unavailable", "unavailable")
		}
		return ok(w, Map{"challenge": ch, "expires_at": exp, "gateway_id": g.Cfg.GatewayID,
			"sign_with": "p2pnode --contributor-proof <identity key file> --gateway-id " + g.Cfg.GatewayID + " --challenge " + ch})
	case p == "/v1/contributor/nodes" && m == http.MethodPost:
		return g.contribBind(w, r, ip, k)
	case p == "/v1/contributor/nodes" && m == http.MethodGet:
		return g.contribMine(w, k)
	case p == "/v1/contributor/score" && m == http.MethodGet:
		s, err := g.contribScore(k.ID)
		if err != nil {
			return newErr(503, "contributor bindings unavailable", "unavailable")
		}
		return ok(w, s)
	case contribNodePathRe.MatchString(p) && m == http.MethodDelete:
		pid := contribNodePathRe.FindStringSubmatch(p)[1]
		// SECURITY (design 5): a quarantined node stays bound until an admin looks at it, so the account cannot shed it.
		if g.nodeQuarantined(pid) {
			return newErr(409, "this node is quarantined; only an admin can unbind it", "conflict")
		}
		done, err := g.contrib.unbind(pid, k.ID)
		if err != nil {
			return newErr(503, "contributor bindings unavailable", "unavailable")
		}
		if !done {
			// SECURITY: same answer for "not bound" and "bound to someone else" (CWE-203, CWE-639).
			return newErr(404, "this node is not bound to your account", "not_found")
		}
		log.Printf("contributor accounts: node %s unbound by account key %s", pid, k.ID)
		return ok(w, Map{"unbound": true, "peer_id": pid})
	}
	return newErr(405, "method not allowed", "method_not_allowed")
}

// contribBind handles POST /v1/contributor/nodes.
func (g *Gateway) contribBind(w http.ResponseWriter, r *http.Request, ip string, k *APIKey) *apiErr {
	b, e := g.readBodyLimit(w, r, contribBodyLimit)
	if e != nil {
		return e
	}
	ch, _ := b["challenge"].(string)
	pid, _ := b["peer_id"].(string)
	pubHex, _ := b["public_key_hex"].(string)
	sigHex, _ := b["signature_hex"].(string)
	// SECURITY: allow-listed formats before any use (CWE-20).
	if !contribChallengeRe.MatchString(ch) || !peerIDRe.MatchString(pid) || len(pubHex) != 2*ed25519.PublicKeySize || len(sigHex) != 2*ed25519.SignatureSize {
		return newErr(400, "challenge, peer_id, public_key_hex and signature_hex are required in their exact formats", "invalid_request")
	}
	pub, err1 := hex.DecodeString(pubHex)
	sig, err2 := hex.DecodeString(sigHex)
	if err1 != nil || err2 != nil {
		return newErr(400, "public_key_hex and signature_hex must be hex", "invalid_request")
	}
	// SECURITY: the challenge is consumed first, whatever happens next, so a failed proof cannot be retried with it
	// (CWE-294, CWE-307).
	open, err := g.contrib.takeChallenge(ch, k.ID)
	if err != nil {
		return newErr(503, "contributor bindings unavailable", "unavailable")
	}
	if !open {
		return newErr(400, "the challenge is unknown, used, expired or was issued to another account", "invalid_request")
	}
	sum := sha256.Sum256(pub)
	if hex.EncodeToString(sum[:])[:40] != pid {
		return newErr(400, "peer_id does not match the public key", "invalid_request")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), contribSigned(g.Cfg.GatewayID, ch, pid), sig) {
		g.fails.Failure(ip) // SECURITY: a bad proof counts toward the per-IP lockout (CWE-307, NIST AC-7)
		return newErr(400, "the signature does not prove the node key for this challenge and gateway", "invalid_request")
	}
	// SECURITY (design 5): no new identities while one of the account's nodes is quarantined.
	if mine, err := g.contribKeyNodes(k.ID); err != nil {
		return newErr(503, "contributor bindings unavailable", "unavailable")
	} else {
		for _, x := range mine {
			if g.nodeQuarantined(x.PeerID) {
				return newErr(409, "one of your nodes is quarantined; new nodes can be bound after an admin cleared it", "conflict")
			}
		}
	}
	rec := contribBinding{PeerID: pid, KeyID: k.ID, BoundAt: time.Now().Unix()}
	res, err := g.contrib.bind(rec, g.Cfg.ContributorMaxNodes)
	if err != nil {
		log.Printf("contributor accounts: storing a binding failed (%s)", sanitizeRedisErr(err))
		return newErr(503, "the binding could not be stored", "unavailable")
	}
	switch res {
	case -1:
		return newErr(409, "this node is already bound to another account", "conflict")
	case -2:
		return newErr(409, fmt.Sprintf("an account may bind at most %d nodes here", g.Cfg.ContributorMaxNodes), "conflict")
	case -3:
		return newErr(503, "this gateway holds the most bindings it can", "unavailable")
	}
	if res == 1 {
		log.Printf("contributor accounts: node %s bound to account key %s", pid, k.ID) // SECURITY: audit (NIST AU-2)
	}
	return ok(w, Map{"bound": true, "peer_id": pid, "already": res == 0})
}

// contribKeyNodes lists the bindings of key id.
func (g *Gateway) contribKeyNodes(keyID string) ([]contribBinding, error) {
	all, err := g.contrib.all()
	if err != nil {
		return nil, err
	}
	out := []contribBinding{}
	for _, b := range all {
		if b.KeyID == keyID {
			out = append(out, b)
		}
	}
	return out, nil
}

// contribMine handles GET /v1/contributor/nodes: the caller's own nodes and score.
func (g *Gateway) contribMine(w http.ResponseWriter, k *APIKey) *apiErr {
	s, err := g.contribScore(k.ID)
	if err != nil {
		return newErr(503, "contributor bindings unavailable", "unavailable")
	}
	return ok(w, s)
}

// contribAdminList handles GET /v1/admin/contributors: every account key with bound nodes and its combined score.
func (g *Gateway) contribAdminList(w http.ResponseWriter) *apiErr {
	all, err := g.contrib.all()
	if err != nil {
		return newErr(503, "contributor bindings unavailable", "unavailable")
	}
	seen := map[string]bool{}
	out := []Map{}
	for _, b := range all {
		if seen[b.KeyID] {
			continue
		}
		seen[b.KeyID] = true
		s, err := g.contribScore(b.KeyID)
		if err != nil {
			return newErr(503, "contributor bindings unavailable", "unavailable")
		}
		s["key_id"] = b.KeyID
		out = append(out, s)
	}
	return ok(w, Map{"contributors": out, "mode": g.Cfg.ContributorAccounts})
}

// nodeRepName is the registry name of an approved or attached node (reputation is kept by that name).
func (g *Gateway) nodeRepName(peerID string) string {
	if g.attach == nil {
		return ""
	}
	g.attach.mu.Lock()
	p := g.attach.peers[peerID]
	name := ""
	if p != nil {
		name = registryName(p.nodeName, p.peerID)
	}
	g.attach.mu.Unlock()
	if name == "" && g.attach.approvals != nil {
		if a, ok := g.attach.approvals.get(peerID); ok {
			name = a.NodeName
		}
	}
	return name
}

// nodeQuarantined reports whether reputation quarantined node peerID.
func (g *Gateway) nodeQuarantined(peerID string) bool {
	name := g.nodeRepName(peerID)
	if name == "" {
		return false
	}
	_, _, _, q, _ := g.Reg.repRecord(name)
	return q
}

// repRecord is name's decayed reputation tallies, strikes and quarantine flag; known is false when it has no record.
func (r *Registry) repRecord(name string) (good, bad float64, strikes int, quarantined, known bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.rep[name]
	if e == nil {
		return 0, 0, 0, false, false
	}
	c := *e
	c.Decay(r.clock(), r.repCfg.HalfLifeSec)
	return c.Good, c.Bad, c.Strikes, c.QuarantinedAt > 0, true
}

// contribScore is key id's combined score (PRC-B-33): its bound nodes' reputation records pooled into one, times the
// share of its credits that were not voided.
//
//	pooled   = (sum good + 1) / (sum good + sum bad + 5)     the same prior as one node (reputation.go): a new account
//	                                                         scores 0.2, and many fresh nodes do not raise it (Sybil)
//	quality  = earned / (earned + voided)                    1 with no credit history
//	combined = pooled * quality, held below the quarantine threshold while any bound node is quarantined
//
// It is a report for the contributor and admins; it changes no routing (reputation per node still does that).
func (g *Gateway) contribScore(keyID string) (Map, error) {
	mine, err := g.contribKeyNodes(keyID)
	if err != nil {
		return nil, err
	}
	var good, bad float64
	strikes, quarantinedN := 0, 0
	nodes := []Map{}
	for _, b := range mine {
		n := Map{"peer_id": b.PeerID, "bound_at": b.BoundAt}
		if g.attach != nil && g.attach.approvals != nil {
			if a, ok := g.attach.approvals.get(b.PeerID); ok {
				n["approved"] = true
				n["trust"] = g.attach.levelOf(b.PeerID, a).String()
			} else {
				n["approved"] = false
			}
		}
		if name := g.nodeRepName(b.PeerID); name != "" {
			n["node"] = name
			if gd, bd, st, q, known := g.Reg.repRecord(name); known {
				good, bad, strikes = good+gd, bad+bd, strikes+st
				n["reputation"] = Map{"good": round2(gd), "bad": round2(bd), "strikes": st, "quarantined": q,
					"score": round2((gd + repPriorGood) / (gd + bd + repPriorGood + repPriorBad))}
				if q {
					quarantinedN++
				}
			}
		}
		nodes = append(nodes, n)
	}
	pooled := (good + repPriorGood) / (good + bad + repPriorGood + repPriorBad)
	quality := 1.0
	var credits Map
	if g.credits != nil {
		credits = g.credits.view(keyID)
		if credits != nil {
			earned, _ := credits["earned"].(int64)
			voided, _ := credits["voided"].(int64)
			if earned+voided > 0 {
				quality = float64(earned) / float64(earned+voided)
			}
		}
	}
	combined := pooled * quality
	if quarantinedN > 0 {
		// SECURITY (design 5): an account with a quarantined node never reports a passing score.
		combined = math.Min(combined, g.Cfg.ReputationQuarantine*0.99)
	}
	out := Map{"nodes": nodes, "node_count": len(nodes), "max_nodes": g.Cfg.ContributorMaxNodes,
		"score": Map{"combined": round2(combined), "pooled_reputation": round2(pooled), "credit_quality": round2(quality),
			"good": round2(good), "bad": round2(bad), "strikes": strikes, "quarantined_nodes": quarantinedN}}
	if credits != nil {
		out["credits"] = credits
	}
	return out, nil
}
