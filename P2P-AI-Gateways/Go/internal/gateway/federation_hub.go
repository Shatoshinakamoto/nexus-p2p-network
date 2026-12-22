package gateway

// federation_hub.go -- the federation hub (platform roadmap phase 7, slice 7b).
//
// Purpose: lets this gateway act as a federation *hub* (docs/features/federation-design.md):
// independent member gateways (federation_member.go) connect to it over HTTPS, report what they
// can serve, and run hub users' chat requests on their own networks. The hub is a gateway with
// one more listener; its users, keys, limits, usage records and routing are the gateway's own.
//
//	member --hello (enrollment token), auth (Ed25519 challenge)--> hub listener
//	member --heartbeat: capacity record--> hub: registry entries "fed-<member>-<level>"
//	hub user --POST /v1/chat/completions--> hub: routing picks a member entry like a node
//	hub --signed fed_infer (and fed_cancel) in the next heartbeat answer--> member
//	member --command_result--> hub: answer rebuilt from allow-listed fields, then the user
//
// Settings: GATEWAY_FEDERATION_HUB, GATEWAY_FEDERATION_HUB_LISTEN, GATEWAY_FEDERATION_HUB_KEY_FILE,
// GATEWAY_FEDERATION_HUB_PUBKEY_FILE, GATEWAY_FEDERATION_HUB_MEMBERS_FILE (config.go,
// validFederationHubConfig). Admin routes (server.go, admin only): GET /v1/admin/federation/hub,
// GET /v1/admin/federation/members, POST /v1/admin/federation/members/approve,
// DELETE /v1/admin/federation/members/{member_id}, POST and GET /v1/admin/federation/tokens,
// DELETE /v1/admin/federation/tokens/{token_id}; clusters and the monitor key role
// (federation_hub_clusters.go): GET and POST /v1/admin/federation/clusters, PATCH and DELETE
// /v1/admin/federation/clusters/{name}, POST /v1/admin/federation/members/cluster.
//
// Inputs / trust boundaries:
//   - Everything a member sends is untrusted: hello, auth, capacity records and results. Each is
//     size-bounded, strictly parsed and pattern-checked before use. A capacity record is a
//     routing hint (labelled self_reported), never a proof.
//   - Hub users' requests reach members only as fed_infer commands built here from allow-listed
//     fields (model, messages as role and text, the seven generation options, the level and a
//     pseudonym), never the user's key, identity, files, tools or workspace.
//   - The hub's secrets: the command key (GATEWAY_FEDERATION_HUB_KEY_FILE) and the members file
//     (token digests and the pseudonym key). Neither is logged or returned by any route; a new
//     enrollment token is shown once, at creation.
//
// Security controls:
//   - NIST IA-3, AC-2, CWE-306, CWE-287: a member joins only with a per-member enrollment token
//     the hub admin issued (stored as its SHA-256; one token binds to one member key), proves its
//     key with an Ed25519 challenge over both nonces and the hub id (tag "P2PFED-AUTH-V1"), and
//     gets no work until an admin approves it. New members are pending; approval sets the level.
//   - NIST AC-4, CWE-200: effective trust. A member entry's level is the lower of the member's
//     level at the hub and its nodes' levels, so a "trusted" request goes only to a trusted
//     member with trusted (or private) nodes for that model. Members are never "private":
//     private requests stay on the hub operator's own nodes.
//   - NIST SC-8, SC-13, CWE-345, CWE-294: commands are Ed25519 envelopes in the NODE-SPEC 3.1
//     layout with the tag "P2PFED-CMD-V1", a 120 s lifetime and a random 16-byte nonce; the
//     member verifies them against the pinned hub key.
//   - NIST SC-8, SC-23, CWE-319: the hub listener is HTTPS only (TLS 1.2 minimum), with no
//     plaintext option, not even GATEWAY_ALLOW_INSECURE_HTTP.
//   - NIST SI-10, CWE-20, CWE-345: answers are rebuilt from allow-listed fields (content at most
//     4 MiB of valid UTF-8, done_reason stop or length); token counts are capped by what the
//     request allowed, so a member cannot overcharge a hub user's quota beyond the request.
//   - NIST SC-5, CWE-770, CWE-400: bounded members (256), tokens (512), pending hellos, command
//     queues (64 per member), commands per heartbeat answer (32, 12 MiB), body sizes, and at most
//     the member's reported max_concurrent requests in flight to it. A member that fails is
//     quarantined by the scheduler like a node, and keeps its quarantine across record changes.
//   - NIST AU-2, AU-3, AU-12, CWE-532, CWE-117: one structured log record per federated request
//     and per member event (member id, model, level, token counts, outcome, duration), never the
//     prompt, the answer or a token. Member-supplied values are pattern-checked before logging.
//   - NIST SP 800-57 key separation, CWE-321: the hub command key must differ from the node key,
//     the plan key and the members file; a gateway cannot be a member and a hub at once.
//   - CWE-732, CWE-367: the members file is written owner-only and atomically, and a file others
//     can write is refused at start-up (checked on the open file).
//
// Dependencies: Go standard library only (crypto/ed25519, crypto/hmac, crypto/sha256, net/http).

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/accounts"
)

const (
	// hubMaxMembers and hubMaxTokens bound the members file and the in-memory tables (CWE-770).
	hubMaxMembers = 256
	hubMaxTokens  = 512
	// hubMaxPending bounds hellos waiting for their auth signature.
	hubMaxPending = 1024
	// hubCommandTTLSec is the lifetime of a signed command (the member accepts at most 300 s).
	hubCommandTTLSec = 120
	// hubMaxQueued bounds the commands waiting for one member's next heartbeat.
	hubMaxQueued = 64
	// hubCommandsPerBeat and hubMaxBeatAnswer bound one heartbeat answer; the member refuses more
	// than 32 commands and answers larger than 16 MiB.
	hubCommandsPerBeat = 32
	hubMaxBeatAnswer   = 12 << 20
	// hubMaxSmallBody bounds hello, auth, leave and results with nothing outstanding;
	// hubMaxBeatBody bounds a heartbeat (a capacity record of at most 256 models).
	hubMaxSmallBody = 64 << 10
	hubMaxBeatBody  = 1 << 20
	// hubMaxResultBytes bounds a command result while a fed_infer is outstanding: 4 MiB of
	// content, which JSON escaping can grow up to six times, plus the other fields.
	hubMaxResultBytes = 25 << 20
	// hubMaxMembersFile bounds the members file read at start-up.
	hubMaxMembersFile = 4 << 20
	// hubTokenPrefix marks enrollment tokens so a leaked one is recognisable (secret scanning).
	hubTokenPrefix = "p2pfed_"
	// hubOpenTokenID is the reserved token id of members that joined by open enrollment. It matches
	// the token id form so the members file stays valid; no real token ever has it.
	hubOpenTokenID = "t000000000000"
)

var (
	// hubLabelRe is an admin label for a token or member: short and printable (CWE-117).
	hubLabelRe = regexp.MustCompile(`^[A-Za-z0-9 ._:@-]{0,64}$`)
	// hubSoftwareRe is the member's software string from hello.
	hubSoftwareRe = regexp.MustCompile(`^[A-Za-z0-9._:/+-]{1,64}$`)
	// hubTokenIDRe is an enrollment token id ("t" + 12 hex).
	hubTokenIDRe = regexp.MustCompile(`^t[0-9a-f]{12}$`)
	// hubCodeRe is an error code a member reports; anything else is logged as "error".
	hubCodeRe = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	// hubMemberPathRe and hubTokenPathRe are the admin DELETE paths.
	hubMemberPathRe = regexp.MustCompile(`^/v1/admin/federation/members/([0-9a-f]{40})$`)
	hubTokenPathRe  = regexp.MustCompile(`^/v1/admin/federation/tokens/(t[0-9a-f]{12})$`)
	// hubPseudonymTag separates the pseudonym HMAC from any other use of the key.
	hubPseudonymTag = []byte("P2PFED-USER-V1")
)

// hubToken is one member enrollment token as the members file keeps it.
type hubToken struct {
	ID        string `json:"id"`
	Label     string `json:"label,omitempty"`
	SHA256    string `json:"sha256"` // SECURITY: the digest only, never the token (CWE-256)
	CreatedAt int64  `json:"created_at"`
	CreatedBy string `json:"created_by"`
	MemberID  string `json:"member_id,omitempty"` // bound on first successful auth
	Revoked   bool   `json:"revoked,omitempty"`
}

// hubMember is one member as the members file keeps it.
type hubMember struct {
	MemberID     string `json:"member_id"`
	PublicKeyHex string `json:"public_key_hex"`
	TokenID      string `json:"token_id"`
	Label        string `json:"label,omitempty"`
	Status       string `json:"status"` // pending, approved or revoked
	Trust        string `json:"trust"`  // trusted or public; meaningful once approved
	FirstSeen    int64  `json:"first_seen"`
	ApprovedAt   int64  `json:"approved_at,omitempty"`
	ApprovedBy   string `json:"approved_by,omitempty"`
	Cluster      string `json:"cluster,omitempty"` // a hubCluster name, or "" (federation_hub_clusters.go)
	// Audience is the member's GATEWAY_ID for account tokens (phase A2b, federation_hub_accounts.go):
	// bound on the first record that names one, unique among members, cleared by a new approval.
	Audience string `json:"accounts_audience,omitempty"`
	// Operator is the pairwise subject of the signed-in person who runs this open member
	// (GATEWAY_FEDERATION_HUB_OPERATOR, federation_hub_operator.go); a pseudonym, never an account id.
	Operator string `json:"operator,omitempty"`
}

// hubFile is the members file (GATEWAY_FEDERATION_HUB_MEMBERS_FILE).
type hubFile struct {
	Version      int         `json:"version"`
	PseudonymKey string      `json:"pseudonym_key_hex"` // SECURITY: a secret; the file is 0600
	Tokens       []hubToken  `json:"tokens"`
	Members      []hubMember `json:"members"`
	// Clusters (slice 7e) is omitted while empty, so a file written by an older hub reads the same.
	Clusters []hubCluster `json:"clusters,omitempty"`
}

// hubCapModel is one model of a validated capacity record.
type hubCapModel struct {
	name    string
	digests []string // normalised (no "sha256:" prefix), sorted
	nodes   map[Trust]int
}

// hubCapacity is a validated capacity record (docs/features/federation-member.md section 2.2).
type hubCapacity struct {
	models           []hubCapModel
	free, maxConc    int
	quota            int64
	minNode          Trust
	usageUnavailable bool
	// Slice 7g (federation_nested.go): leaf gateways and depth under the member (1 and 0 for a
	// plain gateway), its display kind, and whether the record carried them (nested-aware member).
	gateways, depth int
	kind            string
	nested          bool
	// audience is the member's GATEWAY_ID for account tokens (phase A2b), or "".
	audience string
	// trace: the member takes the hub's traceparent in fed_infer (fedTraceFeature).
	trace bool
	// payAttest: the member signs paid answers when fed_infer carries attest_nonce (NSR-33f, pay_federation.go).
	payAttest bool
	// shards: the member's automatic-cluster summary (fedShardsFeature, federation_shards.go); nil when not sent.
	shards []shardAdvert
}

// hubWait is one command whose result the hub waits for.
type hubWait struct {
	ch     chan Map      // the member's command_result (buffered 1, used once)
	picked chan struct{} // closed when a heartbeat hands the command to the member
	done   bool          // picked has been closed; guarded by fedHub.mu
}

// hubQueued is one signed command waiting for the member's next heartbeat.
type hubQueued struct {
	cid  string
	env  Map
	size int
}

// hubStats are one member's counters since the hub started (admin view).
type hubStats struct {
	Requests         int64 `json:"requests"`
	OK               int64 `json:"ok"`
	Errors           int64 `json:"errors"`
	Refused          int64 `json:"refused"`
	Cancelled        int64 `json:"cancelled"`
	Timeouts         int64 `json:"timeouts"`
	InvalidResults   int64 `json:"invalid_results"`
	InvalidRecords   int64 `json:"invalid_records"`
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
	LastLatencyMS    int64 `json:"last_latency_ms"`
	// Experience relay (experience_share.go): records taken from this member, relayed to it, and refused from it.
	ExperienceIn      int64 `json:"experience_in"`
	ExperienceOut     int64 `json:"experience_out"`
	ExperienceRefused int64 `json:"experience_refused"`
	// rel: outcomes of the last 24 hours for the reliability figure (federation_hub_clusters.go); not shown.
	rel hubRel
}

// hubLink is one member's live session. Guarded by fedHub.mu.
type hubLink struct {
	memberID  string
	tokenHash string // SHA-256 of the session token
	lastSeen  time.Time
	software  string
	capacity  *hubCapacity
	queue     []hubQueued
	waits     map[string]*hubWait
	inflight  int
	nodes     map[Trust]*Node // registry entries by level (trusted, public)
	// Experience relay (experience_share.go): when this member last sent a batch, and whether it said it accepts
	// records (false until it says so).
	lastExp   time.Time
	acceptExp bool
	// Phase A2b (federation_hub_accounts.go): whether this session got the account service
	// announcement, and the revocations waiting for its next heartbeat.
	acctSent bool
	acctRevs []acctRev
	acctSess []acctRev // PRC-B-39 session revocations waiting for this member (fed_acct_sessions)
	// NR-11 (federation_inventory.go): the inventory accepted with its digest in this session.
	inv *hubInventory
}

// hubPending is a hello waiting for its auth signature.
type hubPending struct {
	cn, sn, pub []byte
	tokenID     string
	software    string
	operator    string // pairwise subject from X-P2P-Operator ("" unless the hub requires it)
	at          time.Time
}

// fedHub serves the member protocol and routes hub requests to members.
type fedHub struct {
	g     *Gateway
	op    *hubOperatorGate // nil unless GATEWAY_FEDERATION_HUB_OPERATOR=on (federation_hub_operator.go)
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
	hubID string
	path  string
	now   func() time.Time
	srv   *http.Server

	mu        sync.Mutex
	pseudoKey []byte
	tokens    map[string]hubToken   // token id -> token
	byHash    map[string]string     // token digest -> token id
	members   map[string]hubMember  // member id -> member
	clusters  map[string]hubCluster // cluster name -> cluster (federation_hub_clusters.go)
	pending   map[string]*hubPending
	sessions  map[string]*hubLink // session token digest -> link
	links     map[string]*hubLink // member id -> link
	stats     map[string]*hubStats
	// projects is the active-project set of placement (federation_hub_place.go); own lock.
	projects hubProjects
	// acct is the account service beside this hub (federation_hub_accounts.go), or nil.
	acct *hubAcct
	// a2aDir is the A2A card directory (a2a_dir_v1, a2a_directory.go): member id -> published card; under mu.
	a2aDir map[string]a2aDirEntry
}

// validFederationHubConfig checks the GATEWAY_FEDERATION_HUB* settings without I/O (the admin
// config wizard runs it on proposed settings).
//
// SECURITY: fail closed (CWE-636): no plaintext listener, distinct key files (NIST SP 800-57),
// and one replica only. A hub may also be a member (nested hubs, federation_nested.go).
func validFederationHubConfig(c *Config) error {
	switch c.FederationHub {
	case "off":
		return nil
	case "on":
	default:
		return errors.New("GATEWAY_FEDERATION_HUB must be off or on")
	}
	if c.FederationHubListen == "" {
		return errors.New("GATEWAY_FEDERATION_HUB needs GATEWAY_FEDERATION_HUB_LISTEN (host:port of the member listener)")
	}
	if _, _, err := net.SplitHostPort(c.FederationHubListen); err != nil {
		return errors.New("GATEWAY_FEDERATION_HUB_LISTEN must be host:port")
	}
	if c.FederationHubListen == c.Listen || c.FederationHubListen == c.NodeListen {
		return errors.New("GATEWAY_FEDERATION_HUB_LISTEN must differ from GATEWAY_LISTEN and GATEWAY_NODE_LISTEN")
	}
	// SECURITY: members only speak HTTPS; there is no development exception (CWE-319).
	if c.TLSCert == "" || c.TLSKey == "" {
		return errors.New("GATEWAY_FEDERATION_HUB needs GATEWAY_TLS_CERT and GATEWAY_TLS_KEY (the member listener is HTTPS only)")
	}
	if c.FederationHubKeyFile == "" {
		return errors.New("GATEWAY_FEDERATION_HUB needs GATEWAY_FEDERATION_HUB_KEY_FILE (the command key, created on first start)")
	}
	if c.FederationHubMembersFile == "" {
		return errors.New("GATEWAY_FEDERATION_HUB needs GATEWAY_FEDERATION_HUB_MEMBERS_FILE (tokens and approvals)")
	}
	kf, mf := filepath.Clean(c.FederationHubKeyFile), filepath.Clean(c.FederationHubMembersFile)
	if kf == mf {
		return errors.New("GATEWAY_FEDERATION_HUB_KEY_FILE and GATEWAY_FEDERATION_HUB_MEMBERS_FILE must differ")
	}
	// A gateway may be a hub and a member at once (nested hubs, slice 7g): the member's key and
	// token files must differ from the hub's files too (NIST SP 800-57 key separation).
	for _, other := range []string{c.NodeKeyFile, c.PlanKeyFile, c.NodeApprovalsFile, c.FederationHubPubKeyFile, c.FederationKeyFile, c.FederationTokenFile} {
		if other != "" && (filepath.Clean(other) == kf || filepath.Clean(other) == mf) {
			return errors.New("GATEWAY_FEDERATION_HUB_KEY_FILE and GATEWAY_FEDERATION_HUB_MEMBERS_FILE must differ from the other key, approval and public key files")
		}
	}
	if c.FederationHubOpen && (c.FederationHubOpenMax < 1 || c.FederationHubOpenMax > 1000) {
		return errors.New("GATEWAY_FEDERATION_HUB_OPEN_MAX must be 1..1000")
	}
	if oc := c.FederationHubOpenCluster; oc != "none" && !hubClusterRe.MatchString(oc) {
		return errors.New("GATEWAY_FEDERATION_HUB_OPEN_CLUSTER must be a cluster name ([a-z0-9][a-z0-9-]{0,31}) or none")
	}
	if c.RedisURL != "" {
		// Member sessions live in one process; several replicas would each see some members.
		return errors.New("GATEWAY_FEDERATION_HUB runs as one replica in this version; unset GATEWAY_REDIS_URL")
	}
	return nil
}

// newFedHub loads the command key and the members file.
//
// SECURITY: the key file gets the node key's owner-only checks (CWE-732) and must differ from
// the node and plan keys (NIST SP 800-57); a members file that is unsafe or invalid stops
// start-up (fail closed, CWE-636).
func newFedHub(g *Gateway) (*fedHub, error) {
	priv, err := loadOrCreateSeedKey(g.Cfg.FederationHubKeyFile, "federation hub key file")
	if err != nil {
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	if g.attach != nil && bytes.Equal(pub, g.attach.ident.Pub) {
		return nil, errors.New("the federation hub key must differ from the node command key")
	}
	if g.plans != nil && strings.EqualFold(hex.EncodeToString(pub), g.plans.publicHex()) {
		return nil, errors.New("the federation hub key must differ from the plan key")
	}
	if !fedIDRe.MatchString(g.Cfg.GatewayID) {
		return nil, errors.New("GATEWAY_ID must match [A-Za-z0-9._:-]{1,64} to be a federation hub id")
	}
	h := &fedHub{g: g, priv: priv, pub: pub, hubID: g.Cfg.GatewayID, path: g.Cfg.FederationHubMembersFile,
		now: time.Now, tokens: map[string]hubToken{}, byHash: map[string]string{}, members: map[string]hubMember{},
		clusters: map[string]hubCluster{}, pending: map[string]*hubPending{}, sessions: map[string]*hubLink{}, links: map[string]*hubLink{},
		stats: map[string]*hubStats{}}
	if err := h.load(); err != nil {
		return nil, err
	}
	if h.op, err = newHubOperatorGate(&g.Cfg); err != nil {
		return nil, err
	}
	if g.Cfg.FederationHubAccountsHome != "" {
		if h.acct, err = newHubAcct(g.Cfg); err != nil {
			return nil, err
		}
	}
	if g.Cfg.FederationHubPubKeyFile != "" {
		if err := writePublicKeyFile(g.Cfg.FederationHubPubKeyFile, hex.EncodeToString(pub)); err != nil {
			return nil, fmt.Errorf("publishing the hub public key: %w", err)
		}
	}
	return h, nil
}

// load reads the members file, or starts a new one (with a new pseudonym key) when it is missing.
func (h *fedHub) load() error {
	f, err := os.Open(h.path)
	if errors.Is(err, os.ErrNotExist) {
		k := make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			return err
		}
		h.pseudoKey = k
		return h.saveLocked()
	}
	if err != nil {
		return errors.New("cannot open the federation hub members file")
	}
	defer f.Close()
	// SECURITY: checked on the open file, so the file checked is the file read (CWE-367). The
	// file holds the pseudonym key, so group and others may not even read it (CWE-732).
	if runtime.GOOS != "windows" {
		st, err := f.Stat()
		if err != nil {
			return err
		}
		if st.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%s must be readable and writable by its owner only (chmod 600)", h.path)
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, hubMaxMembersFile+1))
	if err != nil {
		return err
	}
	if len(b) > hubMaxMembersFile {
		return fmt.Errorf("%s is larger than %d bytes", h.path, hubMaxMembersFile)
	}
	var d hubFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return fmt.Errorf("%s is not a valid members file", h.path)
	}
	k, err := hex.DecodeString(d.PseudonymKey)
	if d.Version != 1 || err != nil || len(k) != 32 || len(d.Tokens) > hubMaxTokens || len(d.Members) > hubMaxMembers {
		return fmt.Errorf("%s is not a valid members file", h.path)
	}
	h.pseudoKey = k
	// SECURITY: a record that fails validation stops start-up rather than being skipped, since
	// a skipped record silently changes who may join (CWE-20, CWE-636).
	for _, t := range d.Tokens {
		if !hubTokenIDRe.MatchString(t.ID) || !sha256HexRe.MatchString(t.SHA256) || !hubLabelRe.MatchString(t.Label) ||
			len(t.CreatedBy) > 64 || (t.MemberID != "" && !peerIDRe.MatchString(t.MemberID)) || h.byHash[t.SHA256] != "" {
			return fmt.Errorf("%s holds an invalid token record", h.path)
		}
		h.tokens[t.ID], h.byHash[t.SHA256] = t, t.ID
	}
	for _, m := range d.Members {
		pub, err := hex.DecodeString(m.PublicKeyHex)
		if err != nil || len(pub) != ed25519.PublicKeySize || sha256Hex(pub)[:40] != m.MemberID ||
			!hubTokenIDRe.MatchString(m.TokenID) || !hubLabelRe.MatchString(m.Label) || len(m.ApprovedBy) > 64 ||
			(m.Status != "pending" && m.Status != "approved" && m.Status != "revoked") ||
			(m.Trust != "trusted" && m.Trust != "public") {
			return fmt.Errorf("%s holds an invalid member record", h.path)
		}
		h.members[m.MemberID] = m
	}
	cl, okCl := validClusters(d.Clusters)
	if !okCl {
		return fmt.Errorf("%s holds an invalid cluster record", h.path)
	}
	for _, m := range h.members {
		// SECURITY: a member in a cluster that does not exist means the file was edited badly (CWE-20).
		if _, has := cl[m.Cluster]; m.Cluster != "" && !has {
			return fmt.Errorf("%s names a cluster that does not exist", h.path)
		}
	}
	h.clusters = cl
	return nil
}

// saveLocked writes the members file. Caller holds h.mu (or is the only user, at start-up).
func (h *fedHub) saveLocked() error {
	d := hubFile{Version: 1, PseudonymKey: hex.EncodeToString(h.pseudoKey), Tokens: []hubToken{}, Members: []hubMember{}}
	for _, t := range h.tokens {
		d.Tokens = append(d.Tokens, t)
	}
	for _, m := range h.members {
		d.Members = append(d.Members, m)
	}
	sort.Slice(d.Tokens, func(i, j int) bool { return d.Tokens[i].ID < d.Tokens[j].ID })
	sort.Slice(d.Members, func(i, j int) bool { return d.Members[i].MemberID < d.Members[j].MemberID })
	for _, c := range h.clusters {
		d.Clusters = append(d.Clusters, c)
	}
	sort.Slice(d.Clusters, func(i, j int) bool { return d.Clusters[i].Name < d.Clusters[j].Name })
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(h.path, b) // SECURITY: 0600 temp file, fsync, rename (CWE-732, CWE-377)
}

// commitLocked applies change to the tables and writes the file. When the write fails the
// tables are restored, so the file and the running hub never disagree. Caller holds h.mu.
func (h *fedHub) commitLocked(change func()) error {
	tokens, byHash, members, clusters := maps.Clone(h.tokens), maps.Clone(h.byHash), maps.Clone(h.members), maps.Clone(h.clusters)
	change()
	if err := h.saveLocked(); err != nil {
		h.tokens, h.byHash, h.members, h.clusters = tokens, byHash, members, clusters
		return err
	}
	return nil
}

// ServeHTTP routes the member protocol. Pre-auth controls match the node listener: per-IP
// lockout after repeated failures (CWE-307) and a per-IP token bucket (NIST SC-5).
func (h *fedHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("federation hub: internal error") // details are not returned (CWE-209)
			sendErr(w, r, newErr(500, "internal error", "internal"))
		}
	}()
	ip := h.g.clientIP(r)
	if l := h.g.fails.LockedFor(ip); l > 0 {
		e := newErr(429, "too many failed authentication attempts", "locked_out")
		e.retry = l
		sendErr(w, r, e)
		return
	}
	if okIP, ra := h.g.ipLimit.Allow(rateKey(ip), 0, 0); !okIP { // SECURITY: an IPv6 /64 is one source (ADR-053)
		e := newErr(429, "rate limit exceeded", "rate_limit_exceeded")
		e.retry = ra
		sendErr(w, r, e)
		return
	}
	if h.g.rv != nil && strings.HasPrefix(r.URL.Path, "/v1/reach/") {
		// ADR-026 phase 3b: the same rendezvous on the member port, so members and nodes need one public address.
		h.g.rv.ServeHTTP(w, r)
		return
	}
	var e *apiErr
	switch m, p := r.Method, r.URL.Path; {
	case m == "GET" && p == "/health":
		h.mu.Lock()
		n := len(h.links)
		h.mu.Unlock()
		send(w, 200, Map{"status": "ok", "members_connected": n}, nil)
	case m == "GET" && p == "/v1/member/identity":
		// Public information only: what a member operator sets as GATEWAY_FEDERATION_HUB_KEYS.
		send(w, 200, Map{"hub_id": h.hubID, "hub_public_key_hex": hex.EncodeToString(h.pub)}, nil)
	case m == "POST" && p == "/v1/member/hello":
		e = h.hello(w, r, ip)
	case m == "POST" && p == "/v1/member/auth":
		e = h.auth(w, r, ip)
	case m == "POST" && p == "/v1/member/heartbeat":
		e = h.heartbeat(w, r, ip)
	case m == "POST" && p == "/v1/member/command_result":
		e = h.commandResult(w, r, ip)
	case m == "POST" && p == "/v1/member/experience":
		e = h.experience(w, r, ip)
	case m == "POST" && p == "/v1/member/embodied":
		e = h.embodiedHeads(w, r, ip) // ENW-1 embodied pack heads (embodied_federation.go)
	case m == "POST" && p == "/v1/member/hub":
		e = h.hubListings(w, r, ip) // CSH-15 community hub listings, trusted members (hub_federation.go)
	case m == "POST" && p == "/v1/member/bench":
		e = h.benchRecords(w, r, ip) // NBS-27 benchmark result records, trusted members (bench_federation.go)
	case m == "POST" && p == "/v1/member/boards":
		e = h.boards(w, r, ip) // NR-11 shared boards (federation_boards.go)
	case m == "POST" && p == "/v1/member/coord":
		e = h.coord(w, r, ip) // CWF-17 hub coordinator queues (coord_federation.go)
	case m == "POST" && p == "/v1/member/a2a":
		e = h.a2aMember(w, r, ip) // A2A-4a card directory (a2a_directory.go)
	case m == "POST" && p == "/v1/member/leave":
		e = h.leave(w, r, ip)
	default:
		e = newErr(404, "not found", "not_found")
	}
	if e != nil {
		sendErr(w, r, e)
	}
}

// hello checks the enrollment token and the member identity and answers a server nonce.
//
// SECURITY: tokens are looked up by their SHA-256 (no timing oracle on the token, CWE-208); a
// failure counts towards the per-IP lockout (CWE-307); a token binds to one member key, and a
// revoked member or token is refused (NIST AC-2).
func (h *fedHub) hello(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	tok := bearer(r)
	h.mu.Lock()
	tid := ""
	if fedTokenRe.MatchString(tok) {
		tid = h.byHash[sha256Hex([]byte(tok))]
	}
	t, found := h.tokens[tid]
	h.mu.Unlock()
	// SECURITY: without a valid token the hello is admitted only when the operator turned on open
	// joining; such a member is auto-approved at public trust only and capped (CWE-306, CWE-770).
	open := false
	if !found && h.g.Cfg.FederationHubOpen {
		t, found, open = hubToken{ID: hubOpenTokenID}, true, true
	}
	if !found || t.Revoked {
		h.g.fails.Failure(ip)
		log.Printf("federation hub: hello refused (unknown or revoked enrollment token) from %s", ip)
		return newErr(401, "invalid enrollment token", "unauthenticated")
	}
	// SECURITY: NR-18 follow-up: an open hello must name a signed-in operator when the hub asks for one; the token
	// is checked (signature, issuer, audience, scope, one use) before the body is read (CWE-287, CWE-294).
	operator := ""
	if open && h.op != nil {
		sub, oe, counted := h.op.check(r, h.now())
		if oe != nil {
			if counted {
				h.g.fails.Failure(ip)
			}
			log.Printf("federation hub: open hello refused from %s (%s)", ip, oe.code)
			return oe
		}
		operator = sub
	}
	b, e := h.g.readBodyLimit(w, r, hubMaxSmallBody)
	if e != nil {
		return e
	}
	ident, _ := b["identity"].(Map)
	pv, _ := b["protocol_version"].(float64)
	pub, okPub := hexField(ident, "public_key_hex", ed25519.PublicKeySize)
	cn, okCN := hexField(b, "client_nonce_hex", 32)
	sw, _ := b["software"].(string)
	if ident == nil || pv != fedProtocolVersion || ident["key_algorithm"] != "ed25519" || !okPub || !okCN ||
		(sw != "" && !hubSoftwareRe.MatchString(sw)) {
		return newErr(400, "invalid hello", "invalid_request")
	}
	mid := sha256Hex(pub)[:40]
	if ident["member_id"] != mid {
		return newErr(400, "member_id does not match the public key", "invalid_request")
	}
	sn := make([]byte, 32)
	if _, err := rand.Read(sn); err != nil {
		return newErr(500, "internal error", "internal")
	}
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	if t.MemberID != "" && t.MemberID != mid {
		log.Printf("federation hub: hello refused: token %s belongs to member %s, not %s", t.ID, t.MemberID, mid)
		return newErr(403, "this enrollment token belongs to another member", "permission_denied")
	}
	if rec, known := h.members[mid]; known && (rec.Status == "revoked" || rec.TokenID != t.ID) {
		log.Printf("federation hub: hello refused: member %s is revoked or joined with another token", mid)
		return newErr(403, "member not allowed", "permission_denied")
	}
	for id, p := range h.pending {
		if now.Sub(p.at) > pendingHelloTTL {
			delete(h.pending, id)
		}
	}
	h.pruneLinksLocked(now)
	_, known := h.members[mid]
	_, waiting := h.pending[mid]
	if operator != "" {
		if oe := h.operatorAllowedLocked(mid, operator); oe != nil {
			log.Printf("federation hub: open hello for member %s refused (%s)", mid, oe.code)
			return oe
		}
	}
	if open && !known && h.openCountLocked() >= h.g.Cfg.FederationHubOpenMax {
		e := newErr(503, "open joining is full", "registry_full")
		e.retry = 60
		return e
	}
	if (!known && len(h.members) >= hubMaxMembers) || (!waiting && len(h.pending) >= hubMaxPending) {
		e := newErr(503, "member capacity reached", "registry_full")
		e.retry = 60
		return e
	}
	h.pending[mid] = &hubPending{cn: cn, sn: sn, pub: pub, tokenID: t.ID, software: sw, operator: operator, at: now}
	// features: this hub takes the nested record fields (slice 7g); older members ignore it.
	// trace_v1: this hub sends its trace context with fed_infer to members that take it.
	features := []string{fedNestedFeature, fedTraceFeature}
	if h.g.payFedMemberMode() {
		features = append(features, payFedAttestFeature) // NSR-33f: members may co-sign paid jobs
	}
	if h.acct != nil {
		features = append(features, fedAccountsFeature) // phase A2b: this hub announces an account service
	}
	features = h.hubInventoryFeatures(features) // NR-11: inventory_v1 when GATEWAY_FABRIC_INVENTORY_SYNC=on
	features = h.hubShardFeatures(features)     // NR-6 part 2: shards_v1 when this hub runs automatic clusters
	features = h.hubBoardFeatures(features)     // NR-11: boards_v1 when GATEWAY_FABRIC_BOARDS=shared
	features = h.hubCoordFeatures(features)     // CWF-17: coord_v1 when GATEWAY_COORD_QUEUES_FEDERATION=on
	features = h.hubA2ADirFeatures(features)    // A2A-4a: a2a_dir_v1 when GATEWAY_A2A_DIRECTORY=on
	features = h.hubFedFeatures(features)       // CSH-15: hub_v1 when GATEWAY_HUB_FEDERATION_HUB=on
	features = h.benchFedFeatures(features)     // NBS-27: bench_v1 when GATEWAY_BENCH_FEDERATION_HUB=on
	send(w, 200, Map{"hub_id": h.hubID, "server_nonce_hex": hex.EncodeToString(sn), "features": features}, nil)
	return nil
}

// auth verifies the member's signature over both nonces and the hub id, records the member
// (pending until an admin approves it) and issues a session token. A nonce pair is usable once
// (CWE-294).
func (h *fedHub) auth(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	b, e := h.g.readBodyLimit(w, r, hubMaxSmallBody)
	if e != nil {
		return e
	}
	mid, _ := b["member_id"].(string)
	sig, okSig := hexField(b, "signature_hex", ed25519.SignatureSize)
	h.mu.Lock()
	p := h.pending[mid]
	delete(h.pending, mid)
	h.mu.Unlock()
	if p == nil || h.now().Sub(p.at) > pendingHelloTTL {
		h.g.fails.Failure(ip)
		return newErr(401, "no pending hello", "unauthenticated")
	}
	if !okSig || !ed25519.Verify(ed25519.PublicKey(p.pub), fedAuthBytes(p.cn, p.sn, h.hubID), sig) {
		h.g.fails.Failure(ip)
		log.Printf("federation hub: bad auth signature for member %s from %s", mid, ip)
		return newErr(401, "bad signature", "unauthenticated")
	}
	token := randHex(32)
	now := h.now()
	h.mu.Lock()
	t, okTok := h.tokens[p.tokenID]
	open := p.tokenID == hubOpenTokenID
	if open {
		t, okTok = hubToken{ID: hubOpenTokenID}, true
	}
	rec, known := h.members[mid]
	// Re-check under the lock: the token may have been revoked or bound since hello.
	if !okTok || t.Revoked || (t.MemberID != "" && t.MemberID != mid) || (known && (rec.Status == "revoked" || rec.TokenID != t.ID)) {
		h.mu.Unlock()
		return newErr(403, "member not allowed", "permission_denied")
	}
	if open && !known && h.openCountLocked() >= h.g.Cfg.FederationHubOpenMax {
		h.mu.Unlock()
		e := newErr(503, "open joining is full", "registry_full")
		e.retry = 60
		return e
	}
	if p.operator != "" {
		// SECURITY: re-checked under the lock: another join for the same person may have finished since hello (CWE-367).
		if oe := h.operatorAllowedLocked(mid, p.operator); oe != nil {
			h.mu.Unlock()
			return oe
		}
	}
	// A known open member that joined before the hub asked for operators is bound to the first person who signs it in.
	bindOp := p.operator != "" && known && rec.Operator == ""
	if !known || (!open && t.MemberID == "") || bindOp {
		err := h.commitLocked(func() {
			if bindOp {
				rec.Operator = p.operator
				h.members[mid] = rec
			}
			if !open {
				t.MemberID = mid
				h.tokens[t.ID] = t
			}
			if !known {
				rec = hubMember{MemberID: mid, PublicKeyHex: hex.EncodeToString(p.pub), TokenID: t.ID, Label: t.Label,
					Status: "pending", Trust: "public", FirstSeen: now.Unix()}
				if open {
					// SECURITY: never above public; an operator can still revoke (CWE-269).
					rec.Status, rec.ApprovedAt, rec.ApprovedBy = "approved", now.Unix(), "open-joining"
					// Volunteers appear in one place on the site (federation-design.md 9.5).
					rec.Cluster = h.openClusterLocked(now)
					rec.Operator = p.operator
				}
				h.members[mid] = rec
			}
		})
		if err != nil {
			h.mu.Unlock()
			log.Printf("federation hub: could not record member %s: members file not written", mid)
			return newErr(500, "internal error", "internal") // fail closed: nothing half-recorded
		}
	}
	link := &hubLink{memberID: mid, tokenHash: sha256Hex([]byte(token)), lastSeen: now, software: p.software,
		waits: map[string]*hubWait{}, nodes: map[Trust]*Node{}}
	if old := h.links[mid]; old != nil {
		// Re-authentication (member restart or a 401): the old session token stops working;
		// queued commands, waiting requests and registry entries carry over.
		delete(h.sessions, old.tokenHash)
		link.capacity, link.queue, link.waits, link.inflight, link.nodes = old.capacity, old.queue, old.waits, old.inflight, old.nodes
	}
	h.links[mid] = link
	h.sessions[link.tokenHash] = link
	if h.stats[mid] == nil {
		h.stats[mid] = &hubStats{}
	}
	status := rec.Status
	h.mu.Unlock()
	h.g.fails.Success(ip)
	h.audit("member_joined", mid, Map{"status": status, "software": p.software})
	if status == "pending" {
		log.Printf("federation hub: member %s is awaiting approval (POST /v1/admin/federation/members/approve)", mid)
	}
	send(w, 200, Map{"session_token": token}, nil)
	return nil
}

// openCountLocked counts members that joined by open joining and are not revoked. Caller holds h.mu.
func (h *fedHub) openCountLocked() int {
	n := 0
	for _, m := range h.members {
		if m.TokenID == hubOpenTokenID && m.Status != "revoked" {
			n++
		}
	}
	return n
}

// pruneLinksLocked forgets sessions of members silent for ten heartbeat timeouts with nothing in
// flight, so departed members do not hold table space (CWE-770). Caller holds h.mu; the
// registry entries go offline by themselves and the registry prunes them.
func (h *fedHub) pruneLinksLocked(now time.Time) {
	stale := time.Duration(h.g.Cfg.HeartbeatTimeoutSec*10) * time.Second
	for id, l := range h.links {
		if len(l.waits) == 0 && now.Sub(l.lastSeen) > stale {
			delete(h.sessions, l.tokenHash)
			delete(h.links, id)
		}
	}
}

// session returns the link for the request's bearer session token, or a 401 error.
func (h *fedHub) session(r *http.Request, ip string) (*hubLink, *apiErr) {
	tok := bearer(r)
	h.mu.Lock()
	l := h.sessions[sha256Hex([]byte(tok))]
	h.mu.Unlock()
	if tok == "" || l == nil {
		h.g.fails.Failure(ip)
		return nil, newErr(401, "unauthenticated", "unauthenticated")
	}
	return l, nil
}

// heartbeat stores the member's capacity record, refreshes its registry entries and hands out
// queued commands.
func (h *fedHub) heartbeat(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	l, e := h.session(r, ip)
	if e != nil {
		return e
	}
	b, e := h.g.readBodyLimit(w, r, hubMaxBeatBody)
	if e != nil {
		return e
	}
	// NR-11 (federation_inventory.go): digest-only records are expanded before the strict parser.
	reusedRoot := unchangedRoot(b)
	sentRoot, ie := h.inventoryExpand(l, b)
	if ie != nil {
		h.audit("capacity_refused", l.memberID, nil)
		return ie
	}
	c, okRec := parseHubCapacity(b["capacity"])
	invRoot, ie2 := "", (*apiErr)(nil)
	if okRec && len(b) == 1 {
		invRoot, ie2 = h.inventoryCommit(l, b, sentRoot, reusedRoot)
		okRec = ie2 == nil
	}
	if !okRec || len(b) != 1 {
		h.mu.Lock()
		h.statsLocked(l.memberID).InvalidRecords++
		h.mu.Unlock()
		h.audit("capacity_refused", l.memberID, nil)
		return newErr(400, "invalid capacity record", "invalid_request")
	}
	h.mu.Lock()
	l.lastSeen, l.capacity = h.now(), c
	h.mu.Unlock()
	h.syncEntries(l.memberID)
	h.bindAudience(l, c.audience) // phase A2b (federation_hub_accounts.go)
	h.mu.Lock()
	h.queueAccountsLocked(l)
	var cmds []Map
	size := 0
	for len(l.queue) > 0 && len(cmds) < hubCommandsPerBeat && (len(cmds) == 0 || size+l.queue[0].size <= hubMaxBeatAnswer) {
		q := l.queue[0]
		l.queue = l.queue[1:]
		cmds, size = append(cmds, q.env), size+q.size
		if wt := l.waits[q.cid]; wt != nil && !wt.done {
			wt.done = true
			close(wt.picked)
		}
	}
	h.mu.Unlock()
	if cmds == nil {
		cmds = []Map{}
	}
	ans := Map{"commands": cmds}
	if invRoot != "" {
		ans["inventory_root"] = invRoot // NR-11: the member may send only the digest next time
	}
	send(w, 200, ans, nil)
	return nil
}

// commandResult hands a member's result to the request waiting for it.
//
// SECURITY: the larger body bound applies only to an authenticated member with a request
// outstanding (CWE-770); the content is validated by the waiting request, not here.
func (h *fedHub) commandResult(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	l, e := h.session(r, ip)
	if e != nil {
		return e
	}
	limit := int64(hubMaxSmallBody)
	h.mu.Lock()
	if len(l.waits) > 0 {
		limit = hubMaxResultBytes
	}
	h.mu.Unlock()
	b, e := h.g.readBodyLimit(w, r, limit)
	if e != nil {
		return e
	}
	cid, _ := b["command_id"].(string)
	h.mu.Lock()
	wt := l.waits[cid]
	delete(l.waits, cid)
	h.mu.Unlock()
	if wt != nil {
		wt.ch <- b // buffered (1) and used once: never blocks
	}
	send(w, 200, Map{}, nil)
	return nil
}

// leave ends a member's session at its request: its entries leave routing at once and requests
// waiting on it fail over.
func (h *fedHub) leave(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	l, e := h.session(r, ip)
	if e != nil {
		return e
	}
	if _, e := h.g.readBodyLimit(w, r, hubMaxSmallBody); e != nil {
		return e
	}
	h.dropLink(l.memberID, "left")
	h.audit("member_left", l.memberID, nil)
	send(w, 200, Map{}, nil)
	return nil
}

// dropLink ends a member's session, removes its registry entries and fails what waits on it.
func (h *fedHub) dropLink(mid, reason string) {
	h.mu.Lock()
	l := h.links[mid]
	if l == nil {
		h.mu.Unlock()
		return
	}
	delete(h.links, mid)
	delete(h.sessions, l.tokenHash)
	waits, nodes := l.waits, l.nodes
	l.waits, l.nodes, l.queue = map[string]*hubWait{}, map[Trust]*Node{}, nil
	h.mu.Unlock()
	for _, n := range nodes {
		_ = h.g.Reg.Remove(n.ID)
	}
	for _, wt := range waits {
		select {
		case wt.ch <- Map{"status": reason}:
		default:
		}
	}
}

// parseHubCapacity validates a capacity record strictly.
//
// SECURITY: unknown or missing fields, wrong types, out-of-range numbers, bad names or digests,
// duplicates and more than 256 models are refused (CWE-20, CWE-770); the record is a routing
// hint only.
func parseHubCapacity(v any) (*hubCapacity, bool) {
	m, okMap := v.(Map)
	if !okMap {
		return nil, false
	}
	allowed := map[string]bool{"version": true, "models": true, "free_slots": true, "max_concurrent": true,
		"quota_remaining_tokens": true, "min_node_trust": true, "usage_unavailable": true,
		"gateways": true, "depth": true, "kind": true, // these three: slice 7g, optional
		"accounts_audience": true, // phase A2b, optional
		"shards":            true, // NR-6 part 2, optional (federation_shards.go)
		"trace_context":     true, // tracing, optional: the member takes a traceparent in fed_infer
		payFedCapacityField: true} // NSR-33f, optional: the member signs paid answers
	for k := range m {
		if !allowed[k] {
			return nil, false
		}
	}
	whole := func(x any, max float64) (float64, bool) {
		f, ok := x.(float64)
		return f, ok && f >= 0 && f <= max && f == math.Trunc(f)
	}
	ver, okV := whole(m["version"], 1)
	free, okF := whole(m["free_slots"], 1e6)
	conc, okC := whole(m["max_concurrent"], 1e6)
	quota, okQ := whole(m["quota_remaining_tokens"], 1e15)
	mn, _ := m["min_node_trust"].(string)
	minNode, okT := ParseTrust(mn)
	list, okL := m["models"].([]any)
	if !okV || ver != 1 || !okF || !okC || !okQ || !okT || !okL || len(list) > fedMaxModels {
		return nil, false
	}
	c := &hubCapacity{free: int(free), maxConc: int(conc), quota: int64(quota), minNode: minNode, gateways: 1}
	// SECURITY: the nested fields are self-reported and bounded (CWE-20); depth above
	// MaxFederationDepth is kept for the admin view but never routed (hubEntries, CWE-835).
	_, hasG := m["gateways"]
	_, hasD := m["depth"]
	_, hasK := m["kind"]
	if hasG || hasD || hasK {
		g, okG := whole(m["gateways"], hubMaxGateways)
		d, okD := whole(m["depth"], 1e6)
		k, _ := m["kind"].(string)
		if !hasG || !hasD || !hasK || !okG || g < 1 || !okD || !slices.Contains(hubKinds, k) {
			return nil, false
		}
		c.gateways, c.depth, c.kind, c.nested = int(g), int(d), k, true
	}
	if s, has := m["shards"]; has {
		// SECURITY: strict, bounded, hint only (parseShardAdverts, CWE-20).
		if c.shards, okL = parseShardAdverts(s); !okL {
			return nil, false
		}
	}
	if t, has := m["trace_context"]; has {
		// SECURITY: a boolean true only (CWE-20); it only turns on two ids in fed_infer.
		if t != true {
			return nil, false
		}
		c.trace = true
	}
	if t, has := m[payFedCapacityField]; has {
		// SECURITY: a boolean true only (CWE-20); it only adds the paid job's nonce to fed_infer.
		if t != true {
			return nil, false
		}
		c.payAttest = true
	}
	if a, has := m["accounts_audience"]; has {
		// SECURITY: the same format the account service accepts as an audience (CWE-20).
		as, okA := a.(string)
		if !okA || !accounts.ValidAudience(as, "") {
			return nil, false
		}
		c.audience = as
	}
	if u, has := m["usage_unavailable"]; has {
		ub, okU := u.(bool)
		if !okU {
			return nil, false
		}
		c.usageUnavailable = ub
	}
	seen := map[string]bool{}
	for _, x := range list {
		mm, okM := x.(Map)
		if !okM || len(mm) != 3 {
			return nil, false
		}
		name, _ := mm["name"].(string)
		ds, okD := mm["digests"].([]any)
		nodes, okN := mm["nodes"].(Map)
		if !modelNameRe.MatchString(name) || seen[modelKey(name)] || !okD || len(ds) > 16 || !okN || len(nodes) > 3 {
			return nil, false
		}
		seen[modelKey(name)] = true
		cm := hubCapModel{name: name, nodes: map[Trust]int{}}
		for _, d := range ds {
			s, _ := d.(string)
			if !digestRe.MatchString(s) {
				return nil, false
			}
			cm.digests = append(cm.digests, normDigest(s))
		}
		sort.Strings(cm.digests)
		for lvl, cnt := range nodes {
			t, okLvl := ParseTrust(lvl)
			n, okCnt := whole(cnt, 1e6)
			if !okLvl || !okCnt {
				return nil, false
			}
			cm.nodes[t] = int(n)
		}
		c.models = append(c.models, cm)
	}
	return c, true
}

// hubEntrySpec is what one registry entry of a member should hold.
type hubEntrySpec struct {
	models  []string
	digests map[string]string
}

// hubEntries works out a member's registry entries from its level and capacity record.
//
// SECURITY: effective trust (NIST AC-4). A model goes to the "trusted" entry only when the
// member is trusted at the hub and has trusted or private nodes for it; otherwise to the
// "public" entry. Members are never private. A member with no quota left, or whose usage store
// is unreadable, gets no entries (fail closed).
func hubEntries(memberTrust Trust, c *hubCapacity) map[Trust]hubEntrySpec {
	out := map[Trust]hubEntrySpec{}
	// SECURITY: a member deeper than MaxFederationDepth is not routed (CWE-835, CWE-400).
	if c == nil || c.quota <= 0 || c.usageUnavailable || c.maxConc <= 0 || c.depth > MaxFederationDepth {
		return out
	}
	add := func(lvl Trust, cm hubCapModel) {
		s := out[lvl]
		if s.digests == nil {
			s.digests = map[string]string{}
		}
		s.models = append(s.models, cm.name)
		// The digest pins the catalog check only when every node of the member reports the same one.
		if len(cm.digests) == 1 {
			s.digests[modelKey(cm.name)] = cm.digests[0]
		}
		out[lvl] = s
	}
	for _, cm := range c.models {
		hi := cm.nodes[TrustPrivate] + cm.nodes[TrustTrusted]
		lo := cm.nodes[TrustPublic]
		switch {
		case memberTrust == TrustTrusted && hi > 0:
			add(TrustTrusted, cm)
		case hi > 0 || lo > 0:
			add(TrustPublic, cm)
		}
	}
	return out
}

// hubEntryName is the registry name of a member entry.
func hubEntryName(mid string, lvl Trust) string { return "fed-" + mid[:12] + "-" + lvl.String() }

// syncEntries brings the member's registry entries in line with its approval and record.
// Entries are updated in place, so the scheduler state (quarantine, failure rate, speed) stays:
// changing its record does not lift a member's quarantine (CWE-693).
func (h *fedHub) syncEntries(mid string) {
	h.mu.Lock()
	l := h.links[mid]
	rec, known := h.members[mid]
	if l == nil {
		h.mu.Unlock()
		return
	}
	want := map[Trust]hubEntrySpec{}
	if known && rec.Status == "approved" {
		t, _ := ParseTrust(rec.Trust)
		want = hubEntries(t, l.capacity)
	}
	have := maps.Clone(l.nodes)
	h.mu.Unlock()
	for lvl, n := range have {
		if _, keep := want[lvl]; !keep {
			_ = h.g.Reg.Remove(n.ID)
			h.mu.Lock()
			if l.nodes[lvl] == n {
				delete(l.nodes, lvl)
			}
			h.mu.Unlock()
		}
	}
	for lvl, s := range want {
		models := append([]string{}, s.models...)
		sort.Strings(models)
		if n := have[lvl]; n != nil && h.g.Reg.updateMemberEntry(n, models, s.digests) {
			continue
		}
		n := &Node{Name: hubEntryName(mid, lvl), Kind: "federated", Endpoint: "federation-member:" + mid,
			Models: models, Digests: s.digests, fedMember: mid}
		n.SetTrust(lvl) // SECURITY: set by the hub from the approval and the record (CWE-807)
		if _, err := h.g.Reg.Register(n); err != nil {
			log.Printf("federation hub: registry update failed for member %s", mid)
			continue
		}
		h.mu.Lock()
		cur, still := h.members[mid]
		// Re-check under the lock: a revoke that ran while registering must not leave it routed.
		if h.links[mid] != l || !still || cur.Status != "approved" {
			h.mu.Unlock()
			_ = h.g.Reg.Remove(n.ID)
			return
		}
		l.nodes[lvl] = n
		h.mu.Unlock()
		log.Printf("federation hub: member %s routed as %s", mid, n.Name)
	}
}

// updateMemberEntry refreshes a member entry in place (liveness, models, digests). It reports
// false when the entry is no longer in the registry (pruned), so the caller registers it again.
func (r *Registry) updateMemberEntry(n *Node, models []string, digests map[string]string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.Nodes[n.ID] != n {
		return false
	}
	n.LastSeen, n.Failures = r.clock(), 0
	n.Models, n.Digests = models, digests
	r.gen++
	return true
}

// fedPlain reports whether a request is plain chat that a federation member can take: no
// tools, files, attachments or workspace, and only role and text content in its messages.
// Routing (plan) keeps other requests off member entries; dispatch checks again.
func fedPlain(c *Canon) bool {
	if len(c.Tools) > 0 || len(c.Files) > 0 || len(c.Attachments) > 0 || c.WorkspaceID != "" {
		return false
	}
	_, okMsgs := fedMessages(c.Messages)
	return okMsgs
}

// fedMessages copies messages as exactly {role, content}, or reports false when one has
// anything else (images, tool calls, another role, non-text content).
func fedMessages(msgs []Map) ([]any, bool) {
	if len(msgs) < 1 || len(msgs) > fedMaxMessages {
		return nil, false
	}
	out := make([]any, 0, len(msgs))
	for _, m := range msgs {
		role, _ := m["role"].(string)
		content, okC := m["content"].(string)
		if (role != "system" && role != "user" && role != "assistant") || !okC {
			return nil, false
		}
		for k, v := range m {
			if k == "role" || k == "content" {
				continue
			}
			if !emptyValue(v) {
				return nil, false
			}
		}
		out = append(out, Map{"role": role, "content": content})
	}
	return out, true
}

// emptyValue reports whether v is null, "", false, an empty list or an empty object.
func emptyValue(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case bool:
		return !x
	case []any:
		return len(x) == 0
	case []Map:
		return len(x) == 0
	case Map:
		return len(x) == 0
	}
	return false
}

// withoutMembers drops federation member entries from a candidate list.
func withoutMembers(ns []*Node) []*Node {
	out := ns[:0:0]
	for _, n := range ns {
		if n.fedMember == "" {
			out = append(out, n)
		}
	}
	return out
}

// pseudonym is the opaque per-hub-user id sent to members: HMAC-SHA256 of the key id under the
// hub's pseudonym key. Members can keep one user from taking all slots, but learn nothing about
// who the user is (NIST AC-4, data minimisation).
func (h *fedHub) pseudonym(owner string) string {
	h.mu.Lock()
	k := h.pseudoKey
	h.mu.Unlock()
	mac := hmac.New(sha256.New, k)
	mac.Write(hubPseudonymTag)
	mac.Write([]byte(owner))
	return "u" + hex.EncodeToString(mac.Sum(nil))[:32]
}

// sign wraps a command in a federation envelope (NODE-SPEC 3.1 layout, tag P2PFED-CMD-V1).
func (h *fedHub) sign(cmd Map) (Map, int) {
	payload, _ := json.Marshal(cmd)
	now := h.now().Unix()
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		panic(err) // CSPRNG failure is unrecoverable
	}
	sig := ed25519.Sign(h.priv, taggedEnvelopeBytes(fedCmdTag, h.hubID, now, now+hubCommandTTLSec, nonce, payload))
	env := Map{"payload_b64": base64.StdEncoding.EncodeToString(payload), "signature_hex": hex.EncodeToString(sig),
		"gateway_id": h.hubID, "issued_at_unix": now, "expires_at_unix": now + hubCommandTTLSec,
		"nonce_hex": hex.EncodeToString(nonce), "command_id": cmd["command_id"]}
	return env, base64.StdEncoding.EncodedLen(len(payload)) + 512
}

// enqueueLocked queues a signed command for l; with wait it also registers the waiter.
// Caller holds h.mu.
func (h *fedHub) enqueueLocked(l *hubLink, typ string, body Map, wait bool) (string, *hubWait, bool) {
	if len(l.queue) >= hubMaxQueued {
		return "", nil, false
	}
	cid := randHex(8)
	env, size := h.sign(Map{"command_id": cid, "type": typ, typ: body})
	if size > hubMaxBeatAnswer {
		return "", nil, false
	}
	var wt *hubWait
	if wait {
		wt = &hubWait{ch: make(chan Map, 1), picked: make(chan struct{})}
		l.waits[cid] = wt
	}
	l.queue = append(l.queue, hubQueued{cid: cid, env: env, size: size})
	return cid, wt, true
}

// forgetLocked removes a command from l's queue and waiters. Caller holds h.mu.
func (h *fedHub) forgetLocked(l *hubLink, cid string) {
	delete(l.waits, cid)
	for i, q := range l.queue {
		if q.cid == cid {
			l.queue = append(l.queue[:i:i], l.queue[i+1:]...)
			break
		}
	}
}

// statsLocked returns mid's counters. Caller holds h.mu.
func (h *fedHub) statsLocked(mid string) *hubStats {
	s := h.stats[mid]
	if s == nil {
		s = &hubStats{}
		h.stats[mid] = s
	}
	return s
}

// dispatch runs one chat request on a member and answers in Ollama /api/chat form (JSON, or
// NDJSON when body["stream"] is true), so the gateway's routing, failover and metering treat
// the member like a node. Every failure is a 503, so the gateway fails over to the next
// candidate.
func (h *fedHub) dispatch(ctx context.Context, n *Node, body Map, j *job) (*http.Response, error) {
	start := h.now()
	model, _ := body["model"].(string)
	stream, _ := body["stream"].(bool)
	msgs, okMsgs := fedMessages(toMaps(body["messages"]))
	if ms, isMaps := body["messages"].([]Map); isMaps {
		msgs, okMsgs = fedMessages(ms)
	}
	// SECURITY: defense in depth: only plain chat leaves the hub (plan filters first); files,
	// tools and workspaces never go to another network (NIST AC-4).
	if !okMsgs || !emptyValue(body["tools"]) || !emptyValue(body["files"]) || !emptyValue(body["workspace_id"]) {
		return errResponse(503, "request needs features federation members do not take"), nil
	}
	opts := Map{}
	if o, _ := body["options"].(Map); o != nil {
		for _, k := range optionKeys { // the same seven options, already checked by the gateway
			if v, has := o[k]; has && v != nil {
				opts[k] = v
			}
		}
	}
	lvl := n.Trust()
	if lvl == TrustPrivate {
		return errResponse(503, "private requests are never federated"), nil // fail closed
	}
	// Slice 7g: a request that came down from a hub above carries the hubs it crossed and that
	// hub's user pseudonym. SECURITY: refuse before queueing when forwarding would loop or pass
	// four hubs (CWE-835).
	chain := fedChainFrom(ctx)
	if loops(chain.Path, h.hubID) {
		return errResponse(503, "request would loop between federation hubs"), nil
	}
	path := append(slices.Clone(chain.Path), h.hubID)
	user := h.pseudonym(j.Owner)
	if chain.User != "" {
		// One upstream user stays one user here (per-user slot limits), still pseudonymous.
		user = h.pseudonym("fed\x00" + chain.User)
	}
	reqID := j.ID + "." + randHex(4)
	infer := Map{"request_id": reqID, "model": model, "messages": msgs, "min_trust": lvl.String(), "stream": false,
		"user": user}
	if len(opts) > 0 {
		infer["options"] = opts
	}
	offline := time.Duration(h.g.Cfg.HeartbeatTimeoutSec * float64(time.Second))
	timeout := time.Duration(h.g.Cfg.NodeTimeoutSec * float64(time.Second))
	mid := n.fedMember

	h.mu.Lock()
	l := h.links[mid]
	rec := h.members[mid]
	if l == nil || rec.Status != "approved" || h.now().Sub(l.lastSeen) > offline {
		h.mu.Unlock()
		return errResponse(503, "member offline"), nil
	}
	if l.capacity == nil || l.inflight >= l.capacity.maxConc {
		h.mu.Unlock()
		return errResponse(503, "member busy"), nil
	}
	if l.capacity.nested {
		infer["hub_path"] = path // only a nested-aware member takes the field
	}
	if l.capacity.trace {
		// Only to a member that takes the field. SECURITY: the hub's own context, formatted here
		// from binary ids (CWE-113); it holds no request data, only two ids and a flag.
		if c, ok := spanFrom(ctx); ok && c.sc.valid() {
			infer["traceparent"] = c.sc.traceparent()
		}
	}
	// NSR-33f: the paid job's nonce, only to a member that signs paid answers, only in member payout mode.
	payNonce, _ := body[payAttestBodyKey].(string)
	if !payAttestNonceRe.MatchString(payNonce) || !l.capacity.payAttest || !h.g.payFedMemberMode() {
		payNonce = ""
	}
	if payNonce != "" {
		infer[payFedNonceField] = payNonce
	}
	memberKey := rec.PublicKeyHex
	cid, wt, queued := h.enqueueLocked(l, "fed_infer", infer, true)
	if !queued {
		h.mu.Unlock()
		return errResponse(503, "member busy"), nil
	}
	l.inflight++
	h.statsLocked(mid).Requests++
	h.mu.Unlock()
	finish := func() {
		h.mu.Lock()
		h.forgetLocked(l, cid)
		l.inflight = max(0, l.inflight-1)
		h.mu.Unlock()
	}
	cancelRemote := func() {
		h.mu.Lock()
		if cur := h.links[mid]; cur != nil {
			_, _, _ = h.enqueueLocked(cur, "fed_cancel", Map{"request_id": reqID}, false)
		}
		h.mu.Unlock()
	}
	outcome := func(kind, code string, p, k int64) {
		h.mu.Lock()
		s := h.statsLocked(mid)
		switch kind {
		case "ok":
			s.OK++
			s.PromptTokens += p
			s.CompletionTokens += k
			s.rel.add(h.now(), true)
		case "error":
			s.Errors++
			s.rel.add(h.now(), false)
		case "refused":
			s.Refused++
		case "cancelled":
			s.Cancelled++
		case "timeout":
			s.Timeouts++
			s.rel.add(h.now(), false)
		case "invalid":
			s.InvalidResults++
			s.rel.add(h.now(), false)
		}
		s.LastLatencyMS = h.now().Sub(start).Milliseconds()
		h.mu.Unlock()
		f := Map{"request_id": reqID, "model": model, "level": lvl.String(), "outcome": kind,
			"duration_ms": h.now().Sub(start).Milliseconds(), "prompt_tokens": p, "completion_tokens": k}
		if code != "" {
			f["code"] = code
		}
		h.audit("federated_request", mid, f)
	}

	// A live member polls every few seconds, so a command it has not picked up within the
	// heartbeat timeout means it is gone: fail fast so the gateway can fail over.
	pickup := time.NewTimer(min(offline, timeout))
	defer pickup.Stop()
	select {
	case <-wt.picked:
	case res := <-wt.ch: // a leave or revoke before pickup
		finish()
		outcome("cancelled", hubCode(res, "status"), 0, 0)
		return errResponse(503, "member left"), nil
	case <-ctx.Done():
		finish()
		outcome("cancelled", "client_closed", 0, 0)
		return nil, ctx.Err()
	case <-pickup.C:
		finish()
		outcome("timeout", "not_picked_up", 0, 0)
		return errResponse(503, "member offline"), nil
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	var res Map
	select {
	case res = <-wt.ch:
	case <-ctx.Done():
		finish()
		cancelRemote()
		outcome("cancelled", "client_closed", 0, 0)
		return nil, ctx.Err()
	case <-deadline.C:
		finish()
		cancelRemote()
		outcome("timeout", "no_result", 0, 0)
		return errResponse(503, "member timeout"), nil
	}
	finish()
	status, _ := res["status"].(string)
	if status != "ok" {
		code := "error"
		if e, _ := res["error"].(Map); e != nil {
			if c, _ := e["code"].(string); hubCodeRe.MatchString(c) {
				code = c
			}
		}
		kind := "error"
		switch status {
		case "refused":
			kind = "refused"
		case "cancelled", "left", "revoked":
			kind, code = "cancelled", status
		case "error":
		default:
			kind, code = "invalid", "bad_status"
		}
		outcome(kind, code, 0, 0)
		return errResponse(503, "member "+kind+": "+code), nil
	}
	if rid, has := res["request_id"]; has && rid != reqID {
		outcome("invalid", "request_id_mismatch", 0, 0)
		return errResponse(503, "member returned an invalid result"), nil
	}
	ans, okAns := hubAnswer(res["result"], promptBytes(msgs), opts)
	if !okAns {
		outcome("invalid", "bad_result", 0, 0)
		return errResponse(503, "member returned an invalid result"), nil
	}
	outcome("ok", "", int64(ans.prompt), int64(ans.completion))
	final := Map{"model": model, "created_at": h.now().UTC().Format(time.RFC3339), "done": true,
		"message": Map{"role": "assistant", "content": ans.content}, "done_reason": ans.reason,
		"prompt_eval_count": ans.prompt, "eval_count": ans.completion}
	if payNonce != "" {
		// NSR-33f: the member's signature over this answer, checked against its registered key, the tokens charged
		// and the text received; only a verified one reaches payServed (CWE-345, CWE-347).
		r, _ := res["result"].(Map)
		sig, _ := r[payFedResultField].(string)
		if att := payFedVerify(mid, memberKey, reqID, payNonce, model, ans.completion, ans.content, sig); att != nil {
			final[nodeAttestOKField] = att
		} else {
			log.Printf("pay federation attestation missing or invalid member=%s request=%s", mid, reqID)
		}
	}
	if !stream {
		out, _ := json.Marshal(final)
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(bytes.NewReader(out))}, nil
	}
	// Members answer whole (stream false in this slice): one content chunk, then the final one.
	first, _ := json.Marshal(Map{"model": model, "created_at": final["created_at"], "done": false,
		"message": Map{"role": "assistant", "content": ans.content}})
	final["message"] = Map{"role": "assistant", "content": ""}
	last, _ := json.Marshal(final)
	nd := append(append(append(first, '\n'), last...), '\n')
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/x-ndjson"}},
		Body: io.NopCloser(bytes.NewReader(nd))}, nil
}

// hubCode returns m[k] when it is a short code-like string, else "".
func hubCode(m Map, k string) string {
	s, _ := m[k].(string)
	if !hubCodeRe.MatchString(s) {
		return ""
	}
	return s
}

// promptBytes is the size of the messages' text, the bound for a member's prompt token count.
func promptBytes(msgs []any) int {
	n := 0
	for _, m := range msgs {
		if mm, _ := m.(Map); mm != nil {
			s, _ := mm["content"].(string)
			n += len(s)
		}
	}
	return n
}

// hubAns is a validated member answer.
type hubAns struct {
	content            string
	reason             string
	prompt, completion int
}

// hubAnswer rebuilds a member's fed_infer result from allow-listed fields.
//
// SECURITY: unknown fields are ignored and never forwarded; the content is at most 4 MiB of
// valid UTF-8; done_reason is stop or length; token counts are whole numbers capped by the
// request (prompt at most its text size plus 64, completion at most num_predict), so a member
// cannot charge a hub user more than the request allowed (CWE-20, CWE-345).
func hubAnswer(v any, promptLen int, opts Map) (hubAns, bool) {
	r, okR := v.(Map)
	msg, okM := r["message"].(Map)
	content, okC := msg["content"].(string)
	role, _ := msg["role"].(string)
	usage, okU := r["usage"].(Map)
	if !okR || !okM || !okC || role != "assistant" || !okU || len(content) > fedMaxAnswerBytes || !utf8.ValidString(content) {
		return hubAns{}, false
	}
	reason, _ := r["done_reason"].(string)
	if reason != "stop" && reason != "length" {
		return hubAns{}, false
	}
	count := func(x any) (int, bool) {
		f, ok := x.(float64)
		return int(f), ok && f >= 0 && f <= 1e9 && f == math.Trunc(f)
	}
	p, okP := count(usage["prompt_tokens"])
	k, okK := count(usage["completion_tokens"])
	if !okP || !okK {
		return hubAns{}, false
	}
	p = min(p, promptLen+64)
	if np, ok := opts["num_predict"].(float64); ok && np > 0 {
		k = min(k, int(np))
	}
	return hubAns{content: content, reason: reason, prompt: p, completion: k}, true
}

// audit writes one structured federation hub record. SECURITY: never prompts, answers, tokens
// or keys (CWE-532); member ids are 40 hex and other values were pattern-checked (CWE-117).
func (h *fedHub) audit(event, mid string, fields Map) {
	attrs := []any{"event", event, "member_id", mid}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		attrs = append(attrs, k, fields[k])
	}
	if h.g.log != nil {
		h.g.log.Info("federation_hub", attrs...)
	}
	switch event { // low-volume member-initiated events also go to the admin trail (admin_observe.go)
	case "member_joined", "member_left", "capacity_refused":
		h.g.recordFederation(event, mid)
	}
}

// ---- admin

// createToken issues a member enrollment token. The token is returned once and only its
// SHA-256 is kept (CWE-256, CWE-312).
func (h *fedHub) createToken(b Map, by string) (Map, *apiErr) {
	label, _ := b["label"].(string)
	for k := range b {
		if k != "label" {
			return nil, newErr(400, "unknown field "+hubFieldName(k), "invalid_request")
		}
	}
	if !hubLabelRe.MatchString(label) {
		return nil, newErr(400, "label must be at most 64 letters, digits, spaces or ._:@-", "invalid_request")
	}
	tok := hubTokenPrefix + randHex(32)
	t := hubToken{ID: "t" + randHex(6), Label: label, SHA256: sha256Hex([]byte(tok)), CreatedAt: h.now().Unix(), CreatedBy: by}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.tokens) >= hubMaxTokens {
		return nil, newErr(409, "token table is full; revoke unused tokens first", "conflict")
	}
	if err := h.commitLocked(func() { h.tokens[t.ID], h.byHash[t.SHA256] = t, t.ID }); err != nil {
		return nil, newErr(500, "could not record the token", "internal")
	}
	h.audit("token_created", "", Map{"token_id": t.ID, "by": by})
	return Map{"token_id": t.ID, "label": label, "token": tok,
		"note": "shown once: give it to the member operator for GATEWAY_FEDERATION_TOKEN_FILE"}, nil
}

// hubFieldName returns a short, printable version of a client-supplied field name for an error.
func hubFieldName(k string) string {
	if len(k) > 32 || !hubLabelRe.MatchString(k) {
		return "(invalid)"
	}
	return k
}

// listTokens is GET /v1/admin/federation/tokens. SECURITY: never the token or its digest.
func (h *fedHub) listTokens() Map {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Map, 0, len(h.tokens))
	for _, t := range h.tokens {
		out = append(out, Map{"token_id": t.ID, "label": t.Label, "created_at": t.CreatedAt, "created_by": t.CreatedBy,
			"member_id": t.MemberID, "revoked": t.Revoked})
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["token_id"].(string) < out[j]["token_id"].(string) })
	return Map{"tokens": out}
}

// revokeToken revokes a token and, when one used it, its member.
func (h *fedHub) revokeToken(id, by string) (Map, *apiErr) {
	h.mu.Lock()
	t, found := h.tokens[id]
	h.mu.Unlock()
	if !found {
		return nil, newErr(404, "no such token", "not_found")
	}
	if t.MemberID != "" {
		return h.revokeMember(t.MemberID, by)
	}
	h.mu.Lock()
	err := h.commitLocked(func() { t.Revoked = true; h.tokens[id] = t })
	h.mu.Unlock()
	if err != nil {
		return nil, newErr(500, "could not record the revocation", "internal")
	}
	h.audit("token_revoked", "", Map{"token_id": id, "by": by})
	return Map{"token_id": id, "revoked": true}, nil
}

// approveMember approves a pending member (or changes an approved member's level or label).
//
// SECURITY: admin only; the level is an exact allow-list of trusted and public, never private
// (CWE-20, NIST AC-4); a revoked member stays revoked (it must join with a new key and token).
func (h *fedHub) approveMember(b Map, by string) (Map, *apiErr) {
	for k := range b {
		if k != "member_id" && k != "trust" && k != "label" {
			return nil, newErr(400, "unknown field "+hubFieldName(k), "invalid_request")
		}
	}
	mid, _ := b["member_id"].(string)
	lvl, _ := b["trust"].(string)
	if lvl == "" {
		lvl = "public"
	}
	label, hasLabel := b["label"].(string)
	if !peerIDRe.MatchString(mid) || (lvl != "trusted" && lvl != "public") || (hasLabel && !hubLabelRe.MatchString(label)) {
		return nil, newErr(400, "member_id must be 40 hex, trust trusted or public, label at most 64 characters", "invalid_request")
	}
	h.mu.Lock()
	rec, found := h.members[mid]
	switch {
	case !found:
		h.mu.Unlock()
		return nil, newErr(404, "no such member (it appears after its first hello and auth)", "not_found")
	case rec.Status == "revoked":
		h.mu.Unlock()
		return nil, newErr(409, "member is revoked; it must join again with a new key and token", "conflict")
	}
	rec.Status, rec.Trust, rec.ApprovedAt, rec.ApprovedBy = "approved", lvl, h.now().Unix(), by
	// Phase A2b: an approval is the operator's consent for the member's next account audience.
	rec.Audience = ""
	if l := h.links[mid]; l != nil {
		l.acctSent, l.acctRevs, l.acctSess = false, nil, nil
	}
	if hasLabel {
		rec.Label = label
	}
	err := h.commitLocked(func() { h.members[mid] = rec })
	h.mu.Unlock()
	if err != nil {
		return nil, newErr(500, "could not record the approval", "internal")
	}
	// A level change takes effect by rebuilding the entries: the old level's entry goes.
	h.unrouteMember(mid)
	h.syncEntries(mid)
	h.audit("member_approved", mid, Map{"trust": lvl, "by": by})
	return Map{"member_id": mid, "status": "approved", "trust": lvl}, nil
}

// unrouteMember removes a member's registry entries (its session stays).
func (h *fedHub) unrouteMember(mid string) {
	h.mu.Lock()
	var nodes []*Node
	if l := h.links[mid]; l != nil {
		for _, n := range l.nodes {
			nodes = append(nodes, n)
		}
		l.nodes = map[Trust]*Node{}
	}
	h.mu.Unlock()
	for _, n := range nodes {
		_ = h.g.Reg.Remove(n.ID)
	}
}

// revokeMember revokes a member and its token, ends its session and takes it out of routing at
// once (NIST AC-2(3)). Requests waiting on it fail over.
func (h *fedHub) revokeMember(mid, by string) (Map, *apiErr) {
	h.mu.Lock()
	rec, found := h.members[mid]
	if !found {
		h.mu.Unlock()
		return nil, newErr(404, "no such member", "not_found")
	}
	err := h.commitLocked(func() {
		rec.Status = "revoked"
		h.members[mid] = rec
		if t, ok := h.tokens[rec.TokenID]; ok {
			t.Revoked = true
			h.tokens[t.ID] = t
		}
	})
	h.mu.Unlock()
	if err != nil {
		return nil, newErr(500, "could not record the revocation", "internal")
	}
	h.dropLink(mid, "revoked")
	h.audit("member_revoked", mid, Map{"by": by})
	return Map{"member_id": mid, "status": "revoked"}, nil
}

// listMembers is GET /v1/admin/federation/members: approval, link and capacity per member.
// Capacity and answers are labelled self_reported. SECURITY: no session or token (CWE-200).
func (h *fedHub) listMembers() Map {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	offline := time.Duration(h.g.Cfg.HeartbeatTimeoutSec * float64(time.Second))
	out := make([]Map, 0, len(h.members))
	for _, m := range h.members {
		e := Map{"member_id": m.MemberID, "public_key_hex": m.PublicKeyHex, "label": m.Label, "status": m.Status,
			"trust": m.Trust, "token_id": m.TokenID, "first_seen": m.FirstSeen, "connected": false,
			"verification": verificationLevel}
		// Slice 7e: cluster, kind, gateways, depth and reliability (federation_hub_clusters.go).
		maps.Copy(e, h.memberFactsLocked(m, now))
		if m.ApprovedAt > 0 {
			e["approved_at"], e["approved_by"] = m.ApprovedAt, m.ApprovedBy
		}
		if m.Audience != "" {
			e["accounts_audience"] = m.Audience
		}
		if s := h.stats[m.MemberID]; s != nil {
			e["stats"] = *s
		}
		if l := h.links[m.MemberID]; l != nil {
			e["connected"] = now.Sub(l.lastSeen) <= offline
			e["last_seen"] = l.lastSeen.UTC().Format(time.RFC3339)
			e["software"], e["in_flight"] = l.software, l.inflight
			entries := []string{}
			for _, n := range l.nodes {
				entries = append(entries, n.Name)
			}
			sort.Strings(entries)
			e["entries"] = entries
			if c := l.capacity; c != nil {
				models := make([]Map, 0, len(c.models))
				for _, cm := range c.models {
					counts := Map{}
					for t, n := range cm.nodes {
						counts[t.String()] = n
					}
					models = append(models, Map{"name": cm.name, "digests": cm.digests, "nodes": counts})
				}
				e["capacity"] = Map{"models": models, "free_slots": c.free, "max_concurrent": c.maxConc,
					"quota_remaining_tokens": c.quota, "min_node_trust": c.minNode.String(), "usage_unavailable": c.usageUnavailable}
				if c.shards != nil {
					e["capacity"].(Map)["shards"] = shardAdvertViews(c.shards)
				}
				if iv := l.inventoryViewLocked(); iv != nil {
					e["inventory_sync"] = iv
				}
			}
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["member_id"].(string) < out[j]["member_id"].(string) })
	return Map{"members": out}
}

// status is GET /v1/admin/federation/hub.
func (h *fedHub) status() Map {
	h.mu.Lock()
	defer h.mu.Unlock()
	counts := Map{"pending": 0, "approved": 0, "revoked": 0}
	for _, m := range h.members {
		counts[m.Status] = counts[m.Status].(int) + 1
	}
	out := Map{"enabled": true, "hub_id": h.hubID, "hub_public_key_hex": hex.EncodeToString(h.pub),
		"listen": h.g.Cfg.FederationHubListen, "members": counts, "connected": len(h.links), "tokens": len(h.tokens)}
	if h.acct != nil {
		out["accounts"] = h.acct.status()
	}
	return out
}

// closeAll ends every member session (gateway shutdown): requests waiting on members fail at
// once instead of holding the shutdown; members join again when the hub is back.
func (h *fedHub) closeAll() {
	h.mu.Lock()
	ids := make([]string, 0, len(h.links))
	for id := range h.links {
		ids = append(ids, id)
	}
	h.mu.Unlock()
	for _, id := range ids {
		h.dropLink(id, "hub_stopping")
	}
}

// ServeFederationHub runs the member protocol on ln, HTTPS only.
//
// SECURITY: no plaintext listener exists for members, whatever GATEWAY_ALLOW_INSECURE_HTTP says
// (CWE-319); TLS 1.2 minimum (NIST SC-8).
func (g *Gateway) ServeFederationHub(ln net.Listener) error {
	if g.hub == nil {
		_ = ln.Close()
		return errors.New("the federation hub is not configured (GATEWAY_FEDERATION_HUB)")
	}
	if g.Cfg.TLSCert == "" || g.Cfg.TLSKey == "" {
		_ = ln.Close()
		return errors.New("refusing the federation hub listener without GATEWAY_TLS_CERT and GATEWAY_TLS_KEY")
	}
	srv := &http.Server{Handler: g.hub, ReadTimeout: 60 * time.Second, ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 16 << 10}
	// SECURITY: TLS 1.2+ with the certificate reloaded on renewal (certreload.go).
	tc, err := g.serverTLSConfig()
	if err != nil {
		_ = ln.Close()
		return err
	}
	srv.TLSConfig = tc
	g.mu.Lock()
	g.hub.srv = srv
	g.mu.Unlock()
	log.Printf("federation hub listening on %s (hub_id=%s hub_public_key_hex=%s)", ln.Addr(), g.hub.hubID, hex.EncodeToString(g.hub.pub))
	return srv.ServeTLS(ln, "", "")
}

// FederationHubHandler returns the member listener's handler (nil when the hub is off). Tests
// serve it with httptest's TLS server.
func (g *Gateway) FederationHubHandler() http.Handler {
	if g.hub == nil {
		return nil
	}
	return g.hub
}

// hubAdmin serves the hub's admin routes; the caller has checked the admin key.
func (g *Gateway) hubAdmin(w http.ResponseWriter, r *http.Request, m, p, by string) *apiErr {
	h := g.hub
	switch {
	case m == "GET" && p == "/v1/admin/federation/hub":
		return ok(w, h.status())
	case m == "GET" && p == "/v1/admin/federation/members":
		return ok(w, h.listMembers())
	case m == "POST" && p == "/v1/admin/federation/members/approve":
		b, e := g.readBodyLimit(w, r, hubMaxSmallBody)
		if e != nil {
			return e
		}
		out, e := h.approveMember(b, by)
		if e != nil {
			return e
		}
		return ok(w, out)
	case m == "DELETE" && hubMemberPathRe.MatchString(p):
		out, e := h.revokeMember(hubMemberPathRe.FindStringSubmatch(p)[1], by)
		if e != nil {
			return e
		}
		return ok(w, out)
	case m == "POST" && p == "/v1/admin/federation/tokens":
		b, e := g.readBodyLimit(w, r, hubMaxSmallBody)
		if e != nil {
			return e
		}
		out, e := h.createToken(b, by)
		if e != nil {
			return e
		}
		send(w, 201, out, map[string]string{"Cache-Control": "no-store"}) // SECURITY: the token is shown once (CWE-525)
		return nil
	case m == "GET" && p == "/v1/admin/federation/tokens":
		return ok(w, h.listTokens())
	case m == "GET" && p == "/v1/admin/federation/clusters":
		return ok(w, h.listClusters())
	case m == "GET" && p == "/v1/admin/federation/placement":
		return ok(w, h.placementView())
	case m == "POST" && p == "/v1/admin/federation/clusters":
		b, e := g.readBodyLimit(w, r, hubMaxSmallBody)
		if e != nil {
			return e
		}
		out, e := h.createCluster(b, by)
		if e != nil {
			return e
		}
		send(w, 201, out, nil)
		return nil
	case m == "PATCH" && hubClusterPathRe.MatchString(p):
		b, e := g.readBodyLimit(w, r, hubMaxSmallBody)
		if e != nil {
			return e
		}
		out, e := h.relabelCluster(hubClusterPathRe.FindStringSubmatch(p)[1], b, by)
		if e != nil {
			return e
		}
		return ok(w, out)
	case m == "DELETE" && hubClusterPathRe.MatchString(p):
		out, e := h.deleteCluster(hubClusterPathRe.FindStringSubmatch(p)[1], by)
		if e != nil {
			return e
		}
		return ok(w, out)
	case m == "POST" && p == "/v1/admin/federation/members/cluster":
		b, e := g.readBodyLimit(w, r, hubMaxSmallBody)
		if e != nil {
			return e
		}
		out, e := h.moveMember(b, by)
		if e != nil {
			return e
		}
		return ok(w, out)
	case m == "DELETE" && hubTokenPathRe.MatchString(p):
		out, e := h.revokeToken(hubTokenPathRe.FindStringSubmatch(p)[1], by)
		if e != nil {
			return e
		}
		return ok(w, out)
	}
	return newErr(404, "not found", "not_found")
}
