package gateway

// node_attach.go -- the node attachment listener (GATEWAY_NODE_LISTEN, usually port 8090).
//
// Purpose: lets the five NODE-SPEC nodes (P2P-AI-Nodes/spec/NODE-SPEC.md) connect straight to
// this gateway, wherever the gateway runs. It replaces the separate NodeBridge container and
// its bridge-keygen init job (P2P-AI-Gateways/NodeBridge), which did the same translation
// over an extra HTTP hop:
//
//	node --(hello/auth/capabilities/heartbeat, outbound HTTPS)--> gateway :8090
//	user --(chat, :8080)--> gateway routing --(in-process)--> signed run_inference queued for the node
//	node --(events: tokens, completed, error)--> gateway :8090 --> streamed back to the user
//
// Nodes only ever make outbound requests, so a provider machine needs no open port: it runs
// its node and its own Ollama and points the node at the gateway's attachment URL.
//
// Inputs / trust boundaries:
//   - Every request on this listener comes from the network and is untrusted.
//   - hello must carry the gateway enrollment token (GATEWAY_ENROLL_TOKEN) as a bearer token.
//     The node then proves an Ed25519 key over a fresh pair of nonces; later calls carry a
//     random 256-bit session token.
//   - Commands to nodes are Ed25519-signed envelopes with a 60 s lifetime and a random nonce,
//     signed with the gateway node key (GATEWAY_NODE_KEY_FILE). Nodes verify them with the
//     public key the operator gave them, so a party that can reach the node cannot command it.
//
// Security controls:
//   - CWE-306 / OWASP API2: no attachment without the enrollment token (constant-time compare,
//     failures count toward the per-IP lockout, CWE-307). Optional peer allow-list (CWE-284).
//   - CWE-287 / NIST IA-3: Ed25519 challenge-response; peer_id must equal sha256(public key).
//   - CWE-294: auth nonces are single use and expire after 60 s; command envelopes expire.
//   - CWE-770 / NIST SC-5: bounded peers, pending hellos, command queues and event buffers;
//     request bodies capped by GATEWAY_MAX_BODY_BYTES; pre-auth per-IP rate limit.
//   - CWE-319 / NIST SC-8: a non-loopback listener needs TLS unless
//     GATEWAY_ALLOW_INSECURE_HTTP=true (INSECURE - DEV ONLY) (checked in Config.Validate).
//   - CWE-321 / CWE-732: the private node key is created owner-only (0600) and refused when
//     group/other readable; only the public key is published (GATEWAY_NODE_PUBKEY_FILE).
//   - CWE-532: prompts, tokens and keys are never logged.
//
// Dependencies: Go standard library only (crypto/ed25519 for signatures).

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// maxAttachedPeers caps the nodes one gateway process holds sessions for (CWE-770).
	maxAttachedPeers = 1024
	// maxPendingHellos caps hellos waiting for auth; pendingHelloTTL is how long one waits.
	maxPendingHellos = 4096
	pendingHelloTTL  = 60 * time.Second
	// commandTTLSec is the lifetime of a signed command envelope (NODE-SPEC section 3.2).
	commandTTLSec = 60
	// maxQueuedCommands caps commands waiting for a node's next heartbeat.
	maxQueuedCommands = 256
	// commandsPerHeartbeat is how many commands one heartbeat reply carries (NODE-SPEC).
	commandsPerHeartbeat = 32
	// maxJobEvents is the event buffer of one running job.
	maxJobEvents = 4096
	// attachEventMinBytes is the smallest body limit /v1/node/events uses for an authenticated peer (ADR-055). A
	// node's token event carries up to 16 KiB of JSON-encoded text since it sends whatever accumulated during one
	// round trip (NODE-SPEC 3.3); 64 KiB leaves room for the envelope and a tool call. GATEWAY_MAX_BODY_BYTES may be
	// as low as 1024 for client requests, which would otherwise fail a node's job on 413 (CWE-770 still holds: the
	// bound is fixed, and only a peer that passed session auth reaches the read).
	attachEventMinBytes = 64 << 10
	// maxResultBytes bounds a decompressed result_gzip_b64 (CWE-409).
	maxResultBytes = 8 << 20
	// maxReasoningBytes caps one job's reasoning text (PRV-23b Think); more is dropped (CWE-770).
	maxReasoningBytes = 2 << 20
)

var (
	authTag = []byte("P2PNODE-AUTH-V1")
	cmdTag  = []byte("P2PNODE-CMD-V1")
	// peerIDRe is the NODE-SPEC peer id: the first 40 hex characters of sha256(public key).
	peerIDRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
	// nodeNameBad replaces characters the registry name pattern (nameRe) does not allow.
	nodeNameBad = regexp.MustCompile(`[^\w .@-]`)
)

// authBytes is the transcript a node signs in /v1/node/auth (NODE-SPEC section 3).
func authBytes(cn, sn []byte, gatewayID string) []byte {
	out := append(append([]byte{}, authTag...), cn...)
	out = append(out, sn...)
	return append(out, gatewayID...)
}

// envelopeBytes is the byte string a command signature covers (NODE-SPEC section 3.2):
// tag || u16 len(gid) || gid || i64 issued || i64 expires || u16 len(nonce) || nonce || payload.
func envelopeBytes(gid string, issued, expires int64, nonce, payload []byte) []byte {
	return taggedEnvelopeBytes(cmdTag, gid, issued, expires, nonce, payload)
}

// taggedEnvelopeBytes is envelopeBytes with the domain tag as a parameter. Federation commands
// (federation_member.go) use the same layout with their own tag, so a signature made for a node
// can never verify as a hub command or the other way round (NIST SP 800-57 key and domain
// separation).
func taggedEnvelopeBytes(tag []byte, gid string, issued, expires int64, nonce, payload []byte) []byte {
	var b bytes.Buffer
	b.Write(tag)
	_ = binary.Write(&b, binary.BigEndian, uint16(len(gid)))
	b.WriteString(gid)
	_ = binary.Write(&b, binary.BigEndian, issued)
	_ = binary.Write(&b, binary.BigEndian, expires)
	_ = binary.Write(&b, binary.BigEndian, uint16(len(nonce)))
	b.Write(nonce)
	b.Write(payload)
	return b.Bytes()
}

// NodeIdentity is the gateway's Ed25519 key for signing node commands.
type NodeIdentity struct {
	priv ed25519.PrivateKey
	// Pub is the public key nodes are configured with (gateway_public_key_hex).
	Pub ed25519.PublicKey
}

// PublicHex returns the public key as 64 lowercase hex characters.
func (id *NodeIdentity) PublicHex() string { return hex.EncodeToString(id.Pub) }

// LoadOrCreateNodeIdentity reads the 32-byte seed (64 hex characters, the NodeBridge format)
// from path, or creates a new random one there. See loadOrCreateSeedKey for the checks.
func LoadOrCreateNodeIdentity(path string) (*NodeIdentity, error) {
	if path == "" {
		return nil, errors.New("GATEWAY_NODE_KEY_FILE is required")
	}
	priv, err := loadOrCreateSeedKey(path, "node key file")
	if err != nil {
		return nil, err
	}
	return &NodeIdentity{priv: priv, Pub: priv.Public().(ed25519.PublicKey)}, nil
}

// maxSeedFileBytes bounds a seed file read (64 hex characters plus a line ending).
const maxSeedFileBytes = 256

// loadOrCreateSeedKey reads an Ed25519 seed (64 hex characters, optional surrounding
// whitespace) from path, or creates a new random one there. label names the file in errors
// ("node key file", "plan key file"); errors never contain the seed or the path.
//
// Security:
//   - the file is opened first and then checked with Stat on the open handle, so the file
//     that is checked is the file that is read (no check-then-read race, CWE-367);
//   - on POSIX systems a file that group or others can access is refused, because anyone
//     holding the seed can sign as this gateway (CWE-732, CWE-321); it must be a regular
//     file of at most 256 bytes (CWE-770);
//   - a new seed comes from crypto/rand and is written with O_EXCL and mode 0600, so an
//     existing file or symlink is never followed or overwritten (CWE-59, CWE-362).
func loadOrCreateSeedKey(path, label string) (ed25519.PrivateKey, error) {
	if f, err := os.Open(path); err == nil {
		defer f.Close()
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			return nil, errors.New(label + " must be a regular file")
		}
		// SECURITY: owner-only key material (CWE-732). Windows has no POSIX modes; use an ACL there.
		if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
			return nil, errors.New(label + " must not be readable by group or others (chmod 600)")
		}
		data, err := io.ReadAll(io.LimitReader(f, maxSeedFileBytes+1))
		if err != nil {
			return nil, errors.New("cannot read " + label)
		}
		if len(data) > maxSeedFileBytes {
			return nil, errors.New(label + " must hold a 32-byte seed as 64 hex characters")
		}
		seed, err := hex.DecodeString(strings.TrimSpace(string(data)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, errors.New(label + " must hold a 32-byte seed as 64 hex characters")
		}
		return ed25519.NewKeyFromSeed(seed), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("cannot read " + label)
	}
	seed := make([]byte, ed25519.SeedSize)
	// SECURITY: CSPRNG seed (NIST SP 800-90A via the Go runtime; CWE-338).
	if _, err := rand.Read(seed); err != nil {
		return nil, errors.New("random source failed")
	}
	// SECURITY: O_EXCL never follows or overwrites an existing file (CWE-59, CWE-362).
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, errors.New("cannot create " + label)
	}
	_, werr := f.WriteString(hex.EncodeToString(seed))
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(path)
		return nil, errors.New("cannot write " + label)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// writePublicKeyFile publishes the public key for nodes (for example on a shared volume).
// It is written to a temporary file and renamed, so a node never reads a half-written key.
// The file is world-readable on purpose: it holds only the public key.
func writePublicKeyFile(path, pubHex string) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".gateway-pub-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.WriteString(pubHex + "\n")
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(name, 0o644)
	}
	if werr == nil {
		werr = os.Rename(name, path)
	}
	if werr != nil {
		_ = os.Remove(name)
	}
	return werr
}

// attachPending is a hello waiting for its auth signature.
type attachPending struct {
	cn, sn, pub []byte
	at          time.Time
	open        bool // admitted without the enrollment token (open enrollment)
}

// attachJob is one running inference job; events arrive from the node.
type attachJob struct {
	events chan Map
	// injectSID is the ADR-039 M9 relay session of this job (routing_inject.go), "" for most jobs.
	injectSID string
	// attest is what the node must sign for a paid job (NSR-33b, pay_served.go); nil for free jobs.
	attest   *jobAttest
	overflow atomic.Bool
	// acked is set once the node acknowledged the run_inference command (its command_result said ok): from then the
	// node is busy with it, and silentAfterAnswer allows it the longer busy grace. Guarded by nodeAttach.mu.
	acked bool
	// lastSeq is the highest event number seen (event_seq_v1, PRC-B-01a); copies at or below it are dropped.
	// Guarded by nodeAttach.mu (local jobs) or by the job's own reader (home-less jobs, shared_node_failover.go).
	lastSeq int64
}

// attachedPeer is one authenticated node session. Guarded by nodeAttach.mu.
type attachedPeer struct {
	peerID    string
	pub       []byte
	tokenHash string
	caps      Map
	platform  *PlatformCaps // validated capability record v1, nil when absent or invalid
	sandbox   *sandboxCaps  // validated sandbox runner record (runs.go), nil when the node has none
	runs      int           // run_job commands sent and not yet answered (one at a time per runner), probes included
	probes    int           // of those, toolchain probes (probe.go); they keep the normal result size bound
	probe     *runProbe     // toolchain probe state of the sandbox record (probe.go), nil when not probed
	net       *netCaps      // validated web runner record (net_tools.go), nil when the node offers no web access
	webs      int           // web_fetch and web_browse commands sent and not yet answered (at most netMaxPeerFetches)
	browses   int           // of those, web_browse commands (at most the runner's browser max_concurrent)
	embeds    int           // embed commands sent and not yet answered (node_embed.go)
	compose   *composeCaps  // validated compose broker record (compose_test_tools.go), nil when the node runs no tests
	composes  int           // compose_up_test commands sent and not yet answered (one at a time per node)
	medias    int           // media_job commands sent and not yet answered (media_jobs.go, ADR-062)
	nodeName  string
	addr      string             // client address at sign-in (clientIP); used only to bind the NR-15 host id (fit_host.go)
	role      string             // "models", "tools" or "both" (tool_host.go), from the last capabilities
	open      bool               // enrolled without the token: always public trust, counted against the open cap
	loaded    map[string]string  // model name -> digest, as the node last reported
	native    map[string]string  // NR-8: `nexus/` models the gateway's pass list confirms (native_lane.go)
	loadedGB  map[string]float64 // model name -> reported VRAM in GB (scheduler accounting)
	// loadedRT is each loaded model's reported context and KV bytes per token (runtime_routing.go; clamped).
	loadedRT map[string]loadedRuntime
	queue    []Map // signed envelopes waiting for the next heartbeat
	// wake gets a signal (buffer 1, never blocks) whenever a command is queued, so a heartbeat
	// the gateway holds open (wait_ms) returns at once with it (instant pickup, NODE-SPEC 4).
	wake chan struct{}
	// holding is true while one heartbeat of this peer is held; a second one at the same time is answered at
	// once, so a peer can never hold more than one request open (CWE-400). Guarded by a.mu.
	holding bool
	// departed is set when the node closed a held heartbeat (it stopped, NODE-SPEC 11, or its connection broke):
	// the peer counts as offline and is out of routing until its next heartbeat clears it. Guarded by a.mu.
	departed bool
	results  map[string]chan Map
	// delivered records when a heartbeat answer carried each command that still waits for its result (command id ->
	// time), so a job the node never acknowledges fails over after GATEWAY_NODE_ACK_TIMEOUT_SEC instead of the
	// heartbeat timeout. Entries go with their result channel (finish); bounded like the queue. Guarded by a.mu.
	delivered map[string]time.Time
	// answeredAt / awaitNext: the gateway answered a heartbeat of a node that asked to be held (instant pickup),
	// and no heartbeat came since. Such a node sends its next one at once, or after at most its heartbeat
	// interval, so one that stays silent longer (silentGrace) lost its connection without a reset: the
	// network-partition chaos runs of 2026-11-15 showed jobs queued for it waiting the whole heartbeat timeout.
	// Guarded by a.mu.
	answeredAt time.Time
	awaitNext  bool
	lastHold   time.Duration // the hold that answered heartbeat asked for (wait_ms, bounded by holdFor)
	// lastContact is the time of the peer's latest authenticated request of any kind (heartbeat, job event, command
	// result, capabilities). A node running a real model posts token events and results between heartbeats, and
	// its next heartbeat can come seconds late; any such request proves the connection works, so the liveness checks
	// (alive, silentAfterAnswer, unacknowledged) count from it (busy keep-alive, added 2026-11-17 after the first
	// real-model load runs). Only a valid session token sets it, never a claim in a body. Guarded by a.mu.
	lastContact time.Time
	jobs        map[string]*attachJob
	active      int
	upLoad      upstreamLoad // ADR-039 M2: latest heartbeat's available_slots / queued / standby (upstream_load.go)
	lastSeen    time.Time
	node        *Node // the registry entry routing uses; nil until capabilities arrive (and approval, when required)
	// awaitLogged / overClaimLogged keep the approval log lines to one per state change.
	awaitLogged, overClaimLogged bool
	// keepSent records that this session got its workspace keep-list (node_workspace_prune.go).
	keepSent bool
	// Idle-time self-training (selftrain.go, ADR-023): idleReady is the node's last heartbeat claim, evalKind says
	// its capabilities list the idle-work kind "eval", evalOut is set while one eval_job is outstanding and evalNext
	// is the earliest time the next one may be offered.
	idleReady, evalKind, evalOut bool
	evalNext                     time.Time
}

// nodeAttach serves the node attachment protocol for one gateway.
type nodeAttach struct {
	g        *Gateway
	ident    *NodeIdentity
	mu       sync.Mutex
	pending  map[string]*attachPending
	peers    map[string]*attachedPeer
	sessions map[string]*attachedPeer // sha256(session token) -> peer
	allowed  map[string]bool          // optional peer allow-list (GATEWAY_NODE_ALLOWED_PEERS)
	// approvals is non-nil when GATEWAY_NODE_REQUIRE_APPROVAL is on (node_approval.go): only
	// approved peers are routed, with their hardware capped at the approved limits.
	approvals *approvalStore
	now       func() time.Time
	srv       *http.Server
	// probeSem bounds the toolchain probes in flight gateway-wide (probe.go, CWE-770).
	probeSem chan struct{}
	// wsync holds workspace copy grants and state (node_workspace.go).
	wsync workspaceSyncState
	// procSessions are the open process sessions by project and scope (shell_session_tools.go).
	// Guarded by mu.
	procSessions map[string]*procSession
	// syncPoll is how often a running copy checks that its node is still online. It is
	// copied from syncPollInterval once, here, so goroutines that outlive a test never read
	// the package variable while the test restores it.
	syncPoll time.Duration
	// peerLimit is the token bucket of each attached peer, by peer ID, for requests that carry
	// a live session token (see ServeHTTP).
	peerLimit *RateLimiter
	// infoCache holds sanitized model_info answers by digest (node_model_info.go).
	infoCache modelInfoCache
	// enroll bounds new open-enrolled keys per address and range a day (enroll_limits.go, rank 9c). Guarded by mu.
	enroll *enrollLimiter
	// slots is the Dev-Orchestrator slot board (orchestrator_slots.go, ADR-039 M3b-M3d), nil on a plain gateway.
	// Guarded by mu. slotSem bounds the class measurements in flight (CWE-770).
	slots   *orchBoard
	slotSem chan struct{}
	// ns is the shared-session layer (shared_node_sessions.go, GATEWAY_NODE_SESSIONS=shared), nil otherwise. Set once
	// in UseSharedState before serving.
	ns *nodeSessions
}

// peerRateFactor sets an attached peer's own request rate and burst: this many times the per-IP
// values (GATEWAY_IP_RATE_RPS, GATEWAY_IP_RATE_BURST; 200/s and 400 with the defaults). A node
// sends one event per few tokens for each running job, so a busy node needs more than one client.
const peerRateFactor = 10

func newNodeAttach(g *Gateway, ident *NodeIdentity) *nodeAttach {
	a := &nodeAttach{g: g, ident: ident, pending: map[string]*attachPending{}, peers: map[string]*attachedPeer{},
		sessions: map[string]*attachedPeer{}, now: time.Now, probeSem: make(chan struct{}, probeMaxInFlight),
		syncPoll: syncPollInterval, enroll: newEnrollLimiter(g.Cfg.NodeOpenPerAddressDay, g.Cfg.NodeOpenPerRangeDay),
		peerLimit: NewRateLimiter(g.Cfg.IPRateRPS*peerRateFactor, g.Cfg.IPRateBurst*peerRateFactor, MonoClock,
			2*maxAttachedPeers)}
	if g.Cfg.Role == roleDevOrchestrator {
		// ADR-039 M3b: tokenless nodes come in through capped slots instead of open enrollment.
		a.slots, a.slotSem = newOrchBoard(g.Cfg.OrchSlots), make(chan struct{}, orchMeasureMax)
		if g.Cfg.OrchSwarmCount == orchSwarmHead {
			// SECURITY-WARNING: head-only swarm runs send public-trust prompts' activations to stage peers this hub did
			// not name or measure (their runtimes' owners opted in); logged once at start (NIST AU-2).
			log.Printf("dev-orchestrator: GATEWAY_ORCH_SWARM_COUNT=head: head-only NEXUS swarm runs are allowed for public-trust requests; their stage peers are not hub nodes")
		}
	}
	if len(g.Cfg.NodeAllowedPeers) > 0 {
		a.allowed = map[string]bool{}
		for _, p := range g.Cfg.NodeAllowedPeers {
			a.allowed[p] = true
		}
	}
	return a
}

// NodeAttachHandler returns the attachment listener's handler (nil when attachment is off).
// Tests serve it with httptest; ListenAndServe serves it on GATEWAY_NODE_LISTEN.
func (g *Gateway) NodeAttachHandler() http.Handler {
	if g.attach == nil {
		return nil
	}
	return g.attach
}

// NodePublicKeyHex returns the public key nodes must be configured with ("" when off).
func (g *Gateway) NodePublicKeyHex() string {
	if g.attach == nil {
		return ""
	}
	return g.attach.ident.PublicHex()
}

// ServeHTTP routes the attachment protocol. Pre-auth controls match the main API listener:
// per-IP lockout after repeated failures (CWE-307) and a per-IP token bucket (NIST SC-5).
//
// A request with a live session token is charged to its peer's own bucket instead of the
// per-IP one (added 2026-11-12). Before, a node shared its address's bucket with every API
// client and every other node behind the same address (a NAT, a proxy, one Docker host), so
// the per-IP limit refused its token events with 429 under load and answers lost text
// (found by scripts/volunteer_compare.sh). The peer bucket is still bounded (NIST SC-5), and
// a request without a live session never reaches it.
func (a *nodeAttach) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// An error answer reads a refused body up to the node events' bound first (drainRejected, server.go).
	r = withDrainCap(r, max(a.g.Cfg.MaxBodyBytes, attachEventMinBytes))
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("node attach: internal error") // details are not returned (CWE-209)
			sendErr(w, r, newErr(500, "internal error", "internal"))
		}
	}()
	// PRC-B-31 desktop contributor screen: `p2pnode --contributor` talks to the gateway_url in node.json, which is
	// this attachment port. The contributor's OWN routes (challenge, nodes, score; never the admin ones) are passed
	// to the main API pipeline unchanged.
	// SECURITY: g.handle runs the same lock-out, per-IP limit (charged once: this listener's own limiter is skipped
	// for these paths) and account-token authentication as the API port (NIST AC-3, SC-5, CWE-307). The admin
	// contributor routes are refused here because they do not pass isContributorSelfRoute (least exposure, AC-6).
	if a.g.contrib != nil && isContributorSelfRoute(r.URL.Path) {
		a.g.handle(w, r)
		return
	}
	ip := a.g.clientIP(r)
	if l := a.g.fails.LockedFor(ip); l > 0 {
		e := newErr(429, "too many failed authentication attempts", "locked_out")
		e.retry = l
		sendErr(w, r, e)
		return
	}
	limit, key := a.g.ipLimit, rateKey(ip) // SECURITY: an IPv6 /64 is one source (ADR-053)
	if peer := a.livePeer(r); peer != "" {
		limit, key = a.peerLimit, peer
	}
	if ok, ra := limit.Allow(key, 0, 0); !ok {
		e := newErr(429, "rate limit exceeded", "rate_limit_exceeded")
		e.retry = ra
		sendErr(w, r, e)
		return
	}
	// PRC-A-06 / PRC-B-01: a call for a hello or session another live replica holds goes there (shared_node_sessions.go).
	if a.ns != nil && a.ns.maybeForward(w, r, ip) {
		return
	}
	var e *apiErr
	switch m, p := r.Method, r.URL.Path; {
	case m == "GET" && p == "/health":
		a.mu.Lock()
		n := len(a.peers)
		a.mu.Unlock()
		send(w, 200, Map{"status": "ok", "nodes": n}, nil)
	case m == "GET" && p == "/v1/node/identity":
		// Public information only: lets an operator read the key to give a node, over TLS.
		send(w, 200, Map{"gateway_id": a.g.Cfg.GatewayID, "gateway_public_key_hex": a.ident.PublicHex()}, nil)
	case m == "GET" && p == "/v1/probe":
		// ADR-037 P4: the signed latency probe on the node port too, so a volunteer gateway whose API stays on
		// loopback can still be found and measured by nodes (its advert then names this port for api and probe).
		// Unauthenticated by design, behind the same pre-auth IP limits as above; 404 while discovery is off, so a
		// gateway that did not opt in reveals nothing (CWE-200).
		if a.g.disc == nil {
			e = newErr(404, "discovery is off", "not_found")
			break
		}
		var out Map
		if out, e = a.g.disc.probe(r.URL.Query().Get("nonce")); e == nil {
			send(w, 200, out, nil)
		}
	case m == "GET" && p == "/v1/discovery/advert":
		// ADR-026 option B: the signed advert for LAN discovery (discovery_lan.go). Public data (what a directory
		// would hold), behind the same pre-auth IP limits; 404 unless GATEWAY_DISCOVERY_LAN=on (CWE-200).
		var text string
		if text, e = a.g.lanAdvert(); e == nil {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(text))
		}
	case m == "POST" && p == "/v1/node/hello":
		e = a.hello(w, r, ip)
	case m == "POST" && p == "/v1/node/auth":
		e = a.auth(w, r, ip)
	case m == "POST" && p == "/v1/node/capabilities":
		e = a.capabilities(w, r, ip)
	case m == "POST" && p == "/v1/node/heartbeat":
		e = a.heartbeat(w, r, ip)
	case m == "POST" && p == "/v1/node/events":
		e = a.events(w, r, ip)
	case m == "POST" && p == "/v1/node/command_result":
		e = a.commandResult(w, r, ip)
	case m == "POST" && p == "/v1/node/model_call":
		e = a.nodeModelCall(w, r, ip) // NR-10 foreman calls under a run grant (foreman.go); 404 unless GATEWAY_FOREMAN=on
	case m == "POST" && p == "/v1/node/foreman_report":
		e = a.foremanReport(w, r, ip) // NR-10 part 2: the node's end-of-loop report (foreman.go)
	case m == "POST" && p == "/v1/node/foreman_test":
		e = a.foremanTest(w, r, ip) // NR-10 follow-up: grant-scoped run_tests (foreman_tests.go)
	case m == "GET" && strings.HasPrefix(p, "/v1/node/files/"):
		e = a.fetchFile(w, r, ip) // workspace copies (node_workspace.go)
	case m == "POST" && p == "/v1/node/files":
		e = a.receiveFile(w, r, ip) // changes coming back (node_workspace_delta.go)
	default:
		e = newErr(404, "not found", "not_found")
	}
	if e != nil {
		sendErr(w, r, e)
	}
}

func hexField(m Map, k string, size int) ([]byte, bool) {
	s, _ := m[k].(string)
	b, err := hex.DecodeString(s)
	return b, err == nil && len(b) == size
}

// hello starts attachment. Security: enrollment token required (CWE-306); identity checked.
func (a *nodeAttach) hello(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	// SECURITY: a valid token is the normal door (CWE-306). Without one the hello is admitted only
	// when the operator turned on open enrollment; such a peer is capped and public-trust only.
	open := false
	if a.g.Cfg.EnrollToken == "" || !SafeEqual(bearer(r), a.g.Cfg.EnrollToken) {
		// ADR-039 M3b: a Dev-Orchestrator lets tokenless nodes in through its slots (orchestrator_slots.go).
		if !a.g.Cfg.NodeOpenEnrollment && !a.slotMode() {
			a.g.fails.Failure(ip)
			log.Printf("node attach: hello refused (bad enrollment token) from %s", ip)
			return newErr(401, "invalid enrollment token", "unauthenticated")
		}
		open = true
	}
	b, err := a.g.readBody(w, r)
	if err != nil {
		return err
	}
	ident, _ := b["identity"].(Map)
	pv, _ := b["protocol_version"].(float64)
	pub, okPub := hexField(ident, "public_key_hex", ed25519.PublicKeySize)
	cn, okCN := hexField(b, "client_nonce_hex", 32)
	// PRC-B-54: a node that sends protocol_min/protocol_max is negotiated (node_enrol.go); one that sends only
	// protocol_version must say 1, as before.
	proto := 1
	if _, hasR := b["protocol_min"]; hasR || b["protocol_max"] != nil {
		var perr *apiErr
		if proto, perr = negotiateNodeProtocol(b); perr != nil {
			return perr
		}
		pv = float64(proto)
	}
	if ident == nil || pv != 1 || ident["key_algorithm"] != "ed25519" || !okPub || !okCN {
		return newErr(400, "invalid hello", "invalid_request")
	}
	pid := sha256Hex(pub)[:40]
	if ident["peer_id"] != pid {
		return newErr(400, "peer_id does not match the public key", "invalid_request")
	}
	if a.allowed != nil && !a.allowed[pid] {
		log.Printf("node attach: peer %s is not in GATEWAY_NODE_ALLOWED_PEERS", pid)
		return newErr(403, "peer not allowed", "permission_denied") // SECURITY: CWE-284
	}
	sn := make([]byte, 32)
	if _, err := rand.Read(sn); err != nil {
		return newErr(500, "internal error", "internal")
	}
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, p := range a.pending {
		if now.Sub(p.at) > pendingHelloTTL {
			delete(a.pending, id)
		}
	}
	a.prunePeersLocked(now)
	oldPeer, known := a.peers[pid]
	_, waiting := a.pending[pid]
	if open {
		// SECURITY: bound open enrollment (CWE-770): sessions and unfinished hellos both count.
		// A known open peer re-attaching keeps its slot. A peer that holds a token session is not
		// downgraded by a tokenless hello (CWE-287): it must present the token to refresh.
		if known && !oldPeer.open {
			return newErr(401, "invalid enrollment token", "unauthenticated")
		}
		limit := a.g.Cfg.NodeOpenMax
		if a.slotMode() {
			// SECURITY: a key this Dev-Orchestrator blocked (a proven class over-claim, or a failed measurement
			// during its cool-down) cannot sign in again (CWE-345, NIST AC-3). The reason is a fixed text.
			if why := a.slots.blockedLocked(pid, now); why != "" {
				log.Printf("node attach: hello from blocked peer %s refused", pid)
				return newErr(403, "node key blocked by this Dev-Orchestrator", "permission_denied")
			}
			// SECURITY: every place plus a full standby list bounds the tokenless sessions (CWE-770).
			limit = a.slots.maxSlotPeers()
		}
		n := 0
		for id, p := range a.peers {
			if p.open && id != pid {
				n++
			}
		}
		for id, p := range a.pending {
			if p.open && id != pid {
				n++
			}
		}
		if n >= limit {
			e := newErr(503, "open enrollment is full", "registry_full")
			e.retry = 60
			return e
		}
		// SECURITY: new keys per address and per range a day are bounded (Sybil cost, design 5; CWE-770). A known
		// open peer re-attaching keeps its slot and is not counted again.
		if !known {
			if ok, why := a.enroll.admit(ip, pid, now); !ok {
				// NIST AU-2: the address is logged as the attach log already does; the reason is a fixed word.
				log.Printf("node attach: open enrollment limit (%s) for a new key from %s", why, ip)
				e := newErr(429, "too many new nodes from this address today", "rate_limited")
				e.retry = 3600
				return e
			}
		}
	}
	if (!known && len(a.peers) >= maxAttachedPeers) || (!waiting && len(a.pending) >= maxPendingHellos) {
		e := newErr(503, "node capacity reached", "registry_full")
		e.retry = 60
		return e
	}
	a.pending[pid] = &attachPending{cn: cn, sn: sn, pub: pub, at: now, open: open}
	if a.ns != nil {
		a.ns.noteHello(pid) // the auth may land on another replica (shared_node_sessions.go)
	}
	send(w, 200, Map{"gateway_id": a.g.Cfg.GatewayID, "server_nonce_hex": hex.EncodeToString(sn), "protocol_version": proto}, nil)
	return nil
}

// auth completes attachment: verifies the node's signature over both nonces and the gateway
// id (CWE-287) and issues a session token. A nonce pair is usable once (CWE-294).
func (a *nodeAttach) auth(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	b, err := a.g.readBody(w, r)
	if err != nil {
		return err
	}
	pid, _ := b["peer_id"].(string)
	sig, okSig := hexField(b, "signature_hex", ed25519.SignatureSize)
	a.mu.Lock()
	p := a.pending[pid]
	delete(a.pending, pid)
	a.mu.Unlock()
	if p == nil || a.now().Sub(p.at) > pendingHelloTTL {
		a.g.fails.Failure(ip)
		return newErr(401, "no pending hello", "unauthenticated")
	}
	if !okSig || !ed25519.Verify(ed25519.PublicKey(p.pub), authBytes(p.cn, p.sn, a.g.Cfg.GatewayID), sig) {
		a.g.fails.Failure(ip)
		log.Printf("node attach: bad auth signature for peer %s from %s", pid, ip)
		return newErr(401, "bad signature", "unauthenticated")
	}
	token := randHex(32)
	a.mu.Lock()
	peer := &attachedPeer{peerID: pid, pub: p.pub, tokenHash: sha256Hex([]byte(token)), loaded: map[string]string{},
		results: map[string]chan Map{}, jobs: map[string]*attachJob{}, lastSeen: a.now(), open: p.open, addr: ip,
		wake: make(chan struct{}, 1)}
	if old := a.peers[pid]; old != nil {
		// Re-authentication (node restart or a 401): the old session token stops working;
		// in-flight jobs, queued commands and the registry entry carry over.
		delete(a.sessions, old.tokenHash)
		peer.caps, peer.nodeName, peer.loaded, peer.node = old.caps, old.nodeName, old.loaded, old.node
		peer.queue, peer.results, peer.jobs = old.queue, old.results, old.jobs
		// A run or probe in flight keeps its slot: the runner is still busy with it, and its result
		// still needs the run result bound when it arrives.
		peer.runs, peer.probes, peer.probe = old.runs, old.probes, old.probe
	}
	oldHash := ""
	if old := a.peers[pid]; old != nil {
		oldHash = old.tokenHash
	}
	a.peers[pid] = peer
	a.sessions[peer.tokenHash] = peer
	a.mu.Unlock()
	if a.ns != nil {
		a.ns.noteSession(peer.tokenHash, oldHash, pid) // digest only (CWE-256)
	}
	a.g.fails.Success(ip)
	log.Printf("node attach: peer %s authenticated from %s", pid, ip)
	// event_seq_v1 (PRC-B-01a): this gateway drops a job event whose "seq" it already saw, so a node may send an
	// event again after a lost answer without corrupting the job.
	send(w, 200, Map{"session_token": token, "features": []string{"event_seq_v1"}}, nil)
	return nil
}

// prunePeersLocked forgets sessions of nodes silent for ten heartbeat timeouts and with no
// running job, so departed nodes do not hold capacity forever (CWE-770). Caller holds a.mu.
func (a *nodeAttach) prunePeersLocked(now time.Time) {
	stale := time.Duration(a.g.Cfg.HeartbeatTimeoutSec*10) * time.Second
	for id, p := range a.peers {
		if len(p.jobs) == 0 && now.Sub(p.lastSeen) > stale {
			delete(a.sessions, p.tokenHash)
			delete(a.peers, id)
			if a.ns != nil {
				a.ns.forget(p.tokenHash)
			}
		}
	}
}

// session returns the peer for the request's bearer session token, or a 401 error.
// livePeer returns the peer ID of the request's session token, or "" when the request has none
// or it is not a live session. It counts no failure: session() does that when a handler checks.
func (a *nodeAttach) livePeer(r *http.Request) string {
	digest := sessionDigest(r) // bearer token, or the digest of a forwarded call (shared_node_sessions.go)
	if digest == "" {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if p := a.sessions[digest]; p != nil {
		return p.peerID
	}
	return ""
}

func (a *nodeAttach) session(r *http.Request, ip string) (*attachedPeer, *apiErr) {
	// SECURITY: a forwarded call carries the token's digest, signed by the forwarding replica (shared_node_sessions.go);
	// the lookup is by digest either way, so no token ever needs to leave the replica that received it (CWE-522).
	digest := sessionDigest(r)
	a.mu.Lock()
	p := a.sessions[digest]
	if digest != "" && p != nil {
		// SECURITY: only an authenticated request counts as contact (CWE-306); the gateway's own clock is used.
		p.lastContact = a.now()
	}
	a.mu.Unlock()
	if digest == "" || p == nil {
		a.g.fails.Failure(ip)
		return nil, newErr(401, "unauthenticated", "unauthenticated")
	}
	if a.ns != nil {
		a.ns.touch(digest)
	}
	return p, nil
}

// setLoaded records the models a node reports as loaded. Caller holds a.mu.
func setLoaded(p *attachedPeer, v any) {
	l, ok := v.([]any)
	if p.role == roleTools {
		// SECURITY: a tools node gets no inference (tool_host.go), whatever it lists (NIST CM-7).
		l, ok = nil, true
	}
	if !ok {
		return
	}
	m := map[string]string{}
	gb := map[string]float64{}
	rt := map[string]loadedRuntime{}
	for _, x := range l {
		e, _ := x.(Map)
		name, _ := e["name"].(string)
		digest, _ := e["digest"].(string)
		if isNativeModel(name) && p.native[name] != strings.ToLower(digest) {
			continue // NR-8: SECURITY: an unconfirmed `nexus/` name is never routed (native_lane.go, CWE-436, AC-6)
		}
		if name != "" && digest != "" && len(m) < 64 {
			m[name] = strings.ToLower(digest)
			// SECURITY: clamped node-reported size, used only for accounting (CWE-20).
			gb[name] = clampNum(e["vram_bytes"], 1<<50) / (1 << 30)
			// ADR-048 D2 / D32: SECURITY: whole numbers in range or 0 (CWE-20); used only to order and size, never
			// to admit a node (runtime_routing.go).
			rt[name] = loadedRuntime{ctx: int(wholeUpTo(e["context_tokens"], maxNumCtx)), kv: int64(wholeUpTo(e["kv_bytes_per_token"], maxKVBytesPerToken))}
		}
	}
	p.loaded, p.loadedGB, p.loadedRT = m, gb, rt
}

// loadedList is p's loaded models in the scheduler's form. Caller holds a.mu.
func loadedList(p *attachedPeer) []LoadedModel {
	out := make([]LoadedModel, 0, len(p.loaded))
	for name, d := range p.loaded {
		r := p.loadedRT[name]
		out = append(out, LoadedModel{Name: name, Digest: d, GB: p.loadedGB[name], Ctx: r.ctx, KVBPT: r.kv})
	}
	return out
}

// devicesOf returns the per-GPU memory sizes (GB) in a capabilities message, each capped at
// capGB when capGB > 0 (the operator-approved maximum, CWE-345), at most 16 devices (CWE-770).
func devicesOf(caps Map, capGB float64) []float64 {
	devs, _ := caps["devices"].([]any)
	out := []float64{}
	for _, d := range devs {
		if len(out) >= 16 {
			break
		}
		dm, _ := d.(Map)
		gb := math.Round(clampNum(dm["vram_total_bytes"], 1<<50)/(1<<30)*100) / 100
		if capGB > 0 && gb > capGB {
			gb = capGB
		}
		if gb > 0 {
			out = append(out, gb)
		}
	}
	return out
}

// unloadModel sends a signed unload_model command (NODE-SPEC 3.2) for the model the scheduler
// released on an attached node. Best effort: a full queue or unknown peer just skips it; the
// node's own policy still decides (it answers not_loaded for a model it does not hold).
func (a *nodeAttach) unloadModel(peerID, name, digest string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.peers[peerID]
	if p == nil {
		return
	}
	if digest == "" {
		digest = p.loaded[name]
	}
	if digest == "" {
		return
	}
	if _, _, ok := a.enqueueLocked(p, "unload_model", Map{"digest": digest}, false); ok {
		log.Printf("node attach: unloading idle model %s from peer %s", safeModelName(name), peerID)
	}
}

// safeModelName strips anything but tag characters before a node-reported name is logged (CWE-117).
func safeModelName(s string) string {
	b := []byte{}
	for i := 0; i < len(s) && len(b) < 100; i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._:/@+-", c) >= 0 {
			b = append(b, c)
		}
	}
	return string(b)
}

func (a *nodeAttach) capabilities(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	p, e := a.session(r, ip)
	if e != nil {
		return e
	}
	b, e := a.g.readBody(w, r)
	if e != nil {
		return e
	}
	if e := a.applyCaps(p, b); e != nil {
		return e
	}
	if a.ns != nil {
		// PRC-B-01a: the sealed session record now carries what another replica needs to take the session over
		// (shared_node_failover.go); a no-op unless GATEWAY_NODE_SESSIONS=failover.
		a.ns.saveSnapshot(p, b)
	}
	send(w, 200, Map{}, nil)
	return nil
}

// applyCaps checks and applies a node's capabilities record b to its session p, then routes it (syncNode). It is the
// body of POST /v1/node/capabilities, and also replays a sealed record when another replica takes a session over
// (shared_node_failover.go), so a taken-over node passes exactly the same checks (CWE-20, NIST AC-4).
func (a *nodeAttach) applyCaps(p *attachedPeer, b Map) *apiErr {
	if b["peer_id"] != p.peerID {
		return newErr(400, "invalid capabilities", "invalid_request")
	}
	// SECURITY: the platform record is validated whole (CWE-20). An invalid record is dropped,
	// not refused: the node still serves plain chat, it just matches no requirements.
	plat, perr := ParsePlatform(b["platform"])
	if perr != nil {
		log.Printf("node attach: peer %s sent an invalid platform record (%s); ignoring it", p.peerID, perr)
	}
	// The sandbox record follows the same rule: invalid means "no sandbox", never an error.
	sb, serr := parseSandboxCaps(b["sandbox"])
	if serr != nil {
		log.Printf("node attach: peer %s sent an invalid sandbox record (%s); no runs go to it", p.peerID, serr)
	}
	// SECURITY: a host runner this gateway does not accept is treated as no runner, so no code
	// path (runs, probes, workspace tools, sessions) can send it code (NIST AC-4, ADR-028).
	if sb != nil && !runnerAccepted(&a.g.Cfg, sb) {
		log.Printf("node attach: peer %s runs code with isolation %s, which this gateway does not accept; no code goes to it", p.peerID, sb.Isolation)
		sb = nil
	}
	// The web runner's record: invalid, or a runner that is not confined to the egress proxy, means
	// "no web access" (net_tools.go, NIST SC-7).
	nt, nerr := parseNetCapsOpt(b["net"], a.g.Cfg.NetAcceptUnconfined)
	if nerr != nil {
		log.Printf("node attach: peer %s sent an invalid net record (%s); no web fetches or browser jobs go to it", p.peerID, nerr)
	}
	// The compose broker's record: invalid, or a broker that is not network none, means "no compose tests"
	// (compose_test_tools.go, NIST SC-7).
	ct, cerr := parseComposeCaps(b["compose"])
	if cerr != nil {
		log.Printf("node attach: peer %s sent an invalid compose record (%s); no compose tests go to it", p.peerID, cerr)
	}
	// ADR-037 P3 (tool_host.go): a node that may not host tools under GATEWAY_TOOL_HOST, or that says it serves
	// models only, gets no tool records at all, so no code path can send it tool work (NIST AC-4, CM-7).
	role := nodeRole(b)
	if !toolHostAllowed(&a.g.Cfg, p.peerID, role) {
		sb, nt, ct, b = nil, nil, nil, withoutWorkspace(b)
	}
	// ADR-039 M3b: a tokenless node on a Dev-Orchestrator takes a slot place, waits on the standby list (and keeps no
	// tool record there) or is refused (orchestrator_slots.go).
	if a.slotMode() && a.isOpen(p.peerID) {
		var refused *apiErr
		if b, sb, nt, ct, refused = a.slotAdmit(p, b, sb, nt, ct, plat, role); refused != nil {
			return refused
		}
	}
	a.mu.Lock()
	p.caps, p.lastSeen, p.platform, p.sandbox, p.net, p.compose = b, a.now(), plat, sb, nt, ct
	p.role = role
	p.nodeName, _ = b["node_name"].(string)
	// SECURITY: the opt-in is read with strict types; a missing or odd record means the node did not opt in.
	p.evalKind = selfTrainEvalKind(b["self_training"])
	// NR-8: SECURITY: native models count only when the gateway's own pass list confirms them (native_lane.go).
	p.native = nativeModelsOf(b, a.g.parity, a.now())
	setLoaded(p, b["loaded"])
	// A gone or changed sandbox record loses its probe result at once (probe.go); syncNode
	// starts the probe of a new record once the peer is routed.
	a.dropStaleProbeLocked(p)
	a.mu.Unlock()
	if err := a.syncNode(p, true); err != nil {
		return newErr(503, "node registry unavailable", "unavailable")
	}
	// SECURITY: the node deletes workspace copies this gateway no longer lists (NIST SI-12).
	a.sendKeepList(p)
	return nil
}

func (a *nodeAttach) heartbeat(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	p, e := a.session(r, ip)
	if e != nil {
		return e
	}
	b, e := a.g.readBody(w, r)
	if e != nil {
		return e
	}
	st, _ := b["status"].(Map)
	a.mu.Lock()
	p.lastSeen = a.now()
	p.departed = false // back: syncNode below routes it again
	p.awaitNext = false
	if n, ok := st["active_jobs"].(float64); ok && n >= 0 && n < 1e6 {
		p.active = int(n)
	}
	setLoaded(p, st["loaded"])
	// ADR-039 M2: what the node can take from this gateway now. SECURITY: strictly parsed, only narrows routing
	// (upstream_load.go, CWE-20, NIST AC-6).
	p.upLoad = parseUpstreamLoad(st)
	a.slotUpstreamLocked(p.peerID, p.upLoad) // ADR-039 M3d: how long it has been on standby for its main upstream
	// SECURITY: only the JSON value true counts as idle; a node that leaves the field out is never sent idle work.
	ready, isBool := st["idle_ready"].(bool)
	p.idleReady = isBool && ready
	a.mu.Unlock()
	if err := a.syncNode(p, false); err != nil {
		log.Printf("node attach: registry update failed for peer %s", p.peerID)
	}
	if a.g.selftrain != nil {
		// May queue one eval_job for an idle, opted-in node; it leaves with this heartbeat's answer.
		a.g.selftrain.offer(a, p)
	}
	// Instant pickup (added 2026-11-12): a node that sends wait_ms is answered at once when a
	// command is waiting, and otherwise held until one is queued or wait_ms has passed. Work then
	// reaches it in milliseconds instead of at its next heartbeat (up to P2P_NODE_HEARTBEAT_S
	// later), while an idle node still checks in about as often as before.
	// SECURITY: the hold is bounded (holdFor), ends when the client goes away or the gateway stops,
	// and only one request per peer is held at a time (holding), so held requests stay at most one
	// per attached peer, and maxAttachedPeers bounds those (CWE-400, NIST SC-5).
	hold := holdFor(b["wait_ms"], time.Duration(a.g.Cfg.HeartbeatTimeoutSec*float64(time.Second)))
	if a.ns != nil && a.ns.failover {
		a.ns.pullCommands(p) // PRC-B-01a: commands other replicas queued in Redis for this peer
	}
	a.mu.Lock()
	if hold > 0 && len(p.queue) == 0 && !p.holding {
		p.holding = true
		// A signal left from a command an earlier heartbeat already took is cleared while the lock
		// is held, so only a command queued from now on ends the wait (no lost wake-up).
		select {
		case <-p.wake:
		default:
		}
		wake := p.wake
		a.mu.Unlock()
		t := time.NewTimer(hold)
		gone := false
		select {
		case <-wake:
		case <-t.C:
		case <-r.Context().Done():
			gone = true
		case <-a.g.stop:
		}
		t.Stop()
		a.mu.Lock()
		p.holding = false
		if gone {
			// The node closed the held request: it is shutting down (NODE-SPEC 11 cuts a held heartbeat short)
			// or its connection broke. Before this, the peer stayed routable for the whole heartbeat timeout
			// (30 s by default) and work sent to it waited that long before failing over (comparison runs,
			// 2026-11-12). Commands already queued stay queued for its next heartbeat.
			// SECURITY: fail closed for routing: an absent node gets no new work (NIST SC-5, CWE-400).
			p.departed = true
			peerID, name := p.peerID, p.nodeName
			a.mu.Unlock()
			a.unroute(peerID)
			log.Printf("node attach: peer %s (%s) closed its held heartbeat; out of routing until it heartbeats again",
				peerID, registryName(name, peerID))
			return nil // the client is gone: there is nobody to answer
		}
		p.lastSeen = a.now() // the node was connected for the whole hold
		if a.ns != nil && a.ns.failover {
			// The wake may have come from another replica's command (shared_node_failover.go wakeLoop).
			a.mu.Unlock()
			a.ns.pullCommands(p)
			a.mu.Lock()
		}
	}
	n := min(len(p.queue), commandsPerHeartbeat)
	cmds := append([]Map{}, p.queue[:n]...)
	p.queue = p.queue[n:]
	now := a.now()
	if hold > 0 {
		// The node asked to be held, so it heartbeats again right after this answer (silentAfterAnswer).
		p.answeredAt, p.awaitNext, p.lastHold = now, true, hold
	}
	for _, c := range cmds {
		// Only commands someone waits for (a result channel) are timed; the rest need no acknowledgement.
		if id, _ := c["command_id"].(string); id != "" && p.results[id] != nil {
			if p.delivered == nil {
				p.delivered = map[string]time.Time{}
			}
			p.delivered[id] = now
		}
	}
	out := Map{"commands": cmds}
	nativeNode := len(p.native) > 0
	// ADR-039 M3d: a slot node is told whether it holds a place, waits on the standby list or is being measured.
	if st := a.slotStatusLocked(p.peerID); st != nil {
		out["orchestrator_slot"] = st
	}
	a.mu.Unlock()
	if nativeNode {
		// NR-7: the network's demand share per engine, for the node's slot split (engine_ledger.go). Two rounded
		// numbers, no request data (CWE-200).
		if d := a.g.Reg.EngineDemand(); d != nil {
			out["engine_demand"] = d
		}
	}
	if hold > 0 {
		// Tells the node the gateway took part in the wait, so it heartbeats again without sleeping.
		out["held"] = true
	}
	send(w, 200, out, nil)
	return nil
}

func (a *nodeAttach) events(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	p, e := a.session(r, ip)
	if e != nil {
		return e
	}
	limit := a.g.Cfg.MaxBodyBytes
	if limit < attachEventMinBytes {
		limit = attachEventMinBytes
	}
	b, e := a.g.readBodyLimit(w, r, limit)
	if e != nil {
		return e
	}
	id, _ := b["job_id"].(string)
	ev, ok := b["event"].(Map)
	if id == "" || !ok {
		return newErr(400, "invalid event", "invalid_request")
	}
	// PRC-B-01a: a node that numbers its events (event_seq_v1) may send one again after a lost answer; a number
	// at or below the last one seen is a copy and is dropped, so a retried token is never counted twice (the
	// result hash would fail the job). SECURITY: strictly typed and bounded (CWE-20).
	seq, hasSeq := eventSeq(b["seq"])
	a.mu.Lock()
	j := p.jobs[id]
	dup := false
	if j != nil && hasSeq {
		if seq <= j.lastSeq {
			dup = true
		} else {
			j.lastSeq = seq
		}
	}
	a.mu.Unlock()
	if j == nil && a.ns != nil && a.ns.failover {
		// A job another replica dispatched (shared_node_failover.go): its events go to that replica through
		// Redis. SECURITY: only a job sent to this peer is accepted (CWE-639), checked in routeEvent.
		if e := a.ns.routeEvent(p.peerID, id, seq, ev); e != nil {
			return e
		}
		send(w, 200, Map{}, nil)
		return nil
	}
	if j != nil && !dup {
		select {
		case j.events <- ev:
		default:
			// SECURITY: bounded buffer (CWE-770); a dropped token would corrupt the answer,
			// so the job is failed instead.
			j.overflow.Store(true)
		}
	}
	send(w, 200, Map{}, nil)
	return nil
}

func (a *nodeAttach) commandResult(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	p, e := a.session(r, ip)
	if e != nil {
		return e
	}
	// SECURITY: the larger run result bound (evidence plus an archive) applies only to an
	// authenticated peer that has a client's run outstanding; every other result, a toolchain
	// probe's included, keeps the normal body limit (CWE-770).
	limit := a.g.Cfg.MaxBodyBytes
	a.mu.Lock()
	if p.runs > p.probes && a.g.Cfg.RunMaxResultBytes > limit {
		limit = a.g.Cfg.RunMaxResultBytes
	}
	// A page's text can be larger than a lowered GATEWAY_MAX_BODY_BYTES: the bound of a web_fetch or
	// web_browse answer applies while this peer has one outstanding, and only then (CWE-770).
	if p.webs > 0 && netMaxResultBytes > limit {
		limit = netMaxResultBytes
	}
	// SECURITY: embedding vectors (node_embed.go) get their larger bound only while this peer has an
	// embed outstanding (CWE-770).
	if p.embeds > 0 && attachEmbedMaxResult > limit {
		limit = attachEmbedMaxResult
	}
	// SECURITY: a compose test's answer (logs and check output, bounded by the node) gets its bound only while
	// this peer has a test outstanding (CWE-770).
	if p.composes > 0 && composeMaxResultBytes > limit {
		limit = composeMaxResultBytes
	}
	// SECURITY: a media file (base64, at most 16 MiB decoded) gets its bound only while this peer has a media job
	// outstanding (ADR-062, CWE-770).
	if p.medias > 0 && mediaMaxResult > limit {
		limit = mediaMaxResult
	}
	a.mu.Unlock()
	b, e := a.g.readBodyLimit(w, r, limit)
	if e != nil {
		return e
	}
	id, _ := b["command_id"].(string)
	a.mu.Lock()
	ch := p.results[id]
	delete(p.results, id)
	if caps, ok := b["capabilities"].(Map); ok {
		setLoaded(p, caps["loaded"])
	}
	a.mu.Unlock()
	if ch != nil {
		ch <- b // buffered (1) and used once: never blocks
	} else if a.ns != nil && a.ns.failover {
		// The result of a command another replica queued (shared_node_failover.go). SECURITY: routed only when
		// the command was sent to this peer (CWE-639).
		if e := a.ns.routeResult(p.peerID, id, b); e != nil {
			return e
		}
	}
	send(w, 200, Map{}, nil)
	return nil
}

// registryName is the name the node is routed under: its node_name plus 6 hex of its peer id
// (the same pattern NodeBridge used, so dashboards and smoke checks keep matching).
func registryName(nodeName, peerID string) string {
	if nodeName == "" {
		nodeName = "node"
	}
	name := nodeNameBad.ReplaceAllString(nodeName+"-"+peerID[:6], "_")
	if len(name) > 64 {
		name = name[len(name)-64:]
	}
	return name
}

// nodeTimingFields are the backend timings an attached node may send in its completed event
// (NODE-SPEC 3.3): Ollama's model load, prompt evaluation and generation times, in nanoseconds.
var nodeTimingFields = [...]string{"load_duration", "prompt_eval_duration", "eval_duration"}

// maxNodeTimingNs is 2^53-1, the largest whole number every node language holds exactly.
const maxNodeTimingNs = 1<<53 - 1

// nodeTiming returns a node-reported backend timing as whole nanoseconds; ok is false for
// anything that is not a whole number in [0, 2^53-1].
//
// SECURITY: the value comes from the node, so it is untrusted. A bad value is dropped, not
// clamped (a clamped 0 would be a false sample), and observeNodeStats checks it against the
// node timeout on top (CWE-20).
func nodeTiming(v any) (int64, bool) {
	f, ok := v.(float64)
	if !ok || math.IsNaN(f) || f < 0 || f > maxNodeTimingNs || f != math.Trunc(f) {
		return 0, false
	}
	return int64(f), true
}

// clampNum keeps a node-reported number finite and inside [0, max] (CWE-20).
// jobLimitsOf reads capabilities "limits" {max_concurrent_jobs, rate_limit_per_min} (NODE-SPEC 7). A missing,
// non-integer or out-of-range value is 0 (not reported), so the gateway then routes as before.
// SECURITY: strict whole numbers in fixed ranges (1-1024 jobs, 1-100000 a minute), nothing else is read (CWE-20).
func jobLimitsOf(v any) (int, float64) {
	m, _ := v.(Map)
	whole := func(k string, max float64) float64 {
		f, ok := m[k].(float64)
		if !ok || f != math.Trunc(f) || f < 1 || f > max {
			return 0
		}
		return f
	}
	return int(whole("max_concurrent_jobs", 1024)), whole("rate_limit_per_min", 100000)
}

// loadedRuntime is a loaded model's reported context and KV bytes per token (0 = not reported).
type loadedRuntime struct {
	ctx int
	kv  int64
}

// wholeUpTo is v when it is a whole number in [1, max], else 0 (CWE-20).
func wholeUpTo(v any, max float64) float64 {
	f, _ := v.(float64)
	if math.IsNaN(f) || f < 1 || f > max || f != math.Trunc(f) {
		return 0
	}
	return f
}

func clampNum(v any, max float64) float64 {
	f, _ := v.(float64)
	if math.IsNaN(f) || f < 0 {
		return 0
	}
	return math.Min(f, max)
}

// syncNode adds or refreshes the routing entry of p. full=true (capabilities) rebuilds the
// entry from the latest capabilities; otherwise only liveness and models are refreshed,
// re-adding the entry if the registry pruned it.
//
// Attached nodes are replica-local: they never go to the shared Redis registry, because only
// the replica holding the node's session can deliver its commands.
func (a *nodeAttach) syncNode(p *attachedPeer, full bool) error {
	a.mu.Lock()
	models := make([]string, 0, len(p.loaded))
	for name := range p.loaded {
		models = append(models, name)
	}
	sort.Strings(models)
	cur, caps, name, peerID, plat := p.node, p.caps, p.nodeName, p.peerID, p.platform
	loaded, up := loadedList(p), p.upLoad
	a.mu.Unlock()
	est := func(m string) float64 { return ModelVRAMGB(m, a.g.Cfg.ModelVRAMGB) }
	if caps == nil {
		return nil // no capabilities yet: nothing to route to
	}
	appr, isApproved := nodeApproval{}, true
	if a.approvals != nil {
		appr, isApproved = a.approvalOf(peerID) // stored and under the terms in force
	}
	if !isApproved {
		// SECURITY: deny by default (CWE-284, NIST AC-3): an unapproved node gets no work.
		if cur != nil {
			a.unroute(peerID)
		}
		a.mu.Lock()
		if q := a.peers[peerID]; q != nil && !q.awaitLogged {
			q.awaitLogged, q.overClaimLogged = true, false
			log.Printf("node attach: peer %s (%s) is awaiting operator approval (POST /v1/admin/nodes/approve)", peerID, registryName(name, peerID))
		}
		a.mu.Unlock()
		return nil
	}
	if cur != nil && !full {
		present := a.g.Reg.Present(cur)
		if present {
			if err := a.g.Reg.Heartbeat(cur, models); err != nil {
				return err
			}
			a.g.Reg.SetLoaded(cur, loaded, est) // per-device accounting (scheduler.go)
			a.g.Reg.SetUpstreamLoad(cur, up)    // ADR-039 M2 (upstream_load.go)
			return nil
		}
	}
	h := claimsOf(caps)
	if a.approvals != nil {
		// SECURITY: believe no more hardware than the operator approved (CWE-345).
		var over bool
		if h, over = h.Limit(appr.MaxVRAMGB, appr.MaxRAMGB, appr.MaxCPUCores); over {
			a.mu.Lock()
			if q := a.peers[peerID]; q != nil && !q.overClaimLogged {
				q.overClaimLogged = true
				log.Printf("node attach: peer %s claims more hardware than approved; using the approved limits (max_vram_gb=%g max_ram_gb=%g max_cpu_cores=%d)",
					peerID, appr.MaxVRAMGB, appr.MaxRAMGB, appr.MaxCPUCores)
			}
			a.mu.Unlock()
		}
	}
	kind := "cpu"
	if h.VRAMGB > 0 {
		kind = "gpu"
	}
	capGB := 0.0
	if a.approvals != nil {
		capGB = appr.MaxVRAMGB
	}
	maxLoaded := int(clampNum(caps["max_loaded_models"], 2)) // NODE-SPEC: at most 2 effective
	n := &Node{Name: registryName(name, peerID), Kind: kind, VRAMGB: h.VRAMGB, RAMGB: h.RAMGB,
		CPUCores: h.CPUCores, Endpoint: "node-attach:" + peerID,
		Models: models, Attached: true, attachPeer: peerID, Platform: plat,
		Devices: devicesOf(caps, capGB), MaxLoaded: maxLoaded}
	// SECURITY: strict boolean, anything else (missing, string, number) means "does not serve" (CWE-20).
	n.ServesPublic, _ = caps["serve_public_network"].(bool)
	n.ServesMaster, _ = caps["serve_master"].(bool)
	n.JobLimit, n.RatePerMin = jobLimitsOf(caps["limits"])
	n.Embeds = nodeFeature(caps["features"], embedFeature)
	n.ModelInfo = nodeFeature(caps["features"], modelInfoFeature)
	n.LicencePools = nodeFeature(caps["features"], licencePoolFeature) // LIC-10 (licence thread)
	if ml, mlErr := parseNodeModelLicences(caps["model_licences"]); mlErr == nil {
		n.ModelLicences = ml // ADR-056 P4: narrow-only node adverts; malformed map fails closed (ignored)
	}
	n.ModelEngine, n.NexusVersion = modelEngineOf(caps)
	n.InjectRelay = n.ModelEngine == "nexus-proxy" && caps["inject_relay_v1"] == true // ADR-039 M9
	// NX-1 engine lanes and the ADR-037 role: bounded node claims used only to order/narrow eligible nodes and to
	// pick the automatic-cluster pool (engine_lanes.go; NIST AC-6: they grant nothing).
	n.Lanes, n.Role = engineLanesOf(caps, n.ModelEngine), nodeRole(caps)
	n.NexusFeatures = nexusFeaturesOf(caps)               // ADR-054 C3: allow-listed; narrows tool routing only
	n.MediaKinds, n.MediaKey = mediaCapsOf(caps["media"]) // ADR-062 MJ1: allow-listed kinds + checked signing key
	n.Fit = parseFitCard(caps["fit_card"])                // NR-15: bounded claim; reorders inside a tier only (fit_routing.go)
	// NR-15 / RTM-19: signed measured cards from pinned keys replace the node's own claim (fit_signed.go).
	if keys, _ := parseFitCardKeys(a.g.Cfg.Fabric.FitCardKeys); keys != nil { // validated at start
		digests := make(map[string]string, len(loaded))
		for _, l := range loaded {
			digests[l.Name] = l.Digest
		}
		n.Fit = applyFitSigned(n.Fit, caps["fit_signed"], keys, digests, a.g.Cfg.Fabric.fitCardMatchMode())
	}
	if a.g.hostRules().on { // NBS-45: signed benchmark scores of this node's models on its own hardware (bench_hosts.go)
		n.BenchHosts = parseBenchHosts(caps["bench_hosts"], peerID, models)
	}
	if fc, ok := caps["fit_card"].(map[string]any); ok && n.Fit != nil {
		n.FitHost = fitHostKey(fitHostID(fc), p.addr) // NR-15 host budget (fit_host.go): id bound to the sign-in address
	}
	n.PowerEco, n.Draftless = phaseHintsOf(caps) // P11-5 / P11-7: allow-listed hints; reorder inside a tier only
	// SECURITY: a parity claim counts only when the gateway's own pass list confirms it (nexus_parity.go, AC-6).
	n.NexusParity = nexusParityOf(caps, n.NexusVersion, models, a.g.parity, time.Now())
	// SECURITY: the level is the approval's (when approval is on and the admin gave one) or
	// GATEWAY_NODE_TRUST; nothing the node sends is consulted (CWE-807, trust.go).
	if a.isOpen(peerID) {
		n.SetTrust(TrustPublic) // SECURITY: open enrollment never exceeds public (ADR-021, CWE-269)
		n.openEnrolled = true   // ADR-039 M9 combo tier "slot" (routing_combos.go)
	} else if localToolPeer(&a.g.Cfg, peerID) {
		// ADR-037 P3: the gateway's own tools node runs on its operator's computer, named by peer id (bound to the
		// node's key) in GATEWAY_LOCAL_TOOL_PEERS; calls still need their own trust level (tool_host.go).
		n.SetTrust(TrustPrivate)
	} else {
		n.SetTrust(a.trustFor(appr))
	}
	// ADR-039 M3b/M3c: a slot node's model routing waits for its class measurement, and a standby node's is overflow
	// only (orchestrator_slots.go). Set before Register so the entry is never routable without it.
	a.mu.Lock()
	n.orchHold, n.orchOverflow = a.slotRoutingLocked(peerID)
	a.mu.Unlock()
	if _, err := a.g.Reg.Register(n); err != nil {
		return err
	}
	a.g.Reg.SetLoaded(n, loaded, est)
	a.g.Reg.SetUpstreamLoad(n, up) // ADR-039 M2: a rebuilt entry keeps the latest report (upstream_load.go)
	a.mu.Lock()
	// Re-check under a.mu: a revoke that ran while registering must not leave the node routed
	// (revoke removes the approval first, then takes a.mu to unroute).
	if !a.approved(peerID) {
		a.mu.Unlock()
		_ = a.g.Reg.Remove(n.ID)
		return nil
	}
	var probe *runProbe
	if q := a.peers[peerID]; q != nil {
		q.node = n
		q.awaitLogged = false
		// SECURITY: a sandbox record is probed only once the peer is routed (approved, when
		// approval is required), so an unapproved node gets no work, not even a probe (NIST AC-3).
		probe = a.probeStartLocked(q)
	}
	measure := a.slotMeasureLocked(peerID) // ADR-039 M3c: a routed slot node is measured once per claim
	a.mu.Unlock()
	if probe != nil {
		go a.probeRunner(peerID, probe)
	}
	if measure {
		go a.measureSlot(peerID)
	}
	if cur == nil {
		log.Printf("node attach: peer %s routed as %s (cluster %s)", peerID, n.Name, n.Cluster)
		a.g.extNodeAttached(n) // ADR-051 RS-1 read-only hook (ext_routes.go); no-op in the public build
	}
	return nil
}

// sign wraps a command in a signed envelope (NODE-SPEC section 3.2).
func (a *nodeAttach) sign(cmd Map) Map {
	payload, _ := json.Marshal(cmd)
	now := a.now().Unix()
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		panic(err) // CSPRNG failure is unrecoverable
	}
	sig := ed25519.Sign(a.ident.priv, envelopeBytes(a.g.Cfg.GatewayID, now, now+commandTTLSec, nonce, payload))
	return Map{"payload_b64": base64.StdEncoding.EncodeToString(payload), "signature_hex": hex.EncodeToString(sig),
		"gateway_id": a.g.Cfg.GatewayID, "issued_at_unix": now, "expires_at_unix": now + commandTTLSec,
		"nonce_hex": hex.EncodeToString(nonce), "command_id": cmd["command_id"]}
}

// enqueueLocked queues a signed command for p. With wantResult it also returns the channel
// the node's command_result arrives on (the caller must remove it via finish). Caller holds a.mu.
func (a *nodeAttach) enqueueLocked(p *attachedPeer, typ string, body Map, wantResult bool) (string, chan Map, bool) {
	if len(p.queue) >= maxQueuedCommands {
		return "", nil, false
	}
	cid := randHex(8)
	var ch chan Map
	if wantResult {
		ch = make(chan Map, 1)
		p.results[cid] = ch
		a.slotWorkLocked(p.peerID, typ) // ADR-039 M3d: work keeps a slot lease from going idle
	}
	p.queue = append(p.queue, a.sign(Map{"command_id": cid, "type": typ, typ: body}))
	wakePeer(p)
	return cid, ch, true
}

// wakePeer tells a held heartbeat of p that a command is waiting. It never blocks: one pending
// signal is enough, because the heartbeat takes the whole queue. Caller holds a.mu.
func wakePeer(p *attachedPeer) {
	if p.wake == nil {
		return
	}
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// maxHoldMs caps how long the gateway holds one heartbeat open for a node that asked to wait
// (wait_ms). The effective hold is also at most a third of the heartbeat timeout, so a held
// node is never counted as offline, and far below the node listener's 60 s write timeout.
const maxHoldMs = 10000

// holdFor returns how long to hold a heartbeat: the node's wait_ms, bounded by maxHoldMs and a
// third of offline. Anything that is not a positive whole number of milliseconds means no hold
// (CWE-20): an old node, or a node in single-cycle mode, sends none and gets the old behaviour.
func holdFor(v any, offline time.Duration) time.Duration {
	ms, ok := v.(float64)
	if !ok || ms < 1 || ms != math.Trunc(ms) {
		return 0
	}
	d := time.Duration(min(ms, maxHoldMs)) * time.Millisecond
	return min(d, offline/3)
}

// digestFor resolves a requested model to the digest of a model the node has loaded.
func digestFor(p *attachedPeer, model string) string {
	for _, c := range []string{model, model + ":latest", strings.TrimSuffix(model, ":latest")} {
		if d := p.loaded[c]; d != "" {
			return d
		}
	}
	return ""
}

// errResponse builds an Ollama-style error reply; the gateway treats 5xx as a node failure and
// fails over to the next candidate.
// nodeBusyHeader marks a synthetic answer for a job the node refused because it was full. The
// caller (callNonStream, callStream) then tries the next node without counting a fault.
// SECURITY: the header is set only here, on answers the gateway builds itself from the node's
// error code; nothing a node sends is copied into it (CWE-345).
const nodeBusyHeader = "X-P2P-Node-Busy"

// busyResponse is errResponse(503, msg) with nodeBusyHeader set.
func busyResponse(msg string) *http.Response {
	r := errResponse(503, msg)
	r.Header.Set(nodeBusyHeader, "1")
	return r
}

// capacityCodes are the NODE-SPEC error codes a node sends when it refuses a job for capacity
// (its concurrency or rate limit) without doing any work.
var capacityCodes = map[string]bool{"resource_exhausted": true}

func errResponse(status int, msg string) *http.Response {
	body, _ := json.Marshal(Map{"error": msg})
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(body))}
}

// pipeBody is a streaming response body; Close stops the job's collector.
type pipeBody struct {
	*io.PipeReader
	cancel context.CancelFunc
}

func (b *pipeBody) Close() error { b.cancel(); return b.PipeReader.Close() }

// dispatch runs one chat request on an attached node and answers in Ollama /api/chat form
// (JSON, or NDJSON when body["stream"] is true), so the existing routing, failover and
// metering code treats it exactly like an HTTP node.
func (a *nodeAttach) dispatch(ctx context.Context, n *Node, body Map) (*http.Response, error) {
	return a.dispatchOrigin(ctx, n, body, "")
}

// dispatchOrigin is dispatch for a job with an origin: "" is an ordinary request of this gateway,
// originPublicNetwork one that came from the public network (open federation hub). The latter goes
// only to a node that opted in, and the signed command says so, so the node can refuse it too.
// SECURITY: fail closed twice (CWE-636): the gateway never sends it to a node that did not report
// serve_public_network, and a node that did not opt in refuses it locally.
func (a *nodeAttach) dispatchOrigin(ctx context.Context, n *Node, body Map, origin string) (*http.Response, error) {
	if !nodeServesOrigin(n, origin) {
		// SECURITY: public_network needs serve_public_network, master needs serve_master (ADR-032), anything else
		// unknown is refused (CWE-636).
		return errResponse(503, "node does not serve this origin"), nil
	}
	model, _ := body["model"].(string)
	stream, _ := body["stream"].(bool)
	offline := time.Duration(a.g.Cfg.HeartbeatTimeoutSec * float64(time.Second))

	// SECURITY: defense in depth (CWE-284): never send work to an unapproved node, even if a
	// stale registry entry still pointed at it.
	if !a.approved(n.attachPeer) {
		return errResponse(503, "node not approved"), nil
	}
	a.mu.Lock()
	p := a.peers[n.attachPeer]
	if p == nil || p.departed || a.now().Sub(p.lastSeen) > offline {
		a.mu.Unlock()
		return errResponse(503, "node offline"), nil
	}
	digest := digestFor(p, model)
	if digest == "" {
		a.mu.Unlock()
		return errResponse(503, "model not loaded on node"), nil
	}
	// SECURITY: defense in depth for digest pinning (CWE-494): the node's current report must
	// still match the catalog, even if it changed after the scheduler checked it.
	if pin, listed := a.g.Reg.catalog.PinnedDigest(model); !listed || (pin != "" && normDigest(digest) != pin) {
		a.mu.Unlock()
		return errResponse(503, "model digest not allowed"), nil
	}
	jobID := randHex(8)
	job := &attachJob{events: make(chan Map, maxJobEvents)}
	run, msgs := buildRun(ctx, body, origin, digest, jobID)
	// PRC-G-12: per-peer zstd offer, inside the signed command; default off. Set here because buildRun has no peer.
	if peerAcceptsZstd(p.caps) {
		run["accept_compression"] = []string{"zstd"}
	}
	// ADR-039 M9: a relayed injectable stream (routing_inject.go). The session id is gateway-built (Canon.nodeBody)
	// and stays in the gateway; the node only gets the flag.
	if sid, _ := body["p2p_inject_sid"].(string); injectSIDRe.MatchString(sid) && n.InjectRelay {
		run["nexus_inject"] = true
		job.injectSID = sid
	}
	// NSR-33b: a paid job asks a job_attest_v1 node to co-sign its answer; the nonce is inside the signed command.
	if nonce, _ := body[payAttestBodyKey].(string); payAttestNonceRe.MatchString(nonce) && nodeFeature(p.caps["features"], jobAttestFeature) {
		run["attest_nonce"] = nonce
		job.attest = &jobAttest{nonce: nonce, jobID: jobID, digest: digest, peerID: p.peerID, pub: ed25519.PublicKey(p.pub)}
	}
	sent := time.Now() // trace: the signed command is queued for the node (tracing.go)
	cid, resCh, ok := a.enqueueLocked(p, "run_inference", run, true)
	if !ok {
		a.mu.Unlock()
		return busyResponse("node busy"), nil // the node's command queue is full
	}
	p.jobs[jobID] = job
	peerID := p.peerID
	a.mu.Unlock()
	if job.injectSID != "" {
		a.g.injects().bind(job.injectSID, peerID, jobID)
	}
	return a.awaitJob(ctx, job, peerID, jobID, cid, resCh, model, stream, promptTokensOf(msgs, body), sent)
}

// buildRun builds the run_inference body for one chat job: the pinned digest, the messages, the checked options and
// the gateway-set fields. It returns the body and the messages (for the prompt estimate). Shared by the local
// dispatch and the home-less one (shared_node_failover.go), so both send the node exactly the same command.
// SECURITY: only allow-listed keys are copied from the gateway's own canonical body (CWE-915); the request id is the
// gateway's own (CWE-113, CWE-117).
func buildRun(ctx context.Context, body Map, origin, digest, jobID string) (Map, []any) {
	msgs, _ := body["messages"].([]any)
	if msgs == nil {
		if ms, ok := body["messages"].([]Map); ok {
			for _, m := range ms {
				msgs = append(msgs, m)
			}
		}
	}
	stream, _ := body["stream"].(bool)
	opts, _ := body["options"].(Map)
	runOpts := Map{}
	// PRV-23b: top_p, top_k, seed and stop now go to the node too (checked by checkOptions; the node checks again);
	// before, the request accepted them and they were dropped here.
	for k, src := range map[string]string{"max_tokens": "num_predict", "temperature": "temperature", "context_tokens": "num_ctx",
		"top_p": "top_p", "top_k": "top_k", "seed": "seed", "stop": "stop"} {
		if v, ok := opts[src]; ok && v != nil {
			runOpts[k] = v
		}
	}
	runOrigin := "public"
	if origin == originPublicNetwork || origin == originMaster {
		runOrigin = origin
	}
	run := Map{"job_id": jobID, "model_digest": digest, "messages": msgs, "origin": runOrigin, "options": runOpts}
	if !stream {
		// ADR-048 A6: a non-streamed answer can be rebuilt from the node's gzip copy (collect), so ask for it; a node
		// with result_copy "on_request" then sends it only here. Older nodes ignore the key and keep sending it.
		run["result_copy"] = true
	}
	// NODE-SPEC 12: the gateway's own request id (logging.go), so the node's job log lines can be tied to this
	// request's access log line. SECURITY: gateway-generated ("req-" + 16 hex), never the client's X-Request-Id, and
	// inside the signed command, so a node can trust it is the gateway's (CWE-113, CWE-117; NIST AU-3).
	if id := requestID(ctx); id != "" {
		run["gateway_request_id"] = id
	}
	// "format" (NODE-SPEC section 4) is set only by the gateway itself; nodes that do not know it ignore it.
	// "licence_pool" (LIC-10) is set only by the gateway (Canon.nodeBody), and only for licence_pool_v1 nodes.
	// "think" (PRV-23b) is a checked boolean (parseThink); a node that does not know it ignores it.
	for _, k := range []string{"tools", "files", "format", "licence_pool", "think"} {
		if v, ok := body[k]; ok && v != nil {
			run[k] = v
		}
	}
	return run, msgs
}

// promptTokensOf estimates a chat's prompt tokens from its message and tool bytes (4 bytes a token, at least 1); a
// node's own prompt_eval_count replaces it when the node reports one.
func promptTokensOf(msgs []any, body Map) int {
	prompt := 0
	for _, m := range msgs {
		if mm, _ := m.(Map); mm != nil {
			s, _ := mm["content"].(string)
			prompt += len(s)
		}
	}
	if tools, ok := body["tools"]; ok && tools != nil {
		if tb, err := json.Marshal(tools); err == nil {
			prompt += len(tb)
		}
	}
	return max(1, int(math.Ceil(float64(prompt)/4)))
}

// awaitJob waits for the node to acknowledge a queued run_inference command, then answers with its result (local
// dispatch). The node's liveness is checked with this replica's own session record.
func (a *nodeAttach) awaitJob(ctx context.Context, job *attachJob, peerID, jobID, cid string, resCh chan Map,
	model string, stream bool, promptTokens int, sent time.Time) (*http.Response, error) {
	timeout := time.Duration(a.g.Cfg.NodeTimeoutSec * float64(time.Second))
	offline := time.Duration(a.g.Cfg.HeartbeatTimeoutSec * float64(time.Second))
	fail := func(status int, msg string) (*http.Response, error) {
		a.finish(peerID, jobID, cid, false)
		return errResponse(status, msg), nil
	}
	// A live node polls at least once per heartbeat timeout, so a command it has not
	// acknowledged by then means the node is gone: fail fast so the gateway can fail over
	// instead of holding the user for the whole job timeout.
	timer := time.NewTimer(min(timeout, offline))
	defer timer.Stop()
	ack := time.Duration(a.g.Cfg.NodeAckTimeoutSec * float64(time.Second))
	// A node that departs (closes its held heartbeat) while the command waits is seen within a second, so
	// the request fails over then instead of at the timer (added 2026-11-12, with instant pickup).
	check := time.NewTicker(time.Second)
	defer check.Stop()
ack:
	for {
		select {
		case res := <-resCh:
			if ok, _ := res["ok"].(bool); !ok {
				code := "error"
				if e, _ := res["error"].(Map); e != nil {
					if c, _ := e["code"].(string); c != "" && len(c) <= 64 {
						code = c
					}
				}
				if capacityCodes[code] {
					// The node is full (NODE-SPEC resource_exhausted), not broken: try the next node.
					a.finish(peerID, jobID, cid, false)
					return busyResponse("node rejected job: " + code), nil
				}
				return fail(503, "node rejected job: "+code)
			}
			// The node took the job: from now on it is busy (silentAfterAnswer's busy grace).
			a.mu.Lock()
			job.acked = true
			a.mu.Unlock()
			break ack
		case <-ctx.Done():
			a.finish(peerID, jobID, cid, false)
			return nil, ctx.Err()
		case <-timer.C:
			return fail(503, "node timeout")
		case <-check.C:
			if a.silentAfterAnswer(peerID, ack) {
				return fail(503, "node offline")
			}
			if !a.alive(peerID, offline) {
				return fail(503, "node offline")
			}
			if a.unacknowledged(peerID, cid, ack) {
				// A heartbeat answer carried the job and the node said nothing since: its connection is gone
				// without a reset (a pulled cable, a dropped Wi-Fi link). Out of routing until it heartbeats again.
				return fail(503, "node did not acknowledge the job")
			}
		}
	}

	acked := time.Now() // trace: the node picked the command up
	alive := func() bool { return a.alive(peerID, offline) }
	done := func(completed bool) { a.finish(peerID, jobID, "", completed) }
	return a.answer(ctx, job, model, stream, promptTokens, a.now().Add(timeout), alive, done, sent, acked)
}

// answer collects an acknowledged job's events and builds the chat answer: one JSON body, or an NDJSON stream that
// starts with the first token. done(completed) runs once the job ended (it removes the job and, when it did not
// complete, cancels it on the node). A job that fails before its first token answers 503, so the gateway can fail
// over. Shared by the local and the home-less dispatch.
func (a *nodeAttach) answer(ctx context.Context, job *attachJob, model string, stream bool, promptTokens int,
	deadline time.Time, alive func() bool, done func(bool), sent, acked time.Time) (*http.Response, error) {
	if !stream {
		text, calls, thinking, final, code := a.collect(ctx, job, deadline, alive, nil)
		done(code == "")
		if code != "" {
			a.g.traceAttachedRun(ctx, sent, acked, time.Time{}, nil)
			return a.markLost(errResponse(503, "node error: "+code), code), nil
		}
		a.g.traceAttachedRun(ctx, sent, acked, time.Now(), final)
		out, _ := json.Marshal(chatChunk(model, text, calls, thinking, true, final, promptTokens))
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(bytes.NewReader(out))}, nil
	}

	cctx, cancel := context.WithCancel(ctx)
	pr, pw := io.Pipe()
	started := make(chan struct{})
	early := make(chan string, 1)
	go func() {
		defer cancel()
		first := true
		begin := func() {
			if first {
				first = false
				close(started)
			}
		}
		writeLine := func(m Map) error {
			line, _ := json.Marshal(m)
			_, err := pw.Write(append(line, '\n'))
			return err
		}
		_, _, _, final, code := a.collect(cctx, job, deadline, alive, func(text string, calls []any, thinking string) error {
			begin()
			return writeLine(chatChunk(model, text, calls, thinking, false, nil, 0))
		})
		done(code == "")
		if code == "" {
			a.g.traceAttachedRun(ctx, sent, acked, time.Now(), final)
		} else {
			a.g.traceAttachedRun(ctx, sent, acked, time.Time{}, nil)
		}
		if code != "" && first {
			early <- code // nothing sent yet: answer 503 so the gateway can fail over
			_ = pw.Close()
			return
		}
		begin()
		if code != "" {
			if a.g.Cfg.JobFailover && lostCodes[code] {
				_ = writeLine(Map{"error": "node error", "code": jobLostChunkCode}) // job_failover.go
			} else {
				_ = writeLine(Map{"error": "node error"})
			}
		} else {
			_ = writeLine(chatChunk(model, "", nil, "", true, final, promptTokens))
		}
		_ = pw.Close()
	}()
	select {
	case <-started:
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/x-ndjson"}},
			Body: &pipeBody{PipeReader: pr, cancel: cancel}}, nil
	case code := <-early:
		return a.markLost(errResponse(503, "node error: "+code), code), nil
	case <-ctx.Done():
		cancel()
		return nil, ctx.Err()
	}
}

// nodePromptTokens reads a positive whole prompt_eval_count reported by a node's completed
// event (ADR-038 E2). SECURITY: untrusted node input is range-checked to [1, 1e9]; malformed
// or out-of-range values fall back to the gateway's byte estimate (CWE-20).
func nodePromptTokens(v any) (int, bool) {
	switch x := v.(type) {
	case float64:
		if x >= 1 && x <= 1e9 && x == math.Trunc(x) {
			return int(x), true
		}
	case int64:
		if x >= 1 && x <= 1e9 {
			return int(x), true
		}
	case int:
		if x >= 1 && x <= 1e9 {
			return x, true
		}
	}
	return 0, false
}

// nexusTokensField is the completed-event record with a NEXUS Engine proxy's token ledger (NODE-SPEC 3.3,
// ADR-054 C2): {original, packed, saved} prompt tokens for the call.
const nexusTokensField = "nexus_tokens"

// nexusTokensOf validates a node-reported token ledger: three whole numbers in [0, 1e9] with saved <= original.
// Anything else gives nil. SECURITY: untrusted node input, numbers only, used for metrics only (CWE-20).
func nexusTokensOf(v any) Map {
	m, _ := v.(Map)
	whole := func(k string) (float64, bool) {
		f, ok := m[k].(float64)
		return f, ok && f >= 0 && f <= 1e9 && f == math.Trunc(f)
	}
	o, ok1 := whole("original")
	p, ok2 := whole("packed")
	s, ok3 := whole("saved")
	if !ok1 || !ok2 || !ok3 || s > o {
		return nil
	}
	return Map{"original": o, "packed": p, "saved": s}
}

// chatChunk is one Ollama /api/chat response object. The final chunk (done) carries the token
// counts and, when the node sent them in its completed event, the backend prompt_eval_count and
// timings, so tool-loop metering (ADR-038 E2), latency histograms and the speed estimate treat
// attached nodes like HTTP-registered ones.
func chatChunk(model, text string, calls []any, thinking string, done bool, final Map, promptTokens int) Map {
	msg := Map{"role": "assistant", "content": text}
	if len(calls) > 0 {
		msg["tool_calls"] = calls
	}
	// PRV-23b Think: the node's reasoning text, in Ollama's own field ("thinking"); streamOut turns it into
	// reasoning_content for OpenAI clients.
	if thinking != "" {
		msg["thinking"] = thinking
	}
	o := Map{"model": model, "created_at": time.Now().UTC().Format(time.RFC3339), "message": msg, "done": done}
	if done {
		o["prompt_eval_count"], o["done_reason"] = promptTokens, "stop"
		o["eval_count"] = 0
		if final != nil {
			if pec, ok := nodePromptTokens(final["prompt_eval_count"]); ok {
				o["prompt_eval_count"] = pec
			}
			// NR-9: carry the node's real prefix-cache hit count through so the gateway reports a true
			// cached_tokens for attached nodes too (range-checked [1,1e9]; a genuine 0 stays absent and reads
			// as 0 downstream — honest, CWE-20).
			if pch, ok := nodePromptTokens(final["prompt_cache_hit_tokens"]); ok {
				o["prompt_cache_hit_tokens"] = pch
			}
			o["eval_count"] = int(clampNum(final["tokens"], 1e9))
			for _, f := range nodeTimingFields {
				if ns, ok := nodeTiming(final[f]); ok {
					o[f] = ns
				}
			}
			if t := nexusTokensOf(final[nexusTokensField]); t != nil {
				o[nexusTokensField] = t // ADR-054 C2, for observeNodeStats only; never sent to clients
			}
			if rec := nexusReceiptOf(final[nexusReceiptField]); rec != nil {
				o[nexusReceiptField] = rec // ADR-061 NI1, for the job record (noteNexus); never sent in the answer body
			}
			if att, ok := final[nodeAttestOKField].(Map); ok {
				o[nodeAttestOKField] = att // NSR-33b, for payServed only (set by checkNodeAttest after verifying)
			}
		}
	}
	return o
}

// collect reads job events until completed, error, timeout or cancellation. onToken (stream
// mode) receives each token as it arrives; otherwise text is accumulated. It returns the
// full text, tool calls, the reasoning text (PRV-23b Think; non-stream mode only), the
// completed event and an error code ("" on success).
//
// Reasoning ("reasoning" in a token event, NODE-SPEC 3.3) is never part of the answer: it is
// not hashed against result_sha256, and its total is capped at maxReasoningBytes; beyond the
// cap it is dropped, not the answer (CWE-770). Its token events still count toward token_events.
//
// SECURITY: the answer is checked against the completed event before it is called a success
// (CWE-354, NIST SI-7). Each token arrives in its own POST, so one that is lost on the way (a
// 429 from the per-IP limit, a dropped connection) used to leave a hole in the answer that was
// still returned as 200, even empty. Now the text must hash to result_sha256 and, when the
// node sends token_events (NODE-SPEC 3.3), exactly that many token events must have arrived.
// A non-streamed answer whose text does not match is rebuilt from result_gzip_b64 when the
// node sent it (decodeResult checks the hash); otherwise the job ends with "data_loss", which
// the caller answers as a node error (failover), never as a truncated success.
func (a *nodeAttach) collect(ctx context.Context, job *attachJob, deadline time.Time, alive func() bool,
	onToken func(string, []any, string) error) (string, []any, string, Map, string) {
	var text strings.Builder
	var thinking strings.Builder
	reasoningSeen := 0 // reasoning bytes received (both modes), for maxReasoningBytes
	var calls []any
	sum := sha256.New() // over every token received, in both modes
	received := 0       // token events received
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	// job_failover.go: a job that sends no event for JobFailoverStallSec is lost (stalled stream), failover on only.
	stall := time.Duration(0)
	if a.g.Cfg.JobFailover && a.g.Cfg.JobFailoverStallSec > 0 {
		stall = time.Duration(a.g.Cfg.JobFailoverStallSec * float64(time.Second))
	}
	lastEv := time.Now()
	for {
		if job.overflow.Load() {
			return "", nil, "", nil, "resource_exhausted"
		}
		wait := time.Until(deadline)
		if wait <= 0 {
			return "", nil, "", nil, "deadline_exceeded"
		}
		var ev Map
		select {
		case ev = <-job.events:
			lastEv = time.Now()
		case <-ctx.Done():
			return "", nil, "", nil, "cancelled"
		case <-tick.C:
			if !alive() {
				return "", nil, "", nil, "unavailable" // node stopped heartbeating mid-job
			}
			if stall > 0 && time.Since(lastEv) > stall {
				return "", nil, "", nil, "stalled" // job_failover.go: alive but silent past the stall deadline
			}
			continue
		case <-time.After(wait):
			return "", nil, "", nil, "deadline_exceeded"
		}
		switch ev["type"] {
		case "token":
			tok, _ := ev["token"].(string)
			tc, _ := ev["tool_calls"].([]any)
			if text.Len()+len(tok) > maxResultBytes {
				return "", nil, "", nil, "resource_exhausted"
			}
			received++
			sum.Write([]byte(tok))
			// SECURITY: reasoning is bounded separately and never hashed into the answer (CWE-770).
			th, _ := ev["reasoning"].(string)
			if reasoningSeen+len(th) > maxReasoningBytes {
				th = ""
			}
			reasoningSeen += len(th)
			if onToken != nil {
				if tok != "" || len(tc) > 0 || th != "" {
					if err := onToken(tok, tc, th); err != nil {
						return "", nil, "", nil, "cancelled"
					}
				}
			} else {
				text.WriteString(tok)
				thinking.WriteString(th)
				calls = append(calls, tc...)
			}
		case "completed":
			checkNodeAttest(job.attest, ev) // NSR-33b: verified co-signature or nothing (pay_served.go)
			if onToken == nil && text.Len() == 0 {
				if s, ok := decodeResult(ev); ok {
					text.WriteString(s)
					sum.Reset()
					sum.Write([]byte(s))
				}
			}
			countOK := tokenEventsMatch(ev, received)
			if !countOK || !resultHashMatches(ev, hex.EncodeToString(sum.Sum(nil))) {
				// Only a non-streamed answer whose token events all arrived can be rebuilt: a missing
				// event may have carried tool calls, which result_gzip_b64 does not hold, and a streamed
				// answer has already gone out.
				if onToken == nil && countOK {
					if s, ok := decodeResult(ev); ok {
						text.Reset()
						text.WriteString(s)
						return text.String(), calls, thinking.String(), ev, ""
					}
				}
				return "", nil, "", nil, "data_loss"
			}
			return text.String(), calls, thinking.String(), ev, ""
		case "inject_ready":
			// ADR-039 M9: the node's proxy opened the stream for injections; only the mode word is kept (CWE-20).
			if job.injectSID != "" {
				mode, _ := ev["mode"].(string)
				a.g.injects().ready(job.injectSID, mode)
			}
		case "error":
			code := "error"
			if e, _ := ev["error"].(Map); e != nil {
				if c, _ := e["code"].(string); c != "" && len(c) <= 64 {
					code = c
				}
			}
			return "", nil, "", nil, code
		}
	}
}

// resultHashMatches reports whether got (the hex SHA-256 of the text received) equals the
// completed event's result_sha256. A node that sends no result_sha256 (it is optional in
// NODE-SPEC 3.3; all five nodes in this repository send it) is not checked.
func resultHashMatches(ev Map, got string) bool {
	want, _ := ev["result_sha256"].(string)
	return want == "" || SafeEqual(got, strings.ToLower(want))
}

// tokenEventsMatch reports whether received equals the completed event's token_events, the
// number of token events the node sent (NODE-SPEC 3.3, optional; added 2026-11-12). Without
// the field there is nothing to compare. A value that is not a whole number in range never
// matches (CWE-20).
func tokenEventsMatch(ev Map, received int) bool {
	v, present := ev["token_events"]
	if !present {
		return true
	}
	n, ok := v.(float64)
	// The buffer (maxJobEvents) is drained while the job runs, so a long answer may send more events
	// than it holds; 1e9 only keeps the conversion to int safe.
	return ok && n >= 0 && n <= 1e9 && n == math.Trunc(n) && int(n) == received
}

// decodeResult unpacks a completed event's result_gzip_b64, bounded (CWE-409) and checked
// against result_sha256 (CWE-345).
func decodeResult(ev Map) (string, bool) {
	b64, _ := ev["result_gzip_b64"].(string)
	want, _ := ev["result_sha256"].(string)
	if z, ok := decodeResultZstd(ev); ok { // PRC-G-12: opt-in zstd copy, same hash check
		sum := sha256.Sum256([]byte(z))
		if want != "" && !SafeEqual(hex.EncodeToString(sum[:]), strings.ToLower(want)) {
			return "", false
		}
		return z, true
	}
	if b64 == "" {
		return "", false
	}
	gz, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", false
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return "", false
	}
	defer zr.Close()
	raw, err := io.ReadAll(io.LimitReader(zr, maxResultBytes+1))
	if err != nil || len(raw) > maxResultBytes {
		return "", false
	}
	sum := sha256.Sum256(raw)
	if want != "" && !SafeEqual(hex.EncodeToString(sum[:]), strings.ToLower(want)) {
		return "", false
	}
	return string(raw), true
}

// alive reports whether peerID was in contact (a heartbeat, or since 2026-11-17 any authenticated request such as a
// job event) within offline and has not departed.
func (a *nodeAttach) alive(peerID string, offline time.Duration) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.peers[peerID]
	return p != nil && !p.departed && a.now().Sub(latest(p.lastSeen, p.lastContact)) <= offline
}

// latest returns the later of two times.
func latest(x, y time.Time) time.Time {
	if y.After(x) {
		return y
	}
	return x
}

// busyLocked reports whether p is running a job whose run_inference it acknowledged. Only the gateway's own record
// counts, never the node's active_jobs claim. Caller holds a.mu. The job count is bounded by the command queue
// (enqueueLocked).
func busyLocked(p *attachedPeer) bool {
	for _, j := range p.jobs {
		if j.acked {
			return true
		}
	}
	return false
}

// silentGrace is how long a node that asked to be held may stay silent after an answer (or after its latest contact,
// whichever is later) before it counts as gone. An idle node gets the acknowledgement timeout plus the hold it asked
// for: it derives wait_ms from its heartbeat interval and, after an early empty answer, sleeps at most that long
// before the next heartbeat. The hold is already bounded by holdFor (at most 10 s and a third of the heartbeat
// timeout), so a node cannot stretch the grace (CWE-20). A busy node (busyLocked: it acknowledged a job that is
// still running) gets the heartbeat timeout (GATEWAY_HEARTBEAT_TIMEOUT_SEC, default 30 s) instead: while a real model
// runs, its next heartbeat can be seconds late (first real-model load runs, 2026-11-17), and the heartbeat timeout
// is what every other liveness check (alive) already allows. Its token events count as contact on top, so a node
// that keeps streaming never runs into either bound. Caller holds a.mu.
// SECURITY: both bounds come from the gateway's configuration and clock, never from a node claim (CWE-400, NIST
// SC-5); a silent node still leaves routing at the latest after the heartbeat timeout, as before instant pickup.
func (a *nodeAttach) silentGrace(p *attachedPeer, ack time.Duration) time.Duration {
	grace := ack + p.lastHold
	if busyLocked(p) {
		if busy := time.Duration(a.g.Cfg.HeartbeatTimeoutSec * float64(time.Second)); busy > grace {
			grace = busy
		}
	}
	return grace
}

// silentAfterAnswer reports whether the peer asked to be held, got an answer more than silentGrace ago and has not
// heartbeated since. Then it is marked departed and taken out of routing until its next heartbeat, as when it
// closes a held heartbeat, and the caller fails its job over.
// SECURITY: fail closed for routing after a silent connection loss (NIST SC-5, CWE-400); the gateway's own clock
// decides, a node's claim only lengthens the grace within its bound.
func (a *nodeAttach) silentAfterAnswer(peerID string, ack time.Duration) bool {
	a.mu.Lock()
	p := a.peers[peerID]
	// Counted from the answer or from the node's latest request after it, whichever is later: a node that posts job
	// events or results is connected even when its next heartbeat is late (busy keep-alive).
	if p == nil || !p.awaitNext || a.now().Sub(latest(p.answeredAt, p.lastContact)) <= a.silentGrace(p, ack) {
		a.mu.Unlock()
		return false
	}
	if p.departed {
		a.mu.Unlock()
		return true
	}
	p.departed = true
	name := p.nodeName
	a.mu.Unlock()
	a.unroute(peerID)
	log.Printf("node attach: peer %s (%s) did not heartbeat again after its last answer; out of routing until it does",
		peerID, registryName(name, peerID))
	return true
}

// unacknowledged reports whether a heartbeat answer carried command cid more than ack ago and its result has not
// arrived. Then the peer is marked departed and taken out of routing (as when it closes a held heartbeat), so new
// work is not sent to it until its next heartbeat; the caller fails the job over.
// SECURITY: fail closed for routing after a silent connection loss (NIST SC-5, CWE-400); only the gateway's own
// timing decides, never a node claim.
func (a *nodeAttach) unacknowledged(peerID, cid string, ack time.Duration) bool {
	a.mu.Lock()
	p := a.peers[peerID]
	if p == nil {
		a.mu.Unlock()
		return false
	}
	at, sent := p.delivered[cid]
	// A node that sent any request after the delivery is connected; it is only slow to acknowledge (a busy node
	// working through its commands). Such a job is bounded by the dispatch timer (the heartbeat timeout) instead.
	if !sent || a.now().Sub(latest(at, p.lastContact)) <= ack {
		a.mu.Unlock()
		return false
	}
	if p.departed {
		a.mu.Unlock()
		return true
	}
	p.departed = true
	name := p.nodeName
	a.mu.Unlock()
	a.unroute(peerID)
	log.Printf("node attach: peer %s (%s) did not acknowledge a job within %s; out of routing until it heartbeats again",
		peerID, registryName(name, peerID), ack)
	return true
}

// finish removes a job; when it did not complete, the node is told to cancel it.
func (a *nodeAttach) finish(peerID, jobID, cid string, completed bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.peers[peerID]
	if p == nil {
		return
	}
	delete(p.jobs, jobID)
	if cid != "" {
		delete(p.results, cid)
		delete(p.delivered, cid)
	}
	if !completed {
		// Best effort: if the queue is full the job ends by its own timeout on the node.
		_, _, _ = a.enqueueLocked(p, "cancel_job", Map{"job_id": jobID}, false)
	}
}
