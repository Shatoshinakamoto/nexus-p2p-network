// shared_relay.go -- gateway replicas phase 2 (docs/features/gateway-replicas.md, section 3): with
// GATEWAY_REPLICA_RELAY on, a user request that lands on one replica reaches a node attached to another replica.
//
// Purpose: an attached node talks to one replica (its home), which holds its session, its command queue and the
// channels of its running jobs (node_attach.go). Without this file only requests that land on that replica can use
// the node. With it:
//
//	home replica A  --(every 2 s: signed advert of each routed node)--> Redis P:relay:node:<peer>
//	replica B       --(reads the adverts: the node is routable on B as a relayed entry)
//	user --> B --(signed forward request)--> Redis list P:relay:q:<A> --> A runs the job on its node as usual
//	A --(signed answer records: acc, head, data, ka, end)--> Redis stream P:relay:out:<B> --> B streams them to the user
//
// The replicas never call each other: Redis is the only path between them, so no new listener or trust boundary
// appears (option C's boundary, without moving the node's session out of its home replica).
//
// Redis layout (P = the configured prefix; replica ids are 16 hex, peer ids 40 hex and job ids 32 hex, all checked
// before they become part of a key name, CWE-74):
//
//	P:relay:nodes          SET     peer ids that have an advert (an index; members without an advert are pruned)
//	P:relay:node:<peer>    STRING  "<replica>.<mac hex>.<advert JSON>", PX relayAdvertTTL
//	P:relay:q:<replica>    LIST    "<mac hex>.<forward JSON>" waiting for that replica (capped, PX relayQueueTTL)
//	P:relay:out:<replica>  STREAM  answer records for requests that replica sent (MAXLEN ~, PX relayOutTTL)
//	P:relay:stop:<job>     STRING  "1": the caller gave up (the user left, or the job timed out)
//	P:relay:seen:<job>     STRING  "1": the home replica took this job (SET NX, a forward request runs once)
//
// Trust boundaries: Redis is a trusted store, but everything read from it is checked again. Every advert, forward
// request and answer record carries an HMAC-SHA256 made with a key derived from the deployment's node signing seed
// (GATEWAY_NODE_KEY_FILE, shared by every replica since phase 1), so a party that can write to Redis but does not
// hold that file cannot advertise a node, send a job to a node, or change an answer.
//
// Security controls:
//   - CWE-345 / NIST SC-8: HMAC-SHA256 over each record, bound to its purpose, its destination replica, its job id
//     and its sequence number; checked in constant time (hmac.Equal). Answer records must arrive in order without
//     gaps, so a dropped, repeated or reordered record fails the job.
//   - CWE-294: a forward request runs at most once (P:relay:seen:<job> SET NX) and only within relayRequestMaxAge.
//   - CWE-20: adverts are size-capped and every field is range-checked before a node is routed (validAdvert).
//   - CWE-284 / NIST AC-3: the home replica checks the node's approval again before it runs a job (dispatchOrigin);
//     a replica with approval on also routes only approved peers it reads.
//   - CWE-770 / NIST SC-5: capped queue length, stream length, index size, request size, concurrent relayed jobs
//     on both sides; TTLs on every key.
//   - CWE-636: Redis unavailable means the relayed nodes leave routing after relayAdvertTTL and a forward request
//     fails over to another node; there is no unsigned or unauthenticated fallback.
//   - CWE-532: prompts and answers are never logged; log lines name peers, replicas and fixed words only.
//   - NIST SP 800-57 / SP 800-108: the HMAC key is derived from the signing seed with HMAC-SHA256 and a fixed label,
//     so the Ed25519 key is never used for anything else and the seed never leaves the process.
//
// Dependencies: Go standard library (crypto/hmac, crypto/sha256) and github.com/redis/go-redis/v9 (shared.go).
package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	// relaySyncInterval is how often a replica publishes its nodes and reads the others' adverts.
	relaySyncInterval = 2 * time.Second
	// relayAdvertTTL is how long an advert lives without a refresh; a replica that stops publishing (it stopped, or
	// lost Redis) loses its relayed routes on the other replicas within this time.
	relayAdvertTTL = 10 * time.Second
	// relayMaxNodes caps the advert index (CWE-770): about 4 replicas of maxAttachedPeers.
	relayMaxNodes = 4096
	// relayAdvertMaxBytes caps one advert (a real one is under 2 KiB).
	relayAdvertMaxBytes = 16 << 10
	// relayQueueMax caps forward requests waiting for one replica; relayQueueTTL lets a dead replica's queue go.
	relayQueueMax = 1024
	relayQueueTTL = 60 * time.Second
	// relayOutMaxLen bounds one replica's answer stream (approximate trim); relayOutTTL lets it go when unused.
	relayOutMaxLen = 100000
	relayOutTTL    = 10 * time.Minute
	// relayChunkBytes is the largest data record (a streamed answer line is far smaller).
	relayChunkBytes = 16 << 10
	// relayPickupTimeout: the home replica must accept a forward request within this time, else the caller tries
	// another node (the home replica is gone or overloaded).
	relayPickupTimeout = 5 * time.Second
	// relayIdleTimeout: once accepted, a record (at least a keep-alive) must come within this time.
	relayIdleTimeout = 20 * time.Second
	// relayKeepAlive is how often the home replica sends a keep-alive while nothing else is sent.
	relayKeepAlive = 3 * time.Second
	// relayRequestMaxAge: a forward request older than this (by the home replica's clock) is not run (CWE-294).
	relayRequestMaxAge = 30 * time.Second
	// relayMaxServing and relayMaxCalling cap relayed jobs in flight on the home and the calling side (CWE-770).
	relayMaxServing = 256
	relayMaxCalling = 1024
	// relayCallBuffer is the record buffer of one call; a consumer that falls this far behind fails its job.
	relayCallBuffer = 1024
	// relaySeenTTL keeps the run-once marker longer than relayRequestMaxAge.
	relaySeenTTL = 10 * time.Minute
	// relayStopPoll is how often the home replica checks whether callers gave up.
	relayStopPoll = time.Second
)

var (
	// relayReplicaRe, relayJobRe: the ids that become part of key names.
	relayReplicaRe = regexp.MustCompile(`^[0-9a-f]{16}$`)
	relayJobRe     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	// relayReqIDRe is the gateway's own request id format (logging.go); anything else is dropped.
	relayReqIDRe = regexp.MustCompile(`^req-[0-9a-f]{16}$`)
	// relayDigestRe accepts the digest forms nodes report ("sha256:" optional, 64 hex) or empty.
	relayDigestRe = regexp.MustCompile(`^(sha256:)?[0-9a-f]{64}$`)
)

// errRelayGone is returned when the home replica stopped answering.
var errRelayGone = errors.New("the node's gateway replica stopped answering")

// relayAdvertLua stores one advert and adds its peer to the index, unless the index is full.
// KEYS[1] advert, KEYS[2] index; ARGV[1] value, ARGV[2] TTL ms, ARGV[3] index cap, ARGV[4] peer id.
var relayAdvertLua = redis.NewScript(`
if redis.call('SISMEMBER', KEYS[2], ARGV[4]) == 0 and redis.call('SCARD', KEYS[2]) >= tonumber(ARGV[3]) then
  return 0
end
redis.call('SET', KEYS[1], ARGV[1], 'PX', tonumber(ARGV[2]))
redis.call('SADD', KEYS[2], ARGV[4])
return 1
`)

// relayWithdrawLua deletes an advert only when this replica wrote it (the node may have moved to another one).
// KEYS[1] advert, KEYS[2] index; ARGV[1] replica id, ARGV[2] peer id.
var relayWithdrawLua = redis.NewScript(`
local v = redis.call('GET', KEYS[1])
if v and string.sub(v, 1, 16) == ARGV[1] then
  redis.call('DEL', KEYS[1])
  redis.call('SREM', KEYS[2], ARGV[2])
  return 1
end
return 0
`)

// relayPruneLua drops an index member whose advert expired (checked again inside the script, so a fresh advert
// written meanwhile keeps its member). KEYS[1] index, KEYS[2] advert; ARGV[1] peer id.
var relayPruneLua = redis.NewScript(`
if redis.call('EXISTS', KEYS[2]) == 0 then
  redis.call('SREM', KEYS[1], ARGV[1])
end
return 0
`)

// relayPushLua queues one forward request unless the queue is full. KEYS[1] queue; ARGV[1] value, ARGV[2] cap,
// ARGV[3] TTL ms. Returns 0 when full.
var relayPushLua = redis.NewScript(`
if redis.call('LLEN', KEYS[1]) >= tonumber(ARGV[2]) then
  return 0
end
redis.call('LPUSH', KEYS[1], ARGV[1])
redis.call('PEXPIRE', KEYS[1], tonumber(ARGV[3]))
return 1
`)

func (s *SharedState) relayIndexKey() string             { return s.prefix + ":relay:nodes" }
func (s *SharedState) relayAdvertKey(peer string) string { return s.prefix + ":relay:node:" + peer }
func (s *SharedState) relayQueueKey(rep string) string   { return s.prefix + ":relay:q:" + rep }
func (s *SharedState) relayOutKey(rep string) string     { return s.prefix + ":relay:out:" + rep }
func (s *SharedState) relayStopKey(job string) string    { return s.prefix + ":relay:stop:" + job }
func (s *SharedState) relaySeenKey(job string) string    { return s.prefix + ":relay:seen:" + job }

// relayAdvert is what a home replica publishes for one routed node. The fields mirror the registry entry
// (core.go Node) that syncNode built, so another replica routes the node exactly as the home replica does.
type relayAdvert struct {
	V          int           `json:"v"`
	Replica    string        `json:"replica"`
	Peer       string        `json:"peer"`
	ID         string        `json:"id"` // the home replica's registry id: a new one means the entry was rebuilt
	Name       string        `json:"name"`
	Kind       string        `json:"kind"`
	VRAMGB     float64       `json:"vram_gb"`
	RAMGB      float64       `json:"ram_gb"`
	CPUCores   int           `json:"cpu_cores"`
	Models     []string      `json:"models"`
	Loaded     []relayLoaded `json:"loaded"`
	Devices    []float64     `json:"devices,omitempty"`
	MaxLoaded  int           `json:"max_loaded"`
	Trust      string        `json:"trust"`
	Public     bool          `json:"serves_public"`
	Master     bool          `json:"serves_master"`
	JobLimit   int           `json:"job_limit"`
	RatePerMin float64       `json:"rate_per_min"`
	// ModeRefuses: the node's mode takes no model work (core.go modeRefuses). An older replica leaves it out.
	ModeRefuses bool `json:"mode_refuses,omitempty"`
	// NSR-33e: the node's Ed25519 identity key (hex) when it co-signs paid jobs (job_attest_v1), so a replica that
	// sends the job itself (shared_node_failover.go) can ask for and check the co-signature. Bound to Peer: the peer
	// id is the first 40 hex of sha256(key), checked in validAdvert (CWE-345).
	AttestKey string `json:"attest_key,omitempty"`
	// PRC-E-03: the node answers `embed` commands (embed_v1). Set only with GATEWAY_NODE_SESSIONS=failover, whose
	// home-less jobs carry them (shared_embed.go), so a replica that predates the field never sees it otherwise.
	Embeds bool `json:"embeds,omitempty"`
}

// relayLoaded is one loaded model of an advert (scheduler.go LoadedModel).
type relayLoaded struct {
	Name   string  `json:"name"`
	Digest string  `json:"digest"`
	GB     float64 `json:"gb"`
}

// relayRequest is one forward request: run this chat body on that node.
type relayRequest struct {
	V      int    `json:"v"`
	Job    string `json:"job"`
	From   string `json:"from"`
	Peer   string `json:"peer"`
	Origin string `json:"origin"`
	RID    string `json:"rid,omitempty"`
	// TP is the caller's W3C traceparent (its node.attempt span), sent only with GATEWAY_RELAY_TRACE_JOIN (PRC-B-41).
	TP   string `json:"tp,omitempty"`
	At   int64  `json:"at"` // caller clock, unix ms
	Body Map    `json:"body"`
}

// relayHead / relayEnd are the payloads of the head and end records.
type relayHead struct {
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	Busy        bool   `json:"busy,omitempty"`
}
type relayEnd struct {
	Status int    `json:"status,omitempty"` // set when the job ended before a head
	Error  string `json:"error,omitempty"`
	Busy   bool   `json:"busy,omitempty"`
}

// relayRec is one answer record as the caller reads it.
type relayRec struct {
	seq int
	typ string
	d   []byte
}

// relayCall is one forward request this replica sent and waits on.
type relayCall struct {
	ch       chan relayRec
	overflow chan struct{} // closed when ch was full (the consumer fell behind)
	once     sync.Once
}

// remoteNode is a relayed registry entry on this replica.
type remoteNode struct {
	n       *Node
	replica string
	homeID  string
	sig     string // digest of the advert's static fields: a change rebuilds the entry
}

// replicaRelay is the relay of one gateway replica (both sides: home for its own nodes, caller for the others).
type replicaRelay struct {
	g   *Gateway
	s   *SharedState
	id  string // this process's replica id (random per start, so no stale stream is ever read)
	key []byte // HMAC key (relayKey)

	// syncMu serializes syncOnce (the loop and tests), so two refreshes never build the same entry twice.
	syncMu sync.Mutex
	mu     sync.Mutex
	calls  map[string]*relayCall // job -> call (caller side)
	remote map[string]*remoteNode
	// digests is each relayed peer's advertised loaded models (name -> digest), for the home-less dispatch
	// (shared_node_failover.go, PRC-B-01a), which pins the digest itself. Replaced whole on each apply.
	digests map[string]map[string]string
	// attestKeys is each relayed peer's advertised co-signing key (NSR-33e), replaced whole on each apply.
	attestKeys map[string]ed25519.PublicKey
	published  map[string]bool   // peers this replica advertised on the last tick
	serving    map[string]func() // job -> cancel (home side)
	lastRead   time.Time         // last successful advert read
	callSlots  chan struct{}
	serveSlot  chan struct{}
	started    bool
	logAt      map[string]time.Time // rate limit of repeated log lines (CWE-779)
}

// relayKey derives the relay's HMAC key from the node signing seed.
//
// SECURITY: HMAC-SHA256 as a PRF with a fixed label (NIST SP 800-108 style), so the relay key is separate from the
// Ed25519 key and the seed itself is never used as a MAC key nor written anywhere (NIST SP 800-57).
func relayKey(ident *NodeIdentity) []byte {
	m := hmac.New(sha256.New, ident.priv.Seed())
	m.Write([]byte("P2P-GATEWAY-RELAY-KEY-V1"))
	return m.Sum(nil)
}

func newReplicaRelay(g *Gateway, s *SharedState, ident *NodeIdentity) *replicaRelay {
	return &replicaRelay{g: g, s: s, id: randHex(8), key: relayKey(ident), calls: map[string]*relayCall{},
		remote: map[string]*remoteNode{}, published: map[string]bool{}, serving: map[string]func(){},
		callSlots: make(chan struct{}, relayMaxCalling), serveSlot: make(chan struct{}, relayMaxServing),
		logAt: map[string]time.Time{}}
}

// mac returns the hex HMAC of the parts, joined with NUL bytes (the parts never contain NUL: ids are hex, JSON is
// escaped, data records are covered as raw bytes in the last position).
func (rl *replicaRelay) mac(parts ...[]byte) string {
	m := hmac.New(sha256.New, rl.key)
	for i, p := range parts {
		if i > 0 {
			m.Write([]byte{0})
		}
		m.Write(p)
	}
	return hex.EncodeToString(m.Sum(nil))
}

// macOK checks a hex MAC in constant time (CWE-208).
func (rl *replicaRelay) macOK(got string, parts ...[]byte) bool {
	return hmac.Equal([]byte(got), []byte(rl.mac(parts...)))
}

// logOnce logs a line at most once a minute per kind (CWE-779).
func (rl *replicaRelay) logOnce(kind, format string, args ...any) {
	rl.mu.Lock()
	if time.Since(rl.logAt[kind]) < time.Minute {
		rl.mu.Unlock()
		return
	}
	rl.logAt[kind] = time.Now()
	rl.mu.Unlock()
	log.Printf(format, args...)
}

// start runs the relay loops until the gateway stops. Safe to call more than once.
func (rl *replicaRelay) start() {
	rl.mu.Lock()
	if rl.started {
		rl.mu.Unlock()
		return
	}
	rl.started = true
	rl.mu.Unlock()
	go rl.syncLoop()
	go rl.readLoop()
	if rl.g.attach != nil {
		go rl.queueLoop()
		go rl.stopLoop()
		if rl.g.attach.ns != nil {
			rl.g.attach.ns.start() // shared node sessions ride on the relay's answer stream (shared_node_sessions.go)
		}
	}
	log.Printf("replica relay: on (replica %s)", rl.id)
}

func (rl *replicaRelay) stopped() bool {
	select {
	case <-rl.g.stop:
		return true
	default:
		return false
	}
}

// runCtx is a context that ends when the gateway stops.
func (rl *replicaRelay) runCtx() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		select {
		case <-rl.g.stop:
		case <-ctx.Done():
		}
		cancel()
	}()
	return ctx, cancel
}

// ---------------------------------------------------------------------------------------------------------------
// Adverts: publish this replica's routed nodes, read the others'.

func (rl *replicaRelay) syncLoop() {
	t := time.NewTicker(relaySyncInterval)
	defer t.Stop()
	rl.syncOnce()
	for {
		select {
		case <-rl.g.stop:
			return
		case <-t.C:
			rl.syncOnce()
		}
	}
}

// syncOnce publishes and reads the adverts once (tests call it directly).
func (rl *replicaRelay) syncOnce() {
	rl.syncMu.Lock()
	defer rl.syncMu.Unlock()
	if err := rl.publish(); err != nil {
		rl.logOnce("publish", "replica relay: publishing nodes failed (%s)", sanitizeRedisErr(err))
	}
	if err := rl.refresh(); err != nil {
		rl.logOnce("read", "replica relay: reading other replicas' nodes failed (%s)", sanitizeRedisErr(err))
	}
}

// localAdverts builds the adverts of this replica's routed, approved and live nodes.
func (rl *replicaRelay) localAdverts() map[string]*relayAdvert {
	a := rl.g.attach
	out := map[string]*relayAdvert{}
	if a == nil {
		return out
	}
	offline := time.Duration(a.g.Cfg.HeartbeatTimeoutSec * float64(time.Second))
	type item struct {
		peer   string
		n      *Node
		loaded []LoadedModel
		attest string
	}
	var items []item
	now := a.now()
	a.mu.Lock()
	for id, p := range a.peers {
		if p.node != nil && !p.departed && now.Sub(p.lastSeen) <= offline {
			items = append(items, item{id, p.node, loadedList(p), attestKeyOf(p)})
		}
	}
	a.mu.Unlock()
	for _, it := range items {
		// SECURITY: never advertise a node this replica would not route itself (NIST AC-3).
		if !a.approved(it.peer) {
			continue
		}
		n := it.n
		var ad *relayAdvert
		rl.g.Reg.View(func(v RegView) { // ADR-051 R-1
			if v.Node(n.ID) != n || n.Cluster == "distributed" {
				return
			}
			ad = &relayAdvert{V: 1, Replica: rl.id, Peer: it.peer, ID: n.ID, Name: n.Name, Kind: n.Kind, VRAMGB: n.VRAMGB,
				RAMGB: n.RAMGB, CPUCores: n.CPUCores, Devices: append([]float64{}, n.Devices...), MaxLoaded: n.MaxLoaded,
				Trust: n.Trust().String(), Public: n.ServesPublic, Master: n.ServesMaster, JobLimit: n.JobLimit,
				RatePerMin: n.RatePerMin, AttestKey: it.attest, ModeRefuses: n.modeRefuses,
				Embeds: n.Embeds && a.ns != nil && a.ns.failover}
			for _, m := range n.Models {
				if relayModelOK(m) && len(ad.Models) < maxResidents {
					ad.Models = append(ad.Models, m)
				}
			}
		})
		if ad == nil {
			continue
		}
		// Node-reported names and digests: only the ones the reading side accepts are sent, so one odd model name
		// does not keep the whole node from being relayed (the reading side checks them again, CWE-20).
		sort.Slice(it.loaded, func(i, j int) bool { return it.loaded[i].Name < it.loaded[j].Name })
		for _, m := range it.loaded {
			if !relayModelOK(m.Name) || len(ad.Loaded) >= maxResidents {
				continue
			}
			d := m.Digest
			if !relayDigestRe.MatchString(d) {
				d = ""
			}
			ad.Loaded = append(ad.Loaded, relayLoaded{Name: m.Name, Digest: d, GB: min(max(m.GB, 0), 4096)})
		}
		out[it.peer] = ad
	}
	return out
}

// publish writes this replica's adverts and withdraws the ones it no longer has.
func (rl *replicaRelay) publish() error {
	ads := rl.localAdverts()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var firstErr error
	for peer, ad := range ads {
		raw, err := json.Marshal(ad)
		if err != nil || len(raw) > relayAdvertMaxBytes {
			continue
		}
		val := rl.id + "." + rl.mac([]byte("node"), []byte(peer), []byte(rl.id), raw) + "." + string(raw)
		ok, err := relayAdvertLua.Run(ctx, rl.s.c, []string{rl.s.relayAdvertKey(peer), rl.s.relayIndexKey()},
			val, relayAdvertTTL.Milliseconds(), relayMaxNodes, peer).Int()
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if ok == 0 {
			rl.logOnce("full", "replica relay: the shared node index is full (%d); node %s is not relayed", relayMaxNodes, peer)
		}
	}
	rl.mu.Lock()
	var gone []string
	for peer := range rl.published {
		if ads[peer] == nil {
			gone = append(gone, peer)
		}
	}
	rl.published = map[string]bool{}
	for peer := range ads {
		rl.published[peer] = true
	}
	rl.mu.Unlock()
	for _, peer := range gone {
		if err := relayWithdrawLua.Run(ctx, rl.s.c, []string{rl.s.relayAdvertKey(peer), rl.s.relayIndexKey()}, rl.id, peer).Err(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// readAdverts returns the valid adverts of the other replicas, by peer.
func (rl *replicaRelay) readAdverts() (map[string]*relayAdvert, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	peers, err := rl.s.c.SMembers(ctx, rl.s.relayIndexKey()).Result()
	if err != nil {
		return nil, err
	}
	if len(peers) > relayMaxNodes {
		peers = peers[:relayMaxNodes]
	}
	out := map[string]*relayAdvert{}
	bad := 0
	for start := 0; start < len(peers); start += 512 {
		chunk := peers[start:min(start+512, len(peers))]
		keys := make([]string, 0, len(chunk))
		valid := make([]string, 0, len(chunk))
		for _, p := range chunk {
			if peerIDRe.MatchString(p) {
				keys = append(keys, rl.s.relayAdvertKey(p))
				valid = append(valid, p)
			} else {
				bad++
			}
		}
		if len(keys) == 0 {
			continue
		}
		vals, err := rl.s.c.MGet(ctx, keys...).Result()
		if err != nil {
			return nil, err
		}
		for i, v := range vals {
			s, ok := v.(string)
			if !ok {
				// Expired advert: drop its index member (the script re-checks, CWE-367).
				_ = relayPruneLua.Run(ctx, rl.s.c, []string{rl.s.relayIndexKey(), keys[i]}, valid[i]).Err()
				continue
			}
			ad, err := rl.validAdvert(valid[i], s)
			if err != nil {
				bad++
				continue
			}
			if ad.Replica != rl.id {
				out[ad.Peer] = ad
			}
		}
	}
	if bad > 0 {
		// SECURITY: a record that fails its MAC or its checks never reaches routing (CWE-345, CWE-20).
		rl.logOnce("bad", "replica relay: skipped %d invalid node advert(s) in shared state", bad)
	}
	return out, nil
}

// validAdvert checks one advert value for peer: format, MAC, and every field's range.
func (rl *replicaRelay) validAdvert(peer, v string) (*relayAdvert, error) {
	bad := errors.New("invalid advert")
	if len(v) > relayAdvertMaxBytes+128 || len(v) < 16+1+64+1+2 || v[16] != '.' || v[16+1+64] != '.' {
		return nil, bad
	}
	rep, mac, raw := v[:16], v[17:17+64], v[17+64+1:]
	if !relayReplicaRe.MatchString(rep) || !rl.macOK(mac, []byte("node"), []byte(peer), []byte(rep), []byte(raw)) {
		return nil, bad
	}
	var ad relayAdvert
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ad); err != nil {
		return nil, bad
	}
	fin := func(x, hi float64) bool { return !math.IsNaN(x) && x >= 0 && x <= hi }
	if _, ok := ParseTrust(ad.Trust); !ok || ad.V != 1 || ad.Replica != rep || ad.Peer != peer ||
		!relayReplicaRe.MatchString(ad.ID) || !nameRe.MatchString(ad.Name) || (ad.Kind != "cpu" && ad.Kind != "gpu") ||
		!fin(ad.VRAMGB, 4096) || !fin(ad.RAMGB, 65536) || ad.CPUCores < 0 || ad.CPUCores > 4096 ||
		len(ad.Models) > maxResidents || len(ad.Loaded) > maxResidents || len(ad.Devices) > 64 ||
		ad.MaxLoaded < 0 || ad.MaxLoaded > 2 || ad.JobLimit < 0 || ad.JobLimit > 1<<20 || !fin(ad.RatePerMin, 1e9) {
		return nil, bad
	}
	for _, m := range ad.Models {
		if !relayModelOK(m) {
			return nil, bad
		}
	}
	for _, m := range ad.Loaded {
		if !relayModelOK(m.Name) || !fin(m.GB, 4096) ||
			(m.Digest != "" && !relayDigestRe.MatchString(m.Digest)) {
			return nil, bad
		}
	}
	for _, d := range ad.Devices {
		if !fin(d, 4096) {
			return nil, bad
		}
	}
	// NSR-33e: a co-signing key must be 32 bytes and hash to the advertised peer id (CWE-345).
	if ad.AttestKey != "" {
		if k, err := hex.DecodeString(ad.AttestKey); err != nil || len(k) != ed25519.PublicKeySize || sha256Hex(k)[:40] != peer {
			return nil, bad
		}
	}
	return &ad, nil
}

// attestKeyOf is the hex identity key of an attached peer that co-signs paid jobs ("" otherwise). Caller holds a.mu.
func attestKeyOf(p *attachedPeer) string {
	if len(p.pub) != ed25519.PublicKeySize || !nodeFeature(p.caps["features"], jobAttestFeature) {
		return ""
	}
	return hex.EncodeToString(p.pub)
}

// remoteAttestKey returns a relayed peer's advertised co-signing key (nil when it has none).
func (rl *replicaRelay) remoteAttestKey(peer string) ed25519.PublicKey {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return rl.attestKeys[peer]
}

// relayModelOK accepts a model name of tag characters only (safeModelName), 1..100 bytes.
func relayModelOK(m string) bool { return m != "" && len(m) <= 100 && safeModelName(m) == m }

// advertSig is a digest of the static fields (everything but the model lists, which a heartbeat updates).
func advertSig(ad *relayAdvert) string {
	c := *ad
	c.Models, c.Loaded = nil, nil
	raw, _ := json.Marshal(c)
	return sha256Hex(raw)
}

// refresh reads the adverts and brings this replica's relayed registry entries in line with them.
func (rl *replicaRelay) refresh() error {
	ads, err := rl.readAdverts()
	now := time.Now()
	if err != nil {
		rl.mu.Lock()
		stale := now.Sub(rl.lastRead) > relayAdvertTTL
		rl.mu.Unlock()
		if stale {
			// SECURITY: fail safe (CWE-636): without Redis the nodes cannot be reached anyway; drop the entries.
			rl.apply(map[string]*relayAdvert{})
		}
		return err
	}
	rl.mu.Lock()
	rl.lastRead = now
	rl.mu.Unlock()
	rl.apply(ads)
	return nil
}

// apply makes the relayed entries match ads.
func (rl *replicaRelay) apply(ads map[string]*relayAdvert) {
	a := rl.g.attach
	est := func(m string) float64 { return ModelVRAMGB(m, rl.g.Cfg.ModelVRAMGB) }
	want := map[string]*relayAdvert{}
	for peer, ad := range ads {
		if a != nil {
			// A node attached here is routed directly (local wins: no relay hop).
			a.mu.Lock()
			p := a.peers[peer]
			local := p != nil && p.node != nil
			a.mu.Unlock()
			if local {
				continue
			}
			// SECURITY: with approval on, a peer must be approved in the shared approvals here too (NIST AC-3).
			if !a.approved(peer) {
				continue
			}
		}
		want[peer] = ad
	}
	rl.mu.Lock()
	cur := make(map[string]*remoteNode, len(rl.remote))
	for k, v := range rl.remote {
		cur[k] = v
	}
	rl.mu.Unlock()
	next := map[string]*remoteNode{}
	digests := map[string]map[string]string{}
	keys := map[string]ed25519.PublicKey{}
	for peer, ad := range want {
		if k, err := hex.DecodeString(ad.AttestKey); err == nil && len(k) == ed25519.PublicKeySize {
			keys[peer] = ed25519.PublicKey(k)
		}
		sig := advertSig(ad)
		loaded := make([]LoadedModel, 0, len(ad.Loaded))
		dg := map[string]string{}
		for _, m := range ad.Loaded {
			loaded = append(loaded, LoadedModel{Name: m.Name, Digest: m.Digest, GB: m.GB})
			if m.Digest != "" {
				dg[m.Name] = m.Digest
			}
		}
		digests[peer] = dg
		if old := cur[peer]; old != nil {
			present := rl.g.Reg.Present(old.n)
			if present && old.sig == sig && old.replica == ad.Replica && old.homeID == ad.ID {
				_ = rl.g.Reg.Heartbeat(old.n, append([]string{}, ad.Models...)) // relayed entries never touch Redis
				rl.g.Reg.SetLoaded(old.n, loaded, est)
				next[peer] = old
				continue
			}
			if present {
				_ = rl.g.Reg.Remove(old.n.ID)
			}
		}
		t, _ := ParseTrust(ad.Trust)
		n := &Node{Name: ad.Name, Kind: ad.Kind, VRAMGB: ad.VRAMGB, RAMGB: ad.RAMGB, CPUCores: ad.CPUCores,
			Endpoint: "node-relay:" + peer, Models: append([]string{}, ad.Models...), Attached: true, attachPeer: peer,
			relayHome: ad.Replica, Devices: append([]float64{}, ad.Devices...), MaxLoaded: ad.MaxLoaded,
			ServesPublic: ad.Public, ServesMaster: ad.Master, JobLimit: ad.JobLimit, RatePerMin: ad.RatePerMin, Embeds: ad.Embeds, modeRefuses: ad.ModeRefuses}
		n.SetTrust(t)
		if _, err := rl.g.Reg.Register(n); err != nil {
			continue
		}
		rl.g.Reg.SetLoaded(n, loaded, est)
		next[peer] = &remoteNode{n: n, replica: ad.Replica, homeID: ad.ID, sig: sig}
		if cur[peer] == nil {
			log.Printf("replica relay: peer %s routed as %s through replica %s", peer, n.Name, ad.Replica)
		}
	}
	for peer, old := range cur {
		if next[peer] == nil {
			present := rl.g.Reg.Present(old.n)
			if present {
				_ = rl.g.Reg.Remove(old.n.ID)
			}
			log.Printf("replica relay: peer %s is no longer relayed", peer)
		}
	}
	rl.mu.Lock()
	rl.remote = next
	rl.digests = digests
	rl.attestKeys = keys
	rl.mu.Unlock()
}

// remoteDigest returns the digest a relayed peer advertised for model ("" when it has none), with the same name
// aliases as digestFor.
func (rl *replicaRelay) remoteDigest(peer, model string) string {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	dg := rl.digests[peer]
	for _, c := range []string{model, model + ":latest", strings.TrimSuffix(model, ":latest")} {
		if d := dg[c]; d != "" {
			return d
		}
	}
	return ""
}

// remotePresent reports whether peer is routed here as a relayed node (a fresh advert from its holder).
func (rl *replicaRelay) remotePresent(peer string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return rl.remote[peer] != nil
}

// ---------------------------------------------------------------------------------------------------------------
// Caller side: send a forward request, read the answer records.

// dispatch runs body on the relayed node n through its home replica. It answers like nodeAttach.dispatchOrigin:
// an *http.Response with the node's status and body, a busy answer (nodeBusyHeader) when the home replica or the
// node is full, or a 503 that makes the gateway fail over.
func (rl *replicaRelay) dispatch(ctx context.Context, n *Node, body Map, origin string) (*http.Response, error) {
	home, peer := n.relayHome, n.attachPeer
	if !relayReplicaRe.MatchString(home) || !peerIDRe.MatchString(peer) {
		return errResponse(503, "node offline"), nil
	}
	select {
	case rl.callSlots <- struct{}{}:
	default:
		return busyResponse("relay busy"), nil // SECURITY: bounded relayed jobs (CWE-770)
	}
	job := randHex(16)
	call := &relayCall{ch: make(chan relayRec, relayCallBuffer), overflow: make(chan struct{})}
	rl.mu.Lock()
	rl.calls[job] = call
	rl.mu.Unlock()
	done := func() {
		rl.mu.Lock()
		delete(rl.calls, job)
		rl.mu.Unlock()
		<-rl.callSlots
	}
	req := relayRequest{V: 1, Job: job, From: rl.id, Peer: peer, Origin: origin, RID: requestID(ctx),
		At: time.Now().UnixMilli(), Body: body}
	if rl.g.Cfg.RelayTraceJoin {
		// PRC-B-41: the home replica's spans join this trace. The value is formatted from binary ids (CWE-113) and
		// travels inside the MAC (CWE-345).
		if c, ok := spanFrom(ctx); ok && c.sc.valid() {
			req.TP = c.sc.traceparent()
		}
	}
	raw, err := json.Marshal(req)
	if err != nil || int64(len(raw)) > rl.maxRequestBytes() {
		done()
		return errResponse(413, "request too large for the replica relay"), nil
	}
	val := rl.mac([]byte("fwd"), []byte(home), raw) + "." + string(raw)
	pctx, pcancel := context.WithTimeout(ctx, 2*time.Second)
	pushed, err := relayPushLua.Run(pctx, rl.s.c, []string{rl.s.relayQueueKey(home)}, val, relayQueueMax,
		relayQueueTTL.Milliseconds()).Int()
	pcancel()
	if err != nil {
		done()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// SECURITY: fail closed (CWE-636): no Redis, no relay; the gateway tries another node.
		return errResponse(503, "replica relay unavailable"), nil
	}
	if pushed == 0 {
		done()
		return busyResponse("the node's gateway replica is busy"), nil
	}
	rd := &relayReader{rl: rl, job: job, call: call}
	giveUp := func() { rl.sendStop(job); done() }
	rec, err := rd.next(ctx, relayPickupTimeout)
	if err != nil {
		giveUp()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return errResponse(503, "node offline (its gateway replica did not answer)"), nil
	}
	if rec.typ != "acc" {
		giveUp()
		return errResponse(502, "replica relay protocol error"), nil
	}
	var head relayHead
	for {
		rec, err = rd.next(ctx, relayIdleTimeout)
		if err != nil {
			giveUp()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return errResponse(503, err.Error()), nil
		}
		switch rec.typ {
		case "ka":
			continue
		case "end":
			done()
			var e relayEnd
			if json.Unmarshal(rec.d, &e) != nil || e.Status < 400 || e.Status > 599 {
				e = relayEnd{Status: 502, Error: "replica relay protocol error"}
			}
			msg := e.Error
			if msg == "" || len(msg) > 200 {
				msg = "node error"
			}
			if e.Busy {
				return busyResponse(msg), nil
			}
			return errResponse(e.Status, msg), nil
		case "head":
			if json.Unmarshal(rec.d, &head) != nil || head.Status < 100 || head.Status > 599 {
				giveUp()
				return errResponse(502, "replica relay protocol error"), nil
			}
		default:
			giveUp()
			return errResponse(502, "replica relay protocol error"), nil
		}
		break
	}
	h := http.Header{}
	// SECURITY: only two fixed headers cross the relay (CWE-113); the content type is one of the gateway's own.
	switch head.ContentType {
	case "application/json", "application/x-ndjson":
		h.Set("Content-Type", head.ContentType)
	default:
		h.Set("Content-Type", "application/json")
	}
	if head.Busy {
		h.Set(nodeBusyHeader, "1")
	}
	cctx, cancel := context.WithCancel(ctx)
	pr, pw := io.Pipe()
	go func() {
		defer cancel()
		for {
			rec, err := rd.next(cctx, relayIdleTimeout)
			if err != nil {
				rl.sendStop(job)
				done()
				_ = pw.CloseWithError(err)
				return
			}
			switch rec.typ {
			case "ka":
			case "data":
				if _, err := pw.Write(rec.d); err != nil {
					rl.sendStop(job) // the user went away
					done()
					return
				}
			case "end":
				done()
				var e relayEnd
				if json.Unmarshal(rec.d, &e) == nil && e.Error != "" {
					_ = pw.CloseWithError(errors.New("node answer cut off"))
					return
				}
				_ = pw.Close()
				return
			default:
				rl.sendStop(job)
				done()
				_ = pw.CloseWithError(errors.New("replica relay protocol error"))
				return
			}
		}
	}()
	return &http.Response{StatusCode: head.Status, Header: h, Body: &pipeBody{PipeReader: pr, cancel: cancel}}, nil
}

// maxRequestBytes bounds one forward request: the API body cap plus room for the envelope, at most 16 MiB.
func (rl *replicaRelay) maxRequestBytes() int64 {
	lim := int64(rl.g.Cfg.MaxBodyBytes) + 64<<10
	return min(max(lim, 1<<20), 16<<20)
}

// sendStop tells the home replica that this caller gave up on job.
func (rl *replicaRelay) sendStop(job string) {
	ctx, cancel := rl.s.ctx()
	defer cancel()
	_ = rl.s.c.Set(ctx, rl.s.relayStopKey(job), "1", relaySeenTTL).Err()
}

// relayReader reads one call's records in order.
type relayReader struct {
	rl   *replicaRelay
	job  string
	call *relayCall
	seq  int
}

// next returns the next record, or an error after timeout, on a gap, or when the call overflowed.
func (r *relayReader) next(ctx context.Context, timeout time.Duration) (relayRec, error) {
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case rec := <-r.call.ch:
		// SECURITY: strictly in order (CWE-345): a missing, repeated or reordered record ends the job.
		if rec.seq != r.seq {
			return relayRec{}, errors.New("replica relay answer out of order")
		}
		r.seq++
		return rec, nil
	case <-r.call.overflow:
		return relayRec{}, errors.New("replica relay answer overflowed")
	case <-ctx.Done():
		return relayRec{}, ctx.Err()
	case <-t.C:
		return relayRec{}, errRelayGone
	}
}

// readLoop reads this replica's answer stream and hands each record to its call.
func (rl *replicaRelay) readLoop() {
	ctx, cancel := rl.runCtx()
	defer cancel()
	key, last := rl.s.relayOutKey(rl.id), "0-0"
	for !rl.stopped() {
		res, err := rl.s.c.XRead(ctx, &redis.XReadArgs{Streams: []string{key, last}, Count: 256, Block: 2 * time.Second}).Result()
		if err != nil {
			if errors.Is(err, redis.Nil) {
				continue
			}
			if rl.stopped() {
				return
			}
			rl.logOnce("xread", "replica relay: reading answers failed (%s)", sanitizeRedisErr(err))
			select {
			case <-rl.g.stop:
				return
			case <-time.After(500 * time.Millisecond):
			}
			continue
		}
		for _, st := range res {
			for _, m := range st.Messages {
				last = m.ID
				rl.deliver(m.Values)
			}
		}
	}
}

// deliver checks one answer record and passes it to its call.
func (rl *replicaRelay) deliver(v map[string]any) {
	job, _ := v["j"].(string)
	seqS, _ := v["s"].(string)
	typ, _ := v["t"].(string)
	d, _ := v["d"].(string)
	mac, _ := v["m"].(string)
	seq, err := strconv.Atoi(seqS)
	if !relayJobRe.MatchString(job) || err != nil || seq < 0 ||
		!rl.macOK(mac, []byte("rec"), []byte(rl.id), []byte(job), []byte(seqS), []byte(typ), []byte(d)) {
		// SECURITY: an unsigned or altered record is dropped; its job then fails on the gap (CWE-345).
		rl.logOnce("badrec", "replica relay: dropped an answer record that failed its check")
		return
	}
	rl.mu.Lock()
	call := rl.calls[job]
	rl.mu.Unlock()
	if call == nil {
		return // the caller already gave up
	}
	select {
	case call.ch <- relayRec{seq: seq, typ: typ, d: []byte(d)}:
	default:
		call.once.Do(func() { close(call.overflow) })
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Home side: take forward requests for this replica's nodes and stream the answers back.

func (rl *replicaRelay) queueLoop() {
	ctx, cancel := rl.runCtx()
	defer cancel()
	key := rl.s.relayQueueKey(rl.id)
	for !rl.stopped() {
		res, err := rl.s.c.BRPop(ctx, 2*time.Second, key).Result()
		if err != nil {
			if errors.Is(err, redis.Nil) {
				continue
			}
			if rl.stopped() {
				return
			}
			rl.logOnce("brpop", "replica relay: reading forward requests failed (%s)", sanitizeRedisErr(err))
			select {
			case <-rl.g.stop:
				return
			case <-time.After(500 * time.Millisecond):
			}
			continue
		}
		if len(res) == 2 {
			rl.take(res[1])
		}
	}
}

// take checks one forward request and starts it.
func (rl *replicaRelay) take(val string) {
	i := strings.IndexByte(val, '.')
	if i != 64 || int64(len(val)) > rl.maxRequestBytes()+65 {
		rl.logOnce("badfwd", "replica relay: dropped a forward request that failed its check")
		return
	}
	mac, raw := val[:64], val[65:]
	// SECURITY: only a request signed for this replica runs (CWE-345); a Redis writer without the key cannot
	// command a node.
	if !rl.macOK(mac, []byte("fwd"), []byte(rl.id), []byte(raw)) {
		rl.logOnce("badfwd", "replica relay: dropped a forward request that failed its check")
		return
	}
	var req relayRequest
	if err := json.Unmarshal([]byte(raw), &req); err != nil || req.V != 1 || !relayJobRe.MatchString(req.Job) ||
		!relayReplicaRe.MatchString(req.From) || !peerIDRe.MatchString(req.Peer) || req.Body == nil ||
		(req.Origin != "" && req.Origin != originPublicNetwork && req.Origin != originMaster) {
		rl.logOnce("badfwd", "replica relay: dropped a forward request that failed its check")
		return
	}
	age := time.Since(time.UnixMilli(req.At))
	if age > relayRequestMaxAge || age < -relayRequestMaxAge {
		return // SECURITY: stale (or from a far-off clock): not run (CWE-294); the caller already failed over
	}
	ctx, cancel := rl.s.ctx()
	first, err := rl.s.c.SetNX(ctx, rl.s.relaySeenKey(req.Job), "1", relaySeenTTL).Result()
	cancel()
	if err != nil || !first {
		return // SECURITY: a forward request runs at most once (CWE-294)
	}
	w := &relayWriter{rl: rl, to: req.From, job: req.Job}
	select {
	case rl.serveSlot <- struct{}{}:
	default:
		_ = w.put("acc", nil)
		_ = w.end(relayEnd{Status: 503, Error: "the node's gateway replica is busy", Busy: true})
		return
	}
	go func() {
		defer func() { <-rl.serveSlot }()
		rl.serve(&req, w)
	}()
}

// serve runs one forward request on the local node and streams the answer.
func (rl *replicaRelay) serve(req *relayRequest, w *relayWriter) {
	a := rl.g.attach
	if err := w.put("acc", nil); err != nil {
		return
	}
	a.mu.Lock()
	var n *Node
	if p := a.peers[req.Peer]; p != nil {
		n = p.node
	}
	a.mu.Unlock()
	if n == nil {
		_ = w.end(relayEnd{Status: 503, Error: "node offline"})
		return
	}
	timeout := time.Duration(rl.g.Cfg.NodeTimeoutSec*float64(time.Second)) + 30*time.Second
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if req.RID != "" && relayReqIDRe.MatchString(req.RID) {
		// The caller's request id, so the node's log lines tie to the caller's access log (NIST AU-3).
		ctx = context.WithValue(ctx, reqInfoKey{}, &reqInfo{id: req.RID, start: time.Now()})
	}
	if rl.g.Cfg.RelayTraceJoin && req.TP != "" {
		// PRC-B-41: continue the caller's trace (strict parse, CWE-20; the request passed its MAC check in take).
		if parent, ok := parseTraceparent(req.TP); ok {
			var srv *span
			ctx, srv = rl.g.tracer.startContinued(ctx, "relay.serve", parent)
			srv.setStr("p2p.node.name", n.Name)
			srv.setStr("p2p.node.transport", "attached")
			defer srv.finish()
		}
	}
	rl.mu.Lock()
	rl.serving[req.Job] = cancel
	rl.mu.Unlock()
	defer func() {
		rl.mu.Lock()
		delete(rl.serving, req.Job)
		rl.mu.Unlock()
	}()
	kaStop := make(chan struct{})
	defer close(kaStop)
	go w.keepAlive(kaStop, cancel)
	// The home replica's own scheduler sees the relayed job as load on the node.
	rl.g.Reg.AddInflight(n, 1)
	defer rl.g.Reg.AddInflight(n, -1)
	resp, err := a.dispatchOrigin(ctx, n, req.Body, req.Origin)
	if err != nil {
		_ = w.end(relayEnd{Status: 503, Error: "node offline"})
		return
	}
	defer resp.Body.Close()
	ct := resp.Header.Get("Content-Type")
	head, _ := json.Marshal(relayHead{Status: resp.StatusCode, ContentType: ct, Busy: resp.Header.Get(nodeBusyHeader) == "1"})
	if err := w.put("head", head); err != nil {
		return
	}
	buf := make([]byte, relayChunkBytes)
	for {
		k, rerr := resp.Body.Read(buf)
		if k > 0 {
			if err := w.put("data", buf[:k]); err != nil {
				return
			}
		}
		if rerr == io.EOF {
			_ = w.end(relayEnd{})
			return
		}
		if rerr != nil {
			_ = w.end(relayEnd{Error: "cut off"})
			return
		}
	}
}

// stopLoop cancels the relayed jobs whose callers gave up (one MGET per poll for all of them).
func (rl *replicaRelay) stopLoop() {
	t := time.NewTicker(relayStopPoll)
	defer t.Stop()
	for {
		select {
		case <-rl.g.stop:
			return
		case <-t.C:
		}
		rl.mu.Lock()
		jobs := make([]string, 0, len(rl.serving))
		for j := range rl.serving {
			jobs = append(jobs, j)
		}
		rl.mu.Unlock()
		if len(jobs) == 0 {
			continue
		}
		keys := make([]string, len(jobs))
		for i, j := range jobs {
			keys[i] = rl.s.relayStopKey(j)
		}
		ctx, cancel := rl.s.ctx()
		vals, err := rl.s.c.MGet(ctx, keys...).Result()
		cancel()
		if err != nil {
			continue
		}
		for i, v := range vals {
			if v != nil {
				rl.mu.Lock()
				c := rl.serving[jobs[i]]
				rl.mu.Unlock()
				if c != nil {
					c()
				}
			}
		}
	}
}

// relayWriter writes one job's answer records in order.
type relayWriter struct {
	rl   *replicaRelay
	to   string
	job  string
	mu   sync.Mutex
	seq  int
	last time.Time
}

// put appends one record (signed, numbered) to the caller's answer stream.
func (w *relayWriter) put(typ string, d []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	seqS := strconv.Itoa(w.seq)
	mac := w.rl.mac([]byte("rec"), []byte(w.to), []byte(w.job), []byte(seqS), []byte(typ), d)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	key := w.rl.s.relayOutKey(w.to)
	pipe := w.rl.s.c.TxPipeline()
	pipe.XAdd(ctx, &redis.XAddArgs{Stream: key, MaxLen: relayOutMaxLen, Approx: true,
		Values: []any{"j", w.job, "s", seqS, "t", typ, "d", string(d), "m", mac}})
	pipe.PExpire(ctx, key, relayOutTTL)
	if _, err := pipe.Exec(ctx); err != nil {
		return err
	}
	w.seq++
	w.last = time.Now()
	return nil
}

func (w *relayWriter) end(e relayEnd) error {
	raw, _ := json.Marshal(e)
	return w.put("end", raw)
}

// keepAlive sends a keep-alive when nothing was sent for relayKeepAlive, until stop. A failed write cancels the
// job (its answer can no longer be delivered).
func (w *relayWriter) keepAlive(stop chan struct{}, cancel func()) {
	t := time.NewTicker(relayKeepAlive / 3)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			w.mu.Lock()
			idle := time.Since(w.last) >= relayKeepAlive
			w.mu.Unlock()
			if idle {
				if err := w.put("ka", nil); err != nil {
					cancel()
					return
				}
			}
		}
	}
}
