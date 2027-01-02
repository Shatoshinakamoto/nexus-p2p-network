// shared_node_failover.go -- gateway replicas phase 2, option C step 2 (docs/features/gateway-replicas.md section
// 3.5; P2P-AI PRC-B-01a, 2026-12-12): with GATEWAY_NODE_SESSIONS=failover, an attached node and the relayed chat jobs
// it runs survive the crash of the replica that holds its session.
//
// Purpose: with GATEWAY_NODE_SESSIONS=shared (shared_node_sessions.go, step 1) any replica answers any node call by
// forwarding it to the session's holder. When the holder stops, the node had to sign in again on another replica and
// every job on the stopped replica failed. This file adds the two missing pieces:
//
//  1. Session takeover. The holder keeps a sealed record of each session in Redis (the node's public key and its
//     last capabilities, keyed by the token's SHA-256 digest; never the token). A node call that reaches another
//     replica after the holder stopped makes that replica claim the session (compare-and-set on the session record)
//     and rebuild it from the sealed record, replaying the capabilities through the normal checks (applyCaps). The
//     node goes on with the same session token; it notices nothing but one slower answer.
//
//  2. Home-less relayed chat jobs. A chat for a node held by another replica is no longer run by that replica (the
//     relay of shared_relay.go). The replica that has the user request signs the run_inference command itself (every
//     replica holds the deployment's node key), puts it on the peer's command queue in Redis and reads the job's
//     events from its own event stream. Whichever replica holds the session at the time hands queued commands to the
//     node with its heartbeat answer and passes the job's events and the command result on to the job's replica.
//     The job therefore does not depend on the holder: when it stops, the node's next calls reach another replica,
//     which takes the session over (1) and keeps passing events on.
//
//     user --> C (dispatchRemote): SET P:nsess:job:<job>, P:nsess:cmd:<cid> (sealed: job, command, peer, C)
//     C: LPUSH P:nsess:cmdq:<peer> sealed signed envelope; PUBLISH P:nsess:wake <peer>
//     holder A (heartbeat of the node): pull P:nsess:cmdq:<peer> -> heartbeat answer
//     node --> A command_result / events: P:nsess:cmd|job record checked (same peer) -> XADD P:nsess:jev:<C>
//     A stops; node --> B: B takes the session over (P:nsess:snap:<digest>), the events go on to C
//
// Redis layout (P = GATEWAY_REDIS_PREFIX; ids are checked before they become part of a key name, CWE-74):
//
//	P:nsess:snap:<digest>  STRING  "<mac>.<JSON>" sealed session record, PX nodeSessionTTL (refreshed with the session)
//	P:nsess:job:<job>      STRING  "<mac>.<JSON>" home-less job (job, command id, peer, dispatching replica), PX job TTL
//	P:nsess:cmd:<cid>      STRING  the same record, found by the command id (command_result routing)
//	P:nsess:cmdq:<peer>    LIST    "<mac>.<JSON>" signed command envelopes for the peer (capped, PX commandTTLSec)
//	P:nsess:jev:<replica>  STREAM  {v: "<mac>.<JSON>"} job events and command results for that replica (MAXLEN ~)
//	P:nsess:wake           PUBSUB  peer id: a held heartbeat of that peer should pull its queue now
//
// Trust boundaries: the node is untrusted; Redis is trusted infrastructure, but every value this file reads back is
// sealed with HMAC-SHA256 under the relay key (derived from the node signing seed, shared_relay.go relayKey), bound
// to its purpose and to its key (digest, peer, destination replica), so a party that can write to Redis but does not
// hold GATEWAY_NODE_KEY_FILE cannot plant a session, a command or an event. The commands themselves are Ed25519
// envelopes the node verifies (NODE-SPEC section 4), as before.
//
// Security controls:
//   - CWE-256 / CWE-522: no session token in Redis, only its SHA-256 digest; the sealed record holds the node's
//     public key and capabilities (hardware and model names the holder already advertises), no secret.
//   - CWE-345 / NIST SC-8: HMAC-SHA256 on every sealed value, checked in constant time before it is parsed.
//   - CWE-362: a takeover is a compare-and-set on the session record, so two replicas never both hold a session.
//   - CWE-639: an event or command result is passed on only when the job's record names this very peer; a node
//     cannot write into another node's job.
//   - CWE-294: commands carry the envelope's own expiry and nonce (the node refuses replays); queued entries older
//     than commandTTLSec and entries of finished jobs (record gone) are dropped; event copies are dropped by number.
//   - CWE-20: every record is decoded with unknown fields refused and every id checked against a strict pattern;
//     a takeover replays the capabilities through applyCaps, so the node is checked exactly as at sign-in.
//   - CWE-770 / NIST SC-5: queue caps, stream MAXLEN, TTL on every key, a cap on home-less jobs in flight, the
//     node's own event buffer (overflow fails the job), snapshot size cap.
//   - CWE-636: Redis unavailable means no takeover (the node gets 401 and signs in again) and no home-less job (the
//     request fails over to another node); an event that cannot be passed on gets 503 so the node sends it again.
//   - CWE-532: no token, prompt or answer is logged; log lines name peers, replicas and fixed words.
//
// Dependencies: Go standard library and github.com/redis/go-redis/v9 (shared.go).
package gateway

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"math"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	// snapMaxBytes caps a sealed session record (the capabilities body is bounded by GATEWAY_MAX_BODY_BYTES already);
	// a larger record is not written, so that session cannot be taken over (the node signs in again instead).
	snapMaxBytes = 256 << 10
	// remoteJobsMax caps home-less jobs in flight on one replica (CWE-770).
	remoteJobsMax = relayMaxCalling
	// jevMaxLen bounds one replica's event stream (approximate trim) and jevTTL lets it go when unused.
	jevMaxLen = 100000
	jevTTL    = 10 * time.Minute
	// jevLargeBytes: a stream record above it is deleted as soon as it was read instead of waiting for the trim.
	jevLargeBytes = 64 << 10
	// jevBlock is how long one read of the event stream waits.
	jevBlock = 2 * time.Second
)

var (
	// nsJobRe is a job or command id (randHex(8)).
	nsJobRe = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

// nodeSnap is the sealed session record (P:nsess:snap:<digest>).
type nodeSnap struct {
	V    int             `json:"v"`
	Peer string          `json:"peer"`
	Pub  string          `json:"pub"` // Ed25519 public key, hex
	Open bool            `json:"open,omitempty"`
	Addr string          `json:"addr,omitempty"`
	Caps json.RawMessage `json:"caps"`
	At   int64           `json:"at"` // unix ms
}

// nsJobRec is a home-less job's record (P:nsess:job:<job> and P:nsess:cmd:<cid>).
type nsJobRec struct {
	V    int    `json:"v"`
	Job  string `json:"job"`
	CID  string `json:"cid"`
	Peer string `json:"peer"`
	From string `json:"from"` // the replica that dispatched it and reads its events
	// Kind is "" for a chat and "embed" for an embeddings job (PRC-E-03, shared_embed.go), whose command result
	// carries the vectors.
	Kind string `json:"kind,omitempty"`
}

// nsQueued is one queued command (P:nsess:cmdq:<peer>).
type nsQueued struct {
	V    int    `json:"v"`
	Peer string `json:"peer"`
	Job  string `json:"job,omitempty"` // "" for a command that belongs to no live job (cancel_job)
	CID  string `json:"cid"`
	At   int64  `json:"at"` // unix ms
	Env  Map    `json:"env"`
}

// nsEvent is one record of a replica's event stream.
type nsEvent struct {
	V    int             `json:"v"`
	Job  string          `json:"job"`
	Kind string          `json:"k"`             // "ev" (job event) or "res" (command result)
	Seq  int64           `json:"seq,omitempty"` // the node's event number (event_seq_v1), 0 when it sends none
	D    json.RawMessage `json:"d"`
}

// remoteJob is a home-less job on its dispatching replica.
type remoteJob struct {
	job  *attachJob
	res  chan Map     // the run_inference command result (buffer 1)
	last atomic.Int64 // unix ms of the latest record from the job (any replica): the node is working on it
}

func (s *SharedState) nsSnapKey(digest string) string { return s.prefix + ":nsess:snap:" + digest }
func (s *SharedState) nsJobKey(job string) string     { return s.prefix + ":nsess:job:" + job }
func (s *SharedState) nsCmdKey(cid string) string     { return s.prefix + ":nsess:cmd:" + cid }
func (s *SharedState) nsCmdqKey(peer string) string   { return s.prefix + ":nsess:cmdq:" + peer }
func (s *SharedState) nsJevKey(rep string) string     { return s.prefix + ":nsess:jev:" + rep }
func (s *SharedState) nsWakeChan() string             { return s.prefix + ":nsess:wake" }

// seal returns "<mac>.<raw>" for a value bound to purpose and key.
func (ns *nodeSessions) seal(purpose, key string, raw []byte) string {
	return ns.rl.mac([]byte(purpose), []byte(key), raw) + "." + string(raw)
}

// unseal checks a sealed value and decodes it into v (unknown fields refused). SECURITY: the MAC is checked in
// constant time before the JSON is parsed (CWE-345, CWE-20).
func (ns *nodeSessions) unseal(purpose, key, val string, v any) bool {
	if len(val) < 66 || val[64] != '.' {
		return false
	}
	mac, raw := val[:64], val[65:]
	if !ns.rl.macOK(mac, []byte(purpose), []byte(key), []byte(raw)) {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(v) == nil
}

// eventSeq reads a job event's number (event_seq_v1): a whole number in [1, 1e15]. Anything else means "none".
func eventSeq(v any) (int64, bool) {
	f, ok := v.(float64)
	if !ok || f < 1 || f > 1e15 || f != math.Trunc(f) {
		return 0, false
	}
	return int64(f), true
}

// startFailover starts the wake subscriber and this replica's event reader.
func (ns *nodeSessions) startFailover() {
	go ns.wakeLoop()
	go ns.jevLoop()
}

// ---------------------------------------------------------------------------------------------------------------
// 1. Session takeover.

// saveSnapshot writes p's sealed session record with its capabilities body b (as the node sent it; applyCaps runs
// again on takeover). Best effort: without a record the session cannot be taken over and the node signs in again.
func (ns *nodeSessions) saveSnapshot(p *attachedPeer, b Map) {
	if !ns.failover {
		return
	}
	caps, err := json.Marshal(b)
	a := ns.a
	a.mu.Lock()
	snap := nodeSnap{V: 1, Peer: p.peerID, Pub: hex.EncodeToString(p.pub), Open: p.open, Addr: p.addr, Caps: caps,
		At: time.Now().UnixMilli()}
	digest := p.tokenHash
	a.mu.Unlock()
	if !grantTokenRe.MatchString(digest) {
		return
	}
	raw, err2 := json.Marshal(snap)
	ctx, cancel := ns.s.ctx()
	defer cancel()
	if err != nil || err2 != nil || len(raw) > snapMaxBytes {
		// SECURITY: an oversized record is not stored (CWE-770); the session just cannot move.
		ns.rl.logOnce("nssnapbig", "node sessions: a session record is too large to share; that node signs in again after a replica stops")
		_ = ns.s.c.Del(ctx, ns.s.nsSnapKey(digest)).Err()
		return
	}
	if err := ns.s.c.Set(ctx, ns.s.nsSnapKey(digest), ns.seal("nsnap", digest, raw), nodeSessionTTL).Err(); err != nil {
		ns.rl.logOnce("nssnap", "node sessions: recording a session failed (%s)", sanitizeRedisErr(err))
	}
}

// nsClaimLua moves a session record to a new holder only if it still names the old one (compare-and-set).
// KEYS[1] session record; ARGV[1] old value, ARGV[2] new value, ARGV[3] TTL ms.
var nsClaimLua = redis.NewScript(`
if redis.call('GET', KEYS[1]) == ARGV[1] then
  redis.call('SET', KEYS[1], ARGV[2], 'PX', tonumber(ARGV[3]))
  return 1
end
return 0
`)

// adopt takes over the session with token digest from a holder that stopped, and reports whether this replica now
// holds it. ip is the node's address (the session's new sign-in address for NR-15 host binding).
func (ns *nodeSessions) adopt(digest, ip string) bool {
	a := ns.a
	if !ns.failover || !grantTokenRe.MatchString(digest) || a.slotMode() {
		// SECURITY: Dev-Orchestrator slot sessions are not moved (their places are per replica); they sign in again.
		return false
	}
	ctx, cancel := ns.s.ctx()
	defer cancel()
	cur, err := ns.s.c.Get(ctx, ns.s.nsTokKey(digest)).Result()
	if err != nil {
		return false // no record (an unknown token) or Redis down: 401 as before (CWE-636)
	}
	i := strings.IndexByte(cur, '.')
	if i != 16 || !relayReplicaRe.MatchString(cur[:16]) || !peerIDRe.MatchString(cur[17:]) {
		return false
	}
	old, peer := cur[:16], cur[17:]
	if old == ns.rl.id {
		return false // a record naming this replica that it no longer holds (pruned): sign in again
	}
	if _, err := ns.s.c.Ping(ctx).Result(); err != nil || ns.holderLive(ctx, old) {
		return false // the holder is alive, or Redis is unavailable: forwarding (or 401) handles it
	}
	val, err := ns.s.c.Get(ctx, ns.s.nsSnapKey(digest)).Result()
	if err != nil {
		return false
	}
	var snap nodeSnap
	// SECURITY: the record must be sealed for this digest and name the same peer (CWE-345); the peer id must be the
	// hash of the public key, as at sign-in (CWE-287).
	if !ns.unseal("nsnap", digest, val, &snap) || snap.V != 1 || snap.Peer != peer || len(snap.Caps) == 0 {
		ns.rl.logOnce("nssnapbad", "node sessions: a session record failed its check; the node signs in again")
		return false
	}
	pub, err := hex.DecodeString(snap.Pub)
	if err != nil || len(pub) != 32 || sha256Hex(pub)[:40] != peer {
		ns.rl.logOnce("nssnapbad", "node sessions: a session record failed its check; the node signs in again")
		return false
	}
	var caps Map
	if json.Unmarshal(snap.Caps, &caps) != nil || caps == nil {
		return false
	}
	// SECURITY: the same admission limits as a sign-in (CWE-284, CWE-770): the peer allow-list, the session cap and
	// the open-enrollment cap.
	a.mu.Lock()
	if a.allowed != nil && !a.allowed[peer] {
		a.mu.Unlock()
		return false
	}
	_, known := a.peers[peer]
	if !known && len(a.peers) >= maxAttachedPeers {
		a.mu.Unlock()
		return false
	}
	if snap.Open && !known {
		n := 0
		for _, p := range a.peers {
			if p.open {
				n++
			}
		}
		if n >= a.g.Cfg.NodeOpenMax {
			a.mu.Unlock()
			return false
		}
	}
	a.mu.Unlock()
	ok, err := nsClaimLua.Run(ctx, ns.s.c, []string{ns.s.nsTokKey(digest)}, cur, ns.rl.id+"."+peer,
		nodeSessionTTL.Milliseconds()).Int()
	if err != nil || ok != 1 {
		return false // SECURITY: another replica claimed it first (CWE-362); the caller forwards to it
	}
	a.mu.Lock()
	p := &attachedPeer{peerID: peer, pub: pub, tokenHash: digest, loaded: map[string]string{},
		results: map[string]chan Map{}, jobs: map[string]*attachJob{}, lastSeen: a.now(), lastContact: a.now(),
		open: snap.Open, addr: ip, wake: make(chan struct{}, 1)}
	if old := a.peers[peer]; old != nil {
		// An older session of this node on this replica (it signed in here before): its jobs and queue carry over,
		// as on a re-authentication.
		delete(a.sessions, old.tokenHash)
		p.queue, p.results, p.jobs, p.node = old.queue, old.results, old.jobs, old.node
		p.runs, p.probes, p.probe = old.runs, old.probes, old.probe
	}
	a.peers[peer] = p
	a.sessions[digest] = p
	a.mu.Unlock()
	if e := a.applyCaps(p, caps); e != nil {
		// SECURITY: a record this replica's checks refuse is not served (fail closed, CWE-636): drop the session,
		// so the node signs in again and is checked from the start.
		a.unroute(peer) // while the session is still listed (unroute finds the entry through it)
		a.mu.Lock()
		if a.sessions[digest] == p {
			delete(a.sessions, digest)
			delete(a.peers, peer)
		}
		a.mu.Unlock()
		ns.forget(digest)
		return false
	}
	ns.mu.Lock()
	ns.touched[digest] = time.Now()
	ns.mu.Unlock()
	// NIST AU-2: a session moving between replicas is logged (peer and replica ids only).
	log.Printf("node sessions: took over peer %s from stopped replica %s", peer, old)
	return true
}

// dropTakenOver forgets the local sessions whose Redis record now names another replica: this replica was silent long
// enough for a takeover (a long pause, a network split from Redis). Without it both replicas would serve the node and
// split its events. SECURITY: the shared record decides who holds a session (CWE-362); the jobs of a dropped session
// fail here, as on a crash.
func (ns *nodeSessions) dropTakenOver() {
	a := ns.a
	a.mu.Lock()
	digests := make([]string, 0, len(a.sessions))
	for d := range a.sessions {
		digests = append(digests, d)
	}
	a.mu.Unlock()
	if len(digests) == 0 {
		return
	}
	ctx, cancel := ns.s.ctx()
	defer cancel()
	keys := make([]string, len(digests))
	for i, d := range digests {
		keys[i] = ns.s.nsTokKey(d)
	}
	vals, err := ns.s.c.MGet(ctx, keys...).Result()
	if err != nil {
		return
	}
	for i, v := range vals {
		s, ok := v.(string)
		if !ok || strings.HasPrefix(s, ns.rl.id+".") {
			continue // still ours (or no record: it expired; the session stays local as without Redis)
		}
		a.mu.Lock()
		p := a.sessions[digests[i]]
		peer := ""
		if p != nil && a.peers[p.peerID] == p {
			peer = p.peerID
		}
		a.mu.Unlock()
		if peer != "" {
			a.unroute(peer) // while the session is still listed
		}
		a.mu.Lock()
		if p != nil && a.sessions[digests[i]] == p {
			delete(a.sessions, digests[i])
			if a.peers[p.peerID] == p {
				delete(a.peers, p.peerID)
			}
		}
		a.mu.Unlock()
		if peer != "" {
			// NIST AU-2: peer id only.
			log.Printf("node sessions: peer %s was taken over by another replica while this one was silent; dropped here", peer)
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------
// 2a. Holder side: hand queued commands to the node, pass events and results on.

// nsPullLua takes up to ARGV[1] of the oldest entries of a list (LPUSH order: the oldest are at the right end).
var nsPullLua = redis.NewScript(`
local n = tonumber(ARGV[1])
local v = redis.call('LRANGE', KEYS[1], -n, -1)
if #v > 0 then
  redis.call('LTRIM', KEYS[1], 0, -(#v) - 1)
end
return v
`)

// pullCommands moves the commands other replicas queued for p into its local queue (called by heartbeat, outside
// a.mu). Best effort: on a Redis error the commands wait for the next heartbeat.
func (ns *nodeSessions) pullCommands(p *attachedPeer) {
	a := ns.a
	a.mu.Lock()
	room := min(maxQueuedCommands-len(p.queue), commandsPerHeartbeat)
	peer := p.peerID
	a.mu.Unlock()
	if room <= 0 || !peerIDRe.MatchString(peer) {
		return
	}
	ctx, cancel := ns.s.ctx()
	defer cancel()
	vals, err := nsPullLua.Run(ctx, ns.s.c, []string{ns.s.nsCmdqKey(peer)}, room).StringSlice()
	if err != nil {
		if !errors.Is(err, redis.Nil) {
			ns.rl.logOnce("nspull", "node sessions: reading queued commands failed (%s)", sanitizeRedisErr(err))
		}
		return
	}
	var take []Map
	for i := len(vals) - 1; i >= 0; i-- { // oldest first
		var q nsQueued
		// SECURITY: only a command sealed for this peer is handed out (CWE-345); a stale one is dropped (CWE-294).
		if !ns.unseal("ncmdq", peer, vals[i], &q) || q.V != 1 || q.Peer != peer || !nsJobRe.MatchString(q.CID) ||
			(q.Job != "" && !nsJobRe.MatchString(q.Job)) || q.Env == nil || q.Env["command_id"] != q.CID {
			ns.rl.logOnce("nscmdbad", "node sessions: dropped a queued command that failed its check")
			continue
		}
		if age := time.Since(time.UnixMilli(q.At)); age > commandTTLSec*time.Second || age < -relayRequestMaxAge {
			continue
		}
		if q.Job != "" {
			// A job its replica gave up on (record deleted or expired) is not started.
			if n, err := ns.s.c.Exists(ctx, ns.s.nsJobKey(q.Job)).Result(); err != nil || n != 1 {
				continue
			}
		}
		take = append(take, q.Env)
	}
	if len(take) == 0 {
		return
	}
	a.mu.Lock()
	p.queue = append(p.queue, take...)
	a.mu.Unlock()
}

// jobRecord reads and checks a home-less job's record by job or command id. It returns (nil, nil) when there is
// none (an unknown or finished job) and an error when Redis is unavailable.
func (ns *nodeSessions) jobRecord(byCmd bool, id string) (*nsJobRec, error) {
	if !nsJobRe.MatchString(id) {
		return nil, nil
	}
	key := ns.s.nsJobKey(id)
	if byCmd {
		key = ns.s.nsCmdKey(id)
	}
	ctx, cancel := ns.s.ctx()
	defer cancel()
	val, err := ns.s.c.Get(ctx, key).Result()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec nsJobRec
	if !ns.unseal("njob", key, val, &rec) || rec.V != 1 || !nsJobRe.MatchString(rec.Job) || !nsJobRe.MatchString(rec.CID) ||
		!peerIDRe.MatchString(rec.Peer) || !relayReplicaRe.MatchString(rec.From) {
		ns.rl.logOnce("nsjobbad", "node sessions: a job record failed its check")
		return nil, nil
	}
	if (byCmd && rec.CID != id) || (!byCmd && rec.Job != id) {
		return nil, nil
	}
	return &rec, nil
}

// pass appends one record to the dispatching replica's event stream.
func (ns *nodeSessions) pass(rec *nsJobRec, kind string, seq int64, d []byte) error {
	raw, err := json.Marshal(nsEvent{V: 1, Job: rec.Job, Kind: kind, Seq: seq, D: d})
	if err != nil {
		return err
	}
	key := ns.s.nsJevKey(rec.From)
	ctx, cancel := ns.s.ctx()
	defer cancel()
	pipe := ns.s.c.Pipeline()
	pipe.XAdd(ctx, &redis.XAddArgs{Stream: key, MaxLen: jevMaxLen, Approx: true,
		Values: map[string]any{"v": ns.seal("njev", rec.From, raw)}})
	pipe.PExpire(ctx, key, jevTTL)
	_, err = pipe.Exec(ctx)
	return err
}

// routeEvent passes a job event of peer on to the job's replica. An unknown job is dropped (200, as for a local job
// that ended). SECURITY: only a job dispatched to this very peer is accepted (CWE-639).
func (ns *nodeSessions) routeEvent(peer, job string, seq int64, ev Map) *apiErr {
	rec, err := ns.jobRecord(false, job)
	if err != nil {
		e := newErr(503, "gateway busy", "unavailable") // SECURITY: fail closed; the node sends it again (CWE-636)
		e.retry = 1
		return e
	}
	if rec == nil {
		return nil
	}
	if rec.Peer != peer {
		ns.rl.logOnce("nsjobpeer", "node sessions: a node sent an event for a job of another node; dropped")
		return nil
	}
	d, err := json.Marshal(ev)
	if err != nil {
		return newErr(400, "invalid event", "invalid_request")
	}
	if err := ns.pass(rec, "ev", seq, d); err != nil {
		e := newErr(503, "gateway busy", "unavailable")
		e.retry = 1
		return e
	}
	return nil
}

// routeResult passes a command result of peer on to the job's replica (unknown commands are dropped).
// SECURITY: only a command sent to this very peer is accepted (CWE-639).
func (ns *nodeSessions) routeResult(peer, cid string, b Map) *apiErr {
	rec, err := ns.jobRecord(true, cid)
	if err != nil {
		e := newErr(503, "gateway busy", "unavailable")
		e.retry = 1
		return e
	}
	if rec == nil || rec.Peer != peer {
		return nil
	}
	// Only what the dispatcher reads crosses: ok and the error code (CWE-200, CWE-770).
	out := Map{"ok": b["ok"] == true}
	if e, _ := b["error"].(Map); e != nil {
		if c, _ := e["code"].(string); c != "" && len(c) <= 64 {
			out["error"] = Map{"code": c}
		}
	}
	if rec.Kind == nsKindEmbed && out["ok"] == true {
		// The vectors are the whole answer of this job. Their size is bounded by the command_result body limit;
		// the dispatching replica checks every field (readEmbedAnswer).
		out["embed"] = b["embed"]
	}
	d, _ := json.Marshal(out)
	if err := ns.pass(rec, "res", 0, d); err != nil {
		e := newErr(503, "gateway busy", "unavailable")
		e.retry = 1
		return e
	}
	return nil
}

// wakeLoop wakes a held heartbeat of a local peer when another replica queued a command for it. A forged message
// only causes one extra queue read (the queue's entries are sealed), so the message itself carries no MAC.
func (ns *nodeSessions) wakeLoop() {
	ctx, cancel := ns.rl.runCtx()
	defer cancel()
	for !ns.rl.stopped() {
		sub := ns.s.c.Subscribe(ctx, ns.s.nsWakeChan())
		ch := sub.Channel()
	read:
		for {
			select {
			case <-ns.rl.g.stop:
				_ = sub.Close()
				return
			case m, ok := <-ch:
				if !ok {
					break read
				}
				peer := m.Payload
				if !peerIDRe.MatchString(peer) {
					continue
				}
				ns.a.mu.Lock()
				if p := ns.a.peers[peer]; p != nil {
					wakePeer(p)
				}
				ns.a.mu.Unlock()
			}
		}
		_ = sub.Close()
		select {
		case <-ns.rl.g.stop:
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------
// 2b. Dispatching side: queue the command, read the events.

// jevLoop reads this replica's event stream and hands each record to its job.
func (ns *nodeSessions) jevLoop() {
	ctx, cancel := ns.rl.runCtx()
	defer cancel()
	key := ns.s.nsJevKey(ns.rl.id)
	last := "0-0" // the replica id is new each start, so its stream starts empty
	for !ns.rl.stopped() {
		res, err := ns.s.c.XRead(ctx, &redis.XReadArgs{Streams: []string{key, last}, Count: 256, Block: jevBlock}).Result()
		if err != nil {
			if errors.Is(err, redis.Nil) {
				continue
			}
			if ns.rl.stopped() {
				return
			}
			ns.rl.logOnce("nsjev", "node sessions: reading job events failed (%s)", sanitizeRedisErr(err))
			select {
			case <-ns.rl.g.stop:
				return
			case <-time.After(500 * time.Millisecond):
			}
			continue
		}
		for _, st := range res {
			for _, m := range st.Messages {
				last = m.ID
				if v, ok := m.Values["v"].(string); ok {
					if len(v) > jevLargeBytes {
						// SECURITY: vectors are large; Redis keeps them only until they are read (CWE-770).
						_ = ns.s.c.XDel(ctx, key, m.ID).Err()
					}
					ns.deliver(v)
				}
			}
		}
	}
}

// deliver checks one event record and hands it to its job.
func (ns *nodeSessions) deliver(val string) {
	var ev nsEvent
	// SECURITY: only a record sealed for this replica is read (CWE-345).
	if !ns.unseal("njev", ns.rl.id, val, &ev) || ev.V != 1 || !nsJobRe.MatchString(ev.Job) {
		ns.rl.logOnce("nsjevbad", "node sessions: dropped a job event that failed its check")
		return
	}
	ns.mu.Lock()
	rj := ns.jobs[ev.Job]
	ns.mu.Unlock()
	if rj == nil {
		return // a job that ended
	}
	var d Map
	if json.Unmarshal(ev.D, &d) != nil || d == nil {
		return
	}
	rj.last.Store(time.Now().UnixMilli())
	switch ev.Kind {
	case "res":
		select {
		case rj.res <- d:
		default:
		}
	case "ev":
		// Copies of a numbered event are dropped (event_seq_v1). Only this loop touches lastSeq of a home-less job.
		if ev.Seq > 0 {
			if ev.Seq <= rj.job.lastSeq {
				return
			}
			rj.job.lastSeq = ev.Seq
		}
		select {
		case rj.job.events <- d:
		default:
			rj.job.overflow.Store(true) // SECURITY: bounded buffer (CWE-770); the job fails instead
		}
	}
}

// queueCommand seals a signed envelope for peer and puts it on its queue, then wakes its holder. It reports false
// when the queue is full or Redis is unavailable.
func (ns *nodeSessions) queueCommand(ctx context.Context, peer, job, cid string, env Map) bool {
	raw, err := json.Marshal(nsQueued{V: 1, Peer: peer, Job: job, CID: cid, At: time.Now().UnixMilli(), Env: env})
	if err != nil {
		return false
	}
	pctx, pcancel := context.WithTimeout(ctx, 2*time.Second)
	defer pcancel()
	pushed, err := relayPushLua.Run(pctx, ns.s.c, []string{ns.s.nsCmdqKey(peer)}, ns.seal("ncmdq", peer, raw),
		maxQueuedCommands, (commandTTLSec * time.Second).Milliseconds()).Int()
	if err != nil || pushed == 0 {
		return false
	}
	_ = ns.s.c.Publish(pctx, ns.s.nsWakeChan(), peer).Err()
	return true
}

// dispatchRemote runs a chat on the relayed node n without its holder in the path: this replica signs the command,
// queues it in Redis and reads the job's events from its own stream. It answers like nodeAttach.dispatchOrigin.
func (ns *nodeSessions) dispatchRemote(ctx context.Context, n *Node, body Map, origin string) (*http.Response, error) {
	a := ns.a
	if !nodeServesOrigin(n, origin) {
		return errResponse(503, "node does not serve this origin"), nil // SECURITY: as dispatchOrigin (CWE-636)
	}
	peer := n.attachPeer
	if !peerIDRe.MatchString(peer) || !a.approved(peer) {
		return errResponse(503, "node not approved"), nil // SECURITY: defense in depth (CWE-284)
	}
	model, _ := body["model"].(string)
	stream, _ := body["stream"].(bool)
	digest := ns.rl.remoteDigest(peer, model)
	if digest == "" {
		return errResponse(503, "model not loaded on node"), nil
	}
	// SECURITY: digest pinning, as dispatchOrigin (CWE-494).
	if pin, listed := a.g.Reg.catalog.PinnedDigest(model); !listed || (pin != "" && normDigest(digest) != pin) {
		return errResponse(503, "model digest not allowed"), nil
	}
	timeout := time.Duration(a.g.Cfg.NodeTimeoutSec * float64(time.Second))
	offline := time.Duration(a.g.Cfg.HeartbeatTimeoutSec * float64(time.Second))
	jobID, cid := randHex(8), randHex(8)
	run, msgs := buildRun(ctx, body, origin, digest, jobID)
	rj := &remoteJob{job: &attachJob{events: make(chan Map, maxJobEvents)}, res: make(chan Map, 1)}
	// NSR-33e: a paid job asks a co-signing node for its signature, as dispatchOrigin does; the key comes from the
	// MAC-checked advert and is bound to the peer id (shared_relay.go validAdvert).
	if nonce, _ := body[payAttestBodyKey].(string); payAttestNonceRe.MatchString(nonce) {
		if pub := ns.rl.remoteAttestKey(peer); pub != nil {
			run["attest_nonce"] = nonce
			rj.job.attest = &jobAttest{nonce: nonce, jobID: jobID, digest: digest, peerID: peer, pub: pub}
		}
	}
	env := a.sign(Map{"command_id": cid, "type": "run_inference", "run_inference": run})
	ns.mu.Lock()
	if len(ns.jobs) >= remoteJobsMax {
		ns.mu.Unlock()
		return busyResponse("relay busy"), nil // SECURITY: bounded home-less jobs (CWE-770)
	}
	ns.jobs[jobID] = rj
	ns.mu.Unlock()
	rj.last.Store(time.Now().UnixMilli())

	rec, _ := json.Marshal(nsJobRec{V: 1, Job: jobID, CID: cid, Peer: peer, From: ns.rl.id})
	ttl := timeout + offline + time.Minute
	sctx, scancel := context.WithTimeout(ctx, 2*time.Second)
	pipe := ns.s.c.TxPipeline()
	pipe.Set(sctx, ns.s.nsJobKey(jobID), ns.seal("njob", ns.s.nsJobKey(jobID), rec), ttl)
	pipe.Set(sctx, ns.s.nsCmdKey(cid), ns.seal("njob", ns.s.nsCmdKey(cid), rec), ttl)
	_, err := pipe.Exec(sctx)
	scancel()
	cleanup := func(completed bool) {
		ns.mu.Lock()
		delete(ns.jobs, jobID)
		ns.mu.Unlock()
		dctx, dcancel := ns.s.ctx()
		_ = ns.s.c.Del(dctx, ns.s.nsJobKey(jobID), ns.s.nsCmdKey(cid)).Err()
		dcancel()
		if !completed {
			// Best effort, as finish: the node cancels the job; if the queue is full it ends by its own timeout.
			ccid := randHex(8)
			cenv := a.sign(Map{"command_id": ccid, "type": "cancel_job", "cancel_job": Map{"job_id": jobID}})
			_ = ns.queueCommand(context.Background(), peer, "", ccid, cenv)
		}
	}
	if err != nil {
		cleanup(true)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return errResponse(503, "replica relay unavailable"), nil // SECURITY: fail closed (CWE-636)
	}
	sent := time.Now()
	if !ns.queueCommand(ctx, peer, jobID, cid, env) {
		cleanup(true)
		return busyResponse("node busy"), nil
	}
	// alive: the job's records keep coming, or a replica holds the node (its advert here, or its session here).
	alive := func() bool {
		if time.Since(time.UnixMilli(rj.last.Load())) <= offline {
			return true
		}
		return ns.rl.remotePresent(peer) || a.alive(peer, offline)
	}
	timer := time.NewTimer(min(timeout, offline))
	defer timer.Stop()
	check := time.NewTicker(time.Second)
	defer check.Stop()
ack:
	for {
		select {
		case res := <-rj.res:
			if ok, _ := res["ok"].(bool); !ok {
				code := "error"
				if e, _ := res["error"].(Map); e != nil {
					if c, _ := e["code"].(string); c != "" && len(c) <= 64 {
						code = c
					}
				}
				cleanup(true) // the node refused it: nothing to cancel
				if capacityCodes[code] {
					return busyResponse("node rejected job: " + code), nil
				}
				return errResponse(503, "node rejected job: "+code), nil
			}
			break ack
		case <-ctx.Done():
			cleanup(false)
			return nil, ctx.Err()
		case <-timer.C:
			cleanup(false)
			return errResponse(503, "node timeout"), nil
		case <-check.C:
			if !alive() {
				cleanup(false)
				return errResponse(503, "node offline"), nil
			}
		}
	}
	acked := time.Now()
	return a.answer(ctx, rj.job, model, stream, promptTokensOf(msgs, body), a.now().Add(timeout), alive, cleanup, sent, acked)
}
