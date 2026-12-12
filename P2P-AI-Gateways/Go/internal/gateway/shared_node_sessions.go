// shared_node_sessions.go -- gateway replicas phase 2, option C step 1 (docs/features/gateway-replicas.md section
// 3.2; P2P-AI PRC-A-06 / PRC-B-01, 2026-12-12): with GATEWAY_NODE_SESSIONS=shared, any replica answers any node
// call, so the node port can sit behind a plain round-robin load balancer (no source-IP affinity).
//
// Purpose: an attached node's session lives on one replica, its home (node_attach.go: the pending hello, the session
// token, the command queue and the channels of its running jobs). The replica relay (shared_relay.go) already lets a
// user request on any replica reach that node. What still broke was the node side: a hello on replica A and the auth
// on replica B ("no pending hello"), or a heartbeat on B for a session that lives on A (401, re-authentication over
// and over). This file records in Redis which replica holds each pending hello and each session, and forwards a node
// call that lands on another replica to that holder through Redis, the same way the relay forwards jobs:
//
//	node --> B  /v1/node/heartbeat (session token T)
//	B: Redis P:nsess:tok:<sha256(T)> = "<A>.<peer>", A alive (P:nsess:live:<A>)
//	B --(signed node call: method, path, client IP, sha256(T), body)--> Redis list P:nsess:q:<A>
//	A runs the call with its normal handler (session lookup by the digest), answers with signed records
//	  (acc, head, data, ka, end) on P:relay:out:<B>; B writes them to the node.
//
// A replica that stops (crash, rollout) stops refreshing P:nsess:live:<id>; within relayAdvertTTL the other replicas
// stop forwarding to it and answer the node's next call with 401, so the node signs in again on whichever replica it
// reaches, which becomes its new home. Jobs that were running on the stopped replica fail, as before (the design's
// "in-flight jobs on that replica fail and can be retried"). With GATEWAY_NODE_SESSIONS=failover (option C step 2,
// PRC-B-01a, shared_node_failover.go) the next replica the node reaches takes the session over from a sealed record
// instead, and relayed chat jobs use a command queue and event stream in Redis, so they survive the holder.
//
// Redis layout (P = GATEWAY_REDIS_PREFIX; replica ids 16 hex, peer ids 40 hex, digests 64 hex, all checked before they
// become part of a key name, CWE-74):
//
//	P:nsess:hello:<peer>   STRING  replica id that issued the pending hello, PX pendingHelloTTL
//	P:nsess:tok:<digest>   STRING  "<replica>.<peer>" of a live session, PX nodeSessionTTL (refreshed on contact)
//	P:nsess:live:<replica> STRING  "1", PX relayAdvertTTL, refreshed every relaySyncInterval
//	P:nsess:q:<replica>    LIST    "<mac hex>.<node call JSON>" waiting for that replica (capped, PX relayQueueTTL)
//	P:nsess:seen:<job>     STRING  "1": the holder took this call (SET NX, a forwarded call runs once)
//
// Trust boundaries: the node is untrusted (everything it sends is checked again by the holder's normal handler).
// Redis is a trusted store, but every forwarded call carries an HMAC-SHA256 with the relay key (derived from the
// deployment's node signing seed), bound to its purpose and its destination replica, so a party that can write to
// Redis but does not hold GATEWAY_NODE_KEY_FILE cannot make a replica run a node call.
//
// Security controls:
//   - CWE-256 / CWE-522: no session token and no workspace grant token is ever written to Redis: the forwarding
//     replica sends their SHA-256 digests, which is how the holder already looks them up. The enrollment token is
//     only read by hello, which is never forwarded.
//   - CWE-345 / NIST SC-8: HMAC-SHA256 over each forwarded call (purpose "ncall", destination replica) and each
//     answer record (shared_relay.go relayWriter), checked in constant time.
//   - CWE-294: a forwarded call runs at most once (P:nsess:seen:<job> SET NX) and only within relayRequestMaxAge.
//   - CWE-20: method, path (fixed allow-list), query, client IP, digests and the few forwarded headers are checked
//     again on the holder; response headers that cross back are a fixed allow-list without CR/LF (CWE-113).
//   - CWE-307 / NIST SC-5: the per-IP lockout and rate limits run on both replicas with the node's own address.
//   - CWE-770: capped queue, body size (the relay's request cap), calls in flight (the relay's slots), TTL on every key.
//   - CWE-636: Redis unavailable means no forwarding; the receiving replica answers from its own state (401 for a
//     session it does not hold, so the node signs in again there). There is no unauthenticated fallback.
//   - CWE-532: bodies, tokens and digests are never logged; log lines name replicas and fixed words only.
//
// Dependencies: Go standard library and github.com/redis/go-redis/v9 (shared.go).
package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// nodeSessionTTL is how long a session record lives in Redis without contact. The holder refreshes it at most every
// nodeSessionTouch; it is the session's lifetime as far as other replicas are concerned (prunePeersLocked forgets the
// session after ten heartbeat timeouts of silence on the holder anyway).
const (
	nodeSessionTTL   = 30 * time.Minute
	nodeSessionTouch = time.Minute
)

var (
	// nodeCallPathRe is the allow-list of node calls that may be forwarded: everything that needs a session or a
	// pending hello. hello, health, identity, probe and the discovery advert are always answered locally.
	nodeCallPathRe = regexp.MustCompile(`^/v1/node/(auth|capabilities|heartbeat|events|command_result|model_call|foreman_report|foreman_test|files|files/[0-9a-f]{32})$`)
	// nodeCallQueryRe bounds the forwarded query (only fetchFile's "os" parameter exists today).
	nodeCallQueryRe = regexp.MustCompile(`^[A-Za-z0-9=&_.-]{0,256}$`)
	// nodeCallDigestRe is a SHA-256 digest in lower-case hex, or empty.
	nodeCallDigestRe = regexp.MustCompile(`^([0-9a-f]{64})?$`)
	// nodeCallHeaders are the request headers a node call may carry across (all non-secret: the grant token is
	// replaced by its digest).
	nodeCallHeaders = []string{"Content-Type", "X-Content-SHA256", "X-P2P-Path", "X-Request-Id"}
	// nodeCallRespHeaders are the response headers that cross back to the node.
	nodeCallRespHeaders = []string{"Content-Type", "Cache-Control", "Retry-After", "Content-Disposition", "ETag",
		"X-Content-SHA256", "X-Content-Type-Options"}
)

// fwdAuthKey marks a request that a holder runs for another replica; its value carries the digests that replace the
// session and grant tokens.
type fwdAuthKey struct{}

type fwdAuth struct {
	session string // sha256(session token) hex, or ""
	grant   string // sha256(X-P2P-Grant) hex, or ""
}

func forwardedAuth(r *http.Request) *fwdAuth {
	f, _ := r.Context().Value(fwdAuthKey{}).(*fwdAuth)
	return f
}

// sessionDigest returns sha256(session token) of a node request: from the bearer token, or from the forwarded call.
func sessionDigest(r *http.Request) string {
	if f := forwardedAuth(r); f != nil {
		return f.session
	}
	tok := bearer(r)
	if tok == "" {
		return ""
	}
	return sha256Hex([]byte(tok))
}

// grantDigest returns sha256 of the request's workspace grant token (X-P2P-Grant), and whether it is well formed.
func grantDigest(r *http.Request) (string, bool) {
	if f := forwardedAuth(r); f != nil {
		return f.grant, f.grant != ""
	}
	tok := r.Header.Get("X-P2P-Grant")
	if !grantTokenRe.MatchString(tok) {
		return "", false
	}
	return sha256Hex([]byte(tok)), true
}

// nodeCallReq is one forwarded node call.
type nodeCallReq struct {
	V       int               `json:"v"`
	Job     string            `json:"job"`
	From    string            `json:"from"`
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Query   string            `json:"query,omitempty"`
	IP      string            `json:"ip"`
	Session string            `json:"session,omitempty"`
	Grant   string            `json:"grant,omitempty"`
	Header  map[string]string `json:"header,omitempty"`
	At      int64             `json:"at"` // caller clock, unix ms
	Body    []byte            `json:"body,omitempty"`
}

// nodeCallHead is the head record of a forwarded call's answer.
type nodeCallHead struct {
	Status int               `json:"status"`
	Header map[string]string `json:"header,omitempty"`
}

// nodeSessions is the shared-session layer of one replica (nil unless GATEWAY_NODE_SESSIONS=shared).
type nodeSessions struct {
	rl *replicaRelay
	s  *SharedState
	a  *nodeAttach

	mu      sync.Mutex
	touched map[string]time.Time // digest -> last refresh of its Redis record (bounded by the peers cap)
	started bool

	// failover is GATEWAY_NODE_SESSIONS=failover (PRC-B-01a, shared_node_failover.go). Set once before start.
	failover bool
	// jobs are the home-less chat jobs this replica dispatched (job id -> job), read by jevLoop. Guarded by mu.
	jobs map[string]*remoteJob
}

func (s *SharedState) nsHelloKey(peer string) string { return s.prefix + ":nsess:hello:" + peer }
func (s *SharedState) nsTokKey(digest string) string { return s.prefix + ":nsess:tok:" + digest }
func (s *SharedState) nsLiveKey(rep string) string   { return s.prefix + ":nsess:live:" + rep }
func (s *SharedState) nsQueueKey(rep string) string  { return s.prefix + ":nsess:q:" + rep }
func (s *SharedState) nsSeenKey(job string) string   { return s.prefix + ":nsess:seen:" + job }

func newNodeSessions(rl *replicaRelay, a *nodeAttach) *nodeSessions {
	return &nodeSessions{rl: rl, s: rl.s, a: a, touched: map[string]time.Time{}, jobs: map[string]*remoteJob{}}
}

// start runs the liveness and queue loops. Safe to call more than once.
func (ns *nodeSessions) start() {
	ns.mu.Lock()
	if ns.started {
		ns.mu.Unlock()
		return
	}
	ns.started = true
	ns.mu.Unlock()
	ns.markLive()
	go ns.liveLoop()
	go ns.queueLoop()
	if ns.failover {
		ns.startFailover() // shared_node_failover.go
		log.Printf("node sessions: shared through Redis with failover (replica %s)", ns.rl.id)
		return
	}
	log.Printf("node sessions: shared through Redis (replica %s)", ns.rl.id)
}

// ---------------------------------------------------------------------------------------------------------------
// Records: pending hellos, sessions, liveness.

// noteHello records that this replica holds peer's pending hello (best effort: on a Redis error the auth must come
// back to this replica, as without shared sessions).
func (ns *nodeSessions) noteHello(peer string) {
	if !peerIDRe.MatchString(peer) {
		return
	}
	ctx, cancel := ns.s.ctx()
	defer cancel()
	if err := ns.s.c.Set(ctx, ns.s.nsHelloKey(peer), ns.rl.id, pendingHelloTTL).Err(); err != nil {
		ns.rl.logOnce("nshello", "node sessions: recording a hello failed (%s)", sanitizeRedisErr(err))
	}
}

// noteSession records a new session (digest -> this replica and peer) and drops the record of the session it
// replaced. Only the digest is stored (CWE-256).
func (ns *nodeSessions) noteSession(digest, oldDigest, peer string) {
	if !grantTokenRe.MatchString(digest) || !peerIDRe.MatchString(peer) {
		return
	}
	ctx, cancel := ns.s.ctx()
	defer cancel()
	pipe := ns.s.c.TxPipeline()
	pipe.Set(ctx, ns.s.nsTokKey(digest), ns.rl.id+"."+peer, nodeSessionTTL)
	pipe.Del(ctx, ns.s.nsHelloKey(peer))
	if grantTokenRe.MatchString(oldDigest) && oldDigest != digest {
		pipe.Del(ctx, ns.s.nsTokKey(oldDigest), ns.s.nsSnapKey(oldDigest))
	}
	if _, err := pipe.Exec(ctx); err != nil {
		ns.rl.logOnce("nssess", "node sessions: recording a session failed (%s)", sanitizeRedisErr(err))
		return
	}
	ns.mu.Lock()
	ns.touched[digest] = time.Now()
	if oldDigest != "" {
		delete(ns.touched, oldDigest)
	}
	ns.mu.Unlock()
}

// touch refreshes a session record at most every nodeSessionTouch (contact from the node keeps it alive).
func (ns *nodeSessions) touch(digest string) {
	if !grantTokenRe.MatchString(digest) {
		return
	}
	ns.mu.Lock()
	last, ok := ns.touched[digest]
	if ok && time.Since(last) < nodeSessionTouch {
		ns.mu.Unlock()
		return
	}
	ns.touched[digest] = time.Now()
	ns.mu.Unlock()
	go func() {
		ctx, cancel := ns.s.ctx()
		defer cancel()
		_ = ns.s.c.PExpire(ctx, ns.s.nsTokKey(digest), nodeSessionTTL).Err()
		if ns.failover {
			_ = ns.s.c.PExpire(ctx, ns.s.nsSnapKey(digest), nodeSessionTTL).Err()
		}
	}()
}

// forget drops the records of sessions this replica no longer holds (best effort: they expire anyway).
func (ns *nodeSessions) forget(digests ...string) {
	var keys []string
	ns.mu.Lock()
	for _, d := range digests {
		if grantTokenRe.MatchString(d) {
			keys = append(keys, ns.s.nsTokKey(d), ns.s.nsSnapKey(d))
			delete(ns.touched, d)
		}
	}
	ns.mu.Unlock()
	if len(keys) == 0 {
		return
	}
	go func() {
		ctx, cancel := ns.s.ctx()
		defer cancel()
		_ = ns.s.c.Del(ctx, keys...).Err()
	}()
}

func (ns *nodeSessions) markLive() {
	ctx, cancel := ns.s.ctx()
	defer cancel()
	if ns.failover {
		// PRC-B-01a: a replica that was silent long enough to count as stopped may have lost sessions to a
		// takeover; it drops those before it serves them again (shared_node_failover.go dropTakenOver).
		if ttl, err := ns.s.c.PTTL(ctx, ns.s.nsLiveKey(ns.rl.id)).Result(); err == nil && ttl <= relayAdvertTTL-failoverSilence {
			ns.dropTakenOver()
		}
	}
	if err := ns.s.c.Set(ctx, ns.s.nsLiveKey(ns.rl.id), "1", relayAdvertTTL).Err(); err != nil {
		ns.rl.logOnce("nslive", "node sessions: liveness mark failed (%s)", sanitizeRedisErr(err))
	}
}

func (ns *nodeSessions) liveLoop() {
	t := time.NewTicker(relaySyncInterval)
	defer t.Stop()
	for {
		select {
		case <-ns.rl.g.stop:
			ctx, cancel := ns.s.ctx()
			_ = ns.s.c.Del(ctx, ns.s.nsLiveKey(ns.rl.id)).Err() // a clean stop hands its nodes over at once
			cancel()
			return
		case <-t.C:
			ns.markLive()
		}
	}
}

// holder returns the live replica that holds key's record ("" when none, it is this replica, or Redis is down).
func (ns *nodeSessions) holder(key string, withPeer bool) string {
	ctx, cancel := ns.s.ctx()
	defer cancel()
	v, err := ns.s.c.Get(ctx, key).Result()
	if err != nil {
		return ""
	}
	rep := v
	if withPeer {
		i := strings.IndexByte(v, '.')
		if i != 16 || !peerIDRe.MatchString(v[17:]) {
			return ""
		}
		rep = v[:16]
	}
	if !relayReplicaRe.MatchString(rep) || rep == ns.rl.id {
		return ""
	}
	if !ns.holderLive(ctx, rep) {
		return "" // SECURITY: a stopped holder: answer locally (401), so the node signs in again here (CWE-636)
	}
	return rep
}

// holderLive reports whether replica rep is alive. With failover (PRC-B-01a) a replica whose mark was not refreshed
// for failoverSilence also counts as stopped: its mark would only expire relayAdvertTTL after its last refresh, and a
// node whose holder crashed should not wait that long. The bound is three missed refreshes, so a replica that is only
// slow (one late refresh) keeps its sessions.
func (ns *nodeSessions) holderLive(ctx context.Context, rep string) bool {
	if !ns.failover {
		n, err := ns.s.c.Exists(ctx, ns.s.nsLiveKey(rep)).Result()
		return err == nil && n == 1
	}
	ttl, err := ns.s.c.PTTL(ctx, ns.s.nsLiveKey(rep)).Result()
	return err == nil && ttl > relayAdvertTTL-failoverSilence
}

// failoverSilence is how long a replica may miss its liveness refresh before failover treats it as stopped.
const failoverSilence = 3 * relaySyncInterval

// ---------------------------------------------------------------------------------------------------------------
// Receiving replica: decide, forward, relay the answer.

// maybeForward forwards r to the replica holding its pending hello or session, and reports whether it did (the
// answer is then written). It returns false for calls this replica answers itself.
func (ns *nodeSessions) maybeForward(w http.ResponseWriter, r *http.Request, ip string) bool {
	if forwardedAuth(r) != nil || !nodeCallPathRe.MatchString(r.URL.Path) || (r.Method != "GET" && r.Method != "POST") {
		return false
	}
	var body []byte
	if r.Method == "POST" {
		// SECURITY: bounded read (CWE-770); the body is put back for a local answer.
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, ns.rl.maxRequestBytes()-(64<<10)))
		if err != nil {
			sendErr(w, r, newErr(413, "request too large", "too_large"))
			return true
		}
		body = raw
		r.Body = io.NopCloser(bytes.NewReader(raw))
	}
	var home, session, grant string
	if r.URL.Path == "/v1/node/auth" {
		var b struct {
			PeerID string `json:"peer_id"`
		}
		if json.Unmarshal(body, &b) != nil || !peerIDRe.MatchString(b.PeerID) {
			return false
		}
		ns.a.mu.Lock()
		_, local := ns.a.pending[b.PeerID]
		ns.a.mu.Unlock()
		if local {
			return false
		}
		home = ns.holder(ns.s.nsHelloKey(b.PeerID), false)
	} else {
		session = sessionDigest(r)
		if session == "" {
			return false
		}
		ns.a.mu.Lock()
		_, local := ns.a.sessions[session]
		ns.a.mu.Unlock()
		if local {
			return false
		}
		home = ns.holder(ns.s.nsTokKey(session), true)
		if home == "" && ns.failover {
			// PRC-B-01a: the holder stopped; take the session over here from its sealed record, so the node goes on
			// without signing in again (shared_node_failover.go). Another replica may win the race: then forward.
			if ns.adopt(session, ip) {
				return false
			}
			home = ns.holder(ns.s.nsTokKey(session), true)
		}
		if g, ok := grantDigest(r); ok {
			grant = g
		}
	}
	if home == "" {
		return false
	}
	ns.forward(w, r, ip, home, session, grant, body)
	return true
}

// forward sends one node call to home and writes its answer.
func (ns *nodeSessions) forward(w http.ResponseWriter, r *http.Request, ip, home, session, grant string, body []byte) {
	rl := ns.rl
	select {
	case rl.callSlots <- struct{}{}:
	default:
		e := newErr(503, "gateway busy", "unavailable") // SECURITY: bounded forwarded calls (CWE-770)
		e.retry = 1
		sendErr(w, r, e)
		return
	}
	job := randHex(16)
	call := &relayCall{ch: make(chan relayRec, relayCallBuffer), overflow: make(chan struct{})}
	rl.mu.Lock()
	rl.calls[job] = call
	rl.mu.Unlock()
	defer func() {
		rl.mu.Lock()
		delete(rl.calls, job)
		rl.mu.Unlock()
		<-rl.callSlots
	}()
	hdr := map[string]string{}
	for _, h := range nodeCallHeaders {
		if v := r.Header.Get(h); v != "" && len(v) <= 1024 && !strings.ContainsAny(v, "\r\n") {
			hdr[h] = v
		}
	}
	req := nodeCallReq{V: 1, Job: job, From: rl.id, Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, IP: ip,
		Session: session, Grant: grant, Header: hdr, At: time.Now().UnixMilli(), Body: body}
	raw, err := json.Marshal(req)
	if err != nil || int64(len(raw)) > rl.maxRequestBytes() {
		sendErr(w, r, newErr(413, "request too large", "too_large"))
		return
	}
	val := rl.mac([]byte("ncall"), []byte(home), raw) + "." + string(raw)
	pctx, pcancel := context.WithTimeout(r.Context(), 2*time.Second)
	pushed, err := relayPushLua.Run(pctx, ns.s.c, []string{ns.s.nsQueueKey(home)}, val, relayQueueMax,
		relayQueueTTL.Milliseconds()).Int()
	pcancel()
	if err != nil || pushed == 0 {
		e := newErr(503, "gateway busy", "unavailable")
		e.retry = 1
		sendErr(w, r, e)
		return
	}
	rd := &relayReader{rl: rl, job: job, call: call}
	fail := func(msg string) {
		rl.sendStop(job)
		e := newErr(503, msg, "unavailable")
		e.retry = 1
		sendErr(w, r, e)
	}
	rec, err := rd.next(r.Context(), relayPickupTimeout)
	if err != nil || rec.typ != "acc" {
		fail("the node's gateway replica did not answer")
		return
	}
	var head nodeCallHead
	for {
		rec, err = rd.next(r.Context(), relayIdleTimeout)
		if err != nil {
			fail("the node's gateway replica stopped answering")
			return
		}
		if rec.typ == "ka" {
			continue
		}
		if rec.typ != "head" || json.Unmarshal(rec.d, &head) != nil || head.Status < 100 || head.Status > 599 {
			fail("replica relay protocol error")
			return
		}
		break
	}
	for _, h := range nodeCallRespHeaders {
		if v, ok := head.Header[h]; ok && len(v) <= 1024 && !strings.ContainsAny(v, "\r\n") {
			w.Header().Set(h, v) // SECURITY: fixed header names, no CR/LF (CWE-113)
		}
	}
	w.WriteHeader(head.Status)
	fl, _ := w.(http.Flusher)
	for {
		rec, err := rd.next(r.Context(), relayIdleTimeout)
		if err != nil {
			rl.sendStop(job)
			return // the status is out; the node sees a cut-off body and retries
		}
		switch rec.typ {
		case "ka":
		case "data":
			if _, err := w.Write(rec.d); err != nil {
				rl.sendStop(job)
				return
			}
			if fl != nil {
				fl.Flush()
			}
		case "end":
			return
		default:
			rl.sendStop(job)
			return
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Holder: take forwarded node calls and run them with the normal handler.

func (ns *nodeSessions) queueLoop() {
	rl := ns.rl
	ctx, cancel := rl.runCtx()
	defer cancel()
	key := ns.s.nsQueueKey(rl.id)
	for !rl.stopped() {
		res, err := ns.s.c.BRPop(ctx, 2*time.Second, key).Result()
		if err != nil {
			if errors.Is(err, redis.Nil) {
				continue
			}
			if rl.stopped() {
				return
			}
			rl.logOnce("nsbrpop", "node sessions: reading forwarded calls failed (%s)", sanitizeRedisErr(err))
			select {
			case <-rl.g.stop:
				return
			case <-time.After(500 * time.Millisecond):
			}
			continue
		}
		if len(res) == 2 {
			ns.take(res[1])
		}
	}
}

// take checks one forwarded call and starts it.
func (ns *nodeSessions) take(val string) {
	rl := ns.rl
	bad := func() { rl.logOnce("badncall", "node sessions: dropped a forwarded call that failed its check") }
	if len(val) < 66 || val[64] != '.' || int64(len(val)) > rl.maxRequestBytes()+65 {
		bad()
		return
	}
	mac, raw := val[:64], val[65:]
	// SECURITY: only a call signed for this replica runs (CWE-345).
	if !rl.macOK(mac, []byte("ncall"), []byte(rl.id), []byte(raw)) {
		bad()
		return
	}
	var req nodeCallReq
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.V != 1 || !relayJobRe.MatchString(req.Job) ||
		!relayReplicaRe.MatchString(req.From) || (req.Method != "GET" && req.Method != "POST") ||
		!nodeCallPathRe.MatchString(req.Path) || !nodeCallQueryRe.MatchString(req.Query) ||
		!nodeCallDigestRe.MatchString(req.Session) || !nodeCallDigestRe.MatchString(req.Grant) || len(req.Header) > len(nodeCallHeaders) {
		bad()
		return
	}
	if _, err := netip.ParseAddr(req.IP); err != nil {
		bad()
		return
	}
	for k, v := range req.Header {
		if !contains(nodeCallHeaders, k) || len(v) > 1024 || strings.ContainsAny(v, "\r\n") {
			bad()
			return
		}
	}
	age := time.Since(time.UnixMilli(req.At))
	if age > relayRequestMaxAge || age < -relayRequestMaxAge {
		return // SECURITY: stale (CWE-294); the node already got a 503 and retried
	}
	ctx, cancel := ns.s.ctx()
	first, err := ns.s.c.SetNX(ctx, ns.s.nsSeenKey(req.Job), "1", relaySeenTTL).Result()
	cancel()
	if err != nil || !first {
		return // SECURITY: a forwarded call runs at most once (CWE-294)
	}
	w := &relayWriter{rl: rl, to: req.From, job: req.Job}
	select {
	case rl.serveSlot <- struct{}{}:
	default:
		_ = w.put("acc", nil)
		head, _ := json.Marshal(nodeCallHead{Status: 503, Header: map[string]string{"Content-Type": "application/json", "Retry-After": "1"}})
		_ = w.put("head", head)
		_ = w.put("data", []byte(`{"error":{"message":"gateway busy","type":"unavailable"}}`))
		_ = w.end(relayEnd{})
		return
	}
	go func() {
		defer func() { <-rl.serveSlot }()
		ns.serve(&req, w)
	}()
}

// serve runs one forwarded call on this replica's node handler and streams the answer back.
func (ns *nodeSessions) serve(req *nodeCallReq, w *relayWriter) {
	rl := ns.rl
	if err := w.put("acc", nil); err != nil {
		return
	}
	timeout := time.Duration(rl.g.Cfg.NodeTimeoutSec*float64(time.Second)) + 30*time.Second
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	rl.mu.Lock()
	rl.serving[req.Job] = cancel // the caller's stop key cancels it (stopLoop)
	rl.mu.Unlock()
	defer func() {
		rl.mu.Lock()
		delete(rl.serving, req.Job)
		rl.mu.Unlock()
	}()
	kaStop := make(chan struct{})
	defer close(kaStop)
	go w.keepAlive(kaStop, cancel)
	ctx = context.WithValue(ctx, fwdAuthKey{}, &fwdAuth{session: req.Session, grant: req.Grant})
	target := req.Path
	if req.Query != "" {
		target += "?" + req.Query
	}
	hr, err := http.NewRequestWithContext(ctx, req.Method, "http://node.invalid"+target, bytes.NewReader(req.Body))
	if err != nil {
		_ = w.end(relayEnd{Status: 400, Error: "bad forwarded call"})
		return
	}
	hr.ContentLength = int64(len(req.Body))
	for k, v := range req.Header {
		hr.Header.Set(k, v)
	}
	// SECURITY: the node's own address, checked as an IP above, so lockout and rate limits apply to it here too
	// (CWE-307); no forwarding header is copied, so clientIP cannot be steered (CWE-348).
	hr.RemoteAddr = net.JoinHostPort(req.IP, "0")
	rw := &relayRespWriter{w: w, h: http.Header{}}
	ns.a.ServeHTTP(rw, hr)
	rw.finish()
}

// relayRespWriter is an http.ResponseWriter that sends the answer as relay records (head, data..., end).
type relayRespWriter struct {
	w      *relayWriter
	h      http.Header
	status int
	err    error
}

func (r *relayRespWriter) Header() http.Header { return r.h }

func (r *relayRespWriter) WriteHeader(code int) {
	if r.status != 0 {
		return
	}
	r.status = code
	hd := map[string]string{}
	for _, k := range nodeCallRespHeaders {
		if v := r.h.Get(k); v != "" {
			hd[k] = v
		}
	}
	raw, _ := json.Marshal(nodeCallHead{Status: code, Header: hd})
	r.err = r.w.put("head", raw)
}

func (r *relayRespWriter) Write(p []byte) (int, error) {
	if r.status == 0 {
		r.WriteHeader(200)
	}
	if r.err != nil {
		return 0, r.err
	}
	n := 0
	for len(p) > 0 {
		k := min(len(p), relayChunkBytes)
		if err := r.w.put("data", p[:k]); err != nil {
			r.err = err
			return n, err
		}
		n += k
		p = p[k:]
	}
	return n, nil
}

// Flush is a no-op: every Write is already sent as a record.
func (r *relayRespWriter) Flush() {}

func (r *relayRespWriter) finish() {
	if r.status == 0 {
		r.WriteHeader(200)
	}
	if r.err == nil {
		_ = r.w.end(relayEnd{})
	}
}
