package gateway

// shared_node_sessions_test.go -- shared node sessions (shared_node_sessions.go, GATEWAY_NODE_SESSIONS=shared,
// PRC-A-06 / PRC-B-01): two replicas, both with the node listener and the deployment's node key, one Redis
// (miniredis), and a round-robin "load balancer" in front of the two node ports (no source-IP affinity).
//
// Security coverage: hello on one replica and auth on the other works, and every later node call reaches the holder
// whichever replica it lands on; no session token is ever written to Redis, only its digest (CWE-256, CWE-522); a
// forged, misdirected or replayed forwarded call never runs (CWE-345, CWE-294); a holder that stopped is not
// forwarded to, and the node gets 401 so it signs in again (CWE-636); config refuses the switch without the relay.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

type sessPair struct {
	mr   *miniredis.Miniredis
	a, b *attachEnv
	lb   *httptest.Server
	hits [2]atomic.Int64
	f    *fakeNode
}

func newSessPair(t *testing.T) *sessPair {
	t.Helper()
	mr := miniredis.RunT(t)
	key := filepath.Join(t.TempDir(), "node.key")
	start := func() *attachEnv {
		e := setupAttach(t, func(c *Config) { c.NodeKeyFile = key })
		e.gw.Cfg.ReplicaRelay, e.gw.Cfg.NodeSessions = true, "shared" // after Validate: the test passes its own Redis client
		if err := e.gw.UseSharedState(sharedClient(t, mr)); err != nil {
			t.Fatal(err)
		}
		if e.gw.attach.ns == nil {
			t.Fatal("shared node sessions not set up")
		}
		e.gw.relay.start()
		return e
	}
	p := &sessPair{mr: mr, a: start(), b: start()}
	targets := []*url.URL{}
	for _, e := range []*attachEnv{p.a, p.b} {
		u, _ := url.Parse(e.node.URL)
		targets = append(targets, u)
	}
	var n atomic.Int64
	p.lb = httptest.NewServer(&httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			i := int(n.Add(1)-1) % 2 // strict round robin: hello on A, auth on B, capabilities on A, ...
			p.hits[i].Add(1)
			r.SetURL(targets[i])
		},
		FlushInterval: -1,
	})
	t.Cleanup(p.lb.Close)
	p.f = newFakeNode(t, p.a)
	p.f.url = p.lb.URL
	return p
}

func TestSharedNodeSessionsAnyReplicaServesTheNode(t *testing.T) {
	p := newSessPair(t)
	p.f.attach(enroll) // hello -> A, auth -> B (forwarded to A), capabilities -> A
	p.f.run()
	t.Cleanup(p.f.shutdown)
	waitFor(t, func() bool { return len(attachedNodes(p.a.gw)) == 1 }, "node routed on its home A")
	if p.hits[1].Load() == 0 {
		t.Fatal("the load balancer never used replica B")
	}
	// Heartbeats alternate between A and B: the session stays on A, no 401 loop (B forwards).
	time.Sleep(300 * time.Millisecond)
	p.a.gw.attach.mu.Lock()
	peer := p.a.gw.attach.peers[p.f.peer]
	p.a.gw.attach.mu.Unlock()
	if peer == nil || peer.tokenHash != sha256Hex([]byte(p.f.token)) {
		t.Fatal("the node re-authenticated or its session moved: forwarding failed")
	}
	if len(p.b.gw.attach.peers) != 0 {
		t.Fatal("B holds a session of its own: the auth was not forwarded")
	}
	// Users on both replicas reach the node (B through the relay); the job's events, posted half to B, reach A.
	for _, e := range []*attachEnv{p.a, p.b} {
		p.a.gw.relay.syncOnce()
		p.b.gw.relay.syncOnce()
		c := e.call("POST", "/api/chat", e.userKey(-1), chat("hi", Map{"stream": false}))
		eq(t, c.status, 200, c.text)
		eq(t, c.json["message"].(Map)["content"], "hello world", "chat through a replica")
	}
	// SECURITY: no session token in Redis, only its digest (CWE-256).
	digest := sha256Hex([]byte(p.f.token))
	found := false
	for _, k := range p.mr.Keys() {
		if strings.Contains(k, p.f.token) {
			t.Fatal("a session token became a Redis key name")
		}
		if v, err := p.mr.Get(k); err == nil {
			if strings.Contains(v, p.f.token) {
				t.Fatalf("a session token is stored in Redis under %s", k)
			}
		}
		if strings.HasSuffix(k, ":nsess:tok:"+digest) {
			found = true
		}
	}
	if !found {
		t.Fatal("no session record for the node's digest")
	}
}

func TestSharedNodeSessionsHolderGone(t *testing.T) {
	p := newSessPair(t)
	p.f.attach(enroll)
	// Replica A stops (its liveness mark expires): B answers the node's call itself, with 401, so the node signs in
	// again on B instead of waiting on a dead replica (CWE-636).
	for _, k := range p.mr.Keys() {
		if strings.Contains(k, ":nsess:live:"+p.a.gw.relay.id) {
			p.mr.Del(k)
		}
	}
	direct := &fakeNode{t: t, url: p.b.node.URL}
	if st, _ := direct.post("/v1/node/heartbeat", p.f.token, Map{"status": Map{}}); st != 401 {
		t.Fatalf("heartbeat on B for a stopped holder = %d, want 401", st)
	}
	// While A is alive, the same call on B is forwarded and succeeds.
	p.a.gw.attach.ns.markLive()
	if st, _ := direct.post("/v1/node/heartbeat", p.f.token, Map{"status": Map{}}); st != 200 {
		t.Fatalf("heartbeat on B for a live holder = %d, want 200", st)
	}
	// A wrong token is never forwarded and fails on B (401).
	if st, _ := direct.post("/v1/node/heartbeat", strings.Repeat("0", 64), Map{"status": Map{}}); st != 401 {
		t.Fatalf("unknown token = %d", st)
	}
}

func TestSharedNodeSessionsForwardedCallsAreChecked(t *testing.T) {
	p := newSessPair(t)
	p.f.attach(enroll)
	a, b := p.a.gw.attach.ns, p.b.gw.attach.ns
	// answers counts the records for the given calls. The attach above was forwarded as well, and its last record can
	// still arrive, so the length of the whole stream says nothing about these calls.
	answers := func(jobs ...string) int {
		n := 0
		for _, k := range p.mr.Keys() {
			if !strings.Contains(k, ":relay:out:"+b.rl.id) {
				continue
			}
			for _, e := range mustStream(p.mr, k) {
				for _, job := range jobs {
					if strings.Contains(strings.Join(e.Values, " "), job) {
						n++
						break
					}
				}
			}
		}
		return n
	}
	req := nodeCallReq{V: 1, Job: randHex(16), From: b.rl.id, Method: "POST", Path: "/v1/node/heartbeat", IP: "127.0.0.1",
		Session: sha256Hex([]byte(p.f.token)), At: time.Now().UnixMilli(), Body: []byte(`{"status":{}}`)}
	raw := ncallJSON(t, req)
	good := b.rl.mac([]byte("ncall"), []byte(a.rl.id), raw) + "." + string(raw)
	// Bad MAC, a call signed for another replica, and a stale call: nothing runs, nothing answers.
	a.take(strings.Repeat("0", 64) + "." + string(raw))
	a.take(b.rl.mac([]byte("ncall"), []byte(b.rl.id), raw) + "." + string(raw))
	stale := req
	stale.Job, stale.At = randHex(16), time.Now().Add(-time.Minute).UnixMilli()
	rs := ncallJSON(t, stale)
	a.take(b.rl.mac([]byte("ncall"), []byte(a.rl.id), rs) + "." + string(rs))
	// A path outside the allow-list.
	evil := req
	evil.Job, evil.Path = randHex(16), "/v1/node/hello"
	re := ncallJSON(t, evil)
	a.take(b.rl.mac([]byte("ncall"), []byte(a.rl.id), re) + "." + string(re))
	time.Sleep(100 * time.Millisecond)
	if n := answers(req.Job, stale.Job, evil.Job); n != 0 {
		t.Fatalf("a rejected forwarded call produced %d answer records", n)
	}
	// The good call runs once; a replay of it does not run again (CWE-294).
	a.take(good)
	waitFor(t, func() bool { return answers(req.Job) > 0 }, "answer to the good call")
	time.Sleep(100 * time.Millisecond)
	before := answers(req.Job)
	a.take(good)
	time.Sleep(200 * time.Millisecond)
	if answers(req.Job) != before {
		t.Fatal("a replayed forwarded call ran again")
	}
}

func TestSharedNodeSessionsConfig(t *testing.T) {
	env := map[string]string{"GATEWAY_ADMIN_KEY": adminKey, "GATEWAY_SIGNING_KEY": signKey, "GATEWAY_NODE_SESSIONS": "shared"}
	if _, err := ConfigFromEnv(func(k string) string { return env[k] }); err == nil {
		t.Fatal("GATEWAY_NODE_SESSIONS=shared accepted without GATEWAY_REPLICA_RELAY")
	}
	env["GATEWAY_NODE_SESSIONS"] = "everywhere"
	if _, err := ConfigFromEnv(func(k string) string { return env[k] }); err == nil {
		t.Fatal("an unknown GATEWAY_NODE_SESSIONS value was accepted")
	}
	env["GATEWAY_NODE_SESSIONS"] = ""
	if c, err := ConfigFromEnv(func(k string) string { return env[k] }); err != nil || c.NodeSessions != "local" {
		t.Fatalf("default node sessions = %q, %v", c.NodeSessions, err)
	}
	for _, k := range []string{"GATEWAY_RELAY_SHARED_VRAM", "GATEWAY_RELAY_TRACE_JOIN"} {
		env2 := map[string]string{"GATEWAY_ADMIN_KEY": adminKey, "GATEWAY_SIGNING_KEY": signKey, k: "on"}
		if _, err := ConfigFromEnv(func(k string) string { return env2[k] }); err == nil {
			t.Fatalf("%s accepted without GATEWAY_REPLICA_RELAY", k)
		}
	}
}

func mustStream(mr *miniredis.Miniredis, key string) []miniredis.StreamEntry {
	s, _ := mr.Stream(key)
	return s
}

func ncallJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var _ = http.StatusOK
