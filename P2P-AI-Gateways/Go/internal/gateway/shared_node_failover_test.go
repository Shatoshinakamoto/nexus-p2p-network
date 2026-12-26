package gateway

// shared_node_failover_test.go -- option C step 2 (shared_node_failover.go, GATEWAY_NODE_SESSIONS=failover,
// PRC-B-01a): two replicas with the node listener and the deployment's node key, one Redis (miniredis) and a
// switchable proxy in front of the node ports, which plays the load balancer taking a stopped replica out.
//
// Security coverage: a session moves to another replica only from a record sealed for its digest, and the node keeps
// its token (CWE-345, CWE-287); no session token reaches Redis (CWE-256); a relayed chat survives the crash of the
// node's replica, and a copy of an event sent again after the crash is dropped by number (CWE-294, the job's result
// hash stays right); a forged queued command never reaches the node (CWE-345); a node cannot write into another
// node's job (CWE-639); on a single gateway a numbered copy is dropped too; config refuses the mode without the relay.

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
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

type failPair struct {
	mr     *miniredis.Miniredis
	a, b   *attachEnv
	lb     *httptest.Server
	target atomic.Pointer[url.URL]
	f      *fakeNode
}

func newFailPair(t *testing.T) *failPair {
	t.Helper()
	mr := miniredis.RunT(t)
	key := filepath.Join(t.TempDir(), "node.key")
	start := func() *attachEnv {
		e := setupAttach(t, func(c *Config) { c.NodeKeyFile = key })
		e.gw.Cfg.ReplicaRelay, e.gw.Cfg.NodeSessions = true, "failover" // after Validate: the test passes its own Redis
		if err := e.gw.UseSharedState(sharedClient(t, mr)); err != nil {
			t.Fatal(err)
		}
		if e.gw.attach.ns == nil || !e.gw.attach.ns.failover {
			t.Fatal("failover node sessions not set up")
		}
		e.gw.relay.start()
		return e
	}
	p := &failPair{mr: mr, a: start(), b: start()}
	u, _ := url.Parse(p.a.node.URL)
	p.target.Store(u)
	p.lb = httptest.NewServer(&httputil.ReverseProxy{
		Rewrite:       func(r *httputil.ProxyRequest) { r.SetURL(p.target.Load()) },
		FlushInterval: -1,
	})
	t.Cleanup(p.lb.Close)
	p.f = newFakeNode(t, p.a)
	p.f.url = p.lb.URL
	p.f.attach(enroll) // on A
	waitFor(t, func() bool { return len(attachedNodes(p.a.gw)) == 1 }, "node routed on A")
	return p
}

// crashA stops replica A and sends the node's traffic to B, as a load balancer does when A stops answering.
func (p *failPair) crashA() {
	u, _ := url.Parse(p.b.node.URL)
	p.target.Store(u)
	p.a.gw.Close()
	// A crash leaves its liveness mark until it is stale (holderLive); the test skips that wait.
	p.mr.Del("test:nsess:live:" + p.a.gw.relay.id)
}

// takeJob heartbeats until a run_inference command arrives, acknowledges it and returns the job id.
func (p *failPair) takeJob(t *testing.T) string {
	t.Helper()
	return takeRunInference(t, p.f)
}

func takeRunInference(t *testing.T, f *fakeNode) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st, m := f.post("/v1/node/heartbeat", f.token, Map{"status": Map{"active_jobs": 0,
			"loaded": []Map{{"name": "m", "digest": strings.Repeat("a", 64), "vram_bytes": 0}}}})
		if st == 200 {
			cmds, _ := m["commands"].([]any)
			for _, c := range cmds {
				cmd, err := f.verify(c.(Map))
				if err != nil {
					t.Fatalf("a command failed the node's envelope check: %v", err)
				}
				if cmd["type"] != "run_inference" {
					continue
				}
				if st, _ := f.post("/v1/node/command_result", f.token, Map{"command_id": cmd["command_id"], "ok": true}); st != 200 {
					t.Fatalf("command_result = %d", st)
				}
				return cmd["run_inference"].(Map)["job_id"].(string)
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no run_inference command reached the node")
	return ""
}

func tokenEvent(job string, seq int, tok string) Map {
	return Map{"job_id": job, "seq": seq, "event": Map{"type": "token", "token": tok}}
}

func TestNodeFailoverTakesTheSessionOver(t *testing.T) {
	p := newFailPair(t)
	digest := sha256Hex([]byte(p.f.token))
	p.crashA()
	// The node's next call lands on B, which takes the session over: same token, no new sign-in.
	if st, _ := p.f.post("/v1/node/heartbeat", p.f.token, Map{"status": Map{}}); st != 200 {
		t.Fatalf("heartbeat after the holder stopped = %d, want 200 (taken over)", st)
	}
	p.b.gw.attach.mu.Lock()
	peer := p.b.gw.attach.peers[p.f.peer]
	p.b.gw.attach.mu.Unlock()
	if peer == nil || peer.tokenHash != digest {
		t.Fatal("B did not take the session over with the node's own token")
	}
	waitFor(t, func() bool {
		for _, n := range attachedNodes(p.b.gw) {
			if n.attachPeer == p.f.peer && n.relayHome == "" {
				return true
			}
		}
		return false
	}, "node routed directly on B")
	if v, _ := p.mr.Get("test:nsess:tok:" + digest); !strings.HasPrefix(v, p.b.gw.relay.id+".") {
		t.Fatalf("session record = %q, want it to name B", v)
	}
	// SECURITY: no session token anywhere in Redis (CWE-256).
	for _, k := range p.mr.Keys() {
		if v, err := p.mr.Get(k); err == nil && strings.Contains(v, p.f.token) {
			t.Fatalf("a session token is stored in Redis under %s", k)
		}
	}
	// A wrong token is still refused.
	if st, _ := p.f.post("/v1/node/heartbeat", strings.Repeat("0", 64), Map{"status": Map{}}); st != 401 {
		t.Fatal("an unknown token was accepted")
	}
}

func TestNodeFailoverRelayedJobSurvivesTheHolder(t *testing.T) {
	for _, stream := range []bool{false, true} {
		p := newFailPair(t)
		p.a.gw.relay.syncOnce()
		p.b.gw.relay.syncOnce()
		if len(relayed(p.b.gw)) != 1 {
			t.Fatal("B does not route A's node")
		}
		type answer struct {
			status int
			text   string
		}
		done := make(chan answer, 1)
		go func() {
			c := p.b.call("POST", "/api/chat", p.b.userKey(-1), chat("hi", Map{"stream": stream}))
			done <- answer{c.status, c.text}
		}()
		job := p.takeJob(t) // the command came through Redis to A's heartbeat
		if st, _ := p.f.post("/v1/node/events", p.f.token, tokenEvent(job, 1, "hello ")); st != 200 {
			t.Fatalf("first event on A = %d", st)
		}
		p.crashA()
		// The node sends its first event again (it never saw A's answer), then the rest, all to B now.
		for i, ev := range []Map{tokenEvent(job, 1, "hello "), tokenEvent(job, 2, "world"),
			{"job_id": job, "seq": 3, "event": Map{"type": "completed", "tokens": 2,
				"result_sha256": sha256Hex([]byte("hello world"))}}} {
			if st, _ := p.f.post("/v1/node/events", p.f.token, ev); st != 200 {
				t.Fatalf("event %d on B = %d", i, st)
			}
		}
		select {
		case a := <-done:
			if a.status != 200 {
				t.Fatalf("stream=%v: chat = %d %s", stream, a.status, a.text)
			}
			got := a.text
			if stream {
				var sb strings.Builder
				for _, line := range strings.Split(strings.TrimSpace(a.text), "\n") {
					var m Map
					if json.Unmarshal([]byte(line), &m) == nil {
						if msg, _ := m["message"].(Map); msg != nil {
							s, _ := msg["content"].(string)
							sb.WriteString(s)
						}
					}
				}
				got = sb.String()
			} else {
				var m Map
				_ = json.Unmarshal([]byte(a.text), &m)
				got, _ = m["message"].(Map)["content"].(string)
			}
			if got != "hello world" {
				t.Fatalf("stream=%v: answer %q (a copied event was counted, or one was lost)", stream, got)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the relayed job hung after its node's replica stopped")
		}
	}
}

func TestNodeFailoverRecordsAreChecked(t *testing.T) {
	p := newFailPair(t)
	a, b := p.a.gw.attach.ns, p.b.gw.attach.ns
	digest := sha256Hex([]byte(p.f.token))

	// A forged queued command (no valid MAC) is never handed to the node (CWE-345).
	env := Map{"command_id": "0123456789abcdef", "payload_b64": "e30=", "signature_hex": strings.Repeat("0", 128)}
	raw, _ := json.Marshal(nsQueued{V: 1, Peer: p.f.peer, CID: "0123456789abcdef", At: time.Now().UnixMilli(), Env: env})
	p.mr.Lpush("test:nsess:cmdq:"+p.f.peer, strings.Repeat("0", 64)+"."+string(raw))
	// Sealed for another peer: refused too.
	p.mr.Lpush("test:nsess:cmdq:"+p.f.peer, b.seal("ncmdq", strings.Repeat("e", 40), raw))
	st, m := p.f.post("/v1/node/heartbeat", p.f.token, Map{"status": Map{}})
	if st != 200 || len(m["commands"].([]any)) != 0 {
		t.Fatalf("a forged command reached the node: %d %v", st, m)
	}

	// A node cannot write into another node's job (CWE-639): the job record names another peer.
	other := strings.Repeat("e", 40)
	job, cid := randHex(8), randHex(8)
	rec, _ := json.Marshal(nsJobRec{V: 1, Job: job, CID: cid, Peer: other, From: b.rl.id})
	ctx := context.Background()
	_ = a.s.c.Set(ctx, a.s.nsJobKey(job), a.seal("njob", a.s.nsJobKey(job), rec), time.Minute).Err()
	if st, _ := p.f.post("/v1/node/events", p.f.token, tokenEvent(job, 1, "x")); st != 200 {
		t.Fatalf("event = %d", st)
	}
	if s := mustStream(p.mr, "test:nsess:jev:"+b.rl.id); len(s) != 0 {
		t.Fatal("an event for another node's job was passed on")
	}

	// A tampered session record is not taken over: the node gets 401 and signs in again (CWE-345).
	val, _ := p.mr.Get("test:nsess:snap:" + digest)
	if val == "" {
		t.Fatal("no sealed session record")
	}
	var snap nodeSnap
	_ = json.Unmarshal([]byte(val[65:]), &snap)
	snap.Pub = hex.EncodeToString(make([]byte, 32))
	bad, _ := json.Marshal(snap)
	_ = p.mr.Set("test:nsess:snap:"+digest, val[:64]+"."+string(bad))
	p.crashA()
	if st, _ := p.f.post("/v1/node/heartbeat", p.f.token, Map{"status": Map{}}); st != 401 {
		t.Fatalf("heartbeat with a tampered session record = %d, want 401", st)
	}
	p.b.gw.attach.mu.Lock()
	n := len(p.b.gw.attach.peers)
	p.b.gw.attach.mu.Unlock()
	if n != 0 {
		t.Fatal("a tampered session record was taken over")
	}
}

// On a single gateway, a numbered copy of an event is dropped too (event_seq_v1), and the auth answer says so.
func TestNodeEventSeqDropsCopies(t *testing.T) {
	ae := setupAttach(t, nil)
	f := newFakeNode(t, ae)
	st, cn, m := f.hello(enroll)
	if st != 200 {
		t.Fatal(st)
	}
	sn, _ := hex.DecodeString(m["server_nonce_hex"].(string))
	sig := hex.EncodeToString(ed25519.Sign(f.priv, authBytes(cn, sn, f.gwID)))
	st, m = f.post("/v1/node/auth", "", Map{"peer_id": f.peer, "signature_hex": sig})
	if st != 200 {
		t.Fatal(st)
	}
	if fs, _ := m["features"].([]any); len(fs) != 2 || fs[0] != "event_seq_v1" || fs[1] != "slot_update_v1" {
		t.Fatalf("auth answer features = %v", m["features"])
	}
	f.token = m["session_token"].(string)
	caps := Map{"peer_id": f.peer, "node_name": "n", "cpu_cores": 4, "system_ram_bytes": 16 << 30,
		"devices": []Map{{"index": 0, "vendor": "", "model": "cpu", "vram_total_bytes": 0, "backend": "cpu"}},
		"loaded":  []Map{{"name": "m", "digest": strings.Repeat("a", 64), "vram_bytes": 0}}}
	if st, _ := f.post("/v1/node/capabilities", f.token, caps); st != 200 {
		t.Fatal(st)
	}
	waitFor(t, func() bool { return len(attachedNodes(ae.gw)) == 1 }, "node routed")
	done := make(chan resp, 1)
	go func() { done <- ae.call("POST", "/api/chat", ae.userKey(-1), chat("hi", Map{"stream": false})) }()
	job := takeRunInference(t, f)
	for _, ev := range []Map{tokenEvent(job, 1, "hello "), tokenEvent(job, 1, "hello "), tokenEvent(job, 2, "world"),
		{"job_id": job, "seq": 3, "event": Map{"type": "completed", "tokens": 2, "result_sha256": sha256Hex([]byte("hello world"))}}} {
		if st, _ := f.post("/v1/node/events", f.token, ev); st != 200 {
			t.Fatal(st)
		}
	}
	c := <-done
	eq(t, c.status, 200, c.text)
	eq(t, c.json["message"].(Map)["content"], "hello world", "a numbered copy was counted twice")
}

func TestNodeSessionsFailoverConfig(t *testing.T) {
	env := map[string]string{"GATEWAY_ADMIN_KEY": adminKey, "GATEWAY_SIGNING_KEY": signKey, "GATEWAY_NODE_SESSIONS": "failover"}
	if _, err := ConfigFromEnv(func(k string) string { return env[k] }); err == nil {
		t.Fatal("GATEWAY_NODE_SESSIONS=failover accepted without GATEWAY_REPLICA_RELAY")
	}
}

// A holder that missed three liveness refreshes counts as stopped with failover (its mark would otherwise live on for
// relayAdvertTTL), so a node whose replica crashed is taken over within seconds; one late refresh does not count.
func TestNodeFailoverStaleHolderCountsAsStopped(t *testing.T) {
	p := newFailPair(t)
	u, _ := url.Parse(p.b.node.URL)
	p.target.Store(u)
	p.a.gw.Close()
	key := "test:nsess:live:" + p.a.gw.relay.id
	p.mr.Set(key, "1")
	ns := p.b.gw.attach.ns
	ctx := context.Background()
	p.mr.SetTTL(key, relayAdvertTTL-relaySyncInterval) // one refresh late: alive
	if !ns.holderLive(ctx, p.a.gw.relay.id) {
		t.Fatal("a holder one refresh late counted as stopped")
	}
	p.mr.SetTTL(key, relayAdvertTTL-failoverSilence-time.Second) // three missed: stopped
	if ns.holderLive(ctx, p.a.gw.relay.id) {
		t.Fatal("a silent holder counted as alive")
	}
	if st, _ := p.f.post("/v1/node/heartbeat", p.f.token, Map{"status": Map{}}); st != 200 {
		t.Fatalf("heartbeat after the holder went silent = %d, want 200 (taken over)", st)
	}
}

// A replica that was silent long enough to lose a session to a takeover drops it when it is back, so the node is
// not served by two replicas at once (CWE-362).
func TestNodeFailoverSilentHolderDropsTakenSessions(t *testing.T) {
	p := newFailPair(t)
	digest := sha256Hex([]byte(p.f.token))
	// B took the session over while A was silent: the record names B now, and A's mark is stale.
	p.mr.Set("test:nsess:tok:"+digest, p.b.gw.relay.id+"."+p.f.peer)
	p.mr.SetTTL("test:nsess:live:"+p.a.gw.relay.id, relayAdvertTTL-failoverSilence-time.Second)
	p.a.gw.attach.ns.markLive()
	p.a.gw.attach.mu.Lock()
	_, still := p.a.gw.attach.sessions[digest]
	p.a.gw.attach.mu.Unlock()
	if still {
		t.Fatal("A kept serving a session another replica took over")
	}
	for _, n := range attachedNodes(p.a.gw) {
		if n.attachPeer == p.f.peer && n.relayHome == "" {
			t.Fatal("A still routes the node directly")
		}
	}
}
