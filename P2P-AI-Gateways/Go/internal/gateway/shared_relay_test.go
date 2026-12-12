package gateway

// shared_relay_test.go -- gateway replicas phase 2 (shared_relay.go): two replicas and one Redis (miniredis,
// in-process; TestReplicaRelayRealRedis on a real one). A node attaches to replica A; users of replica B, which has
// no node listener, reach it through the relay.
//
// Security coverage (docs/features/gateway-replicas.md, section 7): B routes A's node only from a valid signed
// advert, and drops it when the advert is altered or expires (CWE-345, CWE-20, CWE-636); a forward request with a
// bad MAC, a replayed one and a stale one never reach the node (CWE-345, CWE-294); an altered answer record fails
// the job instead of reaching the user (CWE-345); a home replica that stops answering fails the request instead of
// hanging it (CWE-400); config refuses the relay without Redis or the node key, and a replica without the node
// listener needs the deployment's existing key (fail closed, NIST SP 800-57).

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

// relayPair is replica A (node listener, a fake node attached) and replica B (API only) sharing one Redis.
type relayPair struct {
	mr   *miniredis.Miniredis
	a    *attachEnv
	b    *env
	f    *fakeNode
	user string
}

func newRelayPair(t *testing.T, nodeMods ...func(*fakeNode)) *relayPair {
	t.Helper()
	mr := miniredis.RunT(t)
	key := filepath.Join(t.TempDir(), "node.key")
	a := setupAttach(t, func(c *Config) { c.NodeKeyFile = key })
	a.gw.Cfg.ReplicaRelay = true // set after Validate: the test passes its own Redis client, not a URL
	if err := a.gw.UseSharedState(sharedClient(t, mr)); err != nil {
		t.Fatal(err)
	}
	b := setup(t, func(c *Config) { c.NodeKeyFile = key })
	b.gw.Cfg.ReplicaRelay = true
	if err := b.gw.UseSharedState(sharedClient(t, mr)); err != nil {
		t.Fatalf("an API-only replica with the deployment's key must join: %v", err)
	}
	if a.gw.relay == nil || b.gw.relay == nil || a.gw.relay.id == b.gw.relay.id {
		t.Fatal("both replicas need their own relay")
	}
	a.gw.relay.start()
	b.gw.relay.start()
	f := newFakeNode(t, a)
	for _, m := range nodeMods {
		m(f)
	}
	f.attach(enroll)
	f.run()
	t.Cleanup(f.shutdown)
	waitFor(t, func() bool { return len(attachedNodes(a.gw)) == 1 }, "node routed on A")
	p := &relayPair{mr: mr, a: a, b: b, f: f, user: b.userKey(-1)}
	p.sync()
	return p
}

// sync runs one advert round on both replicas (A publishes, B reads).
func (p *relayPair) sync() {
	p.a.gw.relay.syncOnce()
	p.b.gw.relay.syncOnce()
}

// relayed returns B's relayed entries.
func relayed(g *Gateway) []*Node {
	var out []*Node
	for _, n := range attachedNodes(g) {
		if n.relayHome != "" {
			out = append(out, n)
		}
	}
	return out
}

func (p *relayPair) runs() int {
	p.f.mu.Lock()
	defer p.f.mu.Unlock()
	return len(p.f.runs)
}

func TestReplicaRelayChatAcrossReplicas(t *testing.T) {
	p := newRelayPair(t)
	nodes := relayed(p.b.gw)
	if len(nodes) != 1 || nodes[0].relayHome != p.a.gw.relay.id || nodes[0].attachPeer != p.f.peer ||
		nodes[0].Name != "docker-live-node-"+p.f.peer[:6] || !nodes[0].hasModel("m") {
		t.Fatalf("B does not route A's node: %+v", nodes)
	}
	if len(relayed(p.a.gw)) != 0 {
		t.Fatal("A relays its own node to itself")
	}

	// Non-streamed and streamed chat on B run on the node attached to A.
	c := p.b.call("POST", "/api/chat", p.user, chat("hi", Map{"stream": false}))
	eq(t, c.status, 200, c.text)
	eq(t, c.json["message"].(Map)["content"], "hello world", "relayed chat")
	s := p.b.call("POST", "/api/chat", p.user, chat("hi", nil))
	eq(t, s.status, 200, s.text)
	var sb strings.Builder
	var last Map
	for _, l := range strings.Split(strings.TrimSpace(s.text), "\n") {
		var m Map
		if json.Unmarshal([]byte(l), &m) != nil {
			t.Fatalf("bad stream line %q", l)
		}
		sb.WriteString(m["message"].(Map)["content"].(string))
		last = m
	}
	eq(t, last["done"], true, "relayed stream done")
	eq(t, sb.String(), "hello world", "relayed stream text")
	r := p.b.call("POST", "/v1/chat/completions", p.user, chat("hi", nil))
	eq(t, r.status, 200, r.text)
	eq(t, p.runs(), 3, "three jobs ran on the node")

	// The node's own capacity refusal fails over as "busy", not as a node fault.
	p.f.mu.Lock()
	p.f.reject = true
	p.f.mu.Unlock()
	if r := p.b.call("POST", "/api/chat", p.user, chat("hi", Map{"stream": false})); r.status != 503 {
		t.Fatalf("relayed capacity refusal = %d %s", r.status, r.text)
	}
	p.f.mu.Lock()
	p.f.reject = false
	p.f.mu.Unlock()
	if n := relayed(p.b.gw); len(n) != 1 || n[0].Failures != 0 {
		t.Fatalf("a busy answer counted as a fault: %+v", n)
	}
}

func TestReplicaRelayRejectsTamperedAdverts(t *testing.T) {
	p := newRelayPair(t)
	k := "test:relay:node:" + p.f.peer
	good, err := p.mr.Get(k)
	if err != nil {
		t.Fatal(err)
	}
	// A Redis writer without the node key raises the node's memory: the MAC fails, B drops the node.
	if err := p.mr.Set(k, strings.Replace(good, `"vram_gb":0`, `"vram_gb":512`, 1)); err != nil {
		t.Fatal(err)
	}
	p.b.gw.relay.syncOnce()
	if n := relayed(p.b.gw); len(n) != 0 {
		t.Fatalf("B routes a tampered advert: %+v", n)
	}
	// A's next publish restores it.
	p.sync()
	if n := relayed(p.b.gw); len(n) != 1 {
		t.Fatal("A's fresh advert was not taken")
	}
	// A record signed for another peer cannot be moved to a different key.
	other := strings.Repeat("e", 40)
	if err := p.mr.Set("test:relay:node:"+other, good); err != nil {
		t.Fatal(err)
	}
	if _, err := p.mr.SAdd("test:relay:nodes", other); err != nil {
		t.Fatal(err)
	}
	p.b.gw.relay.syncOnce()
	for _, n := range relayed(p.b.gw) {
		if n.attachPeer == other {
			t.Fatal("a copied advert was routed under another peer id")
		}
	}
	// Expired adverts (A stopped publishing) leave routing, and their index members are pruned.
	p.a.gw.Close()
	p.mr.FastForward(relayAdvertTTL + time.Second)
	p.b.gw.relay.syncOnce()
	if n := relayed(p.b.gw); len(n) != 0 {
		t.Fatalf("B still routes the node of a replica that stopped: %+v", n)
	}
	if ok, _ := p.mr.SIsMember("test:relay:nodes", p.f.peer); ok {
		t.Fatal("the expired advert's index member was not pruned")
	}
}

func TestReplicaRelayForwardRequestsAreChecked(t *testing.T) {
	p := newRelayPair(t)
	a, b := p.a.gw.relay, p.b.gw.relay
	q := "test:relay:q:" + a.id
	body := chat("hi", Map{"stream": false})
	mk := func(job string, at time.Time) (string, string) {
		raw, _ := json.Marshal(relayRequest{V: 1, Job: job, From: b.id, Peer: p.f.peer, At: at.UnixMilli(), Body: body})
		return b.mac([]byte("fwd"), []byte(a.id), raw), string(raw)
	}
	push := func(v string) {
		t.Helper()
		if _, err := p.mr.Lpush(q, v); err != nil {
			t.Fatal(err)
		}
	}
	quiet := func(what string) {
		t.Helper()
		time.Sleep(300 * time.Millisecond)
		if n := p.runs(); n != 0 {
			t.Fatalf("%s reached the node (%d runs)", what, n)
		}
	}
	// No key: a forged MAC.
	_, raw := mk(randHex(16), time.Now())
	push(strings.Repeat("0", 64) + "." + raw)
	quiet("a forward request with a forged MAC")
	// A valid request signed for another replica's queue.
	raw2, _ := json.Marshal(relayRequest{V: 1, Job: randHex(16), From: b.id, Peer: p.f.peer, At: time.Now().UnixMilli(), Body: body})
	push(b.mac([]byte("fwd"), []byte(b.id), raw2) + "." + string(raw2))
	quiet("a forward request signed for another replica")
	// Stale.
	mac, raw := mk(randHex(16), time.Now().Add(-2*relayRequestMaxAge))
	push(mac + "." + raw)
	quiet("a stale forward request")
	// A valid request pushed twice runs once.
	mac, raw = mk(randHex(16), time.Now())
	push(mac + "." + raw)
	push(mac + "." + raw)
	waitFor(t, func() bool { return p.runs() >= 1 }, "the valid request ran")
	time.Sleep(300 * time.Millisecond)
	eq(t, p.runs(), 1, "a replayed forward request ran again")
}

func TestReplicaRelayTamperedAnswerFails(t *testing.T) {
	p := newRelayPair(t)
	b := p.b.gw.relay
	// A record with a bad MAC on B's answer stream is dropped; the job it belongs to then sees a gap and fails.
	job := randHex(16)
	call := &relayCall{ch: make(chan relayRec, 8), overflow: make(chan struct{})}
	b.mu.Lock()
	b.calls[job] = call
	b.mu.Unlock()
	b.deliver(map[string]any{"j": job, "s": "0", "t": "acc", "d": "", "m": b.mac([]byte("rec"), []byte(b.id), []byte(job), []byte("0"), []byte("acc"), nil)})
	b.deliver(map[string]any{"j": job, "s": "1", "t": "data", "d": "forged", "m": strings.Repeat("0", 64)})
	b.deliver(map[string]any{"j": job, "s": "2", "t": "end", "d": "{}", "m": b.mac([]byte("rec"), []byte(b.id), []byte(job), []byte("2"), []byte("end"), []byte("{}"))})
	rd := &relayReader{rl: b, job: job, call: call}
	ctx := context.Background()
	if rec, err := rd.next(ctx, time.Second); err != nil || rec.typ != "acc" {
		t.Fatalf("first record: %v %v", rec, err)
	}
	if _, err := rd.next(ctx, time.Second); err == nil || !strings.Contains(err.Error(), "out of order") {
		t.Fatalf("a gap after a dropped record must fail the job: %v", err)
	}
}

func TestReplicaRelayHomeGoneFailsFast(t *testing.T) {
	p := newRelayPair(t)
	// A stops (its queue is no longer read) but its advert is still fresh: B's request fails, it does not hang.
	p.a.gw.Close()
	start := time.Now()
	r := p.b.call("POST", "/api/chat", p.user, chat("hi", Map{"stream": false}))
	if r.status < 500 {
		t.Fatalf("chat through a stopped replica = %d %s", r.status, r.text)
	}
	if d := time.Since(start); d > relayPickupTimeout+10*time.Second {
		t.Fatalf("the request waited %v", d)
	}
}

func TestReplicaRelayConfig(t *testing.T) {
	for name, mod := range map[string]func(*Config){
		"no redis":    func(c *Config) { c.ReplicaRelay, c.NodeKeyFile = true, "/k" },
		"no node key": func(c *Config) { c.ReplicaRelay, c.RedisURL = true, "redis://127.0.0.1:6379" },
	} {
		c := DefaultConfig()
		c.AdminKey, c.EnrollToken, c.SigningKey = adminKey, enroll, signKey
		mod(&c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "GATEWAY_REPLICA_RELAY") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	mr := miniredis.RunT(t)
	dir := t.TempDir()
	// An API-only replica never creates a key: without the file it does not start.
	b := setup(t, func(c *Config) { c.NodeKeyFile = filepath.Join(dir, "missing.key") })
	b.gw.Cfg.ReplicaRelay = true
	if err := b.gw.UseSharedState(sharedClient(t, mr)); err == nil || !strings.Contains(err.Error(), "existing node key") {
		t.Fatalf("API-only replica without the key file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "missing.key")); err == nil {
		t.Fatal("an API-only replica created a node key")
	}
	// With a key that differs from the deployment's, it does not start either.
	a := setupAttach(t, func(c *Config) { c.NodeKeyFile = filepath.Join(dir, "a.key") })
	a.gw.Cfg.ReplicaRelay = true
	if err := a.gw.UseSharedState(sharedClient(t, mr)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateNodeIdentity(filepath.Join(dir, "other.key")); err != nil {
		t.Fatal(err)
	}
	c := setup(t, func(c *Config) { c.NodeKeyFile = filepath.Join(dir, "other.key") })
	c.gw.Cfg.ReplicaRelay = true
	if err := c.gw.UseSharedState(sharedClient(t, mr)); err == nil || !strings.Contains(err.Error(), "different key") {
		t.Fatalf("API-only replica with another key: %v", err)
	}
}

// The relay scripts, the answer stream and a full relayed chat on a real Redis (P2P_TEST_REDIS_URL).
func TestReplicaRelayRealRedis(t *testing.T) {
	s, _ := realRedis(t)
	key := filepath.Join(t.TempDir(), "node.key")
	a := setupAttach(t, func(c *Config) { c.NodeKeyFile = key })
	a.gw.Cfg.ReplicaRelay = true
	if err := a.gw.UseSharedState(s); err != nil {
		t.Fatal(err)
	}
	b := setup(t, func(c *Config) { c.NodeKeyFile = key })
	b.gw.Cfg.ReplicaRelay = true
	if err := b.gw.UseSharedState(s); err != nil {
		t.Fatal(err)
	}
	a.gw.relay.start()
	b.gw.relay.start()
	f := newFakeNode(t, a)
	f.attach(enroll)
	f.run()
	defer f.shutdown()
	waitFor(t, func() bool { return len(attachedNodes(a.gw)) == 1 }, "node routed on A")
	a.gw.relay.syncOnce()
	b.gw.relay.syncOnce()
	if n := relayed(b.gw); len(n) != 1 {
		t.Fatalf("B does not route A's node: %+v", n)
	}
	r := b.call("POST", "/api/chat", b.userKey(-1), chat("hi", Map{"stream": false}))
	eq(t, r.status, 200, r.text)
	eq(t, r.json["message"].(Map)["content"], "hello world", "relayed chat on a real Redis")
}
