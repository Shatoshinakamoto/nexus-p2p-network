// shared_test.go: two gateway replicas sharing one Redis (miniredis, in-process).
// Proves that rate limits, monthly quotas, usage reports, API keys, the node registry and
// job status are shared across replicas, and that a Redis outage degrades safely: rate
// limits fall back to the local limiter (never unlimited), key lookups and quota checks
// fail closed, and node operations answer 503 (not 401) while routing uses the cache.
// Also covers tampered Redis records (SSRF re-check), the registry cap and job ownership.
package gateway

import (
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

// sharedPair starts miniredis and two gateways (A, B) attached to it.
func sharedPair(t *testing.T, mod func(*Config)) (*miniredis.Miniredis, *env, *env) {
	t.Helper()
	mr := miniredis.RunT(t)
	mk := func() *env {
		e := setup(t, mod)
		c := redis.NewClient(&redis.Options{Addr: mr.Addr(), ReadTimeout: sharedOpTimeout, WriteTimeout: sharedOpTimeout, MaxRetries: -1})
		t.Cleanup(func() { _ = c.Close() })
		if err := e.gw.UseSharedState(newSharedStateFromClient(c, "test")); err != nil {
			t.Fatal(err)
		}
		return e
	}
	return mr, mk(), mk()
}

func TestSharedKeysUsageAndQuota(t *testing.T) {
	_, a, b := sharedPair(t, nil)
	checkSharedKeysUsageAndQuota(t, a, b)
}

// checkSharedKeysUsageAndQuota: a key made on A works on B, usage and the monthly cap are
// shared, and a delete on one replica revokes the key on the other. Also run on a real
// Redis (single, Sentinel, Cluster) by shared_sched_redis_test.go.
func checkSharedKeysUsageAndQuota(t *testing.T, a, b *env) {
	t.Helper()
	a.addNode("n1", 24, nil)
	b.addNode("n1", 24, nil)

	k := a.userKey(10) // created on A
	eq(t, b.call("GET", "/v1/usage", k, nil).status, 200, "key from A authenticates on B")
	eq(t, b.call("POST", "/v1/chat/completions", k, chat("a", nil)).status, 200, "first call on B")
	// Usage recorded by B is what A sees, so A enforces the same monthly cap.
	if tot := a.call("GET", "/v1/usage", k, nil).json["total_tokens"]; tot == nil || tot.(float64) <= 0 {
		t.Fatalf("A does not see B's usage: %v", tot)
	}
	eq(t, a.call("POST", "/v1/chat/completions", k, chat("a", nil)).status, 429, "quota shared across replicas")

	// Both replicas list the key; deleting on B revokes it on A immediately.
	id := b.call("GET", "/v1/usage", k, nil).json["key_id"].(string)
	if !strings.Contains(a.call("GET", "/v1/admin/keys", adminKey, nil).text, id) {
		t.Fatal("key missing from A's admin list")
	}
	eq(t, b.call("DELETE", "/v1/admin/keys/"+id, adminKey, nil).status, 200, "delete on B")
	eq(t, a.call("GET", "/v1/usage", k, nil).status, 401, "deleted key rejected on A")
}

func TestSharedRateLimitAcrossReplicas(t *testing.T) {
	_, a, b := sharedPair(t, sharedRateConfig)
	checkSharedRateLimit(t, a, b)
}

// sharedRateConfig is a key bucket of burst 2 that does not refill during a test.
func sharedRateConfig(c *Config) { c.KeyRateRPS, c.KeyRateBurst = 0.01, 2 }

// checkSharedRateLimit: with sharedRateConfig, one bucket serves the whole deployment.
func checkSharedRateLimit(t *testing.T, a, b *env) {
	t.Helper()
	a.addNode("n1", 24, nil)
	b.addNode("n1", 24, nil)
	k := a.userKey(1000000)
	// Burst 2 for the whole deployment: one call on each replica, then the third is limited.
	eq(t, a.call("POST", "/v1/chat/completions", k, chat("a", nil)).status, 200, "A uses token 1")
	eq(t, b.call("POST", "/v1/chat/completions", k, chat("a", nil)).status, 200, "B uses token 2")
	r := a.call("POST", "/v1/chat/completions", k, chat("a", nil))
	eq(t, r.status, 429, "bucket shared, third call limited")
	if r.h.Get("Retry-After") == "" {
		t.Fatal("Retry-After missing")
	}
}

func TestSharedBucketRefillUsesRedisClock(t *testing.T) {
	mr := miniredis.RunT(t)
	c := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer c.Close()
	s := newSharedStateFromClient(c, "t")
	now := time.Unix(1_800_000_000, 0)
	mr.SetTime(now)
	for i := 0; i < 2; i++ {
		if ok, _, err := s.AllowRate("key", "k1", 1, 2); err != nil || !ok {
			t.Fatalf("token %d: ok=%v err=%v", i, ok, err)
		}
	}
	ok, retry, err := s.AllowRate("key", "k1", 1, 2)
	if err != nil || ok || retry <= 0 || retry > 1 {
		t.Fatalf("empty bucket: ok=%v retry=%v err=%v", ok, retry, err)
	}
	mr.SetTime(now.Add(1500 * time.Millisecond)) // 1.5 tokens refilled
	if ok, _, _ := s.AllowRate("key", "k1", 1, 2); !ok {
		t.Fatal("bucket did not refill on the Redis clock")
	}
	// Request-derived IDs are hashed into key names, never used verbatim (CWE-74).
	for _, k := range mr.Keys() {
		if strings.Contains(k, "k1") {
			t.Fatalf("raw id in redis key %q", k)
		}
	}
}

func TestSharedOutageFailsSafe(t *testing.T) {
	mr, a, _ := sharedPair(t, func(c *Config) { c.KeyRateRPS, c.KeyRateBurst = 0.01, 2 })
	a.addNode("n1", 24, nil)
	k := a.userKey(1000000)
	mr.Close() // Redis goes away

	// Created keys live in Redis, so they cannot be verified: fail closed.
	eq(t, a.call("POST", "/v1/chat/completions", k, chat("a", nil)).status, 503, "unverifiable key denied, and the answer says why")
	// admin-root is local (from GATEWAY_ADMIN_KEY) and keeps working for recovery.
	eq(t, a.call("GET", "/v1/admin/keys", adminKey, nil).status, 200, "admin still works")
	// Rate limiting degrades to the local limiter, it is never switched off.
	limited := false
	for i := 0; i < 5; i++ {
		if ok, _ := a.gw.keyLimit.Allow("some-key", 0.01, 2); !ok {
			limited = true
		}
	}
	if !limited {
		t.Fatal("rate limit disappeared during Redis outage")
	}
	// Quota cannot be proven during an outage: enforce() denies with 503.
	cap := int64(100)
	if e := a.gw.enforce(&APIKey{ID: "kx", Role: "user", MonthlyCap: &cap}); e == nil || e.status != 503 {
		t.Fatalf("quota check during outage: %+v", e)
	}
	// Creating a key that other replicas could not see is refused.
	if _, _, err := a.gw.Keys.Create("new", "user", nil, nil); err == nil {
		t.Fatal("key created without shared state")
	}
}

func TestSharedImportsLocalStateFile(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	e := setup(t, func(c *Config) { c.StateFile = state })
	_, secret, err := e.gw.Keys.Create("old", "user", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.gw.Keys.Save()

	mr := miniredis.RunT(t)
	e2 := setup(t, func(c *Config) { c.StateFile = state }) // loads the file
	c := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer c.Close()
	if err := e2.gw.UseSharedState(newSharedStateFromClient(c, "test")); err != nil {
		t.Fatal(err)
	}
	eq(t, e2.call("GET", "/v1/usage", secret, nil).status, 200, "file key imported into Redis")
	// The secret itself never reaches Redis, only its SHA-256 digest (CWE-256).
	fields, _ := mr.HKeys("test:keys")
	if len(fields) != 1 {
		t.Fatalf("expected 1 imported key, got %d", len(fields))
	}
	for _, f := range fields {
		if v := mr.HGet("test:keys", f); strings.Contains(v, secret) {
			t.Fatal("secret stored in Redis")
		}
	}
}

func TestRedisConfigValidation(t *testing.T) {
	base := func() Config {
		c := DefaultConfig()
		c.AdminKey = adminKey
		return c
	}
	cases := []struct {
		url, prefix string
		insecure    bool
		ok          bool
	}{
		{"redis://127.0.0.1:6379/0", "p2pgw", false, true},
		{"redis://localhost:6379", "p2pgw", false, true},
		{"rediss://user:s3cret@redis.example:6380/0", "p2pgw", false, true},
		{"redis://user:s3cret@redis.example:6379", "p2pgw", false, false}, // plaintext over the network
		{"redis://redis:6379", "p2pgw", true, true},                       // dev compose
		{"http://redis:6379", "p2pgw", true, false},
		{"redis://", "p2pgw", true, false},
		{"redis://127.0.0.1:6379", "bad prefix!", false, false},
		{"redis://127.0.0.1:6379", "", false, false},
	}
	for _, tc := range cases {
		c := base()
		c.RedisURL, c.RedisPrefix, c.AllowInsecureHTTP = tc.url, tc.prefix, tc.insecure
		err := c.Validate()
		if (err == nil) != tc.ok {
			t.Fatalf("%s prefix=%q insecure=%v: err=%v", tc.url, tc.prefix, tc.insecure, err)
		}
		if err != nil && strings.Contains(err.Error(), "s3cret") {
			t.Fatal("validation error leaks the Redis password")
		}
	}
	// Unreachable Redis at start-up: the gateway refuses to serve (no silent per-replica fallback).
	c := base()
	c.RedisURL = "redis://127.0.0.1:1"
	tmp := t.TempDir() // keep the test off the production /data paths
	c.AttachmentDir, c.WorkspaceDir = filepath.Join(tmp, "attachments"), filepath.Join(tmp, "workspaces")
	if g := New(c); g.InitErr() == nil {
		t.Fatal("expected start-up error for unreachable Redis")
	}
}

// ---- shared node registry and job status (shared_registry.go)

// registerNode enrolls a node through e and returns its ID and secret token.
func registerNode(t *testing.T, e *env, name, endpoint string) (string, string) {
	t.Helper()
	r := e.call("POST", "/v1/nodes/register", enroll, Map{"name": name, "kind": "gpu", "vram_gb": 24, "endpoint": endpoint, "models": []string{"m"}})
	if r.status != 201 {
		t.Fatalf("register %s: %d %s", name, r.status, r.text)
	}
	return r.json["node_id"].(string), r.json["node_token"].(string)
}

func heartbeat(e *env, token string) int {
	return e.call("POST", "/v1/nodes/heartbeat", token, Map{"models": []string{"m"}}).status
}

func cachedNodes(g *Gateway) int {
	g.Reg.mu.Lock()
	defer g.Reg.mu.Unlock()
	n := 0
	for _, x := range g.Reg.Nodes {
		if !x.IsStatic {
			n++
		}
	}
	return n
}

func TestSharedRegistryAcrossReplicas(t *testing.T) {
	mr, a, b := sharedPair(t, nil)
	tok, tok2 := checkSharedRegistry(t, a, b)
	checkNoNodeTokensInRedis(t, mr, tok, tok2)
}

// checkSharedRegistry: a node registered on A heartbeats and serves through B; re-registering
// on B replaces it everywhere; a self-delete on A removes it on B. It returns both tokens.
func checkSharedRegistry(t *testing.T, a, b *env) (tok, tok2 string) {
	t.Helper()
	mock := newMock(t)
	id, tok := registerNode(t, a, "n1", mock.srv.URL)
	var id2 string

	// B never saw the registration, yet the node's heartbeat through B is accepted:
	// the token is resolved in Redis and the node is loaded into B's cache.
	eq(t, heartbeat(b, tok), 200, "heartbeat through the other replica")
	eq(t, cachedNodes(b.gw), 1, "node loaded into B on first heartbeat")

	// Every replica routes to it (here after a regular sync).
	eq(t, a.gw.Reg.Sync(), nil, "sync A")
	k := a.userKey(1000000)
	eq(t, b.call("POST", "/v1/chat/completions", k, chat("hi", nil)).status, 200, "B routes to the node registered on A")
	if mock.hits != 1 {
		t.Fatalf("node hits = %d, want 1", mock.hits)
	}

	// Re-registering the same name through B replaces the node everywhere: the old token
	// stops working on A immediately (Redis is authoritative), not only after a sync.
	id2, tok2 = registerNode(t, b, "n1", mock.srv.URL)
	if id2 == id {
		t.Fatal("re-registration reused the node ID")
	}
	eq(t, heartbeat(a, tok), 401, "replaced token rejected on A")
	eq(t, heartbeat(a, tok2), 200, "new token accepted on A")
	eq(t, a.gw.Reg.Sync(), nil, "sync A")
	eq(t, cachedNodes(a.gw), 1, "A holds one node named n1")

	// The node deletes itself through A; B rejects its heartbeat and drops it on sync.
	eq(t, a.call("DELETE", "/v1/nodes/"+id2, tok, nil).status, 401, "old token cannot delete the new node")
	eq(t, a.call("DELETE", "/v1/nodes/"+id2, tok2, nil).status, 200, "self-delete through A")
	eq(t, heartbeat(b, tok2), 401, "deleted node rejected on B")
	eq(t, b.gw.Reg.Sync(), nil, "sync B")
	eq(t, cachedNodes(b.gw), 0, "B dropped the deleted node")
	return tok, tok2
}

// checkNoNodeTokensInRedis: only token digests reach Redis, never the tokens (CWE-256).
func checkNoNodeTokensInRedis(t *testing.T, mr *miniredis.Miniredis, tok, tok2 string) {
	t.Helper()
	for _, key := range mr.Keys() {
		for _, sec := range []string{tok, tok2} {
			if strings.Contains(key, sec) {
				t.Fatal("node token used in a Redis key name")
			}
		}
	}
	for _, f := range []string{"test:nodes", "test:nodetok"} {
		if !mr.Exists(f) {
			continue
		}
		fields, _ := mr.HKeys(f)
		for _, field := range fields {
			if strings.Contains(field, tok2) || strings.Contains(mr.HGet(f, field), tok2) {
				t.Fatal("node token stored in Redis")
			}
		}
	}
}

func TestSharedRegistryOutageFailsClosed(t *testing.T) {
	mr, a, _ := sharedPair(t, nil)
	mock := newMock(t)
	_, tok := registerNode(t, a, "n1", mock.srv.URL)
	mr.Close()

	// Registration, heartbeat and removal cannot be confirmed: 503, never a node that only
	// this replica knows, and never a 401 that would make every node re-register at once.
	r := a.call("POST", "/v1/nodes/register", enroll, Map{"name": "n2", "kind": "gpu", "vram_gb": 8, "endpoint": mock.srv.URL})
	eq(t, r.status, 503, "register during outage")
	if strings.Contains(r.text, "127.0.0.1") || strings.Contains(r.text, "dial") {
		t.Fatalf("Redis error leaked to the client: %s", r.text)
	}
	eq(t, heartbeat(a, tok), 503, "heartbeat during outage")
	eq(t, a.call("DELETE", "/v1/nodes/whatever", adminKey, nil).status, 503, "remove during outage")
	if a.gw.fails.LockedFor("127.0.0.1") > 0 {
		t.Fatal("an outage counted as authentication failures")
	}
	// Routing keeps working from the last good cache (admin-root is local, so it still authenticates).
	eq(t, a.call("POST", "/v1/chat/completions", adminKey, chat("hi", nil)).status, 200, "routing on the cached view")
	if err := a.gw.Reg.Sync(); err == nil {
		t.Fatal("sync should report the outage")
	}
	eq(t, cachedNodes(a.gw), 1, "cache kept after a failed sync")
}

func TestSharedRegistryPruneUsesRedisClock(t *testing.T) {
	mr, a, b := sharedPair(t, func(c *Config) { c.HeartbeatTimeoutSec = 10 })
	now := time.Unix(1_800_000_000, 0)
	mr.SetTime(now)
	_, tok := registerNode(t, a, "n1", newMock(t).srv.URL)
	eq(t, b.gw.Reg.Sync(), nil, "sync B")

	// 99 s without a heartbeat: still kept (limit is 10 x 10 s on the Redis clock).
	mr.SetTime(now.Add(99 * time.Second))
	b.gw.Reg.Rebalance()
	eq(t, heartbeat(a, tok), 200, "still registered before the prune age")

	mr.SetTime(now.Add(99*time.Second + 101*time.Second))
	b.gw.Reg.Rebalance() // any replica may prune
	eq(t, heartbeat(a, tok), 401, "pruned on the Redis clock")
	if n, _ := mr.HKeys("test:nodes"); len(n) != 0 {
		t.Fatalf("records left after prune: %v", n)
	}
	if mr.Exists("test:nodetok") || mr.Exists("test:nodename") || mr.Exists("test:nodeseen") {
		t.Fatal("index entries left after prune")
	}
}

func TestSharedRegistryRejectsTamperedRecords(t *testing.T) {
	mr, a, b := sharedPair(t, func(c *Config) { c.AllowPrivateNodes = false })
	// A record written to Redis out of band (or tampered with) that points at the cloud
	// metadata address must never reach routing (CWE-918).
	rec := `{"id":"00112233445566aa","name":"evil","kind":"gpu","endpoint":"http://169.254.169.254","token_hash":"` + strings.Repeat("a", 64) + `","vram_gb":24}`
	mr.HSet("test:nodes", "00112233445566aa", rec)
	mr.HSet("test:nodetok", strings.Repeat("a", 64), "00112233445566aa")
	mr.ZAdd("test:nodeseen", float64(time.Now().Unix()), "00112233445566aa")
	// Corrupt JSON and an ID mismatch are skipped too.
	mr.HSet("test:nodes", "00112233445566bb", `{not json`)
	mr.HSet("test:nodes", "00112233445566cc", strings.Replace(rec, "00112233445566aa", "ffffffffffffffff", 1))
	eq(t, a.gw.Reg.Sync(), nil, "sync with bad records")
	eq(t, cachedNodes(a.gw), 0, "no invalid record in the cache")
	_ = b

	// The registry cap is enforced inside the atomic script (CWE-770).
	a.gw.Reg.maxShared = 3
	r := a.call("POST", "/v1/nodes/register", enroll, Map{"name": "n4", "kind": "gpu", "vram_gb": 8, "endpoint": "https://node.example"})
	eq(t, r.status, 503, "registry full")
	eq(t, r.json["error"].(Map)["code"], "registry_full", "error code")
}

func TestSharedJobStatusAcrossReplicas(t *testing.T) {
	mr, a, b := sharedPair(t, nil)
	id := checkSharedJobStatus(t, a, b)
	// Job IDs are hashed into key names, and records expire.
	for _, k := range mr.Keys() {
		if strings.Contains(k, id) {
			t.Fatalf("raw job id in redis key %q", k)
		}
		if strings.Contains(k, ":job:") && mr.TTL(k) <= 0 {
			t.Fatalf("job record %q has no TTL", k)
		}
	}
}

// checkSharedJobStatus: a job run on A is readable on B by its owner and the admin only.
// It returns the job ID.
func checkSharedJobStatus(t *testing.T, a, b *env) string {
	t.Helper()
	registerNode(t, a, "n1", newMock(t).srv.URL)
	owner, other := a.userKey(1000000), a.userKey(1000000)
	r := a.call("POST", "/v1/chat/completions", owner, chat("hi", nil))
	eq(t, r.status, 200, "inference on A")
	id := r.h.Get("X-P2P-Job-Id")
	if id == "" {
		t.Fatal("no job id")
	}
	got := b.call("GET", "/v1/jobs/"+id, owner, nil)
	eq(t, got.status, 200, "owner reads the job on B")
	eq(t, got.json["state"], "done", "final state shared")
	eq(t, got.json["id"], id, "job id")
	// SECURITY: another key gets 404, as if the job did not exist (OWASP API1, CWE-639).
	eq(t, b.call("GET", "/v1/jobs/"+id, other, nil).status, 404, "other key")
	eq(t, b.call("GET", "/v1/jobs/"+id, adminKey, nil).status, 200, "admin")
	eq(t, b.call("GET", "/v1/jobs/job-unknown", owner, nil).status, 404, "unknown job")
	return id
}

// TestSharedConcurrencyAcrossReplicas: the per-key concurrency limit is deployment-wide.
// A request in flight on A uses the key's only slot, so B refuses a second one; the slot
// returns when A's request ends, and a crashed replica's lease expires on the Redis clock.
func TestSharedConcurrencyAcrossReplicas(t *testing.T) {
	mr, a, b := sharedPair(t, sharedConcurrencyConfig)
	k, keyID := checkSharedConcurrency(t, a, b)

	// A replica that died mid-request never releases its lease: it must expire (Redis clock).
	s := a.gw.shared
	now := time.Now()
	mr.SetTime(now)
	stale, ok, err := s.AcquireLease("key", keyID, 1)
	if err != nil || !ok {
		t.Fatalf("acquire: ok=%v err=%v", ok, err)
	}
	close(stale.stop) // simulate a crash: renewal stops and Release is never called
	<-stale.done
	eq(t, b.call("POST", "/v1/chat/completions", k, chat("e", nil)).status, 429, "stale lease still counts")
	mr.SetTime(now.Add(leaseTTL + time.Second))
	eq(t, b.call("POST", "/v1/chat/completions", k, chat("f", nil)).status, 200, "stale lease expired")
}

// sharedConcurrencyConfig allows one request in flight per key.
func sharedConcurrencyConfig(c *Config) { c.MaxConcurrentPerKey = 1 }

// checkSharedConcurrency: with sharedConcurrencyConfig, a request held on A takes the key's
// only slot in Redis, B refuses a second one, and the slot returns when A's request ends.
// It returns the key and its ID.
func checkSharedConcurrency(t *testing.T, a, b *env) (string, string) {
	t.Helper()
	mock := newMock(t)
	registerNode(t, a, "n1", mock.srv.URL)
	eq(t, b.gw.Reg.Sync(), nil, "sync B")
	k := a.userKey(1000000)
	keyID := a.call("GET", "/v1/usage", k, nil).json["key_id"].(string)

	release := mock.hold()
	var once sync.Once
	unblock := func() { once.Do(release) }
	t.Cleanup(unblock)
	first := a.chatAsync(k, chat("a", nil))
	<-mock.arrived
	n, err := a.gw.shared.leaseCount("key", keyID)
	eq(t, err, nil, "lease count")
	eq(t, n, 1, "one lease held in Redis")
	r := within(t, b.chatAsync(k, chat("b", nil)), unblock, "B admitted a second request (it reached the held node)")
	eq(t, r.status, 429, "B sees A's in-flight request")
	eq(t, r.json["error"].(Map)["code"], "concurrency_limit", "error code")
	unblock()
	eq(t, within(t, first, unblock, "A's request").status, 200, "A's request completes")
	// The handler releases after the response is written, so wait for it briefly.
	waitFor(t, func() bool { n, _ := a.gw.shared.leaseCount("key", keyID); return n == 0 }, "lease removed when the request ends")
	eq(t, b.call("POST", "/v1/chat/completions", k, chat("c", nil)).status, 200, "slot free on B")

	// Admin keys are not limited per key (as on a single replica) and take no lease.
	eq(t, b.call("POST", "/v1/chat/completions", adminKey, chat("d", nil)).status, 200, "admin call")
	return k, keyID
}

// TestSharedLeaseLimitsAndOutage: the Lua check-and-add never over-admits, a limit of 0 admits
// nothing, and a Redis outage refuses the request instead of admitting it (fail closed).
func TestSharedLeaseLimitsAndOutage(t *testing.T) {
	mr := miniredis.RunT(t)
	c := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1})
	defer c.Close()
	s := newSharedStateFromClient(c, "t")
	var held []*Lease
	for i := 0; i < 3; i++ {
		l, ok, err := s.AcquireLease("key", "k1", 3)
		if err != nil || !ok {
			t.Fatalf("acquire %d: ok=%v err=%v", i, ok, err)
		}
		held = append(held, l)
	}
	if _, ok, _ := s.AcquireLease("key", "k1", 3); ok {
		t.Fatal("fourth lease admitted over a limit of 3")
	}
	if l, ok, _ := s.AcquireLease("key", "k2", 3); !ok {
		t.Fatal("another key must have its own budget")
	} else {
		held = append(held, l)
	}
	if _, ok, _ := s.AcquireLease("key", "k3", 0); ok {
		t.Fatal("limit 0 must admit nothing")
	}
	held[0].Release()
	held[0].Release() // idempotent
	if l, ok, _ := s.AcquireLease("key", "k1", 3); !ok {
		t.Fatal("released slot not reusable")
	} else {
		held = append(held, l)
	}
	for _, key := range mr.Keys() {
		if strings.Contains(key, "k1") {
			t.Fatal("key ID used verbatim in a Redis key name")
		}
	}
	// Stop every renewal goroutine before the outage, so none outlives the test.
	for _, l := range held {
		l.Release()
	}

	mr.Close()
	if _, ok, err := s.AcquireLease("key", "k1", 3); ok || err == nil {
		t.Fatalf("outage must fail closed: ok=%v err=%v", ok, err)
	}
}

// TestSharedAdminJobList: the admin job list covers every replica when Redis is shared, newest first,
// with the owner key id, and a user key still cannot read it.
func TestSharedAdminJobList(t *testing.T) {
	mr, a, b := sharedPair(t, nil)
	registerNode(t, a, "n1", newMock(t).srv.URL)
	registerNode(t, b, "n2", newMock(t).srv.URL)
	k := a.userKey(1000000)
	ida := a.call("POST", "/v1/chat/completions", k, chat("on a", nil)).h.Get("X-P2P-Job-Id")
	idb := b.call("POST", "/v1/chat/completions", k, chat("on b", nil)).h.Get("X-P2P-Job-Id")
	if ida == "" || idb == "" {
		t.Fatal("missing job ids")
	}
	for _, e := range []*env{a, b} {
		r := e.call("GET", "/v1/admin/jobs", adminKey, nil)
		eq(t, r.status, 200, r.text)
		eq(t, r.json["replica_only"], false, "all replicas")
		seen := map[string]bool{}
		for _, j := range r.json["jobs"].([]any) {
			m := j.(map[string]any)
			seen[m["id"].(string)] = true
			if m["owner_key_id"] == "" {
				t.Fatal("no owner")
			}
		}
		if !seen[ida] || !seen[idb] {
			t.Fatalf("job list lacks a replica's job: %v", seen)
		}
		eq(t, e.call("GET", "/v1/admin/jobs", k, nil).status, 403, "user key")
	}
	if mr.TTL("test:jobs") <= 0 {
		t.Fatal("job index has no TTL")
	}
}

// TestSharedAdminHistory: with shared state the audit trail and the usage history cover every replica,
// stay bounded and expire, and fall back to the local view when Redis is gone.
func TestSharedAdminHistory(t *testing.T) {
	mr, a, b := sharedPair(t, nil)
	registerNode(t, a, "n1", newMock(t).srv.URL)
	registerNode(t, b, "n2", newMock(t).srv.URL)
	k := a.userKey(1000000)
	eq(t, a.call("POST", "/v1/admin/rebalance", adminKey, Map{}).status, 200, "change on A")
	eq(t, b.call("GET", "/v1/admin/keys", "wrong-key-0123456789", nil).status, 401, "denied on B")
	eq(t, a.call("POST", "/v1/chat/completions", k, chat("on a", nil)).status, 200, "chat A")
	eq(t, b.call("POST", "/v1/chat/completions", k, chat("on b", nil)).status, 200, "chat B")
	a.gw.flushUsageHistory()
	b.gw.flushUsageHistory()
	deadline := time.Now().Add(3 * time.Second)
	var text string
	for { // the audit write is asynchronous
		r := b.call("GET", "/v1/admin/audit", adminKey, nil)
		eq(t, r.status, 200, r.text)
		text = r.text
		if strings.Contains(text, `"path":"/v1/admin/rebalance"`) && strings.Contains(text, `"kind":"denied"`) || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(text, `"replica":"`) {
		t.Fatalf("events carry no replica id: %s", text)
	}
	if !strings.Contains(text, `"path":"/v1/admin/rebalance"`) || !strings.Contains(text, `"kind":"denied"`) || !strings.Contains(text, `"replica_only":false`) {
		t.Fatalf("B's trail lacks A's change or B's denial: %s", text)
	}
	for _, key := range mr.Keys() {
		if strings.Contains(key, ":audit:") && mr.TTL(key) <= 0 {
			t.Fatalf("%s has no expiry", key)
		}
	}
	for _, e := range []*env{a, b} {
		h := e.call("GET", "/v1/admin/usage/history?hours=2", adminKey, nil)
		eq(t, h.status, 200, h.text)
		eq(t, h.json["replica_only"], false, "all replicas")
		rows := h.json["buckets"].([]any)
		var req float64
		for _, r := range rows {
			req += r.(map[string]any)["requests"].(float64)
		}
		if req < 2 {
			t.Fatalf("history lacks the other replica's request: %s", h.text)
		}
	}
	// A key id past the per-hour limit is folded into "other" in Redis too.
	many := map[string]int64{}
	for i := 0; i < usageKeysPerHr+5; i++ {
		many["key"+strconv.Itoa(i)] = 1
	}
	hour := time.Now().Unix() / 3600 * 3600
	if err := a.gw.shared.AddUsage(map[int64]*usageBucket{hour: {tokens: 69, requests: 69, byKey: many}}); err != nil {
		t.Fatal(err)
	}
	win, err := a.gw.shared.UsageWindow(1)
	if err != nil || len(win[hour].byKey) > usageKeysPerHr+2 || win[hour].byKey["other"] == 0 {
		t.Fatalf("per-hour key limit: %v %v", err, win[hour])
	}
	// Per-model totals travel through Redis too, with odd names never read back (2026-11-17).
	if err := a.gw.shared.AddUsage(map[int64]*usageBucket{hour: {tokens: 1, requests: 1, byKey: map[string]int64{"k": 1},
		byModel: map[string]int64{"qwen2.5:7b": 40, "llama3.2:3b": 2}}}); err != nil {
		t.Fatal(err)
	}
	mr.HSet(a.gw.shared.usageHistKey(hour)+":m", "k:<script>", "5")
	win, err = a.gw.shared.UsageWindow(1)
	if err != nil || win[hour].byModel["qwen2.5:7b"] != 40 || win[hour].byModel["llama3.2:3b"] != 2 || win[hour].byModel["<script>"] != 0 {
		t.Fatalf("per-model history in Redis: %v %v", err, win[hour])
	}
	h := a.call("GET", "/v1/admin/usage/history?hours=1", adminKey, nil)
	top := h.json["top_models"].([]any)
	if len(top) < 2 || top[0].(map[string]any)["model"] != "qwen2.5:7b" || strings.Contains(h.text, "script") {
		t.Fatalf("top models: %s", h.text)
	}
	// The per-hour model limit holds in Redis too (an hour of its own, so the planted field above does not count).
	prev := hour - 3600
	many2 := map[string]int64{}
	for i := 0; i < usageModelsPerHr+5; i++ {
		many2["m"+strconv.Itoa(i)] = 1
	}
	if err := a.gw.shared.AddUsage(map[int64]*usageBucket{prev: {tokens: 1, requests: 1, byKey: map[string]int64{"k": 1}, byModel: many2}}); err != nil {
		t.Fatal(err)
	}
	win, err = a.gw.shared.UsageWindow(2)
	if err != nil || len(win[prev].byModel) > usageModelsPerHr+2 || win[prev].byModel["other"] == 0 {
		t.Fatalf("per-hour model limit: %v %v", err, win[prev])
	}
	// Redis gone: the page falls back to this replica's view.
	mr.Close()
	r := a.call("GET", "/v1/admin/audit", adminKey, nil)
	eq(t, r.status, 200, "fallback")
	eq(t, r.json["replica_only"], true, "local fallback")
}
