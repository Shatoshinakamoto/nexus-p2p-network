package gateway

// bench_shared_test.go — tests for bench_shared.go (one benchmark queue across replicas; CWE-345, CWE-362, CWE-636)
// on miniredis: a job queued on replica A is claimed, verified and finished through replica B; both local queue
// files end up byte-identical; a heartbeat on one replica keeps the lease alive on the other; adverts count on both;
// a forged line in Redis stops the queue (503); a replica whose local copy missed a line stops until its restart
// (NIST AU-10); an existing local queue seeds an empty shared log; a missing queue key file fails closed; compaction is
// refused; the config check needs the key file with GATEWAY_REDIS_URL; automatic and network jobs get through a replica
// that is behind.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

// benchSharedPair starts replicas A and B on one Redis with the same queue key and their own queue files.
func benchSharedPair(t *testing.T, mr *miniredis.Miniredis, keyFile string) (*env, *env, string, string) {
	t.Helper()
	return benchSharedPairOn(t, func() *SharedState { return sharedClient(t, mr) }, keyFile)
}

// benchSharedPairOn is benchSharedPair on any Redis (sh gives each replica its client).
func benchSharedPairOn(t *testing.T, sh func() *SharedState, keyFile string) (*env, *env, string, string) {
	t.Helper()
	start := func(name string) (*env, string) {
		dir := t.TempDir()
		e := setup(t, func(c *Config) {
			benchVerifyCfg(dir, 1000, 3)(c)
			c.Fabric.BenchKeyFile = keyFile // "" = no shared key (refused)
			if keyFile == "" {
				c.Fabric.BenchQueueFile = "" // a queue file needs a key file; the Redis-side check is what is tested
			}
		})
		if err := e.gw.UseSharedState(sh()); err != nil {
			t.Fatal(err)
		}
		return e, filepath.Join(dir, "bench-queue.jsonl")
	}
	a, fa := start("A")
	b, fb := start("B")
	return a, b, fa, fb
}

func TestBenchSharedQueueAcrossReplicas(t *testing.T) {
	mr := miniredis.RunT(t)
	keyFile := filepath.Join(t.TempDir(), "bench-key.hex")
	a, b, fa, fb := benchSharedPair(t, mr, keyFile)
	benchSharedFlow(t, a, b, fa, fb)
}

// TestBenchSharedRealRedis runs the same flow on a real Redis server (the Lua scripts on the server production
// uses). Skipped without P2P_TEST_REDIS_URL (see shared_sched_redis_test.go).
func TestBenchSharedRealRedis(t *testing.T) {
	sh, _ := realRedis(t)
	keyFile := filepath.Join(t.TempDir(), "bench-key.hex")
	a, b, fa, fb := benchSharedPairOn(t, func() *SharedState { return sh }, keyFile)
	benchSharedFlow(t, a, b, fa, fb)
}

func benchSharedFlow(t *testing.T, a, b *env, fa, fb string) {
	t.Helper()
	sub, p1, p2 := a.userKey(-1), a.userKey(-1), a.userKey(-1) // shared API keys work on both replicas
	job := benchSubmit(t, a, sub, "gsm8k", 1)
	id := job["id"].(string)
	// B sees A's job and leases it; A runs the verification re-run.
	if v := jobView(t, b, sub, id); v["state"] != "queued" {
		t.Fatalf("B does not see A's job: %v", v)
	}
	submitRec(t, b, p1, benchClaim(t, b, p1), honest, 200)
	if r := a.call("POST", "/v1/bench/claim", p1, benchCaps); r.status != 204 {
		t.Fatalf("p1 got its own re-run through A: %d", r.status)
	}
	submitRec(t, a, p2, benchClaim(t, a, p2), honest, 200) // A verifies with the record B received
	for _, e := range []*env{a, b} {
		v := jobView(t, e, sub, id)
		ver, _ := v["verification"].(map[string]any)
		if v["state"] != "done" || ver == nil || ver["verdicts"].(map[string]any)["verified"] != float64(1) {
			t.Fatalf("job after a cross-replica verification: %v", v)
		}
		for _, k := range []string{p1, p2} {
			if s := standing(e, k); s["verified_shards"] != float64(1) {
				t.Fatalf("verified tally: %v", s)
			}
		}
	}
	// The result record B stored can be fetched through A.
	if r := a.call("GET", "/v1/bench/jobs/"+id+"/shards/0/result", sub, nil); r.status != 200 || !bytes.Equal([]byte(r.text), mkRec(t, "gsm8k", honest)) {
		t.Fatalf("record through the other replica: %d", r.status)
	}
	// Both local files are the same verified copy.
	b.call("GET", "/v1/bench/queue", sub, nil)
	ra, _ := os.ReadFile(fa)
	rb, _ := os.ReadFile(fb)
	if len(ra) == 0 || !bytes.Equal(ra, rb) {
		t.Fatalf("local copies differ (%d vs %d bytes)", len(ra), len(rb))
	}

	// Heartbeat on B keeps the lease alive on A after the original lease period.
	j2 := benchSubmit(t, a, sub, "bbh", 1)
	l := benchClaim(t, a, p1)
	bb, ab := b.gw.benchBook(), a.gw.benchBook()
	base := time.Now()
	bb.now = func() time.Time { return base.Add(bb.leaseFor / 2) }
	if r := b.call("POST", "/v1/bench/leases/heartbeat", p1, leaseBody(l, nil)); r.status != 200 {
		t.Fatalf("heartbeat on B: %d %s", r.status, r.text)
	}
	ab.now = func() time.Time { return base.Add(ab.leaseFor + time.Second) }
	if v := jobView(t, a, sub, j2["id"].(string)); v["state"] != "running" {
		t.Fatalf("A expired a lease B extended: %v", v)
	}
	ab.now, bb.now = time.Now, time.Now

	// Adverts posted on A count on B.
	pub, priv, _ := ed25519.GenerateKey(nil)
	now := time.Now().Unix()
	pk, pkID := keyWithID(t, a)
	adv := BenchAdvert{KeyID: pkID, NodePub: hex.EncodeToString(pub), DiskMB: 100000, RAMMB: 3000,
		Modalities: []string{"text"}, Slots: 1, IssuedAt: now, ExpiresAt: now + 3600}
	if r := a.call("POST", "/v1/bench/adverts", pk, signAdvert(priv, adv)); r.status != 200 {
		t.Fatalf("advert on A: %d %s", r.status, r.text)
	}
	if r := b.call("GET", "/v1/bench/adverts", pk, nil); r.json["live"] != true {
		t.Fatalf("advert not live on B: %s", r.text)
	}

	// Compaction is refused for a shared queue.
	if r := a.call("POST", "/v1/bench/compact", adminKey, nil); r.status != 409 {
		t.Fatalf("compaction of a shared queue: %d", r.status)
	}

	// A forged line in Redis stops the queue on every replica (fail closed).
	sh := a.gw.shared
	ctx := context.Background()
	n, _ := sh.c.LLen(ctx, sh.benchLogKey()).Result()
	sh.c.RPush(ctx, sh.benchLogKey(), `{"n":`+itoa(int(n+1))+`,"prev":"`+zeroHash64+`","at":1,"op":"cancel","job":"x","sig":"00"}`)
	for _, e := range []*env{a, b} {
		if r := e.call("GET", "/v1/bench/queue", sub, nil); r.status != 503 {
			t.Fatalf("forged shared line accepted: %d", r.status)
		}
	}
}

// TestBenchSharedStopsWithItsLocalCopy: a replica whose local copy missed a line must not add the lines after it, or
// the copy has a gap and the next start refuses it. That is also true for a request that had already passed the first
// look at the queue and waited for its lock while the copy stopped.
func TestBenchSharedStopsWithItsLocalCopy(t *testing.T) {
	a, b, _, fb := benchSharedPair(t, miniredis.RunT(t), filepath.Join(t.TempDir(), "bench-key.hex"))
	sub := a.userKey(-1)
	benchSubmit(t, a, sub, "first", 1)
	eq(t, b.call("GET", "/v1/bench/queue", sub, nil).status, 200, "replica B before the fault")
	book := b.gw.benchBook()
	before := readText(t, fb)

	full, err := os.Open(fb) // may not write, like a full disk
	if err != nil {
		t.Fatal(err)
	}
	defer full.Close()
	disk := func(f *os.File) (old *os.File) {
		book.mu.Lock()
		defer book.mu.Unlock()
		old, book.file = book.file, f
		return old
	}
	good := disk(full)
	benchSubmit(t, a, sub, "second", 1)
	eq(t, b.call("GET", "/v1/bench/queue", sub, nil).status, 503, "replica B while its copy cannot be written")
	disk(good) // there is room again, but the copy has missed a line
	benchSubmit(t, a, sub, "third", 1)

	book.mu.Lock()
	n := book.n
	err = book.sharedCatchUp()
	if err == nil || book.n != n {
		t.Errorf("a stopped replica went on: %v, line %d -> %d", err, n, book.n)
	}
	book.mu.Unlock()
	if got := readText(t, fb); got != before {
		t.Fatalf("lines after the gap: %q", strings.TrimPrefix(got, before))
	}

	// After a restart the replica reads the missing lines from the shared log.
	restartBench(b)
	if r := b.call("GET", "/v1/bench/jobs", sub, nil); r.status != 200 || len(r.json["data"].([]any)) != 3 {
		t.Fatalf("after a restart: %d %s", r.status, r.text)
	}
}

func TestBenchSharedSeedKeyAndConfig(t *testing.T) {
	// A single gateway's queue moves into an empty shared log when the replica switches to Redis.
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "bench-key.hex")
	solo := setup(t, func(c *Config) {
		benchVerifyCfg(dir, 1000, 3)(c)
		c.Fabric.BenchKeyFile = keyFile
	})
	sub := solo.userKey(-1)
	job := benchSubmit(t, solo, sub, "gsm8k", 2)
	restartBench(solo)
	mr := miniredis.RunT(t)
	if err := solo.gw.UseSharedState(sharedClient(t, mr)); err != nil {
		t.Fatal(err)
	}
	if v := jobView(t, solo, sub, job["id"].(string)); v["state"] != "queued" {
		t.Fatalf("after seeding: %v", v)
	}
	sh := solo.gw.shared
	if n, _ := sh.c.LLen(context.Background(), sh.benchLogKey()).Result(); n != solo.gw.benchBook().n || n == 0 {
		t.Fatalf("seeded %d lines, replica holds %d", n, solo.gw.benchBook().n)
	}

	// Without a queue key file a shared queue fails closed.
	mr2 := miniredis.RunT(t)
	a, _, _, _ := benchSharedPair(t, mr2, "")
	if r := a.call("GET", "/v1/bench/queue", a.userKey(-1), nil); r.status != 503 {
		t.Fatalf("shared queue without a key file: %d", r.status)
	}

	c := DefaultConfig()
	c.AdminKey, c.EnrollToken, c.SigningKey = adminKey, enroll, signKey
	c.Fabric.Bench, c.RedisURL = "on", "redis://127.0.0.1:6379"
	if err := c.Validate(); err == nil {
		t.Errorf("GATEWAY_BENCH with GATEWAY_REDIS_URL and no key file accepted")
	}
}

// Jobs that no request brings (the automatic ones of a new model, those of the peer network) reach the shared queue also
// through a replica that has not read the lines of the others yet.
func TestBenchSharedJobsThroughAReplicaThatIsBehind(t *testing.T) {
	a, b, _, _ := benchSharedPair(t, miniredis.RunT(t), filepath.Join(t.TempDir(), "bench-key.hex"))
	sub := a.userKey(-1)
	recs, keys := benchSwarmJobVectors(t)
	job, err := sharepkg.VerifyBenchJob([]byte(recs[0]), sharepkg.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	b.gw.benchBook()                   // loaded, so it knows every line up to here
	benchSubmit(t, a, sub, "gsm8k", 1) // a line that B does not know
	l := &hubListing{Listing: sharepkg.Listing{CID: job.ModelCID, Publisher: keys[1], Kind: "model", Bytes: 1},
		Uploader: "k_lister", AddedAt: time.Now().UnixMilli()}
	if m := b.gw.hubBenchAuto(l); m["queued"] != len(benchQuickSuites["text"]) || m["reason"] != nil {
		t.Fatalf("automatic jobs: %v", m)
	}
	benchSubmit(t, a, sub, "bbh", 1)
	b.gw.share = &communityHub{listings: map[string]*hubListing{job.ModelCID: l}}
	s := newBenchSwarmRelay(nil)
	b.gw.benchSwarm = s
	s.hold(&benchHeldJob{job: job, raw: []byte(recs[0]), key: benchPeerKey(job.Key), at: benchSwarmJobNow})
	if err := b.gw.benchSwarmQueue(b.gw.benchBook(), benchSwarmJobNow); err != nil || s.jobsQueued != 1 || len(s.waiting) != 0 {
		t.Fatalf("network job: %v, %d queued, %d wait", err, s.jobsQueued, len(s.waiting))
	}
	// A queue that is not available: the round fails and the job waits for the next one, instead of being skipped.
	b.gw.benchBook().loadErr = errors.New("test")
	s.hold(&benchHeldJob{job: job, raw: []byte(recs[0]), key: benchPeerKey(job.Key), at: benchSwarmJobNow})
	if err := b.gw.benchSwarmQueue(b.gw.benchBook(), benchSwarmJobNow); err == nil || s.jobsSkipped != 0 || len(s.waiting) != 1 {
		t.Fatalf("a stopped queue: %v, %d skipped, %d wait", err, s.jobsSkipped, len(s.waiting))
	}
	if m := b.gw.hubBenchAuto(l); m["queued"] != 0 || m["reason"] == nil {
		t.Fatalf("a stopped queue: %v", m)
	}
}
